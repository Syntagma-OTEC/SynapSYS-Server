#include "NCCrypt.h"

#include <sodium.h>

#include <stdexcept>
#include <utility>   // std::swap, used by scramble()

// Implementation detail: nothing here is referenced outside this file.
namespace {

/** @brief Maximum Unicode code point (exclusive upper bound used for modular arithmetic). */
static const uint32_t UNICODE_MAX = 0x110000;

// The surrogate block is removed from the index space all cipher arithmetic
// runs in: a lone surrogate would be replaced with U+FFFD by Qt's strict UTF-8
// decoder further down the pipeline, corrupting the ciphertext before it is sent.
static const uint32_t SURROGATE_LO = 0xD800u;
static const uint32_t SURROGATE_SPAN = 0x800u; // D800..DFFF inclusive = 2048 values

/** @brief Valid (non-surrogate) code points across the full Unicode range. */
static const uint32_t VALID_RANGE = UNICODE_MAX - SURROGATE_SPAN;

/** @brief Maps a valid Unicode scalar value to a dense index with the surrogate hole removed. */
static inline uint32_t toDenseIndex(uint32_t cp) {
    return (cp < SURROGATE_LO) ? cp : (cp - SURROGATE_SPAN);
}

/** @brief Inverse of toDenseIndex: maps a dense index back to a valid Unicode scalar value. */
static inline uint32_t fromDenseIndex(uint32_t idx) {
    return (idx < SURROGATE_LO) ? idx : (idx + SURROGATE_SPAN);
}

// SplitMix64, fully specified so it can be reimplemented outside Qt. Not
// cryptographically secure: only derives obfuscation parameters, never secrets.
class DeterministicRng {
public:
    explicit DeterministicRng(uint32_t seed) : state(seed) {}

    uint64_t next() {
        state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    /** @brief Returns a value in [lo, hi). */
    int bounded(int lo, int hi) {
        return lo + static_cast<int>(next() % static_cast<uint64_t>(hi - lo));
    }

    /** @brief Returns a value in [0, hi). */
    uint32_t bounded(uint32_t hi) {
        return static_cast<uint32_t>(next() % hi);
    }

private:
    uint64_t state;
};

} // namespace


NCCrypt::NCCrypt(uint32_t key) : rotorKey(key) {
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");
}


// --- Public API ---

std::string NCCrypt::msgEncrypt(const std::string& msg) {
    uint32_t nonce;
    randombytes_buf(&nonce, sizeof(nonce));
    MsgParams mp = deriveParams(nonce);
    HeaderMask hm = deriveHeaderMask();

    // Halves sized for VALID_RANGE rather than 16 bits, so two code points still
    // cover the full nonce and neither can land in the surrogate hole.
    uint32_t hiRaw = nonce / VALID_RANGE;
    uint32_t loRaw = nonce % VALID_RANGE;
    uint32_t encHi = (hiRaw + hm.maskHi) % VALID_RANGE;
    uint32_t encLo = (loRaw + hm.maskLo) % VALID_RANGE;

    std::vector<char32_t> cps;
    cps.push_back(static_cast<char32_t>(fromDenseIndex(encHi)));
    cps.push_back(static_cast<char32_t>(fromDenseIndex(encLo)));

    std::vector<char32_t> body = utf8Decode(msg);
    body = scramble(body);
    body = enigmaProcess(body, mp.p1, mp.p2, mp.p3);
    body = caesarShift(body, mp.shift);
    cps.insert(cps.end(), body.begin(), body.end());

    return utf8Encode(cps);
}


std::string NCCrypt::msgDecrypt(const std::string& msg) {
    std::vector<char32_t> all = utf8Decode(msg);
    if (all.size() < 2)
        throw std::runtime_error("Invalid ciphertext");

    HeaderMask hm = deriveHeaderMask();
    uint32_t encHi = toDenseIndex(static_cast<uint32_t>(all[0]));
    uint32_t encLo = toDenseIndex(static_cast<uint32_t>(all[1]));
    uint32_t hiRaw = (encHi + VALID_RANGE - hm.maskHi) % VALID_RANGE;
    uint32_t loRaw = (encLo + VALID_RANGE - hm.maskLo) % VALID_RANGE;
    uint32_t nonce = static_cast<uint32_t>(
        static_cast<uint64_t>(hiRaw) * VALID_RANGE + loRaw
    );

    MsgParams mp = deriveParams(nonce);

    std::vector<char32_t> body(all.begin() + 2, all.end());
    body = caesarShift(body, -mp.shift);
    body = enigmaProcess(body, mp.p1, mp.p2, mp.p3);
    body = unscramble(body);
    return utf8Encode(body);
}


// --- Parameter derivation ---

NCCrypt::HeaderMask NCCrypt::deriveHeaderMask() const {
    DeterministicRng hdrRng(rotorKey ^ HEADER_DOMAIN);
    HeaderMask hm;
    hm.maskHi = hdrRng.bounded(VALID_RANGE);
    hm.maskLo = hdrRng.bounded(VALID_RANGE);
    return hm;
}


NCCrypt::MsgParams NCCrypt::deriveParams(uint32_t nonce) const {
    DeterministicRng posRng(rotorKey ^ nonce);
    MsgParams mp;
    mp.p1 = posRng.bounded(VALID_RANGE);
    mp.p2 = posRng.bounded(VALID_RANGE);
    mp.p3 = posRng.bounded(VALID_RANGE);

    uint32_t shiftSeed = posRng.bounded(VALID_RANGE);
    uint32_t s = (shiftSeed ^ 0x9E3779B9u) % VALID_RANGE;
    mp.shift = (s == 0) ? 1 : static_cast<int>(s);
    return mp;
}


// --- UTF-8 <-> code point helpers ---

std::vector<char32_t> NCCrypt::utf8Decode(const std::string& input) {
    std::vector<char32_t> out;
    out.reserve(input.size());
    size_t i = 0;
    const size_t n = input.size();

    while (i < n) {
        unsigned char b0 = static_cast<unsigned char>(input[i]);
        char32_t cp;
        size_t len;

        if ((b0 & 0x80) == 0x00) { cp = b0; len = 1; }
        else if ((b0 & 0xE0) == 0xC0) { cp = b0 & 0x1F; len = 2; }
        else if ((b0 & 0xF0) == 0xE0) { cp = b0 & 0x0F; len = 3; }
        else if ((b0 & 0xF8) == 0xF0) { cp = b0 & 0x07; len = 4; }
        else { throw std::runtime_error("Invalid UTF-8 lead byte"); }

        if (i + len > n)
            throw std::runtime_error("Truncated UTF-8 sequence");

        for (size_t k = 1; k < len; ++k) {
            unsigned char bk = static_cast<unsigned char>(input[i + k]);
            if ((bk & 0xC0) != 0x80)
                throw std::runtime_error("Invalid UTF-8 continuation byte");
            cp = (cp << 6) | (bk & 0x3F);
        }

        out.push_back(cp);
        i += len;
    }
    return out;
}


std::string NCCrypt::utf8Encode(const std::vector<char32_t>& input) {
    std::string out;
    out.reserve(input.size() * 2);
    for (char32_t cp : input) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}


// --- Layer 1: scramble - key-independent, symmetric (operates on code points) ---

std::vector<char32_t> NCCrypt::scramble(std::vector<char32_t> input) {
    for (size_t i = 0; i + 1 < input.size(); i += 2)
        std::swap(input[i], input[i + 1]);
    return input;
}


std::vector<char32_t> NCCrypt::unscramble(const std::vector<char32_t>& input) {
    // Same as scramble (swapping twice restores)
    return scramble(input);
}


// --- Layer 2: Enigma-style rotor transform - fully keyed ---

NCCrypt::Rotor NCCrypt::makeRotor(int seed, uint32_t position) const {
    DeterministicRng rng(static_cast<uint32_t>(seed) ^ rotorKey);
    Rotor r;
    r.offset = rng.bounded(1, static_cast<int>(VALID_RANGE));
    r.notch  = rng.bounded(500, 3000);
    r.step   = rng.bounded(1, static_cast<int>(VALID_RANGE));
    r.position = position;
    return r;
}


void NCCrypt::stepRotors(Rotor& r1, Rotor& r2, Rotor& r3) const {
    r3.position = (r3.position + static_cast<uint32_t>(r3.step)) % VALID_RANGE;
    if (r3.position % static_cast<uint32_t>(r3.notch) == 0)
        r2.position = (r2.position + static_cast<uint32_t>(r2.step)) % VALID_RANGE;
    if (r2.position % static_cast<uint32_t>(r2.notch) == 0)
        r1.position = (r1.position + static_cast<uint32_t>(r1.step)) % VALID_RANGE;
}


uint64_t NCCrypt::reflect(uint64_t v) const {
    return static_cast<uint64_t>(VALID_RANGE) - 1 - v;
}


std::vector<char32_t> NCCrypt::enigmaProcess(const std::vector<char32_t>& input,
                                             uint32_t p1, uint32_t p2, uint32_t p3) const {
    Rotor r1 = makeRotor(1, p1);
    Rotor r2 = makeRotor(2, p2);
    Rotor r3 = makeRotor(3, p3);

    std::vector<char32_t> out;
    out.reserve(input.size());

    for (char32_t code32 : input) {
        stepRotors(r1, r2, r3);

        uint64_t c = toDenseIndex(static_cast<uint32_t>(code32));
        c = (c + static_cast<uint64_t>(r3.offset) + r3.position) % VALID_RANGE;
        c = (c + static_cast<uint64_t>(r2.offset) + r2.position) % VALID_RANGE;
        c = (c + static_cast<uint64_t>(r1.offset) + r1.position) % VALID_RANGE;

        c = reflect(c);

        c = (c + VALID_RANGE - (static_cast<uint64_t>(r1.offset) + r1.position) % VALID_RANGE) % VALID_RANGE;
        c = (c + VALID_RANGE - (static_cast<uint64_t>(r2.offset) + r2.position) % VALID_RANGE) % VALID_RANGE;
        c = (c + VALID_RANGE - (static_cast<uint64_t>(r3.offset) + r3.position) % VALID_RANGE) % VALID_RANGE;

        out.push_back(static_cast<char32_t>(fromDenseIndex(static_cast<uint32_t>(c))));
    }
    return out;
}


// --- Layer 3: Caesar cipher shift ---

std::vector<char32_t> NCCrypt::caesarShift(const std::vector<char32_t>& input, int shift) const {
    std::vector<char32_t> out;
    out.reserve(input.size());

    for (char32_t code32 : input) {
        int64_t dense = static_cast<int64_t>(toDenseIndex(static_cast<uint32_t>(code32)));
        int64_t c = (dense + shift) % static_cast<int64_t>(VALID_RANGE);
        if (c < 0) c += VALID_RANGE;
        out.push_back(static_cast<char32_t>(fromDenseIndex(static_cast<uint32_t>(c))));
    }

    return out;
}
