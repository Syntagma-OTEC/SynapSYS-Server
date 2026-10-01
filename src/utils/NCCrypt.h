/**
 * @file NCCrypt.h
 * @brief Multi-layer Unicode text obfuscation, not a security boundary on its own.
 * @author SashexSRB
 *
 * Reversible, full-Unicode, operating on UTF-8 std::string. Rotor seeds,
 * positions, steps and the Caesar shift are all derived from a shared key and
 * a per-message nonce drawn from libsodium's CSPRNG.
 *
 * @warning This is obfuscation, not authenticated encryption. It has no MAC of
 *          its own and relies on the AEAD and X25519 layers around it for
 *          confidentiality and integrity.
 *
 * v7 masks the nonce with a key-only keystream and emits it as two ordinary
 * code points at the front of the ciphertext, rather than the eight literal
 * ASCII hex characters earlier versions used. That only stops the nonce from
 * looking like a nonce; anyone with the algorithm and the key still recovers
 * it. Not wire-compatible with v6 or earlier.
 *
 * The dense-index helpers, the SplitMix64 rotor PRNG and the Unicode range
 * constants live in NCCrypt.cpp, since nothing outside that file uses them.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

/**
 * @class NCCrypt
 * @brief Obfuscates and de-obfuscates UTF-8 messages under a shared 32-bit key.
 *
 * Three layers: a key-independent scramble, an Enigma-style rotor transform,
 * and a Caesar shift, the last two keyed on the key and the per-message nonce.
 * The key must be shared out of band and never travels with the ciphertext.
 */
class NCCrypt {
public:
    /**
     * @brief Constructs an instance bound to one shared key.
     * @param key 32-bit shared secret. Both sides must use the same one.
     *        Defaults to 0, which is no key at all.
     */
    explicit NCCrypt(uint32_t key = 0);

    /**
     * @brief Encrypts a message using all three layers.
     * @param msg Plaintext message, UTF-8.
     * @return Ciphertext as UTF-8, the masked nonce carried as its first two
     *         code points.
     */
    std::string msgEncrypt(const std::string& msg);

    /**
     * @brief Decrypts a message using all three layers in reverse.
     * @param msg Ciphertext, UTF-8, masked nonce as its first two code points.
     * @return The recovered plaintext.
     */
    std::string msgDecrypt(const std::string& msg);

private:
    /** @brief The shared key every derivation starts from. */
    uint32_t rotorKey;

    /**
     * @struct MsgParams
     * @brief Per-message parameters, all from one rotorKey ^ nonce seed.
     */
    struct MsgParams {
        uint32_t p1, p2, p3; ///< Rotor start positions.
        int shift;           ///< Caesar shift.
    };

    /** @brief Domain separator keeping the header mask stream off every other stream. */
    static constexpr uint32_t HEADER_DOMAIN = 0xA53C9F17u;

    /**
     * @struct HeaderMask
     * @brief The two 16-bit masks that hide the nonce in the ciphertext header.
     */
    struct HeaderMask {
        uint32_t maskHi, maskLo; ///< High and low halves of the mask.
    };

    /**
     * @brief Derives the header mask from the key alone.
     *
     * Necessarily key-only: the receiver needs it before it knows the nonce.
     *
     * @return The two mask halves.
     */
    HeaderMask deriveHeaderMask() const;

    /**
     * @brief Derives the rotor positions and Caesar shift for one message.
     *
     * All four come from one stream, so nothing is left that an attacker could
     * precompute once from the key and reuse.
     *
     * @param nonce This message's nonce.
     * @return The rotor start positions and the shift.
     */
    MsgParams deriveParams(uint32_t nonce) const;

    /**
     * @brief Splits UTF-8 input into code points.
     * @param input The UTF-8 text.
     * @return One entry per code point.
     */
    static std::vector<char32_t> utf8Decode(const std::string& input);

    /**
     * @brief Joins code points back into UTF-8.
     * @param input The code points.
     * @return The encoded text.
     */
    static std::string           utf8Encode(const std::vector<char32_t>& input);

    /**
     * @brief Layer 1: key-independent reversible reordering.
     * @param input The code points to scramble.
     * @return The scrambled code points.
     */
    static std::vector<char32_t> scramble(std::vector<char32_t> input);

    /**
     * @brief Reverses @ref scramble.
     * @param input The scrambled code points.
     * @return The original order.
     */
    static std::vector<char32_t> unscramble(const std::vector<char32_t>& input);

    /**
     * @struct Rotor
     * @brief One rotor of the Enigma-style layer.
     */
    struct Rotor {
        int offset;        ///< Fixed offset applied by this rotor.
        int notch;         ///< Position at which it advances the next rotor.
        int step;          ///< How far the position jumps per activation.
        uint32_t position; ///< Current position.
    };

    /**
     * @brief Creates a rotor whose offset, notch and step come from key ^ seed.
     * @param seed Per-rotor constant, 1, 2 or 3.
     * @param position Initial position, derived from key ^ nonce.
     * @return The configured rotor.
     */
    Rotor makeRotor(int seed, uint32_t position) const;

    /**
     * @brief Advances the rotors by one activation.
     * @param r1 First rotor, edited in place.
     * @param r2 Second rotor, edited in place.
     * @param r3 Third rotor, edited in place.
     */
    void stepRotors(Rotor& r1, Rotor& r2, Rotor& r3) const;

    /**
     * @brief The self-inverse reflector step.
     * @param v The value to reflect.
     * @return The reflected value.
     */
    uint64_t reflect(uint64_t v) const;

    /**
     * @brief Layer 2: self-inverse rotor transform.
     *
     * Works in the dense index space, with the surrogate hole removed, so the
     * output can never be a lone surrogate.
     *
     * @param input The code points to transform.
     * @param p1 First rotor's start position.
     * @param p2 Second rotor's start position.
     * @param p3 Third rotor's start position.
     * @return The transformed code points.
     */
    std::vector<char32_t> enigmaProcess(const std::vector<char32_t>& input,
                                         uint32_t p1, uint32_t p2, uint32_t p3) const;

    /**
     * @brief Layer 3: Caesar shift in the same dense index space.
     * @param input The code points to shift.
     * @param shift How far to shift, negative to shift back.
     * @return The shifted code points.
     */
    std::vector<char32_t> caesarShift(const std::vector<char32_t>& input, int shift) const;
};
