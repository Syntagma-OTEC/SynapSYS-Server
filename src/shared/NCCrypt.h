/**
 * @file NCCrypt.h
 * @brief Multi-layer Unicode text obfuscation, not a security boundary on its own.
 * @author SashexSRB
 * @warning Obfuscation, not authenticated encryption: no MAC; the AEAD and X25519 layers around it give
 *          confidentiality and integrity. All parameters come from the shared key and a per-message
 *          libsodium CSPRNG nonce, which is masked (key-only) into the first two code points.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

/**
 * @class NCCrypt
 * @brief Obfuscates and de-obfuscates UTF-8 messages under a shared 32-bit key.
 * Layers: key-independent scramble, rotor transform, Caesar shift (last two keyed on key and nonce).
 * The key is shared out of band and never travels with the ciphertext.
 */
class NCCrypt {
public:
    /** @brief Constructs an instance bound to one shared key. @p key: same on both sides; 0 means no key. */
    explicit NCCrypt(uint32_t key = 0);

    /** @brief Encrypts a UTF-8 message using all three layers. @return UTF-8, masked nonce in the first two code points. */
    std::string msgEncrypt(const std::string& msg);

    /** @brief Decrypts a message using all three layers in reverse. */
    std::string msgDecrypt(const std::string& msg);

private:
    /** @brief The shared key every derivation starts from. */
    uint32_t rotorKey;

    /** @brief Per-message parameters, all from one rotorKey ^ nonce seed. */
    struct MsgParams {
        uint32_t p1, p2, p3; ///< Rotor start positions.
        int shift;           ///< Caesar shift.
    };

    /** @brief Domain separator keeping the header mask stream off every other stream. */
    static constexpr uint32_t HEADER_DOMAIN = 0xA53C9F17u;

    /** @brief The two masks, each below VALID_RANGE, that hide the nonce in the ciphertext header. */
    struct HeaderMask {
        uint32_t maskHi, maskLo; ///< High and low halves of the mask.
    };

    /** @brief Derives the header mask from the key alone: the receiver needs it before it knows the nonce. */
    HeaderMask deriveHeaderMask() const;

    /**
     * @brief Derives the rotor positions and Caesar shift for one message.
     * All four come from one stream, so an attacker cannot precompute any from the key alone.
     */
    MsgParams deriveParams(uint32_t nonce) const;

    /** @brief Splits UTF-8 input into code points. */
    static std::vector<char32_t> utf8Decode(const std::string& input);

    /** @brief Joins code points back into UTF-8. */
    static std::string           utf8Encode(const std::vector<char32_t>& input);

    /** @brief Layer 1: key-independent reversible reordering. */
    static std::vector<char32_t> scramble(std::vector<char32_t> input);

    /** @brief Reverses @ref scramble. */
    static std::vector<char32_t> unscramble(const std::vector<char32_t>& input);

    /** @brief One rotor of the rotor layer. */
    struct Rotor {
        int offset;        ///< Fixed offset applied by this rotor.
        int notch;         ///< Position at which it advances the next rotor.
        int step;          ///< How far the position jumps per activation.
        uint32_t position; ///< Current position.
    };

    /** @brief Creates a rotor whose offset, notch and step come from key ^ seed. @p seed: 1, 2 or 3. */
    Rotor makeRotor(int seed, uint32_t position) const;

    /** @brief Advances the rotors in place by one activation. */
    void stepRotors(Rotor& r1, Rotor& r2, Rotor& r3) const;

    /** @brief The self-inverse reflector step. */
    uint64_t reflect(uint64_t v) const;

    /** @brief Layer 2: self-inverse rotor transform in the dense index space, so output is never a lone surrogate. */
    std::vector<char32_t> enigmaProcess(const std::vector<char32_t>& input,
                                         uint32_t p1, uint32_t p2, uint32_t p3) const;

    /** @brief Layer 3: Caesar shift in the same dense index space. @p shift: negative shifts back. */
    std::vector<char32_t> caesarShift(const std::vector<char32_t>& input, int shift) const;
};
