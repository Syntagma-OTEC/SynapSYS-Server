#include "ContentCipher.h"

#include <sodium.h>

#include <cstring>
#include <new>
#include <stdexcept>

namespace synapsys::services::content {

namespace {
    /** @brief crypto_kdf context: exactly eight characters, and never changed. */
    constexpr char kKdfContext[crypto_kdf_CONTEXTBYTES + 1] = "SynMongo";
    constexpr std::uint64_t kContentSubkey = 1;

    constexpr std::size_t kNonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kTagBytes   = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t kOverhead   = 1 + kNonceBytes + kTagBytes;

    /** @brief The content key, in a locked read-only page from install() on. */
    unsigned char* g_key = nullptr;

    /** @brief What the seal binds besides the text: which field it is the value of. */
    std::string associatedData(const char* field) {
        return std::string("mongo:") + field;
    }
}

void install(const unsigned char* dataKey) {
    static_assert(crypto_kdf_KEYBYTES == crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "the data key is a crypto_kdf master key");
    if (g_key) return;

    g_key = static_cast<unsigned char*>(sodium_malloc(crypto_aead_xchacha20poly1305_ietf_KEYBYTES));
    if (!g_key) throw std::bad_alloc();
    crypto_kdf_derive_from_key(g_key, crypto_aead_xchacha20poly1305_ietf_KEYBYTES, kContentSubkey, kKdfContext, dataKey);
    sodium_mprotect_readonly(g_key);
}

bool ready() {
    return g_key != nullptr;
}

void forget() {
    if (!g_key) return;

    // sodium_free zeroes the page before it lets it go.
    sodium_mprotect_readwrite(g_key);
    sodium_free(g_key);
    g_key = nullptr;
}

std::vector<std::uint8_t> seal(const char* field, const char* plain, std::size_t length) {
    if (!g_key) throw std::runtime_error("the content key is not installed: nothing can be stored");

    std::vector<std::uint8_t> out(kOverhead + length);
    out[0] = kVersion;
    std::uint8_t* nonce = out.data() + 1;
    randombytes_buf(nonce, kNonceBytes);

    const std::string ad = associatedData(field);
    unsigned long long sealedLength = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + 1 + kNonceBytes, &sealedLength,
                                               reinterpret_cast<const unsigned char*>(plain), length,
                                               reinterpret_cast<const unsigned char*>(ad.data()), ad.size(),
                                               nullptr, nonce, g_key);
    out.resize(1 + kNonceBytes + static_cast<std::size_t>(sealedLength));
    return out;
}

std::optional<std::string> open(const char* field, const std::uint8_t* bytes, std::size_t length) {
    if (!g_key || !looksSealed(bytes, length)) return std::nullopt;

    const std::uint8_t* nonce = bytes + 1;
    const std::uint8_t* body = nonce + kNonceBytes;
    const std::size_t bodyLength = length - 1 - kNonceBytes;

    std::string plain(bodyLength - kTagBytes, '\0');
    const std::string ad = associatedData(field);
    unsigned long long opened = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(reinterpret_cast<unsigned char*>(plain.data()), &opened, nullptr,
                                                   body, bodyLength,
                                                   reinterpret_cast<const unsigned char*>(ad.data()), ad.size(),
                                                   nonce, g_key) != 0) {
        sodium_memzero(plain.data(), plain.size());
        return std::nullopt;
    }
    plain.resize(static_cast<std::size_t>(opened));
    return plain;
}

bool looksSealed(const std::uint8_t* bytes, std::size_t length) {
    return bytes && length >= kOverhead && bytes[0] == kVersion;
}

}
