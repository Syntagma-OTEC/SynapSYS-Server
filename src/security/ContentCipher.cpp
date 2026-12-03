#include "src/security/ContentCipher.h"
#include "src/security/KeyPurpose.h"
#include "src/security/KeyRegistry.h"

#include <sodium.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <stdexcept>

namespace synapsys::services::content {

namespace {

    constexpr std::size_t kNonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kTagBytes   = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t kOverhead   = 1 + kNonceBytes + kTagBytes;

    [[maybe_unused]] const int g_wipeRegistered = security::KeyRegistry::add(security::KeyHolder::Content, [](void*) { forget(); });

    /** @brief The content key, in a locked read-only page from install() on. */
    unsigned char* g_key = nullptr;

    /** @brief Held shared while the key is used, alone to let it go: forget() may run while workers still seal. */
    std::shared_mutex g_keyMutex;

    /** @brief Set once every stored value is 0x02; read by every thread that opens. */
    std::atomic<bool> g_legacyRefused{false};

    /** @brief What a 0x02 seal binds besides the text: the collection, the field and the document. */
    std::string associatedData(const Binding& binding, const char* field) {
        std::string ad = "mongo2:";
        ad += binding.collection;
        ad += ':';
        ad += field;
        ad += ':';
        ad += binding.identity;
        return ad;
    }

    /** @brief What a 0x01 seal bound: the field alone. */
    std::string legacyAssociatedData(const char* field) {
        return std::string("mongo:") + field;
    }

    std::vector<std::uint8_t> sealWith(std::uint8_t version, const std::string& ad, const char* plain, std::size_t length) {
        std::shared_lock<std::shared_mutex> lock(g_keyMutex);
        if (!g_key) throw std::runtime_error("the content key is not installed: nothing can be stored");

        std::vector<std::uint8_t> out(kOverhead + length);
        out[0] = version;
        std::uint8_t* nonce = out.data() + 1;
        randombytes_buf(nonce, kNonceBytes);

        unsigned long long sealedLength = 0;
        crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + 1 + kNonceBytes, &sealedLength,
                                                   reinterpret_cast<const unsigned char*>(plain), length,
                                                   reinterpret_cast<const unsigned char*>(ad.data()), ad.size(),
                                                   nullptr, nonce, g_key);
        out.resize(1 + kNonceBytes + static_cast<std::size_t>(sealedLength));
        return out;
    }
}

void install(const unsigned char* dataKey) {
    static_assert(crypto_kdf_KEYBYTES == crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "the data key is a crypto_kdf master key");
    std::unique_lock<std::shared_mutex> lock(g_keyMutex);
    if (g_key) return;

    g_key = static_cast<unsigned char*>(sodium_malloc(crypto_aead_xchacha20poly1305_ietf_KEYBYTES));
    if (!g_key) throw std::bad_alloc();
    crypto_kdf_derive_from_key(g_key, crypto_aead_xchacha20poly1305_ietf_KEYBYTES, security::keyRow(security::KeyPurpose::Content).subkey, security::keyRow(security::KeyPurpose::Content).context, dataKey);
    sodium_mprotect_readonly(g_key);
}

bool ready() {
    std::shared_lock<std::shared_mutex> lock(g_keyMutex);
    return g_key != nullptr;
}

void forget() {
    std::unique_lock<std::shared_mutex> lock(g_keyMutex);
    if (!g_key) return;

    // sodium_free zeroes the page before it lets it go.
    sodium_mprotect_readwrite(g_key);
    sodium_free(g_key);
    g_key = nullptr;
}

std::vector<std::uint8_t> seal(const Binding& binding, const char* field, const char* plain, std::size_t length) {
    if (binding.collection.empty() || binding.identity.empty())
        throw std::runtime_error("a sealed value needs the document it belongs to");
    return sealWith(kVersion, associatedData(binding, field), plain, length);
}

std::vector<std::uint8_t> legacy::seal(const char* field, const char* plain, std::size_t length) {
    return sealWith(kLegacyVersion, legacyAssociatedData(field), plain, length);
}

std::optional<std::string> open(const Binding& binding, const char* field, const std::uint8_t* bytes, std::size_t length) {
    const std::uint8_t version = versionOf(bytes, length);
    std::shared_lock<std::shared_mutex> lock(g_keyMutex);
    if (!g_key || version == 0) return std::nullopt;
    if (version == kLegacyVersion && g_legacyRefused.load(std::memory_order_acquire)) return std::nullopt;
    if (version == kVersion && (binding.collection.empty() || binding.identity.empty())) return std::nullopt;

    const std::uint8_t* nonce = bytes + 1;
    const std::uint8_t* body = nonce + kNonceBytes;
    const std::size_t bodyLength = length - 1 - kNonceBytes;

    std::string plain(bodyLength - kTagBytes, '\0');
    const std::string ad = version == kVersion ? associatedData(binding, field) : legacyAssociatedData(field);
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

void refuseLegacy() {
    g_legacyRefused.store(true, std::memory_order_release);
}

bool legacyRefused() {
    return g_legacyRefused.load(std::memory_order_acquire);
}

std::uint8_t versionOf(const std::uint8_t* bytes, std::size_t length) {
    if (!bytes || length < kOverhead) return 0;
    return bytes[0] == kVersion || bytes[0] == kLegacyVersion ? bytes[0] : 0;
}

bool looksSealed(const std::uint8_t* bytes, std::size_t length) {
    return versionOf(bytes, length) != 0;
}

}
