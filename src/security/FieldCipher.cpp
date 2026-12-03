#include "src/security/FieldCipher.h"
#include "src/security/KeyPurpose.h"
#include "src/security/KeyRegistry.h"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <stdexcept>
#include <unordered_set>

using synapsys::services::FieldCipher;

namespace {
    [[maybe_unused]] const int g_wipeRegistered =
        synapsys::security::KeyRegistry::add(synapsys::security::KeyHolder::Fields, [](void*) { FieldCipher::wipeAll(); });

    /** @brief The unlocked data key in a locked read-only page, from installDataKey() to forgetDataKey() or wipeAll(). */
    unsigned char* g_dataKey = nullptr;

    /** @brief Shared while a cipher or the data key is used, alone while they change; never held across a cipher copy. */
    std::shared_mutex g_ciphersMutex;

    /** @brief Set by wipeAll(); read under g_ciphersMutex. */
    bool g_wiped = false;

    /** @brief Every cipher alive, for wipeAll() to reach. */
    std::unordered_set<FieldCipher*>& liveCiphers() {
        static std::unordered_set<FieldCipher*> live;
        return live;
    }

    /** @brief Zeroes and frees the data key page (sodium_free zeroes it); the caller holds g_ciphersMutex alone. */
    void freeDataKey() {
        sodium_free(g_dataKey);
        g_dataKey = nullptr;
    }

    /** @brief What the seal binds besides the text: which column of which row. */
    QByteArray associatedData(const char* column, quint64 userId) {
        return QByteArray("users.") + column + ':' + QByteArray::number(userId);
    }
}

FieldCipher::FieldCipher() {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    liveCiphers().insert(this);
}

FieldCipher::FieldCipher(const QByteArray& dataKey) : FieldCipher() {
    static_assert(crypto_kdf_KEYBYTES == kKeyBytes, "the data key is a crypto_kdf master key");
    static_assert(crypto_aead_xchacha20poly1305_ietf_KEYBYTES == kKeyBytes, "sealing key size");

    if (dataKey.size() != kKeyBytes)
        throw std::runtime_error("FieldCipher: the data key must be 32 bytes");

    derive(reinterpret_cast<const unsigned char*>(dataKey.constData()));
}

void FieldCipher::derive(const unsigned char* master) {
    crypto_kdf_derive_from_key(sealKey_, sizeof(sealKey_), security::keyRow(security::KeyPurpose::UserSeal).subkey, security::keyRow(security::KeyPurpose::UserSeal).context, master);
    crypto_kdf_derive_from_key(indexKey_, sizeof(indexKey_), security::keyRow(security::KeyPurpose::UserIndex).subkey, security::keyRow(security::KeyPurpose::UserIndex).context, master);
    crypto_kdf_derive_from_key(tagKey_, sizeof(tagKey_), security::keyRow(security::KeyPurpose::UserTag).subkey, security::keyRow(security::KeyPurpose::UserTag).context, master);
}

void FieldCipher::installDataKey(const unsigned char* key) {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    freeDataKey();
    g_dataKey = static_cast<unsigned char*>(sodium_malloc(kKeyBytes));
    if (!g_dataKey) throw std::bad_alloc();
    std::memcpy(g_dataKey, key, kKeyBytes);
    sodium_mprotect_readonly(g_dataKey);
}

bool FieldCipher::deriveFromDataKey(const char* context, uint64_t subkey, unsigned char* out) {
    std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
    if (!g_dataKey) return false;
    return crypto_kdf_derive_from_key(out, kKeyBytes, subkey, context, g_dataKey) == 0;
}

void FieldCipher::forgetDataKey() {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    freeDataKey();
}

FieldCipher FieldCipher::fromServerKey() {
    FieldCipher cipher;
    {
        std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
        if (!g_dataKey)
            throw std::runtime_error("the server key is not unlocked: nothing stored encrypted can be read");
        cipher.derive(g_dataKey);
    }
    return cipher;
}

FieldCipher::~FieldCipher() {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    liveCiphers().erase(this);
    sodium_memzero(sealKey_, sizeof(sealKey_));
    sodium_memzero(indexKey_, sizeof(indexKey_));
    sodium_memzero(tagKey_, sizeof(tagKey_));
}

FieldCipher::FieldCipher(const FieldCipher& other) {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    std::memcpy(sealKey_, other.sealKey_, sizeof(sealKey_));
    std::memcpy(indexKey_, other.indexKey_, sizeof(indexKey_));
    std::memcpy(tagKey_, other.tagKey_, sizeof(tagKey_));
    liveCiphers().insert(this);
}

FieldCipher& FieldCipher::operator=(const FieldCipher& other) {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    if (this != &other) {
        std::memcpy(sealKey_, other.sealKey_, sizeof(sealKey_));
        std::memcpy(indexKey_, other.indexKey_, sizeof(indexKey_));
        std::memcpy(tagKey_, other.tagKey_, sizeof(tagKey_));
    }
    return *this;
}

void FieldCipher::wipeAll() {
    std::unique_lock<std::shared_mutex> lock(g_ciphersMutex);
    g_wiped = true;
    for (FieldCipher* cipher : liveCiphers()) {
        sodium_memzero(cipher->sealKey_, sizeof(cipher->sealKey_));
        sodium_memzero(cipher->indexKey_, sizeof(cipher->indexKey_));
        sodium_memzero(cipher->tagKey_, sizeof(cipher->tagKey_));
    }
    freeDataKey();
}

void FieldCipher::requireKeys() {
    if (g_wiped) throw std::runtime_error("the server key is gone: nothing stored encrypted can be read or written");
}

QByteArray FieldCipher::tag(const QByteArray& input, int bytes) const {
    const int size = std::clamp(bytes, static_cast<int>(crypto_generichash_BYTES_MIN), static_cast<int>(crypto_generichash_BYTES_MAX));
    QByteArray out(size, 0);
    std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
    requireKeys();
    crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), static_cast<size_t>(out.size()),
                       reinterpret_cast<const unsigned char*>(input.constData()), static_cast<unsigned long long>(input.size()),
                       tagKey_, sizeof(tagKey_));
    return out;
}

QString FieldCipher::seal(const QString& plain, const char* column, quint64 userId) const {
    if (plain.isEmpty()) return {};

    const QByteArray text = plain.toUtf8();
    const QByteArray ad = associatedData(column, userId);

    QByteArray out(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
                   + text.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, 0);
    auto* nonce = reinterpret_cast<unsigned char*>(out.data());
    randombytes_buf(nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);

    std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
    requireKeys();
    unsigned long long written = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, &written,
        reinterpret_cast<const unsigned char*>(text.constData()), text.size(),
        reinterpret_cast<const unsigned char*>(ad.constData()), ad.size(),
        nullptr, nonce, sealKey_);

    return QString::fromLatin1(out.toBase64());
}

std::optional<QString> FieldCipher::open(const QString& sealed, const char* column, quint64 userId) const {
    if (sealed.isEmpty()) return QString();

    const QByteArray raw = QByteArray::fromBase64(sealed.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    constexpr int kOverhead = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (raw.size() < kOverhead) return std::nullopt;

    const QByteArray ad = associatedData(column, userId);
    const auto* nonce = reinterpret_cast<const unsigned char*>(raw.constData());
    const auto* cipher = nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const auto cipherLen = static_cast<unsigned long long>(raw.size() - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);

    QByteArray text(raw.size() - kOverhead, 0);
    unsigned long long read = 0;
    std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
    if (g_wiped) return std::nullopt;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            reinterpret_cast<unsigned char*>(text.data()), &read, nullptr,
            cipher, cipherLen,
            reinterpret_cast<const unsigned char*>(ad.constData()), ad.size(),
            nonce, sealKey_) != 0)
        return std::nullopt;

    return QString::fromUtf8(text.constData(), static_cast<qsizetype>(read));
}

QString FieldCipher::usernameIndex(const QString& username) const {
    const QByteArray name = username.toLower().toUtf8();
    unsigned char digest[32];
    std::shared_lock<std::shared_mutex> lock(g_ciphersMutex);
    requireKeys();
    crypto_generichash(digest, sizeof(digest),
                       reinterpret_cast<const unsigned char*>(name.constData()), name.size(),
                       indexKey_, sizeof(indexKey_));
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(digest), sizeof(digest)).toHex());
}
