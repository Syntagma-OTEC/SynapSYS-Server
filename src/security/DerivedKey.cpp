#include "src/security/DerivedKey.h"

#include "src/security/FieldCipher.h"

#include <sodium.h>

#include <mutex>

namespace synapsys::security {

using services::FieldCipher;

DerivedKey::DerivedKey(KeyPurpose purpose, KeyHolder holder) : purpose_(purpose) {
    registration_ = KeyRegistry::add(holder, [](void* self) { static_cast<DerivedKey*>(self)->wipe(); }, this);
}

DerivedKey::~DerivedKey() {
    KeyRegistry::remove(registration_);
    wipe();
}

bool DerivedKey::prepare() {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    if (wiped_) return false;
    if (bytes_) return true;
    auto* bytes = static_cast<unsigned char*>(sodium_malloc(FieldCipher::kKeyBytes));
    if (!bytes) return false;
    if (!FieldCipher::deriveFromDataKey(keyRow(purpose_).context, keyRow(purpose_).subkey, bytes)) {
        sodium_free(bytes);
        return false;
    }
    sodium_mprotect_readonly(bytes);
    bytes_ = bytes;
    return true;
}

void DerivedKey::wipe() {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    wiped_ = true;
    if (bytes_) {
        sodium_free(bytes_);
        bytes_ = nullptr;
    }
}

bool DerivedKey::wiped() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return wiped_;
}

bool DerivedKey::macInto(const void* data, size_t length, unsigned char* out) const {
    unsigned char derived[FieldCipher::kKeyBytes];
    const unsigned char* k = nullptr;

    std::shared_lock<std::shared_mutex> lock(mutex_);
    if (wiped_) return false;
    if (bytes_) {
        k = bytes_;
    } else {
        // Before prepare(), straight from the data key: the start itself, and tests.
        if (!FieldCipher::deriveFromDataKey(keyRow(purpose_).context, keyRow(purpose_).subkey, derived)) return false;
        k = derived;
    }
    crypto_generichash(out, crypto_generichash_BYTES, static_cast<const unsigned char*>(data), length, k, FieldCipher::kKeyBytes);
    sodium_memzero(derived, sizeof(derived));
    return true;
}

QByteArray DerivedKey::mac(const QByteArray& data) const {
    QByteArray out(crypto_generichash_BYTES, '\0');
    return macInto(data.constData(), static_cast<size_t>(data.size()), reinterpret_cast<unsigned char*>(out.data())) ? out : QByteArray();
}

std::string DerivedKey::mac(const std::string& data) const {
    std::string out(crypto_generichash_BYTES, '\0');
    return macInto(data.data(), data.size(), reinterpret_cast<unsigned char*>(out.data())) ? out : std::string();
}

}
