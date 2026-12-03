/** @file DerivedKey.h @brief One key derived from the data key: kept in a locked page, used for keyed BLAKE2b, wiped for good. */
#pragma once

#include "src/security/KeyPurpose.h"
#include "src/security/KeyRegistry.h"

#include <QByteArray>

#include <shared_mutex>
#include <string>

namespace synapsys::security {

    /** @brief One purpose's key, its wipe in KeyRegistry under its holder: from the data key until prepare(), none once wiped. */
    class DerivedKey {
    public:
        DerivedKey(KeyPurpose purpose, KeyHolder holder);
        ~DerivedKey();

        DerivedKey(const DerivedKey&) = delete;
        DerivedKey& operator=(const DerivedKey&) = delete;

        /** @brief Derives the key into a locked read-only page, once. @return false without a data key, or once wiped. */
        bool prepare();

        /** @brief Frees the key (sodium_free zeroes it); from then on every mac is empty. */
        void wipe();

        bool wiped() const;

        /** @brief Keyed BLAKE2b-256 of @p data; empty when wiped or with neither a kept nor a data key. */
        QByteArray mac(const QByteArray& data) const;

        std::string mac(const std::string& data) const;

    private:
        bool macInto(const void* data, size_t length, unsigned char* out) const;

        KeyPurpose purpose_;
        mutable std::shared_mutex mutex_;
        unsigned char* bytes_ = nullptr;
        bool wiped_ = false;
        int registration_ = 0;
    };

}
