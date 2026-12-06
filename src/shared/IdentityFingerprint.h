/**
 * @file IdentityFingerprint.h
 * @brief Turns a public key into a fingerprint a person can compare.
 * Server and client share it, so both always show the same format.
 * @author SashexSRB
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QString>
#include <QChar>

namespace synapsys::network {

    /** @brief BLAKE2b-256 of the key as sixteen colon-separated groups of four hex digits, like "a1b2:c3d4:...". */
    inline QString identityFingerprint(const QByteArray& identityPubKey) {
        unsigned char hash[32];
        crypto_generichash(hash, sizeof(hash),
            reinterpret_cast<const unsigned char*>(identityPubKey.constData()), identityPubKey.size(),
            nullptr, 0);

        QString out;
        for (int i = 0; i < 32; i += 2) {
            if (i > 0) out += ':';
            out += QString("%1%2")
                .arg(hash[i], 2, 16, QChar('0'))
                .arg(hash[i + 1], 2, 16, QChar('0'));
        }
        return out;
    }

}