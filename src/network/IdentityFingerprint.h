/**
 * @file IdentityFingerprint.h
 * @brief Turns a public key into a fingerprint a person can compare.
 * @author SashexSRB
 *
 * Used by the server for its startup log and by the client for trust prompts,
 * so it depends on nothing from either side and the two always agree on the
 * format.
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QString>
#include <QChar>

namespace synapsys::network {

    /**
     * @brief Formats a public key as colon-separated hex groups.
     * @param identityPubKey The key to fingerprint.
     * @return A string like "a1b2:c3d4:...", sixteen groups long.
     */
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