/**
* @file IdentityFingerprint.h
 * @brief Shared helper for turning an Ed25519 public key into a human-readable
 *        fingerprint. Used by both the server (startup log) and the client
 *        (trust prompts), so it lives in its own header with no other
 *        dependencies on either side.
 * @author SashexSRB
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QString>
#include <QChar>

namespace synapsys::network {

    /** Human-readable fingerprint for a public key, e.g. "a1b2:c3d4:...". */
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