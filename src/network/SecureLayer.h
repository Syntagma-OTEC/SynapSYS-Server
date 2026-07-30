/**
 * @file SecureLayer.h
 * @author SashexSRB
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <stdexcept>
#include <QJsonDocument>
#include <sys/socket.h>
#include "SecureProtocol.h"
#include <QDebug>

using synapsys::network::SecureRequest;

namespace synapsys::network {
    using SocketType = int;

    class SecureLayer {
    public:
        SecureLayer() {
            if (sodium_init() < 0)
                throw std::runtime_error("libsodium init failed");

            publicKey.resize(crypto_box_PUBLICKEYBYTES);
            privateKey.resize(crypto_box_SECRETKEYBYTES);
            crypto_box_keypair(
                reinterpret_cast<unsigned char *>(publicKey.data()),
                reinterpret_cast<unsigned char *>(privateKey.data())
            );
        }

        explicit SecureLayer(const QByteArray& readyKey) {
            if (sodium_init() < 0)
                throw std::runtime_error("libsodium init failed");
            setKey(readyKey);
        }

        ~SecureLayer() {
            if (!privateKey.isEmpty())
                sodium_memzero(privateKey.data(), privateKey.size());
            if (!sessionKey.isEmpty())
                sodium_memzero(sessionKey.data(), sessionKey.size());
        }

        SecureLayer(const SecureLayer&) = delete;
        SecureLayer& operator=(const SecureLayer&) = delete;
        SecureLayer(SecureLayer&&) = default;
        SecureLayer& operator=(SecureLayer&&) = default;

        QByteArray getPublicKey() const { return publicKey; }

        void deriveSessionKey(const QByteArray& peerPublicKey) {
            if (peerPublicKey.size() != crypto_box_PUBLICKEYBYTES)
                throw std::runtime_error("Invalid peer public key size");

            if (privateKey.isEmpty())
                throw std::runtime_error("No private key available for DH");

            QByteArray shared(crypto_scalarmult_BYTES, 0);
            if (crypto_scalarmult(
                reinterpret_cast<unsigned char *>(shared.data()),
                reinterpret_cast<const unsigned char *>(privateKey.constData()),
                reinterpret_cast<const unsigned char *>(peerPublicKey.constData())
            ) != 0) {
                throw std::runtime_error("X25519 key exchange failed.");
            }

            sodium_memzero(privateKey.data(), privateKey.size());
            privateKey.clear();

            QByteArray key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES, 0);
            crypto_generichash(
                reinterpret_cast<unsigned char*>(key.data()),
                key.size(),
                reinterpret_cast<const unsigned char*>(shared.data()),
                shared.size(),
                nullptr,
                0
            );
            sodium_memzero(shared.data(), shared.size());
            setKey(key);
        }

        QByteArray encrypt(const QString& plaintext, QByteArray& nonceOut) {
            QByteArray plainBytes = plaintext.toUtf8();
            nonceOut = QByteArray(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, 0);
            randombytes_buf(nonceOut.data(), nonceOut.size());

            QByteArray ciphertext(plainBytes.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, 0);
            unsigned long long clen;
            crypto_aead_xchacha20poly1305_ietf_encrypt(
                reinterpret_cast<unsigned char*>(ciphertext.data()),       &clen,
                reinterpret_cast<const unsigned char*>(plainBytes.data()), plainBytes.size(),
                nullptr, 0, nullptr,
                reinterpret_cast<const unsigned char*>(nonceOut.data()),
                reinterpret_cast<const unsigned char*>(sessionKey.data())
            );
            ciphertext.resize(static_cast<long long>(clen));
            return ciphertext;
        }

        QString decrypt(const QByteArray& ciphertext, const QByteArray& nonce) {
            QByteArray decrypted(ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES, 0);
            unsigned long long dlen;
            if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                reinterpret_cast<unsigned char*>(decrypted.data()), &dlen,
                nullptr,
                reinterpret_cast<const unsigned char*>(ciphertext.data()), ciphertext.size(),
                nullptr, 0,
                reinterpret_cast<const unsigned char*>(nonce.data()),
                reinterpret_cast<const unsigned char*>(sessionKey.data())
            ) != 0) {
                throw std::runtime_error("AEAD decryption failed - tampered or invalid ciphertext");
            }
            decrypted.resize(static_cast<long long>(dlen));
            return QString::fromUtf8(decrypted);
        }

        bool sendSecure(SocketType sock, quint32 magic, quint8 status, const QJsonObject& payload) {
            QByteArray plain = QJsonDocument(payload).toJson(QJsonDocument::Compact);

            QByteArray nonce;
            QByteArray ciphertext = encrypt(QString::fromUtf8(plain), nonce);

            SecureRequest res;
            res.header.magic = magic;
            res.header.status = status;
            res.header.flags = LAYER_AEAD;
            res.header.bodySize = ciphertext.size();

            memcpy(res.header.nonce, nonce.constData(), AEAD_NONCE_SIZE);
            res.body = ciphertext;

            QByteArray packet = res.serialize();

            size_t totalSent = 0;
            while (totalSent < static_cast<size_t>(packet.size())) {
                int sent = send(sock, packet.constData() + totalSent, packet.size() - totalSent, 0);
                if (sent <= 0) {
                    qDebug() << "Secure send failed after " << totalSent << " bytes (recipient likely disconnected).";
                    return false;
                }
                totalSent += sent;
            }
            return true;
        }

    private:
        QByteArray sessionKey;
        QByteArray publicKey;
        QByteArray privateKey;

        void setKey(const QByteArray& key) {
            if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES)
                throw std::runtime_error("Invalid session key size");
            sessionKey = key;
        }
    };

}