/**
 * @file SecureLayer.h
 * @brief Per-connection session crypto: key agreement and framed AEAD.
 * @author SashexSRB
 *
 * One instance per connection, on both sides. It owns the X25519 key pair used
 * to agree a session key, then the XChaCha20-Poly1305 key derived from it, and
 * writes framed requests to a socket.
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QDebug>
#include <chrono>
#include <stdexcept>
#include <QJsonDocument>
#include "src/network/SecureProtocol.h"
#include "src/network/SocketCompat.h"

using synapsys::network::SecureRequest;

namespace synapsys::network {

    /**
     * @class SecureLayer
     * @brief Agrees a session key with one peer and encrypts traffic to it.
     */
    class SecureLayer {
    public:
        /** @brief Generates a fresh X25519 key pair ready for key agreement. */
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

        /**
         * @brief Adopts a session key that was agreed elsewhere.
         * @param readyKey Session key, of AEAD key length.
         * @throws std::runtime_error if the key is the wrong size.
         */
        explicit SecureLayer(const QByteArray& readyKey) {
            if (sodium_init() < 0)
                throw std::runtime_error("libsodium init failed");
            setKey(readyKey);
        }

        /** @brief Wipes the private and session keys. */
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

        /**
         * @brief The public half to send to the peer during the handshake.
         * @return The X25519 public key.
         */
        QByteArray getPublicKey() const { return publicKey; }

        /**
         * @brief Agrees the session key from the peer's public key.
         *
         * Discards the private key afterwards, so this can only be done once.
         *
         * @param peerPublicKey The peer's X25519 public key.
         * @throws std::runtime_error on a wrong-sized or unusable key, or if
         *         the private key has already been discarded.
         */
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

        /**
         * @brief Encrypts one message under the session key.
         * @param plaintext Text to encrypt.
         * @param nonceOut Receives the fresh random nonce used.
         * @return The ciphertext, including its authentication tag.
         */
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

        /**
         * @brief Decrypts and authenticates one message.
         * @param ciphertext Ciphertext with its authentication tag.
         * @param nonce The nonce it was encrypted with.
         * @return The recovered plaintext.
         * @throws std::runtime_error if authentication fails.
         */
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

        /**
         * @brief Encrypts a payload and writes it to a socket as one frame.
         *
         * Blocks until the frame is written or @ref kSendDeadlineSeconds
         * passes, whichever comes first. Callers must still not hold a lock
         * across this: a peer that has stopped reading holds it for the whole
         * of that budget.
         *
         * @param sock Socket to write to.
         * @param magic Protocol identifier for the frame.
         * @param status Status byte, zero for success.
         * @param payload Body to encrypt.
         * @return false if the socket could not take the whole frame.
         */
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

            prepareSend(sock);

            // One budget for the whole frame, not per write: a peer draining a
            // byte at a time would keep resetting a per-write timeout and hold
            // this worker forever.
            const auto deadline = std::chrono::steady_clock::now()
                                + std::chrono::seconds(kSendDeadlineSeconds);

            size_t totalSent = 0;
            while (totalSent < static_cast<size_t>(packet.size())) {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      deadline - std::chrono::steady_clock::now()).count();

                if (left <= 0 || !waitWritable(sock, static_cast<int>(left))) {
                    qWarning().nospace()
                        << "Secure send gave up on socket " << sock << " after " << totalSent
                        << " of " << packet.size() << " bytes: peer is not reading.";
                    return abandon(sock, totalSent);
                }

                const long sent = platformSend(sock, packet.constData() + totalSent,
                                               packet.size() - totalSent);
                if (sent > 0) {
                    totalSent += static_cast<size_t>(sent);
                    continue;
                }
                // Neither of these is an error: the socket filled up again
                // between the wait and the write. The deadline above is what
                // ends this loop, not a single write failing to make progress.
                if (sent < 0 && (sendInterrupted() || sendTimedOut())) continue;

                qDebug() << "Secure send failed after " << totalSent << " bytes (recipient likely disconnected).";
                return abandon(sock, totalSent);
            }
            return true;
        }

        /**
         * @brief Longest one frame may take to write before it is abandoned.
         *
         * Generous on purpose: an avatar batch is megabytes, and a slow but
         * real link has to be able to finish one.
         */
        static constexpr int kSendDeadlineSeconds = 120;

    private:
        /**
         * @brief Gives up on a frame, closing the stream if it was half-written.
         *
         * A partly written frame leaves the peer waiting on a body length that
         * will never arrive, and every later frame is then read at the wrong
         * offset. There is no recovering from that on a stream, so the write
         * half is closed and the connection is allowed to die rather than
         * carrying on silently misaligned.
         *
         * @param sock Socket the frame was being written to.
         * @param totalSent How much of the frame reached the socket.
         * @return false, always.
         */
        static bool abandon(SocketType sock, size_t totalSent) {
            if (totalSent > 0) {
                qWarning() << "Closing socket" << sock
                           << "after a partial frame: the stream cannot be resynchronised.";
                shutdownWrite(sock);
            }
            return false;
        }

        /** @brief Symmetric key used for every message on this connection. */
        QByteArray sessionKey;

        /** @brief Our X25519 public half, sent during the handshake. */
        QByteArray publicKey;

        /** @brief Our X25519 private half, wiped once the session key exists. */
        QByteArray privateKey;

        /**
         * @brief Installs a session key after checking its length.
         * @param key Session key, of AEAD key length.
         * @throws std::runtime_error if the key is the wrong size.
         */
        void setKey(const QByteArray& key) {
            if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES)
                throw std::runtime_error("Invalid session key size");
            sessionKey = key;
        }
    };

}