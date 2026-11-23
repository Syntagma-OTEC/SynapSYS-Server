/**
 * @file SecureLayer.h
 * @brief Per-connection session crypto: X25519 key agreement and framed AEAD.
 *
 * One XChaCha20-Poly1305 key per direction and frames with sealed sequence numbers. A frame that fails any check
 * is an attack or a bug, never a transient, and ends the connection. Byte-identical in both repositories.
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QDebug>
#include <QtEndian>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <QJsonDocument>
#include <QJsonObject>
#include "SecureProtocol.h"
#include "SocketCompat.h"

using synapsys::network::SecureRequest;

namespace synapsys::network {

    /**
     * @brief Where sealed frames go instead of the socket: the server's bounded queue per connection, so a peer that
     * stopped reading cannot hold up the sending thread. Without one, as on the client, sendSecure writes and waits.
     */
    class FrameSink {
    public:
        virtual ~FrameSink() = default;

        /**
         * @brief Called with the send lock held, which keeps frames in sequence order, so it must never wait on the
         * peer.
         */
        virtual bool enqueue(quint32 magic, QByteArray&& frame) = 0;

        /**
         * @brief Called after enqueue once the lock is released. A sink may wait for the frame here without blocking
         * other senders.
         */
        virtual bool settle(quint32 magic) = 0;
    };

    class SecureLayer {
    public:
        /** @brief Picks the send and receive keys and the order of the public keys in the transcript. */
        enum class Role : quint8 { Client, Server };

        /** @brief Generates a fresh X25519 key pair. */
        explicit SecureLayer(Role role = Role::Client) : role_(role) {
            if (sodium_init() < 0)
                throw std::runtime_error("libsodium init failed");

            publicKey.resize(crypto_box_PUBLICKEYBYTES);
            privateKey.resize(crypto_box_SECRETKEYBYTES);
            crypto_box_keypair(
                reinterpret_cast<unsigned char *>(publicKey.data()),
                reinterpret_cast<unsigned char *>(privateKey.data())
            );
        }

        /** @brief Adopts a session secret agreed elsewhere. Throws on a wrong size. */
        SecureLayer(const QByteArray& readySecret, Role role) : role_(role) {
            if (sodium_init() < 0)
                throw std::runtime_error("libsodium init failed");
            setKey(readySecret);
        }

        /** @brief Wipes the private key and both directional keys. */
        ~SecureLayer() {
            wipe(privateKey);
            wipe(sendKey_);
            wipe(recvKey_);
        }

        SecureLayer(const SecureLayer&) = delete;
        SecureLayer& operator=(const SecureLayer&) = delete;
        SecureLayer(SecureLayer&&) = delete;
        SecureLayer& operator=(SecureLayer&&) = delete;

        QByteArray getPublicKey() const { return publicKey; }

        Role role() const { return role_; }

        bool ready() const { return !sendKey_.isEmpty() && !recvKey_.isEmpty(); }

        /** @brief Derives both keys from a secret agreed through another authenticated channel (empty transcript). */
        void setKey(const QByteArray& secret) {
            if (secret.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES)
                throw std::runtime_error("Invalid session secret size");
            deriveDirectionalKeys(secret, QByteArray());
        }

        /**
         * @brief Agrees the session from the peer's key and discards the private key, so it runs once. Both public keys
         * go into the derivation, which binds the keys to this exchange and not just to its shared point.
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

            wipe(privateKey);

            // Client first, server second, whichever side is deriving, so both
            // build the same transcript.
            const QByteArray& clientPub = (role_ == Role::Client) ? publicKey : peerPublicKey;
            const QByteArray& serverPub = (role_ == Role::Client) ? peerPublicKey : publicKey;
            QByteArray transcript;
            appendFramed(transcript, clientPub);
            appendFramed(transcript, serverPub);

            deriveDirectionalKeys(shared, transcript);
            wipe(shared);

            // What names this session and no other, for signatures that must not travel to another connection.
            sessionBinding_ = QByteArray(crypto_generichash_BYTES, '\0');
            QByteArray bound = QByteArrayLiteral("SynapSYS/session-binding/v1");
            bound.append(transcript);
            crypto_generichash(reinterpret_cast<unsigned char*>(sessionBinding_.data()), sessionBinding_.size(),
                               reinterpret_cast<const unsigned char*>(bound.constData()), bound.size(), nullptr, 0);
        }

        /** @brief 32 bytes that name this session (a hash of both handshake keys), empty before the handshake. */
        const QByteArray& sessionBinding() const { return sessionBinding_; }

        /**
         * @brief Encrypts a payload into one wire frame. Sequence, magic, status and length are sealed with the body
         * (see frame).
         */
        QByteArray sealFrame(quint32 magic, quint8 status, const QByteArray& plaintext) {
            std::lock_guard<std::mutex> lock(sendMutex_);
            return sealFrameUnlocked(magic, status, plaintext);
        }

    private:
        /** @brief sealFrame without the send lock. The caller holds it. */
        QByteArray sealFrameUnlocked(quint32 magic, quint8 status, const QByteArray& plaintext) {
            if (!ready())
                throw std::runtime_error("No session key: cannot seal a frame");

            const quint64 padded = frame::paddedLength(static_cast<quint64>(plaintext.size()) + frame::kInnerHeaderSize);
            if (padded + crypto_aead_xchacha20poly1305_ietf_ABYTES > kMaxFrameBody)
                throw std::runtime_error("Frame body too large to send");

            // Zeros past the body: the padding.
            QByteArray inner(static_cast<int>(padded), '\0');
            uchar* p = reinterpret_cast<uchar*>(inner.data());
            qToBigEndian<quint64>(sendSeq_, p);
            qToBigEndian<quint32>(magic, p + 8);
            p[12] = status;
            qToBigEndian<quint32>(static_cast<quint32>(plaintext.size()), p + 13);
            memcpy(p + frame::kInnerHeaderSize, plaintext.constData(), static_cast<size_t>(plaintext.size()));

            SecureRequest res;
            // Random in the first sixteen bytes, the sequence number in the last
            // eight: unique per key by construction, whatever the RNG does.
            randombytes_buf(res.header.nonce, AEAD_NONCE_SIZE - sizeof(quint64));
            qToBigEndian<quint64>(sendSeq_, res.header.nonce + AEAD_NONCE_SIZE - sizeof(quint64));
            ++sendSeq_;

            const QByteArray aad = frame::associatedData();
            res.body.resize(static_cast<int>(padded + crypto_aead_xchacha20poly1305_ietf_ABYTES));
            unsigned long long clen = 0;
            crypto_aead_xchacha20poly1305_ietf_encrypt(
                reinterpret_cast<unsigned char*>(res.body.data()), &clen,
                reinterpret_cast<const unsigned char*>(inner.constData()), static_cast<unsigned long long>(inner.size()),
                reinterpret_cast<const unsigned char*>(aad.constData()), static_cast<unsigned long long>(aad.size()),
                nullptr,
                res.header.nonce,
                reinterpret_cast<const unsigned char*>(sendKey_.constData())
            );
            res.body.resize(static_cast<int>(clen));
            wipe(inner);

            return res.serialize();
        }

    public:
        /**
         * @brief Opens one frame. Refuses a wrong key or associated data, a sequence gap, padding that is not zeros or
         * a length that does not fit, and fills in magic and status. Throws on any failure: the connection must end.
         */
        QByteArray openFrame(SecureRequest& req) {
            if (!ready())
                throw std::runtime_error("No session key: cannot open a frame");

            constexpr int kMinBody = crypto_aead_xchacha20poly1305_ietf_ABYTES + frame::kInnerHeaderSize;
            if (req.body.size() < kMinBody)
                throw std::runtime_error("Frame too short to be authentic");

            const QByteArray aad = frame::associatedData();
            QByteArray plain(req.body.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES, 0);
            unsigned long long plen = 0;
            if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                reinterpret_cast<unsigned char*>(plain.data()), &plen,
                nullptr,
                reinterpret_cast<const unsigned char*>(req.body.constData()), static_cast<unsigned long long>(req.body.size()),
                reinterpret_cast<const unsigned char*>(aad.constData()), static_cast<unsigned long long>(aad.size()),
                req.header.nonce,
                reinterpret_cast<const unsigned char*>(recvKey_.constData())
            ) != 0) {
                throw std::runtime_error("AEAD decryption failed - tampered or invalid ciphertext");
            }
            plain.resize(static_cast<int>(plen));

            const uchar* p = reinterpret_cast<const uchar*>(plain.constData());
            const quint64 seq = qFromBigEndian<quint64>(p);
            if (seq != recvSeq_) {
                wipe(plain);
                throw std::runtime_error("Frame out of sequence - replayed, dropped or reordered");
            }

            const quint32 magic  = qFromBigEndian<quint32>(p + 8);
            const quint8  status = p[12];
            const quint32 length = qFromBigEndian<quint32>(p + 13);
            const qint64 room = static_cast<qint64>(plain.size()) - frame::kInnerHeaderSize;
            if (static_cast<qint64>(length) > room) {
                wipe(plain);
                throw std::runtime_error("Frame declares a body longer than it holds");
            }

            // Padding is zeros and nothing else: a sender that puts anything
            // there is not one of ours.
            const qint64 padStart = frame::kInnerHeaderSize + static_cast<qint64>(length);
            if (padStart < plain.size()
                && !sodium_is_zero(p + padStart, static_cast<size_t>(plain.size() - padStart))) {
                wipe(plain);
                throw std::runtime_error("Frame padding is not zeros");
            }
            ++recvSeq_;

            req.header.magic  = magic;
            req.header.status = status;
            req.header.flags  = LAYER_AEAD;

            // Cut in place rather than copied out: a body can be megabytes.
            plain.truncate(static_cast<int>(padStart));
            plain.remove(0, frame::kInnerHeaderSize);
            return plain;
        }

        /** @brief Hands later frames to sink, or writes them directly again when it is null. */
        void setSink(std::shared_ptr<FrameSink> sink) {
            std::lock_guard<std::mutex> lock(sendMutex_);
            sink_ = std::move(sink);
        }

        /**
         * @brief Encrypts and sends one frame. With a sink it returns without waiting, unless settle() chooses to.
         * Without one it blocks until written or kSendDeadlineSeconds pass, so callers must not hold a lock across it.
         */
        bool sendSecure(SocketType sock, quint32 magic, quint8 status, const QJsonObject& payload) {
            // Serialized before the lock: only sealing and writing need it.
            return sendSecureJson(sock, magic, status, QJsonDocument(payload).toJson(QJsonDocument::Compact));
        }

        /** @brief As sendSecure() for a payload serialized once, for broadcasts. */
        bool sendSecureJson(SocketType sock, quint32 magic, quint8 status, const QByteArray& json) {
            // Seal and write, or seal and queue, as one unit. Several threads send to one connection, and a frame
            // sealed with sequence N that reaches the socket after N+1, or interleaved with it, ends the connection.
            std::unique_lock<std::mutex> lock(sendMutex_);

            QByteArray packet;
            try {
                packet = sealFrameUnlocked(magic, status, json);
            } catch (const std::exception& e) {
                qWarning() << "Secure send on socket" << sock << "refused:" << e.what();
                return false;
            }

            if (sink_) {
                const std::shared_ptr<FrameSink> sink = sink_;
                if (!sink->enqueue(magic, std::move(packet))) return false;
                lock.unlock();
                return sink->settle(magic);
            }

            prepareSend(sock);

            // Two budgets. One for the whole frame, so a peer draining a byte at a time cannot keep resetting a
            // per-write timeout. One for progress, so a peer that takes nothing is dropped long before. Every broadcast
            // reaches each peer in turn, so the second bounds how long one silent connection can stall the rest.
            using namespace std::chrono;
            const auto started  = steady_clock::now();
            const auto deadline = started + seconds(kSendDeadlineSeconds);
            auto lastProgress   = started;
            const int stallSeconds = sendStallSeconds();

            size_t totalSent = 0;
            while (totalSent < static_cast<size_t>(packet.size())) {
                const auto now = steady_clock::now();
                const auto left  = duration_cast<milliseconds>(deadline - now).count();
                const auto stall = duration_cast<milliseconds>(lastProgress + seconds(stallSeconds) - now).count();

                if (left <= 0 || stall <= 0) {
                    qWarning().nospace()
                        << "Secure send gave up on socket " << sock << " after " << totalSent
                        << " of " << packet.size() << " bytes: peer is not reading.";
                    return drop(sock);
                }

                // A wait that ends early is re-checked against both budgets
                // above rather than treated as a failure.
                if (!waitWritable(sock, static_cast<int>(std::min(left, stall)))) continue;

                const long sent = platformSend(sock, packet.constData() + totalSent,
                                               packet.size() - totalSent);
                if (sent > 0) {
                    totalSent += static_cast<size_t>(sent);
                    lastProgress = steady_clock::now();
                    continue;
                }

                // Not an error: the socket filled up again between the wait and the write. The budgets end this loop.
                if (sent < 0 && (sendInterrupted() || sendTimedOut())) continue;

                qDebug() << "Secure send failed after " << totalSent << " bytes (recipient likely disconnected).";
                return abandon(sock, totalSent);
            }
            return true;
        }

        /**
         * @brief Longest one frame may take to write. Generous: an avatar batch is megabytes and a slow real link must
         * finish it.
         */
        static constexpr int kSendDeadlineSeconds = 120;

        /**
         * @brief Longest a send waits for the peer to take a byte. A link that drains nothing for this long is dead or
         * hostile.
         */
        static constexpr int kDefaultSendStallSeconds = 15;

        static int sendStallSeconds() { return stallSeconds_.load(std::memory_order_relaxed); }

        /**
         * @brief Sets the stall budget for every layer in the process, for servers and tests. Below one counts as one.
         */
        static void setSendStallSeconds(int seconds) { stallSeconds_.store(std::max(1, seconds), std::memory_order_relaxed); }

    private:
        /** @brief Unrelated keys per direction, so a frame captured one way cannot be replayed the other. */
        void deriveDirectionalKeys(const QByteArray& secret, const QByteArray& transcript) {
            QByteArray toServer = deriveKey(secret, QByteArrayLiteral("SynapSYS-transport-v2|client-to-server|") + transcript);
            QByteArray toClient = deriveKey(secret, QByteArrayLiteral("SynapSYS-transport-v2|server-to-client|") + transcript);

            wipe(sendKey_);
            wipe(recvKey_);
            if (role_ == Role::Client) { sendKey_ = toServer; recvKey_ = toClient; }
            else                       { sendKey_ = toClient; recvKey_ = toServer; }

            wipe(toServer);
            wipe(toClient);
            sendSeq_ = 0;
            recvSeq_ = 0;
        }

        /** @brief Keyed BLAKE2b of the label and transcript: one directional key. */
        static QByteArray deriveKey(const QByteArray& secret, const QByteArray& label) {
            QByteArray key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES, 0);
            crypto_generichash(
                reinterpret_cast<unsigned char*>(key.data()), key.size(),
                reinterpret_cast<const unsigned char*>(label.constData()), label.size(),
                reinterpret_cast<const unsigned char*>(secret.constData()), secret.size()
            );
            return key;
        }

        /** @brief Zeroes and empties a buffer of key material in place. */
        static void wipe(QByteArray& buffer) {
            if (!buffer.isEmpty())
                sodium_memzero(buffer.data(), static_cast<size_t>(buffer.size()));
            buffer.clear();
        }

        /**
         * @brief A half-written frame leaves the peer reading at the wrong offset for good, so the write half is closed
         * and the connection dies instead of carrying on misaligned. Returns false.
         */
        static bool abandon(SocketType sock, size_t totalSent) {
            if (totalSent > 0) {
                qWarning() << "Closing socket" << sock
                           << "after a partial frame: the stream cannot be resynchronised.";
                shutdownWrite(sock);
            }
            return false;
        }

        /**
         * @brief Ends both halves of a connection whose peer stopped reading, so the reader here sees the end too.
         * Returns false.
         */
        static bool drop(SocketType sock) {
            shutdownBoth(sock);
            return false;
        }

        /** @brief Serializes sealing and writing, so frames leave in sequence order. */
        std::mutex sendMutex_;

        /** @brief Guarded by sendMutex_. */
        std::shared_ptr<FrameSink> sink_;

        static inline std::atomic<int> stallSeconds_{kDefaultSendStallSeconds};
        Role role_;
        QByteArray sessionBinding_;  ///< sessionBinding(): set once the handshake has derived the keys.

        QByteArray sendKey_;
        QByteArray recvKey_;
        quint64 sendSeq_ = 0;
        quint64 recvSeq_ = 0;
        QByteArray publicKey;

        /** @brief Wiped once the session is derived. */
        QByteArray privateKey;
    };

}
