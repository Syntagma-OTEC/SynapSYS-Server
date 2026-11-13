/**
 * @file SecureLayer.h
 * @brief Per-connection session crypto: key agreement and framed AEAD.
 * @author SashexSRB
 *
 * One instance per connection, on both sides. It owns the X25519 key pair used
 * to agree a session secret, derives one XChaCha20-Poly1305 key per direction
 * from it, and writes framed requests to a socket.
 *
 * Every frame binds its header as associated data and carries a sequence
 * number inside the ciphertext, so a relay can neither relabel a frame, replay
 * one, nor reflect one back at its sender. A frame that fails any of those
 * checks is an attack or a bug, never a transient, and ends the connection.
 *
 * Kept byte-identical between the server and the client.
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
#include "src/network/SecureProtocol.h"
#include "src/network/SocketCompat.h"

using synapsys::network::SecureRequest;

namespace synapsys::network {

    /**
     * @class FrameSink
     * @brief Somewhere for sealed frames to go other than straight to the socket.
     *
     * The server gives every connection one: a bounded queue that a peer which
     * has stopped reading fills up, instead of holding up the thread sending to
     * it. Without one, as on the client, sendSecure writes each frame itself
     * and waits until it is out.
     */
    class FrameSink {
    public:
        virtual ~FrameSink() = default;

        /**
         * @brief Takes one sealed frame, in the order frames were sealed.
         *
         * Called with the layer's send lock held, which is what keeps the
         * order frames leave in the same as their sequence numbers, so it must
         * never wait on the peer.
         *
         * @param magic The frame's magic, for the sink's own policy.
         * @param frame The serialized frame.
         * @return false if the connection is over and the frame was dropped.
         */
        virtual bool enqueue(quint32 magic, QByteArray&& frame) = 0;

        /**
         * @brief Called after enqueue, once the send lock is released.
         *
         * Where a sink that wants a frame gone before its caller carries on may
         * wait for it, without every other thread sending to the same
         * connection waiting too.
         *
         * @param magic The frame's magic.
         * @return false if the connection ended meanwhile.
         */
        virtual bool settle(quint32 magic) = 0;
    };

    /**
     * @class SecureLayer
     * @brief Agrees a session secret with one peer and encrypts traffic to it.
     */
    class SecureLayer {
    public:
        /**
         * @brief Which end of the connection this instance is.
         *
         * Decides which of the two directional keys is used to send and which
         * to receive, and the order the public keys take in the transcript.
         */
        enum class Role : quint8 { Client, Server };

        /**
         * @brief Generates a fresh X25519 key pair ready for key agreement.
         * @param role Which end of the connection this is.
         */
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

        /**
         * @brief Adopts a session secret that was agreed elsewhere.
         * @param readySecret Session secret, of AEAD key length.
         * @param role Which end of the connection this is.
         * @throws std::runtime_error if the secret is the wrong size.
         */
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

        /**
         * @brief The public half to send to the peer during the handshake.
         * @return The X25519 public key.
         */
        QByteArray getPublicKey() const { return publicKey; }

        /**
         * @brief Which end of the connection this is.
         * @return The role given at construction.
         */
        Role role() const { return role_; }

        /**
         * @brief Whether a session has been agreed and frames can flow.
         * @return true once keys exist.
         */
        bool ready() const { return !sendKey_.isEmpty() && !recvKey_.isEmpty(); }

        /**
         * @brief Derives both directional keys from an already agreed secret.
         *
         * The transcript is empty here: this is for callers that agreed the
         * secret through some other authenticated channel.
         *
         * @param secret Session secret, of AEAD key length.
         * @throws std::runtime_error if the secret is the wrong size.
         */
        void setKey(const QByteArray& secret) {
            if (secret.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES)
                throw std::runtime_error("Invalid session secret size");
            deriveDirectionalKeys(secret, QByteArray());
        }

        /**
         * @brief Agrees the session secret from the peer's public key.
         *
         * Discards the private key afterwards, so this can only be done once.
         * Both public keys go into the derivation, so the keys are bound to
         * this particular exchange and not just to its shared point.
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

        /** @return 32 bytes that name this session (a hash of both handshake keys); empty before the handshake. */
        const QByteArray& sessionBinding() const { return sessionBinding_; }

        /**
         * @brief Encrypts a payload into one complete wire frame.
         *
         * The sequence number, the magic, the status and the body's length are
         * sealed with the body, and the whole padded; see network::frame. On
         * the wire is only the ciphertext's length and the nonce.
         *
         * @param magic Protocol identifier for the frame.
         * @param status Status byte, zero for success.
         * @param plaintext Body to encrypt.
         * @return The serialized frame, ready to write to the socket.
         * @throws std::runtime_error if no session has been agreed.
         */
        QByteArray sealFrame(quint32 magic, quint8 status, const QByteArray& plaintext) {
            std::lock_guard<std::mutex> lock(sendMutex_);
            return sealFrameUnlocked(magic, status, plaintext);
        }

    private:
        /**
         * @brief sealFrame without taking the send lock. Caller must hold it.
         * @param magic Protocol identifier for the frame.
         * @param status Status byte, zero for success.
         * @param plaintext Body to encrypt.
         * @return The serialized frame.
         */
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
         * @brief Authenticates and decrypts one received frame.
         *
         * Refuses anything that does not open under this direction's key and
         * the version's associated data, anything out of sequence, and
         * anything whose padding is not zeros or whose length does not fit.
         * Fills in the frame's magic and status, which only the inside holds.
         *
         * @param req The parsed frame; its header's magic, status and flags are set here.
         * @return The body as it was given to sealFrame.
         * @throws std::runtime_error on any failure. The connection must end.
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

        /**
         * @brief Hands every later frame to @p sink instead of writing it here.
         * @param sink Where sealed frames go; null to write them directly again.
         */
        void setSink(std::shared_ptr<FrameSink> sink) {
            std::lock_guard<std::mutex> lock(sendMutex_);
            sink_ = std::move(sink);
        }

        /**
         * @brief Encrypts a payload and sends it as one frame.
         *
         * With a sink set, the frame is handed to it and this returns without
         * waiting for the peer, unless the sink's settle() chooses to. Without
         * one, it blocks until the frame is written or
         * @ref kSendDeadlineSeconds passes, whichever comes first; callers
         * must then not hold a lock across this, since a peer that has stopped
         * reading holds it for the whole of that budget.
         *
         * @param sock Socket to write to. Unused with a sink, which owns its own.
         * @param magic Protocol identifier for the frame.
         * @param status Status byte, zero for success.
         * @param payload Body to encrypt.
         * @return false if the frame was refused, or the connection could not
         *         take it or ended; true once it is written or queued.
         */
        bool sendSecure(SocketType sock, quint32 magic, quint8 status, const QJsonObject& payload) {
            // Serialised before the lock: only sealing and writing need it.
            return sendSecureJson(sock, magic, status, QJsonDocument(payload).toJson(QJsonDocument::Compact));
        }

        /**
         * @brief Encrypts a payload serialised already and sends it as one frame.
         *
         * For a broadcast, which serialises its payload once for every
         * recipient instead of once each. Otherwise as sendSecure().
         *
         * @param json The payload as compact JSON.
         */
        bool sendSecureJson(SocketType sock, quint32 magic, quint8 status, const QByteArray& json) {
            // Seal and write, or seal and queue, as one unit. Several threads
            // send to one connection (its own handler, the roster broadcaster,
            // relays from other users), and a frame sealed with sequence N that
            // reaches the socket after N+1, or interleaved with it, is a dead
            // connection.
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

            // Two budgets. One for the whole frame, so a peer draining a byte
            // at a time cannot keep resetting a per-write timeout; and one for
            // progress, so a peer that takes nothing at all is given up on
            // long before the frame budget runs out. A frame to a peer that
            // has stopped reading blocks the thread sending it, and every
            // broadcast reaches that peer in turn, so the second budget is
            // what bounds how long one silent connection can stall the rest.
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

                // Neither of these is an error: the socket filled up again
                // between the wait and the write. The budgets above are what
                // end this loop, not a single write failing to make progress.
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

        /**
         * @brief Longest a send waits for the peer to take a single byte.
         *
         * A real link, however slow, drains something every few seconds. One
         * that drains nothing is dead or hostile, and the connection ends.
         */
        static constexpr int kDefaultSendStallSeconds = 15;

        /**
         * @brief The stall budget in force, in seconds.
         * @return The value set with setSendStallSeconds, or the default.
         */
        static int sendStallSeconds() { return stallSeconds_.load(std::memory_order_relaxed); }

        /**
         * @brief Sets the stall budget for every layer in the process.
         *
         * For a server that wants it shorter, and for tests, which cannot
         * afford to wait the default out.
         *
         * @param seconds The budget; anything below one is treated as one.
         */
        static void setSendStallSeconds(int seconds) { stallSeconds_.store(std::max(1, seconds), std::memory_order_relaxed); }

    private:
        /**
         * @brief Derives the two directional keys from a secret and a transcript.
         *
         * Client-to-server and server-to-client get unrelated keys, so a frame
         * captured in one direction cannot be replayed in the other.
         *
         * @param secret The agreed secret.
         * @param transcript Both public keys, framed, or empty for a pre-agreed secret.
         */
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

        /**
         * @brief Keyed BLAKE2b of a label, for one directional key.
         * @param secret The key input.
         * @param label The label and transcript.
         * @return An AEAD key.
         */
        static QByteArray deriveKey(const QByteArray& secret, const QByteArray& label) {
            QByteArray key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES, 0);
            crypto_generichash(
                reinterpret_cast<unsigned char*>(key.data()), key.size(),
                reinterpret_cast<const unsigned char*>(label.constData()), label.size(),
                reinterpret_cast<const unsigned char*>(secret.constData()), secret.size()
            );
            return key;
        }

        /**
         * @brief Zeroes and empties a buffer holding key material.
         * @param buffer The buffer to wipe.
         */
        static void wipe(QByteArray& buffer) {
            if (!buffer.isEmpty())
                sodium_memzero(buffer.data(), static_cast<size_t>(buffer.size()));
            buffer.clear();
        }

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

        /**
         * @brief Ends a connection whose peer has stopped taking data.
         *
         * Both halves, so the reader on this side sees the end as well and
         * the connection is torn down rather than left holding its slot with
         * nothing ever arriving on it again.
         *
         * @param sock Socket the frame was being written to.
         * @return false, always.
         */
        static bool drop(SocketType sock) {
            shutdownBoth(sock);
            return false;
        }

        /** @brief Serialises sealing and writing, so frames leave in sequence order. */
        std::mutex sendMutex_;

        /** @brief Where sealed frames go instead of the socket, if anywhere. Guarded by sendMutex_. */
        std::shared_ptr<FrameSink> sink_;

        /** @brief The stall budget, shared by every layer in the process. */
        static inline std::atomic<int> stallSeconds_{kDefaultSendStallSeconds};

        /** @brief Which end of the connection this is. */
        Role role_;
        QByteArray sessionBinding_;  ///< sessionBinding(): set once the handshake has derived the keys.

        /** @brief Key used for every frame this side sends. */
        QByteArray sendKey_;

        /** @brief Key used for every frame this side receives. */
        QByteArray recvKey_;

        /** @brief Sequence number the next sent frame carries. */
        quint64 sendSeq_ = 0;

        /** @brief Sequence number the next received frame must carry. */
        quint64 recvSeq_ = 0;

        /** @brief X25519 public key. */
        QByteArray publicKey;

        /** @brief X25519 private key, wiped once the session is derived. */
        QByteArray privateKey;
    };

}
