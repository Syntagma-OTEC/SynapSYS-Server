/**
 * @file ServerIdentity.h
 * @brief Long-term Ed25519 identity used to authenticate the server during handshake.
 * @author SashexSRB
 */

#pragma once

#include <sodium.h>
#include <QByteArray>
#include <stdexcept>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "src/utils/SecretBuffer.h"
#include "src/utils/dotenv.h"

namespace synapsys::network {

    class ServerIdentity {
    public:
        /**
         * @brief Derives the Ed25519 signing keypair from the identity's seed.
         *
         * The seed comes sealed from its file (serverkey::identitySeedAtStart);
         * the secret key is kept in locked memory, never as plain heap.
         * @throws std::runtime_error if the seed is not 32 bytes.
         */
        explicit ServerIdentity(const utils::SecretBuffer& seed) : secretKey(crypto_sign_SECRETKEYBYTES) {
            if (seed.size() != crypto_sign_SEEDBYTES)
                throw std::runtime_error("the server identity's seed must be 32 bytes");

            publicKey.resize(crypto_sign_PUBLICKEYBYTES);
            crypto_sign_seed_keypair(reinterpret_cast<unsigned char*>(publicKey.data()), secretKey.data(), seed.data());
            secretKey.setSize(crypto_sign_SECRETKEYBYTES);
        }

        ServerIdentity(const ServerIdentity&) = delete;
        ServerIdentity& operator=(const ServerIdentity&) = delete;

        /**
         * @brief Zeroes the secret key for good: Second Apoptosis.
         *
         * From then on sign() signs nothing, so no handshake can prove the
         * server is who devices know it as.
         */
        void wipe() {
            std::lock_guard<std::mutex> lock(mutex_);
            secretKey.clear();
        }

        /** @return this server's long-term Ed25519 public key, 32 bytes. */
        QByteArray publicKeyBytes() const { return publicKey; }

        /**
         * @brief Signs `message` with the server's long-term identity key.
         * @return The 64-byte detached signature; empty once wipe() ran.
         */
        QByteArray sign(const QByteArray& message) const {
            std::lock_guard<std::mutex> lock(mutex_);
            if (secretKey.size() != crypto_sign_SECRETKEYBYTES) return {};

            QByteArray sig(crypto_sign_BYTES, 0);
            unsigned long long sigLen = 0;
            crypto_sign_detached(
                reinterpret_cast<unsigned char*>(sig.data()), &sigLen,
                reinterpret_cast<const unsigned char*>(message.constData()), message.size(),
                secretKey.data()
            );
            sig.resize(static_cast<int>(sigLen));
            return sig;
        }

        /**
         * @brief The display name clients are shown during the handshake.
         * @return SERVER_NAME from the environment, or a default.
         */
        QString serverName() const {
            const std::string name = dotenv::config.get<std::string>("SERVER_NAME", "Unnamed Server");
            return QString::fromUtf8(name);
        }

    private:
        QByteArray publicKey;
        utils::SecretBuffer secretKey;
        mutable std::mutex mutex_;
    };

}
