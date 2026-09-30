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

#include "src/utils/dotenv.h"

namespace synapsys::network {

    class ServerIdentity {
    public:
        /**
         * Loads SERVER_IDENTITY_SEED_B64 from the environment (populated by
         * your .env loader before this is constructed) and derives the
         * Ed25519 signing keypair. Call once at server startup.
         * @throws std::runtime_error if the env var is missing or malformed.
         */
        ServerIdentity() {
            std::string seedEnv = dotenv::config.get<std::string>("SERVER_IDENTITY_SEED_B64", "");
            if (seedEnv.empty())
                throw std::runtime_error("SERVER_IDENTITY_SEED_B64 not set in environment");

            unsigned char seed[crypto_sign_SEEDBYTES];
            size_t decodedLen = 0;
            if (sodium_base642bin(
                    seed, sizeof(seed),
                    seedEnv.c_str(), std::strlen(seedEnv.c_str()),
                    nullptr, &decodedLen, nullptr,
                    sodium_base64_VARIANT_ORIGINAL) != 0
                || decodedLen != crypto_sign_SEEDBYTES) {
                throw std::runtime_error("SERVER_IDENTITY_SEED_B64 is malformed");
            }

            publicKey.resize(crypto_sign_PUBLICKEYBYTES);
            secretKey.resize(crypto_sign_SECRETKEYBYTES);
            crypto_sign_seed_keypair(
                reinterpret_cast<unsigned char*>(publicKey.data()),
                reinterpret_cast<unsigned char*>(secretKey.data()),
                seed
            );
            sodium_memzero(seed, sizeof(seed));
            if (!seedEnv.empty()) sodium_memzero(seedEnv.data(), seedEnv.size());
        }

        ~ServerIdentity() {
            if (!secretKey.isEmpty())
                sodium_memzero(secretKey.data(), secretKey.size());
        }

        ServerIdentity(const ServerIdentity&) = delete;
        ServerIdentity& operator=(const ServerIdentity&) = delete;

        /** @return this server's long-term Ed25519 public key, 32 bytes. */
        QByteArray publicKeyBytes() const { return publicKey; }

        /** Signs `message` with the server's long-term identity key. @return 64-byte detached signature. */
        QByteArray sign(const QByteArray& message) const {
            QByteArray sig(crypto_sign_BYTES, 0);
            unsigned long long sigLen;
            crypto_sign_detached(
                reinterpret_cast<unsigned char*>(sig.data()), &sigLen,
                reinterpret_cast<const unsigned char*>(message.constData()), message.size(),
                reinterpret_cast<const unsigned char*>(secretKey.constData())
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
        QByteArray secretKey;
    };

}
