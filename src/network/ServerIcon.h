/**
 * @file ServerIcon.h
 * @brief The server's optional icon, loaded once at startup.
 * @author SashexSRB
 *
 * Sent to clients during the handshake and covered by the identity signature.
 * Having no icon is a valid state, not an error.
 */
#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QFile>
#include <cstdlib>
#include <cstring>

namespace synapsys::network {
    /**
     * @class ServerIcon
     * @brief Holds the icon bytes and the hash the handshake signs over.
     */
    class ServerIcon {
    public:
        /** @brief Reads SERVER_ICON_PATH, leaving the icon empty if absent. */
        ServerIcon() {
            const std::string path = dotenv::config.get<std::string>("SERVER_ICON_PATH", "server_icon.png");
            QString iconPath = QString::fromUtf8(path);

            QFile f(iconPath);
            if (f.exists() && f.open(QIODevice::ReadOnly)) {
                rawBytes_ = f.readAll();
                f.close();
            }
        }

        /**
         * @brief Whether an icon was loaded.
         * @return true if there are bytes to send.
         */
        bool hasIcon() const { return !rawBytes_.isEmpty(); }

        /**
         * @brief The icon as it goes on the wire.
         * @return Base64 of the image, empty if there is no icon.
         */
        QString iconBase64() const { return QString::fromLatin1(rawBytes_.toBase64()); }

        /**
         * @brief Hash of the icon, bound into the handshake signature.
         * @return The digest, empty if there is no icon.
         */
        QByteArray iconHash() const {
            if (rawBytes_.isEmpty()) return QByteArray();
            QByteArray hash(crypto_generichash_BYTES, 0);
            crypto_generichash(
                reinterpret_cast<unsigned char*>(hash.data()),
                hash.size(),
                reinterpret_cast<const unsigned char*>(rawBytes_.data()),
                rawBytes_.size(),
                nullptr, 0
            );
            return hash;
        }
    private:
        /** @brief The image as read from disk, empty if there is none. */
        QByteArray rawBytes_;
    };
}