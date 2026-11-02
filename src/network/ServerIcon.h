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
#include <QDebug>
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
            // Sent whole to every peer that connects, before it has proved
            // anything, so what that costs is bounded here rather than by
            // whatever file the operator pointed at.
            if (rawBytes_.size() > kMaxIconBytes) {
                qWarning() << "Server icon" << iconPath << "is" << rawBytes_.size()
                           << "bytes; the most sent is" << kMaxIconBytes << "- no icon will be shown";
                rawBytes_.clear();
            }

            // Encoded once, here: every connection's answer is made from this one copy.
            base64_ = QString::fromLatin1(rawBytes_.toBase64());
        }

        /** @brief Largest icon file sent to clients. */
        static constexpr int kMaxIconBytes = 256 * 1024;

        /**
         * @brief Whether an icon was loaded.
         * @return true if there are bytes to send.
         */
        bool hasIcon() const { return !rawBytes_.isEmpty(); }

        /**
         * @brief The icon as it goes on the wire.
         * @return Base64 of the image, empty if there is no icon. A shared
         *         copy of the one made at startup: cheap to take, not to change.
         */
        QString iconBase64() const { return base64_; }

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

        /** @brief The image as it goes on the wire, encoded once. */
        QString base64_;
    };
}