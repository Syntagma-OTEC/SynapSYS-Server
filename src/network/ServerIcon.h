/**
 * @file ServerIcon.h
 * @brief Loads the server's optional icon image from disk at startup and
 *        exposes it for the handshake. Absence of an icon is a valid state.
 * @author SashexSRB
 */
#pragma once

#include <sodium.h>
#include <QByteArray>
#include <QFile>
#include <cstdlib>
#include <cstring>

namespace synapsys::network {
    class ServerIcon {
    public:
        ServerIcon() {
            const char* path = std::getenv("SERVER_ICON_PATH");
            QString iconPath = (path && std::strlen(path) > 0)
                ? QString::fromUtf8(path)
                : QStringLiteral("server_icon.png");

            QFile f(iconPath);
            if (f.exists() && f.open(QIODevice::ReadOnly)) {
                rawBytes_ = f.readAll();
                f.close();
            }
        }

        bool hasIcon() const { return !rawBytes_.isEmpty(); }

        QString iconBase64() const { return QString::fromLatin1(rawBytes_.toBase64()); }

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
        QByteArray rawBytes_;
    };
}