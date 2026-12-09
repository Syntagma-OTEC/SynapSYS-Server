/**
 * @file ServerProfile.h
 * @brief The server's name, message of the day and picture, which its owner can change while it runs.
 * @author SashexSRB
 *
 * The .env (SERVER_NAME, MOTD, SERVER_ICON_PATH) is where a new server starts; a profile saved from the app is kept
 * in the database and wins for good. Each connection takes one snapshot when it says who the server is, so the name
 * and picture it signs are the ones it sends, whatever is saved meanwhile.
 */

#pragma once

#include <QByteArray>
#include <QString>

#include <memory>
#include <mutex>

namespace synapsys::services {

    class UserDatabase;

    /** @brief The profile as it is now, read once and kept in step with the database. */
    class ServerProfile {
    public:
        /** @brief Shortest and longest a server's name may be, in characters. */
        static constexpr int kMinName = 2;
        static constexpr int kMaxName = 40;

        /** @brief Longest a message of the day may be, in characters. */
        static constexpr int kMaxMotd = 200;

        /** @brief Largest still picture: sent to whoever connects, before they have proved anything. */
        static constexpr int kMaxIconBytes = 256 * 1024;

        /** @brief Largest animated picture, as kMaxAnimatedAvatarBytes: fetched by members, by its hash, after sign-in. */
        static constexpr int kMaxAnimatedBytes = 1024 * 1024;

        /** @brief Longest source link sourceLink() gives; a longer SOURCE_URL stops the start. */
        static constexpr int kMaxSourceLink = 512;

        /** @brief One profile, never changed once made: replaced whole by the next. */
        struct Snapshot {
            QString    name;
            QString    motd;
            QByteArray icon;            ///< The still picture; empty for none.
            QString    iconBase64;      ///< The same, as it goes on the wire; made once.
            QByteArray iconHash;        ///< What the handshake signs over; empty for none.
            QByteArray animated;        ///< The GIF it plays as for members; empty for none.
            QString    animatedHash;    ///< Its hash, hex, by which members ask for it; empty for none.
        };

        /** @brief Reads the saved profile, or the .env's when there is none. */
        explicit ServerProfile(UserDatabase& db);

        /** @brief The profile now; cheap to take, and unchanged by later saves. */
        std::shared_ptr<const Snapshot> current() const;

        /**
         * @brief Keeps a new profile for this run and the next. @p name and @p motd come cleaned and in bounds; @p icon
         * is a still PNG the server made, @p animated a GIF it rebuilt (only with @p icon); either may be empty.
         * @return false on a write error, the profile then unchanged.
         */
        bool store(const QString& name, const QString& motd, const QByteArray& icon, const QByteArray& animated);

        /** @brief A picture's hash as the handshake signs it; empty for none. */
        static QByteArray hashOf(const QByteArray& bytes);

        /** @brief Where this server's source is (AGPL section 13): SOURCE_URL, else this build's; empty unless http(s) in bounds. */
        static QString sourceLink();

    private:
        static std::shared_ptr<const Snapshot> make(const QString& name, const QString& motd,
                                                    const QByteArray& icon, const QByteArray& animated);

        UserDatabase& db_;
        mutable std::mutex mutex_;
        std::shared_ptr<const Snapshot> current_;
    };
}
