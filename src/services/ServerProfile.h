/**
 * @file ServerProfile.h
 * @brief The server's name, message of the day and picture, which its owner can change while it runs.
 * @author SashexSRB
 *
 * What the .env says (SERVER_NAME, MOTD, SERVER_ICON_PATH) is where a new
 * server starts; once the owner saves a profile from the app it is kept in
 * the database and wins over the .env for good. Each connection takes one
 * snapshot when it says who the server is, so the name and picture it signs
 * are the ones it sends, whatever is saved meanwhile.
 */

#pragma once

#include <QByteArray>
#include <QString>

#include <memory>
#include <mutex>

namespace synapsys::services {

    class UserDatabase;

    /**
     * @class ServerProfile
     * @brief The profile as it is now, read once and kept in step with the database.
     */
    class ServerProfile {
    public:
        /** @brief Shortest and longest a server's name may be, in characters. */
        static constexpr int kMinName = 2;
        static constexpr int kMaxName = 40;

        /** @brief Longest a message of the day may be, in characters. */
        static constexpr int kMaxMotd = 200;

        /** @brief Largest still picture: sent to whoever connects, before they have proved anything. */
        static constexpr int kMaxIconBytes = 256 * 1024;

        /** @brief Largest animated picture: fetched by members, by its hash, after sign-in. */
        static constexpr int kMaxAnimatedBytes = 1024 * 1024;   // as kMaxAnimatedAvatarBytes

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

        /**
         * @brief Reads the saved profile, or the .env's when there is none.
         * @param db Where the profile is kept.
         */
        explicit ServerProfile(UserDatabase& db);

        /** @return The profile now; cheap to take, and unchanged by what is saved after. */
        std::shared_ptr<const Snapshot> current() const;

        /**
         * @brief Keeps a new profile, for this run and the next ones.
         * @param name Already cleaned and within bounds.
         * @param motd Likewise.
         * @param icon A still PNG the server made, or empty.
         * @param animated A GIF the server put back together, or empty; only with @p icon.
         * @return false on a write error; the profile is then unchanged.
         */
        bool store(const QString& name, const QString& motd, const QByteArray& icon, const QByteArray& animated);

        /** @return The hash of a picture as the handshake signs it; empty for none. */
        static QByteArray hashOf(const QByteArray& bytes);

    private:
        static std::shared_ptr<const Snapshot> make(const QString& name, const QString& motd,
                                                    const QByteArray& icon, const QByteArray& animated);

        UserDatabase& db_;
        mutable std::mutex mutex_;
        std::shared_ptr<const Snapshot> current_;
    };
}
