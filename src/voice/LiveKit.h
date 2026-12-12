#pragma once

#include <algorithm>
#include <atomic>
#include <map>
#include <optional>
#include <set>

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QSslCertificate>
#include <QStringList>
#include <QUrl>

namespace synapsys::services {

    /**
     * @brief The media server calls go through, as this server sees it: join tickets and its server API.
     *
     * LiveKit carries every call's sound and pictures; this server never touches them. It decides who may
     * join and what they may send, in a ticket signed with the shared API secret that LiveKit checks.
     * LiveKit only ever sees ids, never a name: accounts "u<id>" (in DM calls "u<id>.<device>"), channel rooms "c<id>"
     * and DM rooms "d<a>_<b>".
     *
     * Configured by LIVEKIT_URL (for clients), LIVEKIT_API_URL (the server API; by default LIVEKIT_URL over
     * http or https), LIVEKIT_API_KEY and LIVEKIT_API_SECRET. Any missing, or a secret too short, turns calls off.
     * Plain http and ws:// only on this machine or the local network: every API call carries an admin token, and
     * over ws:// anyone on the way reads the ticket and sees who joins. LIVEKIT_TLS_PIN (SHA-256 fingerprints,
     * commas between) makes clients and this server's own calls to the wss:// address trust that certificate
     * and no other, e.g. a self-signed one for a LiveKit reached by IP address.
     *
     * API calls block for at most twice kTimeoutMs on their own event loop: worker threads only, never the reactor.
     * Each thread keeps its own network manager, so connections and TLS handshakes are reused. After two calls
     * in a row got no answer, calls fail at once for kBreakerMs, so a LiveKit that is down holds no worker.
     */
    class LiveKit {
    public:
        /** @brief What a ticket lets its holder send. */
        enum Source : quint8 {
            Microphone  = 0x01,  ///< Their voice.
            ScreenShare = 0x02,  ///< A screen or window, and its sound.
            CameraVideo = 0x04,  ///< Their camera.
        };

        /** @brief What LiveKit said about someone being in a call. */
        enum class Presence { Present, Absent, Unreachable };

        /** @brief How long a ticket may be used to join, in seconds. */
        static constexpr int kTicketSeconds = 60;

        /** @brief How long a server API call may stall, in milliseconds; the wait gives up at twice this. */
        static constexpr int kTimeoutMs = 3000;

        /** @brief How long the server API is not asked at all after it failed twice running, in milliseconds. */
        static constexpr qint64 kBreakerMs = 5000;

        /** @brief The largest server API answer read, in bytes. */
        static constexpr qint64 kMaxAnswerBytes = 64 * 1024;

        /** @brief The largest room list read, in bytes: every room LiveKit has, a few hundred bytes each. */
        static constexpr qint64 kMaxRoomListBytes = 2 * 1024 * 1024;

        /** @brief The shortest secret LiveKit accepts. */
        static constexpr int kMinSecretLength = 32;

        /** @brief The most certificate fingerprints LIVEKIT_TLS_PIN may list (one now, the next for a change). */
        static constexpr int kMaxTlsPins = 4;

        /** @brief Reads the configuration from the .env. */
        LiveKit();

        /** @brief For tests: a configuration given outright, checked as the .env's is. */
        LiveKit(const QString& clientUrl, const QString& apiUrl, const QString& apiKey, const QString& apiSecret,
                const QString& tlsPins = QString());

        LiveKit(const LiveKit&) = delete;
        LiveKit& operator=(const LiveKit&) = delete;

        /** @return Whether calls are on: everything configured, and well-formed. */
        bool enabled() const { return enabled_; }

        /** @return Why calls are off, for the startup line; empty while they are on. */
        QString whyOff() const { return whyOff_; }

        /** @return The address clients connect to. */
        QString clientUrl() const { return clientUrl_.toString(); }

        /** @return The certificate fingerprints clients pin for clientUrl(), 64 hex digits each; empty: none. */
        QStringList tlsPins() const;

        /** @return LiveKit's room for a channel's call. */
        static QString roomFor(uint64_t channelId) { return QStringLiteral("c%1").arg(channelId); }

        /** @return LiveKit's room for the call of a DM conversation: the same for both, whoever calls. */
        static QString roomForDm(uint64_t a, uint64_t b) {
            return QStringLiteral("d%1_%2").arg(std::min(a, b)).arg(std::max(a, b));
        }

        /** @return LiveKit's name for an account. */
        static QString identityFor(uint64_t userId) { return QStringLiteral("u%1").arg(userId); }

        /** @return LiveKit's name for one device in a direct-message call: each joins as itself, so two never displace each other. */
        static QString identityForDevice(uint64_t userId, const QString& deviceId) {
            return QStringLiteral("u%1.%2").arg(userId).arg(deviceId);
        }

        /**
         * @brief A ticket to join one call.
         * @p sources: Source bits; none makes a listener. @p canSubscribe: may hear and see the others. @p nowSeconds: epoch seconds.
         * @return The signed token, valid for kTicketSeconds; empty while calls are off.
         */
        QString joinToken(const QString& room, const QString& identity, quint8 sources, bool canSubscribe,
                          qint64 nowSeconds) const;

        /** @brief Asks LiveKit whether @p identity is in @p room now. Blocks. */
        Presence presence(const QString& room, const QString& identity) const;

        /** @brief Takes @p identity out of @p room at LiveKit. Blocks. @return true once they are out, or were never in. */
        bool remove(const QString& room, const QString& identity) const;

        /**
         * @brief Changes what @p identity may send and receive in @p room, at once. Blocks.
         * LiveKit takes down a track they may no longer send. @return true once LiveKit took it, or they are not in the room.
         */
        bool setPermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const;

        /** @brief How a permission change went: taken, nobody by that identity in the room, or no answer / an error. */
        enum class Change { Applied, Absent, Failed };

        /** @brief setPermissions(), telling apart a change LiveKit took from one it could not apply. Blocks. */
        Change updatePermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const;

        /** @brief Who is in @p room now, by identity. Blocks. @return Empty for a room LiveKit lacks; nothing when it did not answer or refused. */
        std::optional<QStringList> participants(const QString& room) const;

        /** @brief Every room LiveKit has, by name, asked with a token that may only list rooms. Blocks. @return nothing on no answer or an error. */
        std::optional<QStringList> rooms() const;

        /** @brief Who is in each listed room @p wanted takes, at most @p maxRooms of them; nothing when LiveKit cannot list. Blocks. */
        std::optional<std::map<QString, QStringList>> listed(bool (*wanted)(const QString&), int maxRooms) const;

        /** @brief Removes from @p seen's rooms each identity starting with @p prefix that @p held lacks: nobody's session or ticket. */
        void removeStrays(const std::map<QString, QStringList>& seen, const std::set<std::pair<QString, QString>>& held, QChar prefix) const;

        /** @return Whether @p room is a channel call's (roomFor()). */
        static bool isChannelRoom(const QString& room) {
            return room.size() > 1 && room.front() == QLatin1Char('c') && std::all_of(room.begin() + 1, room.end(), [](QChar c) { return c.isDigit(); });
        }

        /** @return How this server reaches LiveKit: its server API's address, which also takes signal connections. */
        QUrl apiUrl() const { return apiUrl_; }

        /** @return Whether apiUrl() presents the pinned certificate, which is then the only one trusted there. */
        bool apiIsPinned() const { return pinApi_; }

        /** @return Whether @p certificate is one LIVEKIT_TLS_PIN names. */
        bool isPinned(const QSslCertificate& certificate) const { return pinned(certificate); }

        /** @return The JWT for @p claims, signed with @p secret: header.payload.signature, base64url. */
        static QString sign(const QJsonObject& claims, const QByteArray& secret);

    private:
        /**
         * @brief One server API call: POST /twirp/livekit.RoomService/@p method.
         * @p room: the one room its admin token is for; empty: a token that only lists rooms. @p status: the HTTP status,
         *        0 when nothing came back. @p maxBytes: a longer answer counts as none. @return The answer's body.
         */
        QByteArray call(const QString& method, const QString& room, const QJsonObject& body, int* status,
                        qint64 maxBytes = kMaxAnswerBytes) const;

        void configure(const QString& clientUrl, const QString& apiUrl, const QString& apiKey, const QString& apiSecret,
                       const QString& tlsPins);

        /** @return Whether @p certificate is one of the pinned ones. */
        bool pinned(const QSslCertificate& certificate) const;

        mutable std::atomic<int> failedInARow_{0};     ///< Calls in a row that got no answer.
        mutable std::atomic<qint64> downUntilMs_{0};   ///< While the clock is before this, calls fail at once.

        bool enabled_ = false;
        QString whyOff_;
        QUrl clientUrl_;
        QUrl apiUrl_;
        QList<QByteArray> pins_;  ///< SHA-256 of each pinned certificate (DER).
        bool pinApi_ = false;     ///< The server API sits at the pinned address: its certificate is checked too.
        QString apiKey_;
        QByteArray apiSecret_;
    };

}
