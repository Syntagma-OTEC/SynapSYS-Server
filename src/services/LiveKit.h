#pragma once

#include <algorithm>
#include <atomic>
#include <optional>

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QSslCertificate>
#include <QStringList>
#include <QUrl>

namespace synapsys::services {

    /**
     * @class LiveKit
     * @brief The media server calls go through, as this server sees it: join tickets and its server API.
     *
     * LiveKit runs beside this server and carries every call's sound and
     * pictures; this server never touches them. It decides who may join and
     * what they may send, and says so in a ticket (a token signed with the
     * shared API secret) that LiveKit checks. LiveKit only ever sees account
     * ids ("u<id>") and channel ids ("c<id>"), never a name.
     *
     * Configured by LIVEKIT_URL (what clients connect to), LIVEKIT_API_URL
     * (how this server reaches LiveKit's server API; by default LIVEKIT_URL
     * over http or https), LIVEKIT_API_KEY and LIVEKIT_API_SECRET. Without
     * all of them, or with a secret shorter than LiveKit accepts, calls are off.
     * The server API takes plain http only on this machine or the local
     * network: every call carries an admin token. Clients get a ws:// address
     * under the same rule: over it anyone on the way reads the ticket and sees
     * who joins. LIVEKIT_TLS_PIN (SHA-256 fingerprints of the certificate at
     * the wss:// address, commas between them) lets clients, and this server's
     * own calls to that address, trust that certificate and no other, e.g. a
     * self-signed one for a LiveKit reached by IP address.
     *
     * The server API calls block for at most kTimeoutMs on their own event
     * loop: make them from worker threads only, never from the reactor. Each
     * thread keeps its own network manager, so a connection to LiveKit is reused
     * rather than made (and its TLS handshake done) for every call. After two
     * calls in a row got no answer, none is made for kBreakerMs: they fail at
     * once, so a LiveKit that is down does not hold a worker for each request.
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

        /** @brief The longest any server API call may take, in milliseconds. */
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

        /**
         * @return LiveKit's name for one device of an account, in a direct-message call:
         *         each device of an account joins as itself, so two of them never take each other's place.
         */
        static QString identityForDevice(uint64_t userId, const QString& deviceId) {
            return QStringLiteral("u%1.%2").arg(userId).arg(deviceId);
        }

        /**
         * @brief A ticket to join one call.
         * @param room The call's room (roomFor()).
         * @param identity Who joins (identityFor()).
         * @param sources What they may send, Source bits; none makes a listener.
         * @param canSubscribe Whether they may hear and see the others.
         * @param nowSeconds The time, in seconds since the epoch.
         * @return The signed token, valid for kTicketSeconds; empty while calls are off.
         */
        QString joinToken(const QString& room, const QString& identity, quint8 sources, bool canSubscribe,
                          qint64 nowSeconds) const;

        /** @brief Asks LiveKit whether @p identity is in @p room now. Blocks. */
        Presence presence(const QString& room, const QString& identity) const;

        /**
         * @brief Takes @p identity out of @p room at LiveKit. Blocks.
         * @return true once they are out, or were never in.
         */
        bool remove(const QString& room, const QString& identity) const;

        /**
         * @brief Changes what @p identity may send and receive in @p room, at once. Blocks.
         *
         * A track they may no longer send is taken down by LiveKit.
         * @return true once LiveKit took it, or they are not in the room.
         */
        bool setPermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const;

        /** @brief How a permission change went: taken, nobody by that identity in the room, or no answer / an error. */
        enum class Change { Applied, Absent, Failed };

        /** @brief setPermissions(), telling apart a change LiveKit took from one it could not apply (17g-6c). Blocks. */
        Change updatePermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const;

        /**
         * @brief Who is in @p room now, by identity (Twirp ListParticipants). Blocks.
         * @return Their identities (none for a room LiveKit does not have); nothing when LiveKit did not answer.
         */
        std::optional<QStringList> participants(const QString& room) const;

        /**
         * @brief Every room LiveKit has now, by name (Twirp ListRooms, with a token that may list rooms and nothing else). Blocks.
         * @return Their names; nothing when LiveKit did not answer.
         */
        std::optional<QStringList> rooms() const;

        /** @return How this server reaches LiveKit: its server API's address, which also takes signal connections (17g-4). */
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
         * @param room The one room its admin token is for; empty: a token that only lists rooms.
         * @param status Set to the HTTP status, or 0 when nothing came back.
         * @param maxBytes The largest answer taken; a longer one counts as none.
         * @return The answer's body.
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
