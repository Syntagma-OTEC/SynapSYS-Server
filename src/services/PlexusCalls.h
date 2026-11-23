/**
 * @file PlexusCalls.h
 * @brief DM calls across links (17g-4a, link feature "call/v1"): tickets, the host's sessions, tunnels and the relay's allowlist.
 *
 * A call between a member here and a person on a linked server lives on one
 * server's LiveKit, the host's; which one is the caller's choice, carried in
 * the ring inside the conversation (the server never sees it). Both sides
 * keep their own gate: a conversation both accepted, no block by the member
 * or the operator, a linked device, the caps.
 *
 * Here (this server hosts): its member gets an ordinary ticket for the room
 * x<linkId>_<member>_<remote>. The other server asks over the live lane for
 * its member (ticket {fromUserId, toUserId, slot}); once answered, its
 * member's signal connections come over the lane one by one (open, data,
 * close), and this server opens each to its own LiveKit as a plain
 * connection, lets only GET /rtc and /rtc/validate through, takes out what
 * says which device it is, writes the connection's own headers, and puts in
 * a token it mints right then for r<serverTag>-<remote>.<slot>, valid a
 * minute. The token never leaves this server. Nothing more of the client's
 * reaches LiveKit until LiveKit switched the connection to a WebSocket (101);
 * any other answer, and every /rtc/validate answer, closes it. A sweep every
 * kSweepMs ends a session whose member stayed away, whose link stayed down,
 * whose conversation or a block changed, or that ran past
 * PLEXUS_CALL_MAX_HOURS, and tells the other side (end); it also takes out
 * every r... participant of its x... rooms (and of those it ended lately)
 * that no session holds, as a token LiveKit refreshed through the tunnel
 * would bring back. At its start and every kRoomListMs it lists LiveKit's
 * rooms and does the same in every x... room (at most kMaxListedRooms a
 * pass): a restart forgets every call, not the people LiveKit still has.
 *
 * There (the other server hosts): its member's device gets TURN credentials
 * for this server's relay and the call goes through its tunnel: what the
 * device sends as PLEXUS_CALL_TUNNEL goes over the lane, what comes back
 * goes to that device, for a call id this device holds a ticket for and no
 * other. PLEXUS_CALL_ENDED tells it the call is gone: the link stayed down,
 * the host ended it, the server was cut off, a block came between them (the
 * sweep checks), or the credentials ran out. One device holds one such call:
 * a new ticket from it ends the one before. A member gets kRelayTicketBurst
 * relay tickets, then kRelayTicketsPerHour, and holds kMaxHomesPerMember at
 * once; a device sends its tunnel frames within a budget of its own.
 *
 * The relay: coturn with use-auth-secret (TURN_SECRET), its userdb a SQLite
 * file shared with this server (TURN_DB), whose allowed_peer_ip rows are kept
 * to the media addresses announced by linked servers that host, never this
 * server's own. Every end of a member's call hosted elsewhere cancels its
 * relay sessions with TURN_CLI (coturn's cs, on a worker of its own).
 *
 * Threads: live frames on the link's receiving worker, tickets and tunnel
 * frames on client workers, the live reset and allowlist hooks on the link
 * layer's tick thread, a thread of its own for the sweep, the timers, the
 * relay database, detached workers for the coturn console and the lookups,
 * and one Qt thread for the sockets to LiveKit. One mutex guards the memory
 * state, never held across a send, a LiveKit call, a socket or a database.
 */

#pragma once

#include "../rules/PlexusCallRules.h"
#include "PlexusDm.h"
#include "PlexusLinks.h"
#include "RateLimiter.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace synapsys::services {

    class LiveKit;

    /**
     * @class PlexusCalls
     * @brief The service: both sides of a call across a link.
     */
    class PlexusCalls {
    public:
        /** @brief The operator's settings, from the .env. */
        struct Config {
            QByteArray turnSecret;          ///< TURN_SECRET: coturn's static-auth-secret.
            QStringList turnUrls;           ///< TURN_URLS: what members' devices are told to reach the relay by.
            QString turnDb;                 ///< TURN_DB: the SQLite file coturn's userdb is; empty: no allowlist kept.
            QString turnCliHost;            ///< TURN_CLI: coturn's console on this machine; empty: relay sessions end at the host.
            quint16 turnCliPort = 0;
            QString turnCliPassword;        ///< TURN_CLI_PASSWORD.
            QStringList mediaAddresses;     ///< PLEXUS_MEDIA_ADDRESSES as written (public ones are kept).
            QString nodeIp;                 ///< LIVEKIT_NODE_IP.
            QStringList ownHosts;           ///< TURN_RELAY_IP, TURN_EXTERNAL_IP, PUBLIC_HOST: this machine, never in the allowlist.
            int callsPerLink = plexuscall::kDefaultCallsPerLink;
            int maxHours = plexuscall::kDefaultCallMaxHours;
            bool testHooks = false;         ///< PLEXUS_TEST_HOOKS=1: the sweep's timers in seconds.
            int relayBurst = 0;             ///< PLEXUS_TEST_RELAY_BURST with the test hooks only; 0: kRelayTicketBurst.

            /** @return Whether members' devices can be relayed: a secret and at least one address. */
            bool relay() const { return !turnSecret.isEmpty() && !turnUrls.isEmpty(); }

            /** @brief Reads the settings, each checked; @p warnings gets a line for each one that is set and not usable. */
            static Config fromEnv(QStringList* warnings);
        };

        /** @brief What the service needs of the connections and the audit log; set by the server's wiring. */
        struct Host {
            /** @brief Sends a frame to one device's connection; false when it has none. */
            std::function<bool(uint64_t userId, const QString& deviceId, quint32 magic, quint8 status, const QJsonObject& payload)> toDevice;

            /** @brief Records an audit entry as the console. */
            std::function<void(const QString& action, const QJsonObject& details)> audit;
        };

        /** @brief What a ticket request came to. */
        struct Answer {
            QString error;          ///< Empty: payload is the answer, or (pending) it comes later to the device.
            QJsonObject payload;
            bool pending = false;
        };

        PlexusCalls(PlexusLinks& links, PlexusDm& dm, const LiveKit& liveKit, Config config, Host host);
        ~PlexusCalls();

        PlexusCalls(const PlexusCalls&) = delete;
        PlexusCalls& operator=(const PlexusCalls&) = delete;

        /** @brief Registers the live lane, the hooks and the feature with the links (before they start), and starts its threads. */
        void start();

        /** @brief Ends every call and stops the threads. */
        void stop();

        /** @return Whether this server hosts calls for people over links: LiveKit is on. */
        bool hosts() const { return hosts_; }

        /** @return Whether this server relays its members into calls hosted elsewhere. */
        bool relays() const { return config_.relay(); }

        /** @return This server's own {host, relay}, as the login profile carries it. */
        QJsonObject ownCallsJson() const { return QJsonObject{ {"host", hosts()}, {"relay", relays()} }; }

        /**
         * @brief A member's ticket for a call with @p remote over @p route (CALL_DM_TICKET with toServer).
         * @param here Whether this server hosts it; else the other does, and the answer comes later to the device.
         * @return The answer, pending, or an error: NOT_SUPPORTED, PEER_UNREACHABLE, CALL_UNAVAILABLE, RELAY_UNAVAILABLE,
         *         RATE_LIMITED (the member's relay tickets), INVALID_FORMAT (a call id another call holds), CALLS_FULL or
         *         SERVER_BUSY. The caller checked the login, the budget and the linked device.
         */
        Answer ticket(const PlexusDm::Route& route, uint64_t member, const QString& deviceId, uint64_t remote, const QString& callId,
                      bool here);

        /** @brief One PLEXUS_CALL_TUNNEL frame from a member's device; nothing is answered but what the tunnel itself says. */
        void tunnel(uint64_t member, const QString& deviceId, const QJsonObject& frame);

        /**
         * @brief Spends one of @p member's relay credentials: kRelayTicketBurst, then kRelayTicketsPerHour (17g-7: DM and hub
         *        calls hosted elsewhere share it, as SECURITY.md promises). Any thread.
         * @return false when the budget is spent: the caller answers RATE_LIMITED.
         */
        bool spendRelayTicket(uint64_t member);

        /**
         * @brief A member banned or deleted (17g-7): their DM calls across links end at once, hosted here or elsewhere, as a
         *        block ends them: the other side told, their relay sessions cut, tickets waiting dropped. Hub calls are
         *        PlexusHubCalls' (its leave of every hub). Any thread, outside every lock of the caller's.
         */
        void memberGone(uint64_t member);

        // --- Hub calls (17g-6c, protocol 67) -------------------------------------------------------------
        //
        // A hub call's participant of another server reaches this server's LiveKit through the same tunnel as a DM
        // call's, and a member here reaches a hub call hosted elsewhere through it too. Who is in which hub call, and
        // when a session ends, is PlexusHubCalls' to say: these sessions are never swept, timed out or ended here,
        // and a LIVE end never names one.

        /**
         * @brief Host: lets @p linkId's tunnel connections of @p callId reach LiveKit as @p identity in @p room, each with a
         *        token minted at its open for @p sources (LiveKit::Source bits).
         * @return false when the call id is taken on that link (by a DM call or another session).
         */
        bool openHubSlot(quint64 linkId, const QString& callId, const QString& room, const QString& identity, quint8 sources);

        /** @brief Host: what the tokens of a hub session's next connections let it send (its live permissions are the caller's). */
        void setHubSlotSources(quint64 linkId, const QString& callId, quint8 sources);

        /** @brief Host: a hub session's connections closed and the session gone; taking its participant out of LiveKit is the caller's. */
        void closeHubSlot(quint64 linkId, const QString& callId);

        /**
         * @brief Home: a member's device may tunnel @p callId of a hub call hosted at @p linkId, with this server's relay.
         * @param relay Set to the relay's {urls, username, credential} for the call (kRelayCredentialSeconds).
         * @param expiresAtMs Set to when those credentials run out (wall clock).
         * @return false when the call id is taken on that link, or there is no relay.
         */
        bool openHubHome(quint64 linkId, uint64_t member, const QString& deviceId, const QString& callId, const QString& server,
                         QJsonObject* relay, qint64* expiresAtMs);

        /** @brief Home: a member's hub call hosted elsewhere is over: its tunnel connections closed, its relay sessions cut. */
        void closeHubHome(quint64 linkId, const QString& callId);

        /** @return Whether a call (DM or hub, either side) holds @p callId on @p linkId. */
        bool callIdTaken(quint64 linkId, const QString& callId) const;

    private:
        struct Relay;

        /** @brief A call by its link and id: a call id is the device's to choose, so it is unique only with its link. */
        using CallKey = std::pair<quint64, QString>;

        /** @brief One device's budget of tunnel frames. */
        struct TunnelBudget {
            plexus::TokenBucket frames{ plexuscall::kTunnelFrameBurst, plexuscall::kTunnelFramesPerSecond, 1000 };   ///< data and close.
            plexus::TokenBucket opens{ plexuscall::kTunnelOpens, plexuscall::kTunnelOpens, plexuscall::kTunnelOpensWindowMs };
        };

        /** @brief One tunnel connection's budgets: what it may carry each way. */
        struct Conn {
            plexus::TokenBucket up{ plexuscall::kConnBurstBytes, plexuscall::kConnBytesPerSecond, 1000 };    ///< Towards the host's LiveKit.
            plexus::TokenBucket down{ plexuscall::kConnBurstBytes, plexuscall::kConnBytesPerSecond, 1000 };  ///< Towards the member's device.
        };

        /** @brief A call this server hosts for a person over a link. Memory only. */
        struct Hosted {
            quint64 linkId = 0;
            uint64_t remote = 0;            ///< The person there.
            uint64_t member = 0;            ///< This server's member.
            QString room;
            QString callId;
            QString slot;                   ///< Empty until the other server asked for its member.
            QString identity;               ///< The remote participant at LiveKit, once there is a slot.
            qint64 startedMs = 0;           ///< Steady clock.
            qint64 ticketMs = 0;            ///< When it was made, then the member's own latest ticket (17g-7: never the other side's).
            qint64 memberSeenMs = 0;        ///< When the sweep last found the member in the room.
            qint64 linkDownSinceMs = 0;
            quint8 sources = 0x07;          ///< What each connection's token lets it send: everything in a DM call; a hub call's as granted.
            std::map<int, Conn> conns;
            /** @brief Tunnel opens the other server may make (17g-7): each mints a token and connects to LiveKit. */
            plexus::TokenBucket opens{ plexuscall::kTunnelOpens, plexuscall::kTunnelOpens, plexuscall::kTunnelOpensWindowMs };
        };

        /** @brief A call of this server's member hosted elsewhere: the device's tunnel. */
        struct Home {
            quint64 linkId = 0;
            uint64_t member = 0;
            uint64_t remote = 0;
            QString deviceId;
            QString callId;
            QString server;                 ///< The host, as the wire names it.
            qint64 expiresAtMs = 0;         ///< Wall clock: when its relay credentials run out.
            qint64 linkDownSinceMs = 0;     ///< Steady clock.
            std::map<int, Conn> conns;
            /** @brief What the device sends towards the host, all its connections together (17g-7): a share of the link's lane. */
            plexus::TokenBucket up{ plexuscall::kCallUpBurstBytes, plexuscall::kCallUpBytesPerSecond, 1000 };
        };

        /** @brief A ticket asked of the host, waiting for its answer. */
        struct Pending {
            quint64 linkId = 0;
            uint64_t member = 0;
            uint64_t remote = 0;
            QString deviceId;
            QString server;
            qint64 deadlineMs = 0;          ///< Steady clock.
        };

        /** @brief One thing to do on the service's own thread. */
        using Job = std::function<void()>;

        // On the link's receiving worker.
        void onLive(quint64 linkId, const QJsonObject& frame);
        void onTicket(quint64 linkId, const QString& callId, const QJsonObject& frame);
        void onTicketAnswer(quint64 linkId, const QString& callId, const QJsonObject& frame);
        void onOpen(quint64 linkId, const QString& callId, const QJsonObject& frame);
        void onData(quint64 linkId, const QString& callId, const QJsonObject& frame);
        void onClose(quint64 linkId, const QString& callId, const QJsonObject& frame);
        void onEnd(quint64 linkId, const QString& callId, const QJsonObject& frame);

        // On the tick thread and the operator's.
        void onLiveReset(quint64 linkId);
        void onLinkCut(quint64 linkId);
        void onAllowlist(const QStringList& allowlist);

        // The service's own thread.
        void loop();
        void post(Job job);
        void sweep(qint64 now);
        void timers(qint64 now);
        void writeAllowlist(const QStringList& taken);
        void resolveMedia();
        void resolveOwn();
        QStringList ownAddresses() const;
        void sweepRooms(qint64 now, std::map<QString, QStringList> seen);
        void sweepListedRooms();

        /** @brief Takes out of each room in @p seen (who LiveKit has there) every remote participant no hosted call holds. */
        void removeStrays(const std::map<QString, QStringList>& seen);
        void sweepHomes(qint64 now);

        /** @brief Cancels the relay sessions of @p callIds at coturn's console, on a detached worker; nothing comes back. */
        void cutRelaySessions(const QStringList& callIds);

        /** @brief Ends a hosted call: its connections closed, its participant taken out, the other side told (when it can be). */
        void endHosted(const Hosted& hosted, const QString& reason, bool tell);

        /** @brief Ends a call of this server's member hosted elsewhere: its device told, its relay sessions cut, the host told when @p tell. */
        void endHome(const Home& home, const QString& reason, bool tell);

        /** @brief Tells the device a tunnel connection is closed. */
        void closeOnDevice(const Home& home, int conn);

        /** @brief Sends a live frame on @p linkId, the call's fields first. */
        bool live(quint64 linkId, const QString& callId, const QString& op, QJsonObject fields = {});

        /** @brief Marks @p linkId live while any call, ticket or tunnel of it is. Caller holds no lock. */
        void updateLive(quint64 linkId);

        /** @return The route of @p linkId, from the links as they are now; nothing for a link gone or blocked. */
        std::optional<PlexusDm::Route> routeOf(quint64 linkId) const;

        // The sockets to LiveKit (Relay), from any thread; what they say comes back on the Qt thread.
        bool onRelayThread(std::function<void(QObject* anchor)> work);
        void relayOpen(quint64 linkId, const QString& callId, int conn, const QByteArray& head, const QByteArray& rest, bool upgrade);
        void relayWrite(quint64 linkId, const QString& callId, int conn, const QByteArray& bytes);
        void relayClose(quint64 linkId, const QString& callId, int conn);
        bool upstreamData(quint64 linkId, const QString& callId, int conn, const QByteArray& bytes);
        void upstreamClosed(quint64 linkId, const QString& callId, int conn);

        // On the Qt thread only.
        void relayDrain(const QString& key);
        void relayCloseUp(const QString& key, bool tell);

        /** @return The hosted call (DM or hub session) of @p linkId with @p callId. Caller holds mutex_. */
        Hosted* hostedByCall(quint64 linkId, const QString& callId);

        /** @return The call of a member here hosted elsewhere (DM or hub) by its link and id. Caller holds mutex_. */
        Home* homeByCall(const CallKey& key);

        qint64 sweepMs() const { return config_.testHooks ? plexuscall::kTestSweepMs : plexuscall::kSweepMs; }
        qint64 absentMs() const { return config_.testHooks ? plexuscall::kTestMemberAbsentMs : plexuscall::kMemberAbsentMs; }
        qint64 linkDownMs() const { return config_.testHooks ? plexuscall::kTestLinkDownMs : plexuscall::kLinkDownMs; }
        qint64 roomListMs() const { return config_.testHooks ? plexuscall::kTestRoomListMs : plexuscall::kRoomListMs; }

        PlexusLinks& links_;
        PlexusDm& dm_;
        const LiveKit& liveKit_;
        const Config config_;
        Host host_;
        bool hosts_ = false;

        mutable std::mutex mutex_;
        std::map<std::pair<quint64, uint64_t>, Hosted> hosted_;   ///< By (link, person there).
        std::map<CallKey, Home> home_;
        std::map<CallKey, Pending> pending_;
        std::map<CallKey, Hosted> hubHosted_;   ///< Hub sessions hosted here for people of linked servers (protocol 67).
        std::map<CallKey, Home> hubHome_;       ///< Hub calls of members here hosted elsewhere (protocol 67).
        std::map<uint64_t, plexus::TokenBucket> relayTickets_;    ///< Each member's relay tickets.
        std::map<std::pair<uint64_t, QString>, TunnelBudget> tunnelBudgets_;   ///< By (member, device).
        std::map<QString, std::pair<quint64, qint64>> recentRooms_;            ///< Rooms of calls ended here: their link and when (steady clock).

        RateLimiter ticketsPerPair_;
        RateLimiter ticketsPerLink_;

        std::unique_ptr<Relay> relay_;

        std::thread thread_;
        std::mutex jobsMutex_;
        std::condition_variable jobsCv_;
        std::vector<Job> jobs_;
        std::atomic<bool> running_{false};
        std::atomic<bool> stopped_{false};

        std::mutex allowlistMutex_;
        std::optional<QStringList> allowlistDue_;                 ///< The latest allowlist not yet written, as the links make it.
        qint64 allowlistRetryAtMs_ = 0;                           ///< After a failed write, not before this (steady clock).
        std::optional<QStringList> allowlistLast_;                ///< Service thread: the latest one taken, written again when ownAddresses() change.

        /** @brief Shared with a detached resolver thread, which may outlive this object. */
        struct Resolved {
            std::mutex mutex;
            std::atomic<bool> done{false};
            QStringList addresses;   ///< Under mutex.
        };
        std::shared_ptr<Resolved> resolving_;
        std::shared_ptr<Resolved> resolvingOwn_;
        QStringList ownResolved_;                                 ///< Service thread: what this machine's names resolved to last.
        QStringList ownLast_;                                     ///< Service thread: ownAddresses() when the allowlist was last written.
        qint64 lastResolveMs_ = 0;
        qint64 lastResolveOwnMs_ = 0;
        qint64 lastSweepMs_ = 0;
        qint64 lastRoomListMs_ = -1;                              ///< Service thread: when LiveKit's rooms were last listed; -1: not yet.

        /** @brief Call ids waiting for coturn's console, shared with its worker (which may outlive this object). */
        struct CliQueue {
            std::mutex mutex;
            QStringList callIds;
            bool running = false;
        };
        std::shared_ptr<CliQueue> cli_ = std::make_shared<CliQueue>();
    };

}
