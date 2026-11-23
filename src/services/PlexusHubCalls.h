/**
 * @file PlexusHubCalls.h
 * @brief Calls in hub voice and streaming channels (17g-6c, protocol 67): the host's calls, a member's sessions at home.
 *
 * A hub call lives on the host's LiveKit, in the room h<hub>_<channel>, as a
 * DM call hosted there does (services/PlexusCalls.h). The host keeps every
 * call of its hubs in memory: who is in it (each joined member at most once,
 * in one hub call of this host at a time), what each may send, the call's key
 * and its index, and the screen or streams shown. Its own members get a
 * ticket for LiveKit at once, as for a channel call; a member of another
 * server asks through their home server over the hub lane (callTicket with a
 * slot), and their device reaches LiveKit only through the home server's
 * tunnel and relay, with a token the host mints per connection for what they
 * may send now. Once LiveKit has them (HUB_CALL_JOINED, checked with
 * ListParticipants), the host seals the call's key to their card's key and
 * hands it over; when anyone leaves, a new key goes to the rest
 * (HUB_CALL_KEY). What one may send follows their state (a watcher has no
 * microphone, a moderator's mute takes it, a screen or camera only once
 * granted): LiveKit is told at once (UpdateParticipant, by the identity it
 * knows them by) and each next token carries it.
 *
 * Who: the hub's joined members, not banned, not blocked by this server's
 * operator; hub moderators and up mute, unmute, disconnect and stop the
 * stream of members of a lower rank (audited). A member taken out of the hub
 * (left, kicked, banned, their server out) leaves its call; a channel that
 * goes or changes its type ends its call; a member server's link down for
 * long ends its people's sessions (V4). Presence: HUB_CALL_UPDATE to the
 * hub's joined members online of every member server, HUB_CALL_LIST on
 * request.
 *
 * Home: a member's device asks HUB_CALL_TICKET for a hub hosted elsewhere;
 * this server asks the host, opens the device's tunnel and relay for the
 * call id the host gives (one hub call per member), and forwards the rest
 * (joined, set, moderate, list) as live requests answered within ten seconds
 * or HOST_OFFLINE. What the host says of its calls (callUpdate, callKey,
 * callEnded) reaches only this server's members it names, and only the
 * device holding that session; the sealed key passes unread.
 *
 * Limits (V5): MAX_HUB_CALL_MEMBERS per call (host), PLEXUS_HUB_CALL_SESSIONS_PER_LINK
 * sessions per link and kMaxSessionsPerServer per server (each side),
 * tickets per member, budgets for one's own changes, moderation and reads,
 * PLEXUS_CALL_MAX_HOURS for a session of another server.
 *
 * Threads: requests on client workers, live frames on the link's receiving
 * worker, hooks from the hubs on whatever thread acts, link cuts on the link
 * layer's tick thread; a thread of its own for everything that waits for
 * LiveKit (joins checked, permissions, removals) and the sweeps. One mutex
 * guards the memory state, never held across a send, a LiveKit call or a
 * database read.
 */

#pragma once

#include "../rules/PlexusHubCallRules.h"
#include "PlexusHubs.h"
#include "RateLimiter.h"

#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace synapsys::services {

    class LiveKit;
    class PlexusCalls;

    /**
     * @class PlexusHubCalls
     * @brief The service: hub calls hosted here, and this server's members' sessions of hub calls hosted elsewhere.
     */
    class PlexusHubCalls {
    public:
        /** @brief The operator's settings, from the .env. */
        struct Config {
            int maxMembers = plexushubcall::kDefaultMaxCallMembers;      ///< MAX_HUB_CALL_MEMBERS.
            int sessionsPerLink = plexushubcall::kDefaultSessionsPerLink; ///< PLEXUS_HUB_CALL_SESSIONS_PER_LINK.
            int maxHours = plexuscall::kDefaultCallMaxHours;              ///< PLEXUS_CALL_MAX_HOURS.
            bool testHooks = false;                                       ///< PLEXUS_TEST_HOOKS=1: the timers in seconds.

            /** @brief Reads the settings, each clamped; @p warnings gets what was out of range. */
            static Config fromEnv(QStringList* warnings);
        };

        /** @brief What the service needs of the connections and the audit log; set by the server's wiring. */
        struct Host {
            /** @brief Sends a frame to one device's connection; false when it has none. */
            std::function<bool(uint64_t userId, const QString& deviceId, quint32 magic, quint8 status, const QJsonObject& payload)> toDevice;

            /** @brief Sends a frame to every session of these accounts; how many took it. */
            std::function<int(const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload)> toAccounts;

            /** @brief Records an audit entry as @p actor (model::kAuditConsole for the server itself). */
            std::function<void(uint64_t actor, const QString& action, const QJsonObject& details)> audit;
        };

        /** @brief Answers the client that asked: called exactly once, on any thread, with the payload's status and fields. */
        using Reply = std::function<void(quint8 status, const QJsonObject& payload)>;

        PlexusHubCalls(PlexusHubs& hubs, PlexusLinks& links, PlexusCalls& calls, const LiveKit& liveKit, Config config, Host host);
        ~PlexusHubCalls();

        PlexusHubCalls(const PlexusHubCalls&) = delete;
        PlexusHubCalls& operator=(const PlexusHubCalls&) = delete;

        /** @brief Registers with the hubs and the links (before they start) and starts its thread. */
        void start();

        /** @brief Ends every call and session here and stops the thread. */
        void stop();

        /** @return Whether this server hosts hub calls: LiveKit is on. */
        bool hosts() const;

        // --- Members' requests (HubHandler); @p reply gets the answer's fields, the request's naming fields added by the caller.

        /**
         * @brief HUB_CALL_TICKET. @param deviceId The device asking (LiveKit knows it as u<id>.<device>, or its tunnel is its own).
         * @param voice false: only watch a streaming channel.
         */
        void ticket(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel, bool voice,
                    Reply reply);

        /** @brief HUB_CALL_JOINED: connected to LiveKit with the ticket of @p callId; the answer carries the sealed key. */
        void joined(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel,
                    const QString& callId, Reply reply);

        /** @brief HUB_CALL_LEAVE. */
        void leave(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel, Reply reply);

        /** @brief HUB_CALL_SET: one's own state; a screen or camera asked for. */
        void set(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, const plexushubcall::SetRequest& request,
                 Reply reply);

        /** @brief HUB_CALL_MODERATE: mute, unmute, disconnect or stopstream someone of a lower rank. */
        void moderate(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, const QString& targetFp,
                      uint64_t targetUserId, const QString& action, Reply reply);

        /** @brief HUB_CALL_LIST: who is in each call of a hub. */
        void list(uint64_t userId, const QString& hostFp, const QString& hub, Reply reply);

        // --- From the hubs ----------------------------------------------------------------------------------

        /** @brief A frame of the hub lane whose op begins with "call". */
        void onLive(quint64 linkId, const QJsonObject& frame);

        /** @brief Host: member (@p fp, @p userId) is out of @p hub (left, kicked, banned): out of its call. @param reason left or banned. */
        void memberOut(const QString& hub, const QString& fp, uint64_t userId, const QString& reason);

        /** @brief Host: server @p fp left @p hub (withdrew, was removed, unlinked, blocked): its people out of its calls. */
        void serverOut(const QString& hub, const QString& fp);

        /** @brief Host: a channel went or changed its type: its call ends. */
        void channelGone(const QString& hub, const QString& channel);

        /** @brief Host: a streaming channel's streams at once were set (streams shown already stay). */
        void channelSettings(const QString& hub, const QString& channel, int maxStreams);

        /**
         * @brief Host: a hub was closed (or, protocol 68, its move accepted: @p reason moved): every call of it ends.
         * @param keepMutes Moderators' mutes stay (a move accepted may still be called off, 17g-7); otherwise they go too.
         */
        void hubGone(const QString& hub, const QString& reason = QStringLiteral("channel"), bool keepMutes = false);

        /**
         * @brief Host: member (@p fp, @p userId) of @p hub holds a card with another key now: a call they are in gets a new key,
         *        sealed to the new one (the old key never gets it).
         */
        void cardChanged(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& signPub);

        /**
         * @brief Home: this server's member @p userId (0: every member) is out of @p hub hosted at @p linkId (left, taken out,
         *        the hub gone here): their sessions end with @p reason.
         */
        void homeGone(quint64 linkId, const QString& hub, uint64_t userId, const QString& reason);

    private:
        using SetRequest = plexushubcall::SetRequest;

        /** @brief Someone asking of the host: this server's member on a device (linkId 0), or a member of a linked server. */
        struct Who {
            QString fp;
            uint64_t userId = 0;
            quint64 linkId = 0;      ///< 0: this server's own member.
            QString deviceId;        ///< Own member: the device.
            QString slot;            ///< Another server's member: the session's slot, from their home server.
            QByteArray serverKey;    ///< Another server's member: their server's identity key (the tag of their identity).
        };

        /** @brief One participant of a hosted call. */
        struct Person {
            plexushubcall::Participant state;
            quint64 linkId = 0;
            QString deviceId;
            QString slot;
            QString identity;        ///< As LiveKit knows them.
            QString callId;          ///< Their session.
            bool joined = false;     ///< LiveKit confirmed them and they hold the key.
            QByteArray signPub;      ///< Their card's key, the key is sealed to.
            quint8 granted = 0;      ///< What they may send now (their next token says so; LiveKit is told).
            int confirmed = -1;      ///< What LiveKit last confirmed it applied; -1 for nothing yet (a token is not a confirmation).
            qint64 ticketMs = 0;     ///< Steady clock.
            qint64 seenMs = 0;       ///< When LiveKit last had them.
            qint64 startedMs = 0;
            qint64 linkDownSinceMs = 0;

            bool is(const QString& fp, uint64_t userId) const { return state.fp == fp && state.userId == userId; }
        };

        /** @brief One call of a hosted hub's channel. Memory only. */
        struct Call {
            QString hub;
            QString channel;
            QString type;            ///< voice or streaming.
            QString room;
            int maxStreams = plexushub::kDefaultMaxStreams;
            QByteArray key;
            int keyIndex = 0;
            std::vector<Person> people;
        };

        using CallKey = std::pair<QString, QString>;   ///< (hub, channel).

        /** @brief A participant taken out, to be finished outside the lock. */
        struct Removed {
            CallKey call;
            QString room;
            Person person;
            QString reason;          ///< As HUB_CALL_ENDED names it.
            bool tell = true;        ///< Whether the person is told (not when they asked, or cannot be reached).
            bool atLiveKit = true;   ///< Whether LiveKit is told to take them out (not when their device rejoins the same room).
        };

        /** @brief What a host-side request came to. */
        struct Outcome {
            QString error;
            QJsonObject fields;
        };

        /** @brief A member's session of a hub call hosted elsewhere. Memory only. */
        struct Home {
            quint64 linkId = 0;
            QString hostFp;
            QString hub;
            QString channel;
            uint64_t member = 0;
            QString deviceId;
            QString callId;
            qint64 expiresAtMs = 0;  ///< Wall clock: its relay credentials.
            qint64 linkDownSinceMs = 0;
        };

        /** @brief A request asked of the host, waiting for its answer. */
        struct Pending {
            quint64 linkId = 0;
            QString op;              ///< callTicket, callJoined, callSet, callModerate or callList.
            uint64_t userId = 0;
            QString deviceId;
            QString hostFp;
            QString hub;
            QString channel;
            QString slot;            ///< callTicket.
            QString callId;          ///< callJoined.
            qint64 deadlineMs = 0;   ///< Steady clock.
            Reply reply;
        };

        using Job = std::function<void()>;

        // --- The host's side.
        QString admit(const Who& who, const QString& hub, const QString& channel, plexushub::Channel* channelOut);
        Outcome hostTicket(const Who& who, const QString& hub, const QString& channel, bool voice);
        void hostJoined(const Who& who, const QString& hub, const QString& channel, const QString& callId, std::function<void(Outcome)> done);
        Outcome hostLeave(const Who& who, const QString& hub, const QString& channel);
        Outcome hostSet(const Who& who, const QString& hub, const QString& channel, const SetRequest& request);
        Outcome hostModerate(const Who& actor, const QString& hub, const QString& channel, const QString& targetFp, uint64_t targetUserId,
                             const QString& action);
        Outcome hostList(const Who& who, const QString& hub);

        /** @brief A request of a linked server's member, answered over the lane. */
        void answerLive(const PlexusHubs::Route& route, const QJsonObject& frame);

        /** @brief Takes everyone @p matches selects out of the calls; @p reason and @p tell for each. Caller holds no lock. */
        void removeWhere(const std::function<bool(const Call&, const Person&)>& matches, const QString& reason, bool tell);

        /** @brief Takes the person of @p call at index @p i out. Caller holds mutex_. */
        Removed takeOut(Call& call, std::size_t i, const QString& reason, bool tell);

        /** @brief Finishes removals: sessions closed, LiveKit told, the people told, new keys for the rest, presence. */
        void finish(std::vector<Removed> removed);

        /** @brief A new key for a call, sent to each participant who holds one. */
        void rotateKey(const CallKey& key);

        /** @brief Sends the call's key, sealed to each one's card key, to @p only (empty: every joined participant). */
        void sendKeys(const CallKey& key, const QSet<QString>& only = {});

        /** @brief HUB_CALL_UPDATE of a call to the hub's joined members online, here and on every member server up. */
        void sendUpdate(const CallKey& key);

        /** @brief Tells a person they are out of a call (HUB_CALL_ENDED), on their device or through their home server. */
        void sendEnded(const QString& hub, const QString& channel, const Person& person, const QString& reason);

        /** @brief LiveKit told what a participant may send now (on the service's thread), and their next tokens. */
        void grant(const CallKey& key, const QString& room, const Person& person, quint8 sources);

        /**
         * @brief Tells LiveKit now (service thread): what session @p callId of @p key may send; noted as confirmed only when LiveKit
         *        took it and it is still what they may send.
         */
        void applyGrant(const CallKey& key, const QString& callId, const QString& room, const QString& identity, quint8 sources);

        /** @return The key of a server mute, held per hub and member outside any session. */
        static QString muteKey(const QString& hub, const QString& fp, uint64_t userId) {
            return hub + QLatin1Char(':') + fp + QLatin1Char(':') + QString::number(userId);
        }

        /** @return This server's signature over a sealed key of @p key for session @p callId at @p keyIndex (header hubCallKeyMessage()). */
        QByteArray keySig(const CallKey& key, const QString& callId, int keyIndex, const QByteArray& sealed) const;

        /** @return The joined participants of a call as the wire has them. Caller holds mutex_. */
        QJsonArray membersOf(const Call& call) const;

        // --- The home side.
        void homeTicket(uint64_t userId, const QString& deviceId, const PlexusHubs::Route& route, const QString& hub, const QString& channel,
                        bool voice, Reply reply);
        void forward(const QString& op, uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub,
                     const QString& channel, QJsonObject fields, Reply reply, const QString& callId = QString());
        void takeAnswer(const PlexusHubs::Route& route, const QJsonObject& frame);
        void onUpdate(const PlexusHubs::Route& route, const QJsonObject& frame);
        void onKey(const PlexusHubs::Route& route, const QJsonObject& frame);
        void onEnded(const PlexusHubs::Route& route, const QJsonObject& frame);

        /**
         * @brief Ends sessions of members here: the device told (HUB_CALL_ENDED), the tunnel and relay closed.
         * @param quietDevice A device that asked for this itself (a new ticket, a leave): its sessions end untold.
         */
        void endHomes(const std::vector<Home>& homes, const QString& reason, const QString& quietDevice = QString());

        /** @return Whether the link to the host agreed on calls and the host announced it hosts them. */
        bool hostOffersCalls(quint64 linkId) const;

        /** @return Whether a linked server agreed on calls and announced a relay. */
        bool peerRelays(quint64 linkId) const;

        // --- Hooks, timers and the thread.
        void onLinkCut(quint64 linkId);
        void loop();
        void post(Job job);
        void sweep(qint64 now);
        void sweepRooms();
        void timers(qint64 now);

        qint64 absentMs() const { return config_.testHooks ? plexushubcall::kTestAbsentMs : plexushubcall::kAbsentMs; }
        qint64 sweepMs() const { return config_.testHooks ? plexushubcall::kTestSweepMs : plexushubcall::kSweepMs; }
        qint64 roomListMs() const { return config_.testHooks ? plexushubcall::kTestRoomListMs : plexushubcall::kRoomListMs; }
        qint64 linkDownMs() const { return config_.testHooks ? plexuscall::kTestLinkDownMs : plexuscall::kLinkDownMs; }

        /** @brief Whether a refilling budget has room for @p key, spending one. */
        static bool spend(RateLimiter& limiter, const QString& key);

        PlexusHubs& hubs_;
        PlexusLinks& links_;
        PlexusCalls& calls_;
        const LiveKit& liveKit_;
        const Config config_;
        Host host_;

        mutable std::mutex mutex_;
        std::map<CallKey, Call> hosted_;                      ///< Host: every call with someone in it (or a ticket out).
        std::map<std::pair<quint64, QString>, Home> homes_;   ///< Home: by (link, call id).
        std::map<QString, Pending> pending_;                  ///< Home: by request id.
        std::set<QString> serverMuted_;                       ///< Host: hub moderators' mutes by muteKey(), until unmuted (any session).

        RateLimiter ticketsPerMember_;      ///< Both sides: by "fp:userId".
        RateLimiter setsPerMember_;
        RateLimiter moderatesPerMember_;
        RateLimiter readsPerMember_;
        RateLimiter opsPerServer_;          ///< Host: by the member server's fingerprint.

        std::thread thread_;
        std::mutex jobsMutex_;
        std::condition_variable jobsCv_;
        std::vector<Job> jobs_;
        std::atomic<bool> running_{false};
        std::atomic<bool> stopped_{false};
        qint64 lastSweepMs_ = 0;
        qint64 lastRoomListMs_ = -1;        ///< Service thread: -1 until LiveKit's rooms were first listed.
    };

}
