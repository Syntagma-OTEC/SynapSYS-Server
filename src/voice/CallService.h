#pragma once

#include "src/app/ServerContext.h"
#include "src/voice/CallRegistry.h"
#include "src/voice/LiveKit.h"
#include "src/services/RateLimiter.h"
#include "src/voice/VoiceRooms.h"
#include "src/store/sql/SqlStore.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QHash>

#include <atomic>
#include <memory>
#include <mutex>
#include <set>

namespace synapsys::controller {

    /**
     * @brief What every connection shares about calls: LiveKit, who is in which call, and keeping both right.
     *
     * Requests are CallHandler's. Methods that talk to LiveKit block up to LiveKit::kTimeoutMs: worker threads only.
     * Every kSweepMs the sweep drops temporary rooms empty long enough and retries grants LiveKit did not take. When
     * RoleService::generation() moved (roles, overwrites, time-outs), or every kFullSweepMs, it rechecks every member: a
     * lost right ends their call, room (back to the lobby), talk mode or stream, and LiveKit is told what the rest may send.
     */
    class CallService : services::SqlStore {
    public:
        /** @brief How often the sweep looks for changes, in milliseconds. */
        static constexpr qint64 kSweepMs = 2000;

        /** @brief How often it checks everyone regardless, in milliseconds. */
        static constexpr qint64 kFullSweepMs = 30000;
        static constexpr int kMaxSweptRooms = 256;   ///< Channel rooms asked about per full sweep; the rest wait for the next.

        /** @brief Announcements of one call's roster closer than this fold into one, in milliseconds. */
        static constexpr qint64 kAnnounceFoldMs = 250;

        /** @brief The least time between two switches of one room's stage, on or off, in milliseconds. */
        static constexpr qint64 kStageFlipMs = 10 * 1000;

        /** @brief How many times the sweep retries grants LiveKit did not take, before the full sweep's turn. */
        static constexpr int kGrantRetries = 5;

        /** @brief Loads mutes, voice settings and rooms from @p db. @throws std::runtime_error when they cannot be read. */
        CallService(model::ServerContext& ctx, services::UserDatabase& db);
        ~CallService();

        CallService(const CallService&) = delete;
        CallService& operator=(const CallService&) = delete;

        services::LiveKit& liveKit() { return *liveKit_; }
        services::CallRegistry& registry() { return *registry_; }
        services::VoiceRooms& rooms() { return *rooms_; }

        /** @brief What a held talk key may spend: a press and a release each ask once. */
        services::RateLimiter& talkBudget() { return talkBudget_; }

        /** @brief Starts the sweep; once, at startup. */
        void start();

        /** @brief Stops the sweep and waits for work in progress; before the context goes. */
        void stop();

        /** @brief What someone in a call asked to send: their voice, a screen, their camera. */
        struct Wants {
            bool voice = true;
            bool screen = false;
            bool camera = false;
        };

        /**
         * @brief What @p userId may send and receive in @p channelId's call, as LiveKit::Source bits.
         * Nothing beyond @p wants is granted. @p canSubscribe: set to whether they may hear and see the rest.
         */
        quint8 grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe, const Wants& wants) const;

        /**
         * @brief Starts, changes or ends what @p userId shows in @p channelId's call: a streaming channel,
         *        or a screen for their room in a voice channel.
         * @return Empty, or NOT_IN_CALL, FORBIDDEN, STREAMS_FULL, ROOM_SHARE_TAKEN, VOICE_UNAVAILABLE.
         */
        QString setStream(uint64_t userId, uint64_t channelId, bool screen, bool camera, const QString& title, quint64 perms);

        /**
         * @brief Marks whose room screen @p userId watches in their voice call, for its sharer's count.
         * @p watched: 0 for nobody. @return Empty, or NOT_IN_CALL, FORBIDDEN (not a voice channel), NOT_SHARING.
         */
        QString setWatching(uint64_t userId, uint64_t watched);

        /** @brief Joins @p userId's voice to a streaming channel's call, or leaves them watching. @return Empty, or NOT_IN_CALL; a grant LiveKit does not take is retried by the sweep. */
        QString setVoice(uint64_t userId, uint64_t channelId, bool voice);

        /** @return @p channelId's members, as the protocol shows them. */
        QJsonArray membersJson(uint64_t channelId) const;

        /**
         * @brief Tells the channel's viewers who is in its call now, and its members whom they reach and hear.
         * The first goes at once; later ones within kAnnounceFoldMs fold into one, sent then with the roster as it is.
         * A joiner gets the whole roster in their answer, not from here.
         */
        void announce(uint64_t channelId);

        /** @brief Sends each member of @p channelId's call whose route changed the new one. */
        void sendRoutes(uint64_t channelId);

        /** @return @p channelId's voice settings and rooms, as the protocol shows them: {settings, rooms}. */
        QJsonObject roomsJson(uint64_t channelId) const;

        /** @brief Tells the channel's viewers its rooms and settings now. */
        void announceRooms(uint64_t channelId);

        /** @return Whether @p userId may go into @p room by themselves, by its roles; Manage Channels passes, the lobby (room 0) takes everyone. */
        bool mayEnter(uint64_t userId, const services::VoiceRooms::Room& room, quint64 perms) const;

        /**
         * @brief Keeps @p room: a permanent one in voice_rooms first, a temporary one in memory only.
         * A new room counts against the channel's limit (at most kMaxRooms), and a creator may hold one temporary room
         * there; both under the write lock so concurrent saves cannot pass the same check. @return Empty, or TOO_MANY_ROOMS, SERVER_ERROR.
         */
        QString saveRoom(const services::VoiceRooms::Room& room, bool isNew);

        /** @brief Removes room @p roomId of @p channelId; its people go to the lobby. @return Empty, or ROOM_NOT_FOUND, SERVER_ERROR. */
        QString deleteRoom(uint64_t channelId, uint64_t roomId);

        /** @return Empty, or SERVER_ERROR; kept in voice_settings, then in memory. */
        QString saveSettings(uint64_t channelId, const services::VoiceRooms::Settings& s);

        /** @brief Sends a call's key to everyone in it. */
        void sendKey(uint64_t channelId, const services::CallRegistry::Key& key, const std::vector<uint64_t>& to);

        /** @brief After someone has gone from a call: the rest get its new key, the viewers the new list. */
        void afterDeparture(const services::CallRegistry::Departure& left, uint64_t userId);

        /**
         * @brief Takes @p userId out of their call, here and at LiveKit.
         * @p onlySocket: only if they joined from this connection; -1 for any. @p reason: sent in Magic::CallEnded,
         * empty when they asked to leave. @return The channel they were in, or 0.
         */
        uint64_t takeOut(uint64_t userId, SocketType onlySocket, const QString& reason);

        /**
         * @brief Sets a moderator's mute and deafen on @p userId: kept in call_moderation, then in memory.
         * The setter stays whoever outranks the other, so a lower moderator adding to a higher one's mute cannot
         * lift it. @return Empty, or SERVER_ERROR when it could not be kept.
         */
        QString setModeration(uint64_t userId, const services::CallRegistry::Moderation& m, uint64_t byUserId);

        /** @brief What refreshGrants() did. */
        struct GrantRefresh {
            bool changed = false;  ///< What they show changed (announce() it).
            bool told = true;      ///< LiveKit has what they may send and receive now; false: it did not answer.
        };

        /**
         * @brief Ends what @p userId may no longer show, then tells LiveKit what they may send and receive, if that changed.
         * If LiveKit does not answer it is asked once more; then the sweep retries every kSweepMs, kGrantRetries times.
         */
        GrantRefresh refreshGrants(uint64_t userId);

        /** @return Whether @p userId is a speaker of stage @p room (Speak, and the owner or a speaker role); not whether they hold a seat. */
        bool isSpeakerOf(uint64_t userId, const services::VoiceRooms::Room& room, quint64 perms) const;

        /** @return Whether someone is in a stage room's audience: there, and not on its stage. */
        bool inAudience(uint64_t userId, uint64_t channelId) const;

        /** @brief Works out @p userIds' grants in @p channelId's call on a worker, as each may wait seconds on LiveKit, then announces. */
        void refreshGrantsLater(std::vector<uint64_t> userIds, uint64_t channelId);

        /** @brief Whether room @p roomId's stage may be switched on or off now: once in kStageFlipMs. A yes counts as the switch. */
        bool allowStageFlip(uint64_t roomId);

        /** @brief A connection went away: its call ends for that account. Returns at once; the work is on a worker. */
        void connectionClosed(uint64_t userId, SocketType socket);

    private:
        /** @brief The announcements of one call's roster. */
        struct Fold {
            qint64 lastMs = 0;     ///< When the last one went.
            bool pending = false;  ///< One is scheduled for when kAnnounceFoldMs is up.
        };

        /** @brief What announce() does: the roster to the viewers, the routes to the members. */
        void sendAnnounce(uint64_t channelId);

        /**
         * @brief Takes someone up onto a stage for a speaker role, or down when they may be up no more.
         * @return Whether anything changed. Part of refreshGrants(), before what they may send is worked out.
         */
        bool settleStage(uint64_t userId, uint64_t channelId, const services::CallRegistry::Member& m, quint64 perms);

        /** @return The lock of @p channelId's streams, so its cap holds while other channels go on. */
        std::shared_ptr<std::mutex> streamLock(uint64_t channelId);

        /** @brief Remembers that @p userId's grants did not reach LiveKit, for the sweep to try again. */
        void retryGrantsSoon(uint64_t userId);

        /** @brief Removes the temporary rooms empty long enough. */
        void expireRooms();

        /** @brief Forgets the rooms and settings of channels that are gone, or hold no calls; roles that are gone leave rooms. */
        void pruneRooms();

        /** @brief One sweep; see the class. */
        void sweep();

        /** @brief Takes out of LiveKit's channel rooms whoever no call or live ticket holds: a ghost keeps a slot and sees who speaks. */
        void sweepStrays(qint64 nowMs);

        /** @return (room, identity) of every member of a call and every holder of a live ticket. */
        std::set<std::pair<QString, QString>> heldIdentities(qint64 nowMs) const;

        model::ServerContext& ctx_;
        std::mutex moderationWrites_;    ///< One moderation write at a time, so memory follows the database's order.
        std::unique_ptr<services::LiveKit> liveKit_;
        std::unique_ptr<services::CallRegistry> registry_;
        std::unique_ptr<services::VoiceRooms> rooms_;
        services::RateLimiter talkBudget_ = services::RateLimiter::refilling(40, 10);
        std::mutex roomWrites_;          ///< One room or settings write at a time, so memory follows the database's order.
        QSet<uint64_t> sealShut_;        ///< Rooms shut by role rows that failed their seal, until pruneRooms() marks them; under roomWrites_.
        std::mutex streamLocksMutex_;    ///< Guards streamLocks_ alone, never held while one of them is.
        QHash<uint64_t, std::shared_ptr<std::mutex>> streamLocks_;  ///< One start of a stream at a time in a channel, so its cap holds.
        std::mutex announceMutex_;       ///< Guards folds_ alone.
        QHash<uint64_t, Fold> folds_;
        std::mutex retryMutex_;          ///< Guards grantRetries_ alone.
        QHash<uint64_t, int> grantRetries_;  ///< Accounts whose grants LiveKit did not take, with the tries made.
        std::mutex flipMutex_;           ///< Guards stageFlips_ alone.
        QHash<uint64_t, qint64> stageFlips_;  ///< Room id to when its stage was last switched.
        std::atomic<bool> stopping_{false};
        std::atomic<bool> sweeping_{false};
        std::atomic<int> leaving_{0};      ///< Leaves of closed connections and folded announcements still on a worker.
        uint64_t sweptGeneration_ = 0;   ///< Only the sweep, which never runs twice at once, touches these.
        qint64 lastFullSweepMs_ = 0;
    };

}
