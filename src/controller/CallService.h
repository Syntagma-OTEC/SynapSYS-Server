#pragma once

#include "../model/ServerContext.h"
#include "../services/CallRegistry.h"
#include "../services/LiveKit.h"
#include "../services/RateLimiter.h"
#include "../services/VoiceRooms.h"

#include <QJsonArray>
#include <QJsonObject>
#include <atomic>
#include <memory>
#include <mutex>

namespace synapsys::controller {

    /**
     * @class CallService
     * @brief What every connection shares about calls: LiveKit, who is in which call, and keeping both right.
     *
     * The request handling is CallHandler's, one per connection; this holds
     * what outlives a request. Every method that talks to LiveKit blocks for
     * up to LiveKit::kTimeoutMs: call them from worker threads only.
     *
     * A sweep keeps calls in step with permissions. Every kSweepMs it removes
     * the temporary rooms empty long enough, then looks at whether roles,
     * overwrites or time-outs changed (RoleService::generation()) and, if they
     * did or kFullSweepMs passed, checks every member again: who may no longer
     * be there is taken out, who may no longer be in their room goes to the
     * lobby, a talk mode no longer allowed ends, and LiveKit is told what the
     * rest may now send.
     */
    class CallService {
    public:
        /** @brief How often the sweep looks for changes, in milliseconds. */
        static constexpr qint64 kSweepMs = 2000;

        /** @brief How often it checks everyone regardless, in milliseconds. */
        static constexpr qint64 kFullSweepMs = 30000;

        /**
         * @param ctx The server's shared context.
         * @param db Where moderators' mutes are kept.
         * @throws std::runtime_error when those cannot be read.
         */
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
         * @param perms Their permissions there (channelPermissions()).
         * @param canSubscribe Set to whether they may hear and see the rest.
         * @param wants What they asked for; nothing beyond it is granted.
         */
        quint8 grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe, const Wants& wants) const;

        /**
         * @brief Starts, changes or ends what @p userId shows in @p channelId's call (a streaming channel).
         * @param perms Their permissions there.
         * @return Empty, or NOT_IN_CALL, FORBIDDEN, STREAMS_FULL, VOICE_UNAVAILABLE.
         */
        QString setStream(uint64_t userId, uint64_t channelId, bool screen, bool camera, const QString& title, quint64 perms);

        /**
         * @brief Joins @p userId's voice to @p channelId's call, a streaming channel, or leaves it watching.
         * @return Empty, or NOT_IN_CALL, VOICE_UNAVAILABLE.
         */
        QString setVoice(uint64_t userId, uint64_t channelId, bool voice);

        /** @return @p channelId's members, as the protocol shows them. */
        QJsonArray membersJson(uint64_t channelId) const;

        /** @brief Tells the channel's viewers who is in its call now, and its members whom they reach and hear. */
        void announce(uint64_t channelId);

        /** @brief Sends each member of @p channelId's call whose route changed the new one. */
        void sendRoutes(uint64_t channelId);

        /** @return @p channelId's voice settings and rooms, as the protocol shows them: {settings, rooms}. */
        QJsonObject roomsJson(uint64_t channelId) const;

        /** @brief Tells the channel's viewers its rooms and settings now. */
        void announceRooms(uint64_t channelId);

        /**
         * @return Whether @p userId may go into @p room by themselves, by its roles; Manage Channels
         *         passes. The lobby, room 0, takes everyone.
         * @param perms Their permissions in the channel.
         */
        bool mayEnter(uint64_t userId, const services::VoiceRooms::Room& room, quint64 perms) const;

        /**
         * @brief Keeps @p room: a permanent one in voice_rooms first, a temporary one in memory only.
         * @param isNew Whether it is added rather than changed.
         * @return Empty, or SERVER_ERROR.
         */
        QString saveRoom(const services::VoiceRooms::Room& room, bool isNew);

        /**
         * @brief Removes room @p roomId of @p channelId; its people go to the lobby.
         * @return Empty, or ROOM_NOT_FOUND, SERVER_ERROR.
         */
        QString deleteRoom(uint64_t channelId, uint64_t roomId);

        /** @return Empty, or SERVER_ERROR; kept in voice_settings, then in memory. */
        QString saveSettings(uint64_t channelId, const services::VoiceRooms::Settings& s);

        /** @brief Sends a call's key to everyone in it. */
        void sendKey(uint64_t channelId, const services::CallRegistry::Key& key, const std::vector<uint64_t>& to);

        /** @brief After someone has gone from a call: the rest get its new key, the viewers the new list. */
        void afterDeparture(const services::CallRegistry::Departure& left);

        /**
         * @brief Takes @p userId out of their call, here and at LiveKit.
         * @param onlySocket Only if they joined from this connection; -1 for any.
         * @param reason Sent to them in MAGIC_CALL_ENDED; empty when they asked to leave.
         * @return The channel they were in, or 0.
         */
        uint64_t takeOut(uint64_t userId, model::SocketType onlySocket, const QString& reason);

        /**
         * @brief Sets a moderator's mute and deafen on @p userId: kept in call_moderation, then in memory.
         * @return Empty, or SERVER_ERROR when it could not be kept.
         */
        QString setModeration(uint64_t userId, const services::CallRegistry::Moderation& m, uint64_t byUserId);

        /**
         * @brief Ends what @p userId may no longer show, then tells LiveKit what they may send and receive, if that changed.
         * @return Whether what they show changed (announce() it).
         */
        bool refreshGrants(uint64_t userId);

        /** @brief A connection went away: its call ends for that account. Returns at once; the work is on a worker. */
        void connectionClosed(uint64_t userId, model::SocketType socket);

    private:
        /** @brief Removes the temporary rooms empty long enough. */
        void expireRooms();

        /** @brief Forgets the rooms and settings of channels that are gone, or hold no calls; roles that are gone leave rooms. */
        void pruneRooms();

        /** @brief Schedules the next sweep. */
        void scheduleSweep();

        /** @brief One sweep; see the class. */
        void sweep();

        model::ServerContext& ctx_;
        services::UserDatabase& db_;
        std::mutex moderationWrites_;    ///< One moderation write at a time, so memory follows the database's order.
        std::unique_ptr<services::LiveKit> liveKit_;
        std::unique_ptr<services::CallRegistry> registry_;
        std::unique_ptr<services::VoiceRooms> rooms_;
        services::RateLimiter talkBudget_ = services::RateLimiter::refilling(40, 10);
        std::mutex roomWrites_;          ///< One room or settings write at a time, so memory follows the database's order.
        std::mutex streamWrites_;        ///< One start of a stream at a time, so the channel's cap holds.
        std::atomic<bool> stopping_{false};
        std::atomic<bool> sweeping_{false};
        std::atomic<int> leaving_{0};      ///< Leaves of closed connections still on a worker.
        uint64_t sweptGeneration_ = 0;   ///< Only the sweep, which never runs twice at once, touches these.
        qint64 lastFullSweepMs_ = 0;
    };

}
