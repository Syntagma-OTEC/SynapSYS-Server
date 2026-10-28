#pragma once

#include "../model/ServerContext.h"
#include "../services/CallRegistry.h"
#include "../services/LiveKit.h"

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
     * A sweep keeps calls in step with permissions. Every kSweepMs it looks at
     * whether roles, overwrites or time-outs changed (RoleService::generation())
     * and, if they did or kFullSweepMs passed, checks every member again: who
     * may no longer be there is taken out, and LiveKit is told what the rest
     * may now send.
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

        /** @brief Starts the sweep; once, at startup. */
        void start();

        /** @brief Stops the sweep and waits for work in progress; before the context goes. */
        void stop();

        /**
         * @brief What @p userId may send and receive in @p channelId's call, as LiveKit::Source bits.
         * @param perms Their permissions there (channelPermissions()).
         * @param canSubscribe Set to whether they may hear and see the rest.
         */
        quint8 grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe) const;

        /** @return @p channelId's members, as the protocol shows them. */
        QJsonArray membersJson(uint64_t channelId) const;

        /** @brief Tells the channel's viewers who is in its call now. */
        void announce(uint64_t channelId);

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

        /** @brief Tells LiveKit what @p userId may now send and receive, if that changed. */
        void refreshGrants(uint64_t userId);

        /** @brief A connection went away: its call ends for that account. Returns at once; the work is on a worker. */
        void connectionClosed(uint64_t userId, model::SocketType socket);

    private:
        /** @brief Schedules the next sweep. */
        void scheduleSweep();

        /** @brief One sweep; see the class. */
        void sweep();

        model::ServerContext& ctx_;
        services::UserDatabase& db_;
        std::mutex moderationWrites_;    ///< One moderation write at a time, so memory follows the database's order.
        std::unique_ptr<services::LiveKit> liveKit_;
        std::unique_ptr<services::CallRegistry> registry_;
        std::atomic<bool> stopping_{false};
        std::atomic<bool> sweeping_{false};
        std::atomic<int> leaving_{0};      ///< Leaves of closed connections still on a worker.
        uint64_t sweptGeneration_ = 0;   ///< Only the sweep, which never runs twice at once, touches these.
        qint64 lastFullSweepMs_ = 0;
    };

}
