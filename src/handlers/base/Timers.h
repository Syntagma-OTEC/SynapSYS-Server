/**
 * @file Timers.h
 * @brief Time-outs, locks and the invite pause ending at their time, and the server's periodic sweeps.
 * @author SashexSRB
 */
#pragma once

#include "src/app/ServerContext.h"

#include <QJsonArray>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    /** @brief Tells the clients a time-out began, changed or ended: the account's tree, and everyone's roster. */
    void announceTimeoutChange(ServerContext& ctx, uint64_t userId);

    /** @brief Ends a time-out at its time, if it is still the same one then. */
    void scheduleTimeoutEnd(ServerContext& ctx, uint64_t userId, qint64 untilMs);

    /** @brief Lifts a channel's lock at its time, if it is still the same one then. */
    void scheduleLockEnd(ServerContext& ctx, uint64_t channelId, qint64 untilMs);

    /** @brief Ends the invite pause at its time, if it is still the same one then. */
    void scheduleInvitePauseEnd(ServerContext& ctx, qint64 untilMs);

    /** @brief Sends the invite pause to everyone who may see the Invites page: Create Invites or Ban Members. */
    void broadcastInvitePause(ServerContext& ctx);

    /** @return The codes that still register an account, oldest first: {code, createdAt, expiresAt, by}. */
    QJsonArray liveInvitesJson(ServerContext& ctx);

    /** @brief Sends the codes still waiting to everyone with Create Invites; after any is made, used or revoked. */
    void broadcastInvites(ServerContext& ctx);

    /** @brief At start: a timer for each time-out, lock and pause in force, and the periodic sweeps. */
    void scheduleModerationTimers(ServerContext& ctx);

    /** @brief At shutdown, once the Scheduler is stopped: no sweep starts, and one under way is waited for. */
    void stopRetentionSweeps();
}
