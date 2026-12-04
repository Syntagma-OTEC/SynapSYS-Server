#include "src/handlers/base/Timers.h"
#include "src/channels/MessageController.h"
#include "src/handlers/base/AuditLog.h"
#include "src/handlers/devices/SyncHandler.h"
#include "src/rules/SyncRules.h"
#include "src/services/PresenceController.h"
#include "src/shared/SecureProtocol.h"

#include <QDateTime>
#include <QDebug>
#include <QThreadPool>

#include <atomic>
#include <exception>

namespace synapsys::controller {

    void announceTimeoutChange(ServerContext& ctx, uint64_t userId) {
        // Their channels' permissions, from which their client draws what it
        // offers, and the badge everyone sees on them.
        ctx.messageController.sendChannelStructureToUser(userId);
        if (ctx.presence) ctx.presence->refreshUserList();
    }

    void scheduleTimeoutEnd(ServerContext& ctx, uint64_t userId, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("timeout:") + QString::number(userId), [&ctx, userId, untilMs] {
            if (ctx.roles.clearTimeout(userId, untilMs)) announceTimeoutChange(ctx, userId);
        });
    }

    void scheduleLockEnd(ServerContext& ctx, uint64_t channelId, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("lock:") + QString::number(channelId), [&ctx, channelId, untilMs] {
            if (ctx.roles.liftExpiredLock(channelId, untilMs)) ctx.channels.broadcastChannelStructure();
        });
    }

    void scheduleInvitePauseEnd(ServerContext& ctx, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("invite-pause"), [&ctx, untilMs] {
            if (ctx.services.invitePause.resume(untilMs)) broadcastInvitePause(ctx);
        });
    }

    void broadcastInvitePause(ServerContext& ctx) {
        const auto targets = ctx.state.signedInSessions(model::everyone());

        // Asked after the lock is dropped, as the roster does.
        const QJsonObject body = ctx.services.invitePause.json();
        for (const auto& target : targets) {
            const quint64 perms = ctx.roles.serverPermissions(target.userId);
            if (!model::hasPermission(perms, model::CreateInvites) && !model::hasPermission(perms, model::BanMembers)) continue;
            target.channel->layer->sendSecure(target.channel->socket(), MAGIC_INVITE_PAUSE_CHANGED, 0, body);
        }
    }

    QJsonArray liveInvitesJson(ServerContext& ctx) {
        QJsonArray out;
        for (const auto& ic : ctx.services.invites.live()) {
            out.append(QJsonObject{
                {"code", ic.code},
                {"createdAt", ic.createdAt.toString(Qt::ISODate)},
                {"expiresAt", ic.expiresAt.toString(Qt::ISODate)},
                {"by", ic.createdBy},
            });
        }
        return out;
    }

    void broadcastInvites(ServerContext& ctx) {
        const auto targets = ctx.state.signedInSessions(model::everyone());

        // The codes are ways in: only to whoever may make them, asked after the lock is dropped.
        const QJsonObject body{ {"invites", liveInvitesJson(ctx)} };
        for (const auto& target : targets) {
            if (!model::hasPermission(ctx.roles.serverPermissions(target.userId), model::CreateInvites)) continue;
            target.channel->layer->sendSecure(target.channel->socket(), MAGIC_INVITES_CHANGED, 0, body);
        }
    }

    namespace {
        /** @brief Every slow mode's writes are forgotten after the longest one, six hours, and a margin. */
        constexpr qint64 kSlowSweepEveryMs = 10 * 60 * 1000;
        constexpr qint64 kSlowForgetAfterMs = 6 * 3600 * 1000 + 60 * 1000;

        /** @brief The sweeps' own thread: one at a time, never the Scheduler's (a first prune may take long). */
        QThreadPool& retentionPool() {
            static QThreadPool* pool = [] {
                auto* p = new QThreadPool;
                p->setMaxThreadCount(1);
                return p;
            }();
            return *pool;
        }

        std::atomic<bool> retentionStopped{false};

        /** @brief A sweep on that thread: its key, its name in the log, when first, how often, what it does. */
        struct Sweep {
            const char* key;
            const char* name;
            qint64 firstInMs;
            qint64 everyMs;
            void (*run)(ServerContext&);
            std::atomic<bool> busy{false};   ///< One still running when the next is due is let finish; the next is skipped.
        };

        Sweep sweeps[] = {
            // What is kept only for a while goes once its time is up, not only at a restart: now, then hourly.
            { "retention-sweep", "retention sweep", 0, 3600 * 1000,
              [](ServerContext& ctx) { pruneAuditLog(ctx); ctx.userDatabase.sweepExpired(); ctx.services.invites.prune(); } },
            // Expired attachment records go within minutes; lookups skip them meanwhile.
            { "attachment-sweep", "attachment sweep", 5 * 60 * 1000, 5 * 60 * 1000,
              [](ServerContext& ctx) { ctx.messageController.attachments().sweepExpired(); } },
            // Docs files no page or kept version names any more: daily, the first ten minutes after start.
            { "doc-file-sweep", "docs file sweep", 10 * 60 * 1000, 24 * 3600 * 1000,
              [](ServerContext& ctx) { ctx.messageController.sweepDocFiles(); } },
            // As often as a compaction's lease lasts, so lapsed pages go within two of them.
            { "sync-sweep", "sync log sweep", sync::kLeaseMs, sync::kLeaseMs, sweepSyncLog },
        };
    }

    void scheduleModerationTimers(ServerContext& ctx) {
        for (const auto& [userId, until] : ctx.roles.timeoutDeadlines()) scheduleTimeoutEnd(ctx, userId, until);
        for (const auto& [channelId, until] : ctx.roles.lockDeadlines()) scheduleLockEnd(ctx, channelId, until);

        const auto pause = ctx.services.invitePause.state();
        if (!pause.indefinite && pause.untilMs != 0) scheduleInvitePauseEnd(ctx, pause.untilMs);

        ctx.services.scheduler.every(QStringLiteral("slow-sweep"), kSlowSweepEveryMs, kSlowSweepEveryMs, [&ctx] {
            ctx.services.slowMode.sweep(QDateTime::currentMSecsSinceEpoch(), kSlowForgetAfterMs);
        });

        for (Sweep& sweep : sweeps) {
            ctx.services.scheduler.every(QString(sweep.key), sweep.firstInMs, sweep.everyMs, [&ctx, &sweep] {
                if (retentionStopped.load()) return;
                services::startAlone(retentionPool(), sweep.busy, [&ctx, &sweep] {
                    try {
                        if (!retentionStopped.load()) sweep.run(ctx);
                    } catch (const std::exception& e) {
                        qWarning() << "The" << sweep.name << "failed:" << e.what();
                    } catch (...) {
                        qWarning() << "The" << sweep.name << "failed";
                    }
                });
            });
        }
    }

    void stopRetentionSweeps() {
        retentionStopped.store(true);
        retentionPool().waitForDone();
    }
}
