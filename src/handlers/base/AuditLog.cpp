#include "src/handlers/base/AuditLog.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/dotenv.h"

#include <QDateTime>
#include <QDebug>

#include <algorithm>
#include <atomic>

namespace synapsys::controller {

    QJsonObject withThread(QJsonObject details, const model::Thread& thread) {
        if (thread.isPrivate) details["private"] = true;
        else details["thread"] = thread.name;
        return details;
    }

    uint64_t recordAudit(ServerContext& ctx, uint64_t actorId, model::AuditAction action, model::AuditTarget kind,
                         uint64_t targetId, const QJsonObject& details) {
        model::AuditEntry entry;
        entry.actorId = actorId;
        entry.action = model::auditKey(action);
        entry.targetKind = kind;
        entry.targetId = targetId;
        entry.details = details;
        return recordAudit(ctx, std::move(entry));
    }

    uint64_t recordAudit(ServerContext& ctx, model::AuditEntry entry) {
        entry.id = generateSnowflake();
        if (!ctx.userDatabase.appendAuditEntry(entry)) {
            qWarning() << "Audit log: could not record" << entry.action;
            return 0;
        }

        // At most once an hour, whichever worker gets there first. The
        // hourly retention sweep prunes too, for a server nobody moderates.
        static std::atomic<qint64> nextPrune{0};
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        qint64 due = nextPrune.load();
        if (now >= due && nextPrune.compare_exchange_strong(due, now + 3600 * 1000)) pruneAuditLog(ctx);
        return entry.id;
    }

    int auditLogDays() {
        static const int days = std::clamp(dotenv::config.get<int>("AUDIT_LOG_DAYS", 90), 1, 3650);
        return days;
    }

    int pruneAuditLog(ServerContext& ctx) {
        const qint64 cutoffMs = QDateTime::currentMSecsSinceEpoch() - qint64(auditLogDays()) * 24 * 3600 * 1000;

        // The same layout generateSnowflake() writes: milliseconds above bit 22.
        return ctx.userDatabase.pruneAuditLog(static_cast<uint64_t>(cutoffMs) << 22);
    }

    uint64_t auditPlaceOf(ServerContext& ctx, uint64_t channelId) {
        const uint64_t parent = ctx.channels.parentOf(channelId);
        return parent != 0 ? parent : channelId;
    }
}
