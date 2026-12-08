/**
 * @file AuditLog.h
 * @brief The audit log: written once an action took effect, never in its way; ids and place names, never a username.
 * @author SashexSRB
 */
#pragma once

#include "src/app/ServerContext.h"
#include "src/model/AuditEntry.h"
#include "src/model/Thread.h"

#include <QJsonObject>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    /** @brief Records @p action; a failed write is logged and the action stands. @return Its id; 0 if not written. */
    uint64_t recordAudit(ServerContext& ctx, uint64_t actorId, model::AuditAction action, model::AuditTarget kind,
                         uint64_t targetId, const QJsonObject& details = {});

    /** @brief Writes @p entry, its actor, action and details set, under a new id. @return Its id; 0 if not written. */
    uint64_t recordAudit(ServerContext& ctx, model::AuditEntry entry);

    /** @return @p details naming @p thread: its name, or for a private one only that it was private. */
    QJsonObject withThread(QJsonObject details, const model::Thread& thread);

    /** @return The channel a thread belongs to, or @p channelId itself: a thread's id would outlive the thread. */
    uint64_t auditPlaceOf(ServerContext& ctx, uint64_t channelId);

    /** @brief How many days entries are kept: AUDIT_LOG_DAYS, 90 by default. */
    int auditLogDays();

    /** @brief Removes entries older than auditLogDays(). @return How many went. */
    int pruneAuditLog(ServerContext& ctx);
}
