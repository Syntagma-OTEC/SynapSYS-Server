#include "src/handlers/admin/ModerationHandler.h"
#include "src/services/PresenceController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/handlers/admin/RoleHandler.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"

#include <sys/socket.h>
#include <mutex>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <cmath>

namespace synapsys::controller {

void ModerationHandler::handleUserManagement(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (handleUserManagementAction(message, clientSocket, client, secureLayer) && ctx.presence) ctx.presence->refreshUserList();
}

bool ModerationHandler::handleUserManagementAction(
    const std::string& message,
    SocketType clientSocket,
    Client& client,
    SecureLayer* secureLayer) {
    using namespace synapsys::model;

    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_USER_MGMT_ACTION_RESPONSE)) return false;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return false;
    }

    QJsonObject obj = doc.object();
    QString actionStr = obj["action"].toString();
    QString targetUserIdStr = obj["userId"].toString();
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1,
                                {{"error", code}, {"action", actionStr}, {"userId", targetUserIdStr}});
        return false;
    };

    UserAction action = userActionFromString(actionStr);
    if (action == UserAction::Unknown) return refuse("UNKNOWN_ACTION");

    // Read live, not from client.user: a role taken away five seconds ago
    // still shows on the connection's copy.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    if (!hasPermission(actorPerms, static_cast<Permission>(permissionFor(action)))) return refuse("FORBIDDEN");

    // Each of these ends in a roster rebuild for everyone.
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(actorId), clientSocket, secureLayer, MAGIC_USER_MGMT_ACTION_RESPONSE)) return false;

    bool ok = false;
    uint64_t targetUserId = targetUserIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) return refuse("INVALID_USER_ID");

    if (targetUserId == actorId && isSelfLockoutAction(action)) return refuse("CANNOT_TARGET_SELF");

    User target = ctx.userDatabase.getUserAnyStatus(targetUserId);
    if (target.userId() == 0) return refuse("USER_NOT_FOUND");

    // Nobody outranks the owner, and a moderator acts only on people below
    // them. A role is given or taken on the same terms, one's own roles
    // aside, and is bounded by the role as well, below.
    if ((actionNeedsRank(action) || targetUserId != actorId) && !ctx.roles.canTarget(actorId, targetUserId))
        return refuse("INSUFFICIENT_RANK");

    bool success = false;
    bool shouldDisconnectTarget = false;
    bool rolesChanged = false;
    bool timeoutChanged = false;
    QString reasonCode;
    QString audited;
    QJsonObject auditDetails;

    switch (action) {
        case UserAction::AddRole:
        case UserAction::RemoveRole: {
            const uint64_t checkedAt = ctx.roles.generation();
            const quint64 roleId = obj["roleId"].toString().toULongLong();
            const auto role = ctx.roles.role(roleId);
            if (!role) return refuse("ROLE_NOT_FOUND");
            if (const QString refusal = roleChangeRefusal(ctx, actorId, targetUserId, roleId, action == UserAction::AddRole);
                !refusal.isEmpty())
                return refuse(refusal.toLatin1().constData());

            const QString result = action == UserAction::AddRole ? ctx.roles.assign(targetUserId, roleId, checkedAt)
                                                                  : ctx.roles.unassign(targetUserId, roleId, checkedAt);
            if (!result.isEmpty()) return refuse(result.toLatin1().constData());

            success = rolesChanged = true;
            audited = action == UserAction::AddRole ? audit::MemberRoleAdd : audit::MemberRoleRemove;
            auditDetails["role"] = QJsonObject{ {"id", QString::number(roleId)}, {"name", role->name} };
            break;
        }

        case UserAction::Kick:
            success = true;
            shouldDisconnectTarget = true;
            reasonCode = "KICKED_BY_ADMIN";
            audited = audit::MemberKick;
            break;

        case UserAction::Ban:
            success = ctx.userDatabase.deactivateUser(target.userId());
            // What it queued for people on linked servers does not go; nothing is told.
            if (success && ctx.plexusDm) ctx.plexusDm->dropQueued(static_cast<uint64_t>(target.userId()));
            // Out of every hub; its posts there stay, as its messages here do.
            if (success && ctx.plexusHubs) {
                const auto userId = static_cast<uint64_t>(target.userId());
                ctx.plexusHubs->leaveAll(ctx.plexusHubs->leavePlan(userId), QStringLiteral("banned"), false, false);
            }
            // Its calls with people on linked servers end now, as a block ends them.
            if (success && ctx.plexusCalls) ctx.plexusCalls->memberGone(static_cast<uint64_t>(target.userId()));
            shouldDisconnectTarget = success;
            reasonCode = "BANNED_BY_ADMIN";
            audited = audit::MemberBan;
            break;

        case UserAction::Unban:
            success = ctx.userDatabase.reactivateUser(target.userId());
            audited = audit::MemberUnban;
            break;

        case UserAction::Delete:
            // What the account wrote stays, under its id: removing it is the
            // account holder's choice, made when they delete it themselves.
            success = deleteAccount(ctx, target, AccountDeletion{});
            audited = audit::MemberDelete;
            break;

        case UserAction::Timeout: {
            // Nobody stops an administrator writing: they could lift it
            // themselves, and the permission check never applies it to them.
            if (ctx.roles.isOwner(targetUserId) || hasPermission(ctx.roles.serverPermissions(targetUserId), Administrator))
                return refuse("CANNOT_TIME_OUT_ADMIN");
            if (!target.isActive()) return refuse("USER_NOT_FOUND");

            // value(), not []: on a QJsonObject that is not const, [] adds the key it looks for.
            const QJsonValue secondsValue = obj.value("seconds");
            const double seconds = secondsValue.toDouble(-1);
            if (!secondsValue.isDouble() || seconds < kTimeoutMinSeconds || seconds > kTimeoutMaxSeconds
                || seconds != std::floor(seconds))
                return refuse("INVALID_DURATION");

            // One line, nothing invisible: it is shown in the audit log.
            const QJsonValue reasonValue = obj.value("reason");
            if (!reasonValue.isUndefined() && !reasonValue.isString()) return refuse("INVALID_REASON");
            const QString reason = cleanName(reasonValue.toString());
            if (reason.size() > kTimeoutReasonMaxLength) return refuse("INVALID_REASON");

            const qint64 until = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(seconds) * 1000;
            const QString result = ctx.roles.setTimeout(targetUserId, until, actorId);
            if (!result.isEmpty()) return refuse(result.toLatin1().constData());

            scheduleTimeoutEnd(ctx, targetUserId, until);
            success = timeoutChanged = true;
            audited = audit::MemberTimeout;
            auditDetails["until"] = QString::number(until);
            auditDetails["seconds"] = static_cast<int>(seconds);
            if (!reason.isEmpty()) auditDetails["reason"] = reason;
            break;
        }

        case UserAction::EndTimeout:
            if (!ctx.roles.clearTimeout(targetUserId)) return refuse("NOT_TIMED_OUT");
            ctx.services.scheduler.cancel(QStringLiteral("timeout:") + QString::number(targetUserId));
            success = timeoutChanged = true;
            audited = audit::MemberTimeoutEnd;
            break;

        case UserAction::Unknown:
            break; // unreachable, filtered above
    }

    if (!success) return refuse("ACTION_FAILED");
    if (!audited.isEmpty()) recordAudit(ctx, actorId, audited, AuditTarget::User, targetUserId, auditDetails);

    // What reflexes wait for: a role given or taken by a person, a member gone or back. A kick is not leaving.
    if (ctx.reflexes) {
        if (action == UserAction::AddRole || action == UserAction::RemoveRole)
            ctx.reflexes->roleChanged(targetUserId, obj.value("roleId").toString().toULongLong(), action == UserAction::AddRole);
        else if (action == UserAction::Ban || action == UserAction::Delete)
            ctx.reflexes->memberLeft(targetUserId, target.username(), target.displayName(), true, action == UserAction::Ban);
        else if (action == UserAction::Unban)
            ctx.reflexes->memberUnbanned(targetUserId);
    }

    // Every session, not the first one found: a user may be logged in more
    // than once, and a ban that leaves one of them authorised is not a ban.
    if (shouldDisconnectTarget)
        disconnectUserSessions(ctx, targetUserId, reasonCode);

    qInfo() << client.user.username() << actionStr << "->" << target.username();

    QJsonObject res;
    res["status"] = "success";
    res["action"] = actionStr;
    res["userId"] = targetUserIdStr;
    secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 0, res);

    // Their client offers only what is left, and everyone's roster shows the badge.
    if (timeoutChanged) announceTimeoutChange(ctx, targetUserId);

    if (rolesChanged) {
        syncRolesToLiveClients(ctx, targetUserId);
        // What the target may see has changed, and only that: nobody else's
        // tree depends on their roles. Their tree goes again to each of their
        // sessions; the caller refreshes everyone's roster.
        ctx.messageController.sendChannelStructureToUser(targetUserId);
    }
    return true;
}

} // namespace synapsys::controller
