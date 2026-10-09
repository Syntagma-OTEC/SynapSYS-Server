#include "ModerationHandler.h"

#include "HandlerSupport.h"
#include "RoleHandler.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <sys/socket.h>
#include <mutex>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

ModerationHandler::ModerationHandler(ServerContext& context)
    : ctx(context) {}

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
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_USER_MGMT_ACTION_RESPONSE)) return false;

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
            if (!canManageRole(ctx.roles.topPosition(actorId), ctx.roles.isOwner(actorId), *role)) return refuse("FORBIDDEN");
            if (role->isEveryone()) return refuse("BUILTIN");

            // Handing a role on is handing its permissions on: only ones the
            // actor holds, however low the role sits.
            if (action == UserAction::AddRole && !canGrant(actorPerms, role->permissions)) return refuse("CANNOT_GRANT");

            // And what its overwrites allow in channels and categories, or,
            // taken away, what they deny: each bounded by what the actor
            // holds where it lands, as an overwrite set by hand would be.
            // One's own roles included: dropping a role that keeps one out
            // of a channel is letting oneself in.
            if (!mayApplyOverwritesOf(ctx, actorId, roleId, action == UserAction::AddRole)) return refuse("CANNOT_GRANT");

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
            if (!secondsValue.isDouble() || seconds != static_cast<double>(static_cast<int>(seconds))
                || seconds < kTimeoutMinSeconds || seconds > kTimeoutMaxSeconds)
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
