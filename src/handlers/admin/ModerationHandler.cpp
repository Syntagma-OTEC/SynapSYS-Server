#include "src/handlers/admin/ModerationHandler.h"
#include "src/services/PresenceController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/base/Timers.h"
#include "src/model/Role.h"
#include "src/services/MemberActions.h"
#include "src/shared/SecureProtocol.h"

#include <sys/socket.h>
#include <mutex>
#include <QDateTime>
#include <QJsonObject>
#include <cmath>

namespace synapsys::controller {

void ModerationHandler::handleUserManagement(ClientRequest& r) {
    using namespace synapsys::model;
    using services::Actor;
    using services::MemberActions;

    if (!r.loggedIn()) return;
    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    QString actionStr = r.echoed("action");
    QString targetUserIdStr = r.echoed("userId");

    UserAction action = userActionFromString(actionStr);
    if (action == UserAction::Unknown) return r.fail(ErrorCode::UnknownAction);

    // Read live, not from client.user: a role taken away five seconds ago
    // still shows on the connection's copy.
    const uint64_t actorId = r.userId;
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    if (!hasPermission(actorPerms, static_cast<Permission>(permissionFor(action)))) return r.fail(ErrorCode::Forbidden);

    // Each of these ends in a roster rebuild for everyone.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    bool ok = false;
    uint64_t targetUserId = targetUserIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) return r.fail(ErrorCode::InvalidUserId);

    if (targetUserId == actorId && isSelfLockoutAction(action)) return r.fail(ErrorCode::CannotTargetSelf);

    User target = ctx.userDatabase.getUserAnyStatus(targetUserId);
    if (target.userId() == 0) return r.fail(ErrorCode::UserNotFound);

    // Nobody outranks the owner, and a moderator acts only on people below
    // them. A role is given or taken on the same terms, one's own roles
    // aside, and is bounded by the role as well, below.
    MemberActions members(ctx);
    const auto by = members.authorize(Actor::user(actorId), targetUserId,
                                      actionNeedsRank(action) ? MemberActions::Rank::Always : MemberActions::Rank::NotOnSelf);
    if (!by) return r.fail(ErrorCode::InsufficientRank);

    bool timeoutChanged = false;
    QSet<uint64_t> rolesChanged;
    switch (action) {
        case UserAction::AddRole:
        case UserAction::RemoveRole: {
            const uint64_t checkedAt = ctx.roles.generation();
            const quint64 roleId = r.body.value("roleId").toString().toULongLong();
            if (!ctx.roles.role(roleId)) return r.fail(ErrorCode::RoleNotFound);
            const bool give = action == UserAction::AddRole;
            if (const QString refusal = roleChangeRefusal(ctx, actorId, targetUserId, roleId, give); !refusal.isEmpty())
                return r.fail(refusal);
            if (const QString result = members.changeRole(*by, targetUserId, roleId, give, checkedAt, {}, &rolesChanged); !result.isEmpty())
                return r.fail(result);
            break;
        }

        case UserAction::Kick:
            members.kick(*by, targetUserId);
            break;

        case UserAction::Ban:
            if (!members.ban(*by, target)) return r.fail(ErrorCode::ActionFailed);
            break;

        case UserAction::Unban:
            if (!members.unban(*by, target)) return r.fail(ErrorCode::ActionFailed);
            break;

        case UserAction::Delete:
            // What the account wrote stays, under its id: removing it is the
            // account holder's choice, made when they delete it themselves.
            if (!members.deleteAccount(*by, target, services::AccountDeletion{})) return r.fail(ErrorCode::ActionFailed);
            break;

        case UserAction::Timeout: {
            // Nobody stops an administrator writing: they could lift it
            // themselves, and the permission check never applies it to them.
            if (ctx.roles.isOwner(targetUserId) || hasPermission(ctx.roles.serverPermissions(targetUserId), Administrator))
                return r.fail(ErrorCode::CannotTimeOutAdmin);
            if (!target.isActive()) return r.fail(ErrorCode::UserNotFound);

            const QJsonValue secondsValue = r.body.value("seconds");
            const double seconds = secondsValue.toDouble(-1);
            if (!secondsValue.isDouble() || seconds < kTimeoutMinSeconds || seconds > kTimeoutMaxSeconds
                || seconds != std::floor(seconds))
                return r.fail(ErrorCode::InvalidDuration);

            // One line, nothing invisible: it is shown in the audit log.
            const QJsonValue reasonValue = r.body.value("reason");
            if (!reasonValue.isUndefined() && !reasonValue.isString()) return r.fail(ErrorCode::InvalidReason);
            const QString reason = cleanName(reasonValue.toString());
            if (reason.size() > kTimeoutReasonMaxLength) return r.fail(ErrorCode::InvalidReason);

            const qint64 until = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(seconds) * 1000;
            if (const QString result = ctx.roles.setTimeout(targetUserId, until, actorId); !result.isEmpty()) return r.fail(result);

            scheduleTimeoutEnd(ctx, targetUserId, until);
            QJsonObject details{ {"until", QString::number(until)}, {"seconds", static_cast<int>(seconds)} };
            if (!reason.isEmpty()) details["reason"] = reason;
            recordAudit(ctx, actorId, AuditAction::MemberTimeout, AuditTarget::User, targetUserId, details);
            timeoutChanged = true;
            break;
        }

        case UserAction::EndTimeout:
            if (!ctx.roles.clearTimeout(targetUserId)) return r.fail(ErrorCode::NotTimedOut);
            ctx.services.scheduler.cancel(QStringLiteral("timeout:") + QString::number(targetUserId));
            recordAudit(ctx, actorId, AuditAction::MemberTimeoutEnd, AuditTarget::User, targetUserId);
            timeoutChanged = true;
            break;

        case UserAction::Unknown:
            break; // unreachable, filtered above
    }

    qInfo() << r.client.user.username() << actionStr << "->" << target.username();

    r.ok({{"status", "success"}, {"action", actionStr}, {"userId", targetUserIdStr}});
    members.tellRoles(rolesChanged);

    // Their client offers only what is left, and everyone's roster shows the badge.
    if (timeoutChanged) {
        announceTimeoutChange(ctx, targetUserId);
        if (ctx.presence) ctx.presence->refreshUserList();
    }
}

} // namespace synapsys::controller
