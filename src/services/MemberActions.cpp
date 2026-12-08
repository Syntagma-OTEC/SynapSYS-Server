#include "src/services/MemberActions.h"
#include "src/channels/MessageController.h"

#include "src/handlers/admin/RoleHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/services/PresenceController.h"
#include "src/services/export/ExportDownloads.h"
#include "src/voice/CallService.h"

#include <QDebug>

#include <mutex>

namespace synapsys::services {

std::optional<CheckedActor> MemberActions::authorize(Actor actor, uint64_t targetId, Rank rank) const {
    // Nobody outranks the owner, and a moderator acts only on people below them.
    const bool checked = actor.isConsole || rank == Rank::Never || (rank == Rank::NotOnSelf && targetId == actor.userId)
                      || ctx_.roles.canTarget(actor.userId, targetId);
    if (!checked) return std::nullopt;
    return CheckedActor(actor);
}

void MemberActions::audit(const CheckedActor& by, model::AuditAction action, uint64_t targetId, const QJsonObject& details) {
    controller::recordAudit(ctx_, by.actor.isConsole ? model::kAuditConsole : by.actor.userId, action, model::AuditTarget::User, targetId,
                details);
}

Departure MemberActions::departure(uint64_t userId, bool forgetting) const {
    Departure d;
    d.userId = userId;
    if (forgetting && ctx_.plexusDm) d.forget = ctx_.plexusDm->forgetPlan(userId);
    if (ctx_.plexusHubs) d.hubs = ctx_.plexusHubs->leavePlan(userId);
    return d;
}

void MemberActions::depart(const Departure& d, const QString& reason, bool removePosts, bool removeReactions) {
    // What it queued for linked servers goes; a forgotten account's servers forget it too.
    if (ctx_.plexusDm) {
        if (d.forget) ctx_.plexusDm->forget(*d.forget);
        else ctx_.plexusDm->dropQueued(d.userId);
    }

    // Out of every hub: posts stay unless asked, as its messages here do.
    if (ctx_.plexusHubs) ctx_.plexusHubs->leaveAll(d.hubs, reason, removePosts, removeReactions);

    // Its calls across servers end now, not at the next sweep.
    if (ctx_.plexusCalls) ctx_.plexusCalls->memberGone(d.userId);
}

std::optional<int> MemberActions::ban(const CheckedActor& by, const model::User& target) {
    const auto userId = static_cast<uint64_t>(target.userId());
    if (!ctx_.userDatabase.deactivateUser(target.userId())) return std::nullopt;

    depart(departure(userId, false), QStringLiteral("banned"), false, false);
    audit(by, model::AuditAction::MemberBan, userId);
    if (ctx_.reflexes) ctx_.reflexes->memberLeft(userId, target.username(), target.displayName(), true, true);

    // Every session: a ban that leaves one of them signed in is not a ban.
    const int ended = controller::disconnectUserSessions(ctx_, userId, QStringLiteral("BANNED_BY_ADMIN"));
    if (ctx_.presence) ctx_.presence->refreshUserList();
    return ended;
}

bool MemberActions::unban(const CheckedActor& by, const model::User& target) {
    const auto userId = static_cast<uint64_t>(target.userId());
    if (!ctx_.userDatabase.reactivateUser(target.userId())) return false;

    audit(by, model::AuditAction::MemberUnban, userId);
    if (ctx_.reflexes) ctx_.reflexes->memberUnbanned(userId);
    if (ctx_.presence) ctx_.presence->refreshUserList();
    return true;
}

std::optional<int> MemberActions::setRestricted(const CheckedActor& by, const model::User& target, bool restricted) {
    const auto userId = static_cast<uint64_t>(target.userId());
    if (!ctx_.userDatabase.setRestricted(userId, restricted)) return std::nullopt;

    // Nothing leaves and nothing is hidden: the account only stops signing in until it is let back in.
    audit(by, restricted ? model::AuditAction::MemberRestrict : model::AuditAction::MemberUnrestrict, userId);
    if (!restricted) return 0;

    const int ended = controller::disconnectUserSessions(ctx_, userId, QStringLiteral("ACCOUNT_RESTRICTED"));
    if (ctx_.presence) ctx_.presence->refreshUserList();
    return ended;
}

int MemberActions::kick(const CheckedActor& by, uint64_t targetId) {
    audit(by, model::AuditAction::MemberKick, targetId);
    const int ended = controller::disconnectUserSessions(ctx_, targetId, QStringLiteral("KICKED_BY_ADMIN"));
    if (ctx_.presence) ctx_.presence->refreshUserList();
    return ended;
}

QString MemberActions::changeRole(const CheckedActor& by, uint64_t targetId, quint64 roleId, bool give, std::optional<uint64_t> checkedAt,
                                  const QJsonObject& reflex, QSet<uint64_t>* later) {
    const QString result = give ? ctx_.roles.assign(targetId, roleId, checkedAt) : ctx_.roles.unassign(targetId, roleId, checkedAt);
    if (!result.isEmpty()) return result;

    const auto role = ctx_.roles.role(roleId);
    QJsonObject details{ {"role", QJsonObject{ {"id", QString::number(roleId)}, {"name", role ? role->name : QString()} }} };
    if (!reflex.isEmpty()) details["reflex"] = reflex;
    audit(by, give ? model::AuditAction::MemberRoleAdd : model::AuditAction::MemberRoleRemove, targetId, details);

    // What reflexes wait for is a role changed by a person: nothing a reflex does sets one off.
    if (reflex.isEmpty() && ctx_.reflexes) ctx_.reflexes->roleChanged(targetId, roleId, give);

    if (later) later->insert(targetId);
    else tellRoles({ targetId });
    return {};
}

void MemberActions::tellRoles(const QSet<uint64_t>& userIds) {
    // What each may see has changed, and only that: nobody else's tree depends on their roles.
    for (uint64_t userId : userIds) {
        controller::syncRolesToLiveClients(ctx_, userId);
        ctx_.messageController.sendChannelStructureToUser(userId);
    }
    if (!userIds.isEmpty() && ctx_.presence) ctx_.presence->refreshUserList();
}

QString MemberActions::setOwner(const CheckedActor& by, const model::User& target) {
    const auto userId = static_cast<uint64_t>(target.userId());
    const uint64_t previous = ctx_.roles.ownerId();
    if (const QString result = ctx_.roles.setOwner(userId); !result.isEmpty()) return result;

    if (previous != 0) controller::syncRolesToLiveClients(ctx_, previous);
    controller::syncRolesToLiveClients(ctx_, userId);
    controller::RoleHandler::announceRoleChange(ctx_);
    audit(by, model::AuditAction::MemberOwner, userId);
    return {};
}

bool MemberActions::deleteAccount(const CheckedActor& by, const model::User& target, const AccountDeletion& options,
                                  SocketType requesterSocket) {
    const auto userId = static_cast<uint64_t>(target.userId());

    // Closed first, reopened if the deletion fails: nothing is written as the account while its things go, and no
    // login slips in (an inactive account cannot log in; one checking its password now is caught by the revocation).
    const bool wasActive = target.isActive();
    if (wasActive) ctx_.userDatabase.deactivateUser(static_cast<qint64>(userId));
    auto reopen = [&] { if (wasActive) ctx_.userDatabase.reactivateUser(static_cast<qint64>(userId)); };

    controller::disconnectUserSessions(ctx_, userId, QStringLiteral("ACCOUNT_DELETED"), requesterSocket);
    if (requesterSocket >= 0) {
        std::lock_guard<std::mutex> lock(ctx_.state.mutex);
        ctx_.state.eraseClientsIf([requesterSocket](const model::Client& c) { return c.socket == requesterSocket; });
    }

    QSet<QString> changedChannels;
    try {
        ctx_.channels.forgetRuleAgreement(userId);
        changedChannels = ctx_.messageController.purgeAuthor(userId, options.removeMessages, options.removeMetadata,
                                                             ctx_.state.hardDelete);
    } catch (const std::exception& e) {
        qWarning() << "Deleting an account: its messages could not be dealt with:" << e.what();
        reopen();
        return false;
    }

    // Where people on linked servers know it, read before the cascade takes the rows.
    const Departure leaving = departure(userId, true);

    // ON DELETE CASCADE takes keys, roles, conversation pairs and mailboxes. Nothing left that names it means the audit
    // log too: what it did and what was done to it stay, by and to nobody in particular, in the same transaction.
    if (!ctx_.userDatabase.deleteUser(static_cast<qint64>(userId), options.removeMetadata)) {
        reopen();
        return false;
    }

    // Signed hub posts cannot be made nobody's, so asking for no trace takes them too.
    depart(leaving, QStringLiteral("deleted"), options.removeMessages || options.removeMetadata, options.removeMetadata);

    ctx_.roles.forgetUser(userId);
    ctx_.services.invites.forgetUser(QString::number(userId));
    ctx_.services.blocks.forgetUser(userId);
    if (ctx_.exports) ctx_.exports->forget(userId);
    if (ctx_.calls) ctx_.calls->registry().forget(userId);

    // No trace also takes their name off the time-outs, locks and invite pause they set as a moderator; those stay.
    if (options.removeMetadata) {
        ctx_.roles.forgetModerator(userId);
        ctx_.services.invitePause.forgetBy(userId);
    }

    for (const QString& channelId : changedChannels) {
        if (channelId.isEmpty()) continue;
        ctx_.messageController.broadcastBulkDelete({{"channelId", channelId}, {"hard", true}});
    }

    // A self delete is logged by and about the account only if it let its traces stay; for any delete, reflexes are told
    // who left only then.
    const bool self = !by.actor.isConsole && by.actor.userId == userId;
    const bool named = !options.removeMetadata;
    if (self) controller::recordAudit(ctx_, named ? userId : 0, model::AuditAction::MemberSelfDelete, model::AuditTarget::User, named ? userId : 0);
    else audit(by, model::AuditAction::MemberDelete, userId);
    if (ctx_.reflexes) ctx_.reflexes->memberLeft(userId, target.username(), target.displayName(), named, false);
    if (ctx_.presence) ctx_.presence->refreshUserList();
    return true;
}

} // namespace synapsys::services
