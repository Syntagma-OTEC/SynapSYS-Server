#include "src/handlers/channels/RoleMenuHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/services/PresenceController.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/model/RoleMenu.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/RoleMenus.h"
#include "src/utils/CoreUtils.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPair>

#include <mutex>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    using synapsys::json::idFrom;

    /** @return Whether @p channel is a Roles channel @p userId may see. */
    bool seesRolesChannel(ServerContext& ctx, uint64_t userId, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Roles
            && hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel);
    }

    /** @return Whether an active lock somewhere leaves its channel open to @p roleId: picking it would get past it. */
    bool exemptFromALock(ServerContext& ctx, quint64 roleId) {
        return ctx.roles.exemptFromAnActiveLock(roleId, QDateTime::currentMSecsSinceEpoch());
    }

    /** @brief How long picks of one role by one member are folded into one row of the log, in milliseconds. */
    constexpr qint64 kFoldPicksMs = 10 * 60 * 1000;

    /** @brief The most folds kept in memory; past it the old ones are forgotten, and the next pick writes a row. */
    constexpr int kMaxFolds = 20000;

    /** @brief How often a pick is tried again when someone else's role change lands between its checks and its write. */
    constexpr int kPickTries = 5;

    /** @brief The last log row written for one member and one role. */
    struct PickFold {
        uint64_t entryId = 0;
        qint64 atMs = 0;
        int count = 0;
    };

    /**
     * @brief Records a pick or a drop in the log under picks.
     *
     * A member toggling a role over and over would write a row each time, for as long as the log is kept. Picks of the
     * same role by the same member within kFoldPicksMs are one row: it shows the latest action and how many there were.
     */
    void notePick(ServerContext& ctx, uint64_t userId, quint64 roleId, bool picked, uint64_t channel) {
        static std::mutex mutex;
        static QHash<QPair<uint64_t, quint64>, PickFold> folds;

        const auto role = ctx.roles.role(roleId);
        QJsonObject details{ {"role", QJsonObject{ {"id", QString::number(roleId)}, {"name", role ? role->name : QString()} }},
                             {"channel", QString::number(channel)} };
        const QString action = picked ? audit::PickAdd : audit::PickDrop;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        const QPair<uint64_t, quint64> key{ userId, roleId };

        // The table is locked for the lookups only, never across a write. Two picks of one pair at the same moment may
        // write a row each; the same member is one connection at a time, and a double row costs nothing.
        std::optional<PickFold> last;
        {
            std::lock_guard<std::mutex> lock(mutex);
            const auto it = folds.constFind(key);
            if (it != folds.constEnd() && now - it->atMs < kFoldPicksMs) last = *it;
        }
        if (last) {
            details["count"] = last->count + 1;
            if (ctx.userDatabase.updateAuditEntry(last->entryId, action, details)) {
                std::lock_guard<std::mutex> lock(mutex);
                folds.insert(key, PickFold{ last->entryId, now, last->count + 1 });
                return;
            }
        }

        model::AuditEntry entry;
        entry.id = generateSnowflake();
        entry.actorId = userId;
        entry.action = action;
        entry.targetKind = AuditTarget::User;
        entry.targetId = userId;
        entry.details = details;
        if (!ctx.userDatabase.appendAuditEntry(entry)) {
            qWarning() << "Audit log: could not record" << action;
            return;
        }

        std::lock_guard<std::mutex> lock(mutex);

        // Folds that ran out are forgotten, so the table is as big as the picks of the last few minutes.
        if (folds.size() >= kMaxFolds) {
            for (auto old = folds.begin(); old != folds.end();)
                old = now - old->atMs >= kFoldPicksMs ? folds.erase(old) : std::next(old);
            if (folds.size() >= kMaxFolds) folds.clear();
        }
        folds.insert(key, PickFold{ entry.id, now, 1 });
    }

    /** @return The counts of the roles on a page, as JSON. */
    QJsonObject countsOf(ServerContext& ctx, const QVector<quint64>& roleIds) {
        QJsonObject counts;
        const QHash<quint64, int> held = ctx.roles.holderCounts(roleIds);
        for (auto it = held.constBegin(); it != held.constEnd(); ++it) counts[QString::number(it.key())] = it.value();
        return counts;
    }

    /** @brief A page with the roles that are gone taken out, and what members may not pick now marked. */
    QJsonObject pageJson(ServerContext& ctx, const RoleMenu& menu) {
        QJsonArray groups;
        const QJsonArray saved = menu.toJson()["groups"].toArray();
        for (int g = 0; g < menu.groups.size(); ++g) {
            QJsonObject group = saved.at(g).toObject();
            QJsonArray roles;
            for (const RoleMenu::Entry& e : menu.groups.at(g).roles) {
                if (!ctx.roles.role(e.roleId)) continue;
                QJsonObject r{ {"id", QString::number(e.roleId)} };
                if (!e.about.isEmpty()) r["about"] = e.about;
                if (!ctx.roles.pickable(e.roleId)) r["locked"] = true;
                roles.append(r);
            }
            group["roles"] = roles;
            groups.append(group);
        }
        QJsonObject page{ {"description", menu.description}, {"groups", groups} };
        if (!menu.title.isEmpty()) page["title"] = menu.title;
        return page;
    }
}

services::RateLimiter& rolePickLimiter() {
    static services::RateLimiter limiter = services::RateLimiter::refilling(30, 60);
    return limiter;
}

void RoleMenuHandler::handleGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!ctx.roleMenus || !seesRolesChannel(ctx, r.userId, channel)) return r.fail(ErrorCode::ChannelNotFound);

    const RoleMenu menu = ctx.roleMenus->menu(channel);
    QJsonObject answer = pageJson(ctx, menu);
    answer["status"] = "success";
    answer["channelId"] = QString::number(channel);
    answer["counts"] = countsOf(ctx, menu.roleIds());

    // What the asker may do: pick once they agreed and while not timed out; edit with both permissions.
    answer["mayPick"] = !ctx.messageController.mustAgreeToRules(r.userId) && !ctx.roles.isTimedOut(r.userId);
    answer["canEdit"] = hasPermission(channelPermissions(ctx, r.userId, QString::number(channel)), ManageChannels)
                        && hasPermission(serverPermissions(ctx, r.userId), ManageRoles);
    r.ok(answer);
}

void RoleMenuHandler::handleSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    if (!ctx.roleMenus || !seesRolesChannel(ctx, r.userId, channel)) return r.fail(ErrorCode::ChannelNotFound);

    // Which roles members may hand themselves is a roles decision as much as a channel one.
    const quint64 actorPerms = serverPermissions(ctx, r.userId);
    if (!hasPermission(channelPermissions(ctx, r.userId, QString::number(channel)), ManageChannels)
        || !hasPermission(actorPerms, ManageRoles))
        return r.fail(ErrorCode::Forbidden);

    QString error;
    const RoleMenu menu = RoleMenu::fromJson(r.body, error, [](const QString& text) { return cleanName(text); });
    if (!error.isEmpty()) return r.fail(error);

    // Each role there, one members may pick now; one added here also one the actor could give by hand.
    const RoleMenu before = ctx.roleMenus->menu(channel);
    const bool owner = ctx.roles.isOwner(r.userId);
    const int top = ctx.roles.topPosition(r.userId);
    for (quint64 roleId : menu.roleIds()) {
        const auto role = ctx.roles.role(roleId);
        if (!role) return r.fail(ErrorCode::RoleNotFound, QJsonObject{{"roleId", QString::number(roleId)}});
        if (!ctx.roles.pickable(roleId)) return r.fail(ErrorCode::NotSelfAssignable, QJsonObject{{"roleId", QString::number(roleId)}});
        if (before.groupOf(roleId) < 0 && !canManageRole(top, owner, *role)) return r.fail(ErrorCode::Forbidden, QJsonObject{{"roleId", QString::number(roleId)}});
    }

    if (const QString saved = ctx.roleMenus->save(channel, menu); !saved.isEmpty()) return r.fail(saved);
    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}});

    // What changed, by role: added and taken off the page.
    QJsonArray added;
    QJsonArray removed;
    for (quint64 roleId : menu.roleIds())
        if (before.groupOf(roleId) < 0) added.append(QString::number(roleId));
    for (quint64 roleId : before.roleIds())
        if (menu.groupOf(roleId) < 0) removed.append(QString::number(roleId));
    recordAudit(ctx, r.userId, audit::ChannelRolesPage, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"groups", static_cast<int>(menu.groups.size())},
                  {"roles", static_cast<int>(menu.roleIds().size())}, {"added", added}, {"removed", removed} });

    // Everyone looking asks for the page again.
    ctx.messageController.broadcastToChannel(QJsonObject{ {"channelId", QString::number(channel)} }, MAGIC_ROLEMENU_UPDATE, channel);
}

void RoleMenuHandler::handlePick(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = idFrom(r.body["channelId"]);
    const quint64 roleId = idFrom(r.body["roleId"]);
    r.echo("channelId", QString::number(channel));
    r.echo("roleId", QString::number(roleId));
    if (channel == 0 || roleId == 0 || !r.body["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool on = r.body["on"].toBool();

    if (!r.budget(rolePickLimiter())) return;

    if (!ctx.roleMenus || !seesRolesChannel(ctx, r.userId, channel)) return r.fail(ErrorCode::ChannelNotFound);

    // Like voting: a member looks, but picks only once they have agreed to the rules.
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (ctx.roles.isTimedOut(r.userId)) return r.fail(ErrorCode::TimedOut);

    // Checked against one generation of the roles, and written only if nothing moved since. Anyone else's role change
    // moves it, a busy page's picks included, so a refusal for that alone is tried again with everything checked afresh.
    QVector<quint64> dropped;
    const auto attempt = [&]() -> QString {
        dropped.clear();
        const uint64_t checkedAt = ctx.roles.generation();
        const RoleMenu menu = ctx.roleMenus->menu(channel);
        const int g = menu.groupOf(roleId);
        if (g < 0 || !ctx.roles.role(roleId)) return text(ErrorCode::RoleNotFound);

        const QVector<quint64> held = ctx.roles.rolesOf(r.userId);
        if (on) {
            if (held.contains(roleId)) return text(ErrorCode::AlreadyHeld);

            // Asked now, whatever the flag said when the page was saved; and never one a lock leaves a channel open to.
            if (!ctx.roles.pickable(roleId)) return text(ErrorCode::NotSelfAssignable);
            if (exemptFromALock(ctx, roleId)) return text(ErrorCode::LockExempt);

            // Pick one: the new pick replaces what was held in the group. Up to N: no more than N.
            QVector<quint64> inGroup;
            for (const RoleMenu::Entry& e : menu.groups.at(g).roles)
                if (held.contains(e.roleId)) inGroup.append(e.roleId);
            const int limit = menu.limitOf(g);
            if (limit == 1) dropped = inGroup;
            else if (limit > 1 && inGroup.size() >= limit) return text(ErrorCode::GroupFull);
        } else if (!held.contains(roleId)) {
            return text(ErrorCode::NotHeld);
        }

        // The old one goes and the new one comes as one change: a refusal changes nothing, and nobody is left with neither.
        return on ? ctx.roles.swapRoles(r.userId, dropped, roleId, checkedAt)
                  : ctx.roles.swapRoles(r.userId, { roleId }, std::nullopt, checkedAt);
    };

    QString result;
    for (int tries = 0; tries < kPickTries; ++tries) {
        result = attempt();
        if (result != text(ErrorCode::RoleChanged)) break;
    }
    if (!result.isEmpty()) return r.fail(result);

    QJsonArray droppedJson;
    for (quint64 old : std::as_const(dropped)) droppedJson.append(QString::number(old));
    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}, {"roleId", QString::number(roleId)},
          {"on", on}, {"dropped", droppedJson}});

    // In the log under picks, one entry per role that changed, as a role given by hand would be; repeats fold.
    for (quint64 old : std::as_const(dropped)) notePick(ctx, r.userId, old, false, channel);
    notePick(ctx, r.userId, roleId, on, channel);

    // A picked role is a role like any other to reflexes, and also a pick.
    if (ctx.reflexes) {
        for (quint64 old : std::as_const(dropped)) {
            ctx.reflexes->roleChanged(r.userId, old, false);
            ctx.reflexes->rolePicked(r.userId, old, channel, false);
        }
        ctx.reflexes->roleChanged(r.userId, roleId, on);
        ctx.reflexes->rolePicked(r.userId, roleId, channel, on);
    }

    // Every session of theirs holds the new roles and sees what they let them see; everyone's list shows them.
    syncRolesToLiveClients(ctx, r.userId);
    ctx.messageController.sendChannelStructureToUser(r.userId);
    if (ctx.presence) ctx.presence->refreshUserList();

    // Those looking at the page see the new counts.
    QVector<quint64> changed = dropped;
    changed.append(roleId);
    ctx.messageController.broadcastToChannel(QJsonObject{ {"channelId", QString::number(channel)}, {"counts", countsOf(ctx, changed)} },
                                             MAGIC_ROLEMENU_UPDATE, channel);
}

}
