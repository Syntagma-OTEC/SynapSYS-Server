#include "src/handlers/admin/TemplateHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/admin/RoleHandler.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/model/Template.h"
#include "src/shared/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <atomic>
#include <mutex>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    /**
     * @brief One import at a time, server-wide.
     *
     * Each is checked against the server as it stands, which a second one
     * running alongside would change underneath it.
     */
    std::mutex importMutex;

    /** @brief When the last import went through, in ms since the epoch. */
    std::atomic<qint64> lastImportAt{0};

    /** @brief How long after one import the next may start. */
    constexpr qint64 kPauseMs = 30 * 1000;

    /** @return The client id a reference goes by in a channel batch. */
    QString clientId(const QString& ref) {
        return QStringLiteral("temp-") + ref;
    }

    /** @brief The server's categories and channels as they are now. */
    struct Structure {
        QVector<uint64_t> categories;
        QStringList names;          ///< The categories' names, which are unique.
        int channels = 0;
    };

    Structure structureOf(ServerContext& ctx) {
        Structure out;
        for (const QJsonValue& v : ctx.messageController.returnChannelStructure()) {
            const QJsonObject category = v.toObject();
            out.categories.append(category["id"].toString().toULongLong());
            out.names.append(category["name"].toString());
            out.channels += category["channels"].toArray().size();
        }
        return out;
    }

    /** @brief The same test RoleService makes of a role's name. */
    bool validRoleName(const QString& name) {
        return !name.isEmpty() && name.size() <= kRoleNameMaxLength && name == name.trimmed()
            && !name.startsWith(QLatin1Char('@'));
    }

    /**
     * @brief Cleans every name in a plan and checks it against the server.
     * @return Empty when the plan fits, else the refusal to send: its error and anything it names.
     */
    QJsonObject check(ServerContext& ctx, tmpl::Plan& plan, const Structure& now, bool replaceAllowed) {
        if (ctx.roles.roles().size() + plan.roles.size() > kMaxRoles) return { {"error", "TOO_MANY_ROLES"} };

        // Kept in the audit log: cleaned like every other name the server keeps.
        plan.name = cleanName(plan.name);

        // Unique, as the server compares them: cleaned, and regardless of case.
        QSet<QString> seen;
        for (tmpl::PlanRole& role : plan.roles) {
            role.name = cleanName(role.name);
            if (!validRoleName(role.name)) return { {"error", "INVALID_NAME"}, {"name", role.name} };

            const QString folded = role.name.toCaseFolded();
            if (seen.contains(folded) || ctx.roles.roleByName(role.name)) return { {"error", "NAME_TAKEN"}, {"name", role.name} };
            seen.insert(folded);
        }

        // A category's name is its own on the server. What replacing removes
        // steps aside for the new ones, so only adding can collide with it.
        const bool replace = plan.mode == tmpl::Mode::Replace;
        QSet<QString> categoryNames;
        for (tmpl::PlanCategory& category : plan.categories) {
            category.name = cleanName(category.name);
            if (category.name.isEmpty() || category.name.size() > tmpl::kMaxNameChars) return { {"error", "INVALID_FORMAT"} };
            if (categoryNames.contains(category.name) || (!replace && now.names.contains(category.name)))
                return { {"error", "NAME_TAKEN"}, {"name", category.name}, {"kind", "category"} };
            categoryNames.insert(category.name);
        }

        bool rules = false;
        for (tmpl::PlanChannel& channel : plan.channels) {
            channel.name = cleanName(channel.name);
            if (channel.name.isEmpty() || channel.name.size() > tmpl::kMaxNameChars) return { {"error", "INVALID_FORMAT"} };
            rules = rules || channel.type == ChannelType::Rules;
        }

        // What the server holds afterwards: what replacing removes is gone by then.
        const int categories = plan.categories.size() + (replace ? 0 : now.categories.size());
        const int channels = plan.channels.size() + (replace ? 0 : now.channels);
        if (categories > tmpl::kMaxServerCategories || channels > tmpl::kMaxServerChannels) return { {"error", "TOO_MANY_CHANNELS"} };

        if (replace && !replaceAllowed) return { {"error", "REPLACE_NOT_ALLOWED"} };
        if (rules && !replace && ctx.messageController.rulesChannelId() != 0) return { {"error", "RULES_EXISTS"} };
        return {};
    }

    /**
     * @brief The set_permissions operations for one category's or channel's overwrites.
     *
     * @param meaningful The bits that mean something where they land: a
     *        channel's kind ignores some, and an overwrite holding those could
     *        never be changed or cleared again by hand.
     */
    void appendOverwrites(QJsonArray& ops, const QString& ref, bool category, const QVector<tmpl::PlanOverwrite>& overwrites,
                          const QHash<QString, quint64>& roleIds, quint64 meaningful = kChannelPermissions) {
        for (const tmpl::PlanOverwrite& w : overwrites) {
            const quint64 roleId = w.role == tmpl::everyoneRef() ? kEveryoneRoleId : roleIds.value(w.role);
            const quint64 allow = w.allow & meaningful;
            const quint64 deny = w.deny & meaningful;
            const Overwrite entry{ roleId, allow, deny, false, w.required && roleId != kEveryoneRoleId };
            if (entry.empty()) continue;

            QJsonObject op = entry.toJson();
            op["type"] = "set_permissions";
            op["kind"] = category ? "category" : "channel";
            op["client_id"] = clientId(ref);
            ops.append(op);
        }
    }

    /** @brief Renames categories, without an audit entry each. */
    bool renameCategories(ServerContext& ctx, const QHash<uint64_t, QString>& names) {
        if (names.isEmpty()) return true;

        QJsonArray ops;
        for (auto it = names.cbegin(); it != names.cend(); ++it)
            ops.append(QJsonObject{ {"type", "update_category"}, {"id", QString::number(it.key())}, {"name", it.value()} });

        QHash<QString, uint64_t> unused;
        QString error;
        std::vector<AuditEntry> unrecorded;
        if (ctx.messageController.applyChannelBatch(ops, unused, error, &unrecorded)) return true;

        qWarning() << "Template import: categories could not be renamed:" << error;
        return false;
    }

    /** @brief Deletes categories, and the channels in them, without an audit entry each. */
    bool deleteCategories(ServerContext& ctx, const QVector<uint64_t>& ids) {
        if (ids.isEmpty()) return true;

        QJsonArray ops;
        for (uint64_t id : ids) ops.append(QJsonObject{ {"type", "delete_category"}, {"id", QString::number(id)} });

        QHash<QString, uint64_t> unused;
        QString error;
        std::vector<AuditEntry> unrecorded;
        if (ctx.messageController.applyChannelBatch(ops, unused, error, &unrecorded)) return true;

        qWarning() << "Template import: categories could not be removed:" << error;
        return false;
    }
}

TemplateHandler::TemplateHandler(ServerContext& context)
    : ctx(context) {}

void TemplateHandler::handleState(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_TEMPLATE_STATE_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_TEMPLATE_STATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_TEMPLATE_STATE_RESPONSE)) return;

    secureLayer->sendSecure(clientSocket, MAGIC_TEMPLATE_STATE_RESPONSE, 0,
                            {{"status", "success"}, {"replaceAllowed", !ctx.messageController.holdsChannelContent()}});
}

void TemplateHandler::handleImport(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_TEMPLATE_IMPORT_RESPONSE)) return;

    const auto refuse = [&](QJsonObject answer) {
        secureLayer->sendSecure(clientSocket, MAGIC_TEMPLATE_IMPORT_RESPONSE, 1, answer);
    };

    // The whole shape of the server in one request: its owner's alone.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actorId)) return refuse({ {"error", "FORBIDDEN"} });
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(actorId), clientSocket, secureLayer, MAGIC_TEMPLATE_IMPORT_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const auto parsed = doc.isObject() ? tmpl::Plan::fromJson(doc.object()) : std::nullopt;
    if (!parsed) return refuse({ {"error", "INVALID_FORMAT"} });
    tmpl::Plan plan = *parsed;

    std::unique_lock<std::mutex> lock(importMutex, std::try_to_lock);
    if (!lock.owns_lock()) return refuse({ {"error", "IMPORT_BUSY"} });

    // Everything that can be refused is, before the first write; what is wrong
    // with the plan is said before that it came too soon.
    const Structure before = structureOf(ctx);
    const bool replace = plan.mode == tmpl::Mode::Replace;
    const QJsonObject refusal = check(ctx, plan, before, !replace || !ctx.messageController.holdsChannelContent());
    if (!refusal.isEmpty()) return refuse(refusal);

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 wait = lastImportAt.load() + kPauseMs - now;
    if (wait > 0) return refuse({ {"error", "IMPORT_TOO_SOON"}, {"retryAfterSeconds", static_cast<int>((wait + 999) / 1000)} });

    // What has been made so far, so that a failure takes it all back.
    QHash<QString, quint64> roleIds;
    QVector<quint64> madeRoles;
    QHash<QString, uint64_t> items;
    QHash<uint64_t, QString> setAside;
    const RoleDef everyoneBefore = ctx.roles.role(kEveryoneRoleId).value_or(everyoneRole());
    bool everyoneChanged = false;

    const auto undo = [&] {
        QVector<uint64_t> madeCategories;
        for (const tmpl::PlanCategory& c : plan.categories)
            if (items.contains(clientId(c.ref))) madeCategories.append(items.value(clientId(c.ref)));
        deleteCategories(ctx, madeCategories);
        renameCategories(ctx, setAside);

        for (quint64 id : std::as_const(madeRoles)) ctx.roles.deleteRole(id);
        if (everyoneChanged) ctx.roles.updateRole(everyoneBefore);
        RoleHandler::announceRoleChange(ctx);
    };

    const auto fail = [&](const QString& code) {
        undo();
        refuse({ {"error", code} });
    };

    // The roles, in their order and above every role there was: nobody below
    // the owner can touch them until they are given out.
    if (!plan.roles.isEmpty()) {
        QVector<RoleDef> defs;
        for (const tmpl::PlanRole& r : std::as_const(plan.roles)) {
            RoleDef def;
            def.name = r.name;
            def.color = r.color;
            def.permissions = r.permissions;
            def.hoist = r.hoist;
            def.mentionable = r.mentionable;
            def.divider = r.divider;
            defs.append(def);
        }

        const QString error = ctx.roles.createRoles(defs, &madeRoles);
        if (!error.isEmpty()) return fail(error);
        for (int i = 0; i < plan.roles.size(); ++i) roleIds.insert(plan.roles[i].ref, madeRoles[i]);
    }

    if (plan.everyone) {
        RoleDef everyone = everyoneBefore;
        everyone.permissions = *plan.everyone;
        const QString error = ctx.roles.updateRole(everyone);
        if (!error.isEmpty()) return fail(error);
        everyoneChanged = true;
    }

    // A server has one Rules channel. When replacing, the old one holds
    // nothing, and goes first to make room for the template's.
    const bool newRules = std::any_of(plan.channels.cbegin(), plan.channels.cend(),
                                      [](const tmpl::PlanChannel& c) { return c.type == ChannelType::Rules; });
    const uint64_t oldRules = ctx.messageController.rulesChannelId();
    if (replace && newRules && oldRules != 0) {
        QHash<QString, uint64_t> unused;
        QString error;
        std::vector<AuditEntry> unrecorded;
        const QJsonArray ops{ QJsonObject{ {"type", "delete_channel"}, {"id", QString::number(oldRules)} } };
        if (!ctx.messageController.applyChannelBatch(ops, unused, error, &unrecorded)) return fail(QStringLiteral("IMPORT_FAILED"));
    }

    // An old category named like a new one steps aside under a name of its
    // own until it goes, after the new ones stand; a failure gives it back.
    if (replace) {
        QSet<QString> incoming;
        for (const tmpl::PlanCategory& c : std::as_const(plan.categories)) incoming.insert(c.name);

        QHash<uint64_t, QString> aside;
        for (int i = 0; i < before.categories.size(); ++i) {
            if (!incoming.contains(before.names[i])) continue;
            aside.insert(before.categories[i], before.names[i].left(70) + QStringLiteral(" (") + QString::number(before.categories[i]) + QLatin1Char(')'));
            setAside.insert(before.categories[i], before.names[i]);
        }
        if (!renameCategories(ctx, aside)) return fail(QStringLiteral("IMPORT_FAILED"));
    }

    // The categories, then the channels in order, each landing at the end of
    // its category: the order made is the order shown.
    QJsonArray ops;
    for (const tmpl::PlanCategory& c : std::as_const(plan.categories)) {
        ops.append(QJsonObject{ {"type", "create_category"}, {"client_id", clientId(c.ref)}, {"name", c.name} });
        appendOverwrites(ops, c.ref, true, c.overwrites, roleIds);
    }
    QHash<QString, QVector<tmpl::PlanOverwrite>> categorySets;
    for (const tmpl::PlanCategory& c : std::as_const(plan.categories)) categorySets.insert(c.ref, c.overwrites);

    for (const tmpl::PlanChannel& c : std::as_const(plan.channels)) {
        // Made synced with its category, which is all a synced one needs.
        ops.append(QJsonObject{ {"type", "create_channel"}, {"client_id", clientId(c.ref)}, {"name", c.name},
                                {"category_id", clientId(c.category)}, {"channel_type", channelTypeKey(c.type)} });
        if (c.synced) continue;

        // A set of its own: the category's copy, less what the channel does not say, with what it does.
        const quint64 meaningful = permissionsIn(c.type, kChannelPermissions);
        ops.append(QJsonObject{ {"type", "detach_permissions"}, {"client_id", clientId(c.ref)} });
        for (const tmpl::PlanOverwrite& inherited : categorySets.value(c.category)) {
            const auto said = std::find_if(c.overwrites.cbegin(), c.overwrites.cend(),
                                           [&](const tmpl::PlanOverwrite& w) { return w.role == inherited.role; });
            if (said != c.overwrites.cend() && ((said->allow | said->deny) & meaningful) != 0) continue;

            const quint64 roleId = inherited.role == tmpl::everyoneRef() ? kEveryoneRoleId : roleIds.value(inherited.role);
            ops.append(QJsonObject{ {"type", "clear_permissions"}, {"kind", "channel"}, {"client_id", clientId(c.ref)},
                                    {"roleId", QString::number(roleId)} });
        }
        appendOverwrites(ops, c.ref, false, c.overwrites, roleIds, meaningful);
    }

    // One entry for the whole import, not one for each of its hundreds of steps.
    QString error;
    std::vector<AuditEntry> unrecorded;
    if (!ctx.messageController.applyChannelBatch(ops, items, error, &unrecorded)) {
        qWarning() << "Template import failed:" << error;
        return fail(QStringLiteral("IMPORT_FAILED"));
    }

    // Only now that the new ones stand does the old structure go.
    int replaced = 0;
    if (replace) {
        QVector<uint64_t> old = before.categories;
        deleteCategories(ctx, old);
        replaced = old.size();
    }

    lastImportAt.store(QDateTime::currentMSecsSinceEpoch());
    lock.unlock();

    recordAudit(ctx, actorId, audit::SettingsTemplateImport, AuditTarget::None, 0, {
        {"template", plan.name}, {"mode", replace ? "replace" : "add"},
        {"roles", static_cast<int>(plan.roles.size())}, {"categories", static_cast<int>(plan.categories.size())},
        {"channels", static_cast<int>(plan.channels.size())}, {"everyone", everyoneChanged}, {"replaced", replaced},
    });

    // Which id each reference was given, for the client to finish what is sealed.
    QJsonObject roleMap, categoryMap, channelMap;
    for (auto it = roleIds.cbegin(); it != roleIds.cend(); ++it) roleMap[it.key()] = QString::number(it.value());
    for (const tmpl::PlanCategory& c : std::as_const(plan.categories)) categoryMap[c.ref] = QString::number(items.value(clientId(c.ref)));
    for (const tmpl::PlanChannel& c : std::as_const(plan.channels)) channelMap[c.ref] = QString::number(items.value(clientId(c.ref)));

    secureLayer->sendSecure(clientSocket, MAGIC_TEMPLATE_IMPORT_RESPONSE, 0, {
        {"status", "success"}, {"roles", roleMap}, {"categories", categoryMap}, {"channels", channelMap}, {"replaced", replaced},
    });

    // After the answer, so the owner's client knows the ids before the tree that holds them.
    RoleHandler::announceRoleChange(ctx);
}

}
