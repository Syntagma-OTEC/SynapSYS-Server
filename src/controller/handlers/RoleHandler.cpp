#include "RoleHandler.h"

#include "HandlerSupport.h"
#include "../PresenceController.h"
#include "../../network/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {
    QJsonObject parse(const std::string& message) {
        const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
        return doc.isObject() ? doc.object() : QJsonObject();
    }

    /** @brief Reads a role's editable fields from a request, over an existing role. */
    RoleDef readRole(const QJsonObject& obj, RoleDef base) {
        if (obj.contains("name"))        base.name        = cleanName(obj["name"].toString());
        if (obj.contains("color"))       base.color       = static_cast<quint32>(obj["color"].toInteger()) & 0xFFFFFF;
        if (obj.contains("permissions")) base.permissions = obj["permissions"].toString().toULongLong() & kAllPermissions;
        if (obj.contains("hoist"))       base.hoist       = obj["hoist"].toBool();
        if (obj.contains("mentionable")) base.mentionable = obj["mentionable"].toBool();
        return base;
    }
}

RoleHandler::RoleHandler(ServerContext& context)
    : ctx(context) {}

void RoleHandler::announceRoleChange(ServerContext& ctx) {
    ctx.messageController.broadcastToChannel(QJsonObject{ {"roles", ctx.roles.rolesJson()} }, MAGIC_ROLE_LIST, 0);
    // Visibility may have changed for anyone, so everyone's tree goes again.
    ctx.messageController.broadcastChannelStructure();
    if (ctx.presence) ctx.presence->refreshUserList();
}

void RoleHandler::handleManage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ROLE_MANAGE_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString action = obj["action"].toString();
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_ROLE_MANAGE_RESPONSE, 1, {{"action", action}, {"error", code}});
    };

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    if (!hasPermission(actorPerms, ManageRoles)) return refuse("FORBIDDEN");
    // Every change here is broadcast to everyone, and reordering renumbers the table.
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_ROLE_MANAGE_RESPONSE)) return;
    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    QString result;
    quint64 touched = 0;
    QString audited;
    QJsonObject auditDetails;

    if (action == QLatin1String("create")) {
        const RoleDef def = readRole(obj, RoleDef{});
        // Only what the actor holds: a role is a way to hand permissions on.
        if (!canGrant(actorPerms, def.permissions)) return refuse("CANNOT_GRANT");
        result = ctx.roles.createRole(def, &touched);
        audited = audit::RoleCreate;
        auditDetails = { {"name", def.name}, {"permissions", QString::number(def.permissions)},
                         {"color", static_cast<qint64>(def.color)}, {"hoist", def.hoist}, {"mentionable", def.mentionable} };
    } else if (action == QLatin1String("update")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return refuse("ROLE_NOT_FOUND");
        // The owner role is nobody's to manage, but its holder may give it
        // a name and a colour; the service keeps everything else fixed.
        if (existing->isOwner() ? !actorOwner : !canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");
        const RoleDef def = readRole(obj, *existing);
        // Permissions being added, not ones the role already had.
        if (!canGrant(actorPerms, def.permissions & ~existing->permissions)) return refuse("CANNOT_GRANT");
        result = ctx.roles.updateRole(def);
        touched = roleId;
        // What changed, each as from and to; nothing at all, no entry.
        if (def.name != existing->name)
            auditDetails["name"] = QJsonObject{ {"from", existing->name}, {"to", def.name} };
        if (def.permissions != existing->permissions)
            auditDetails["permissions"] = QJsonObject{ {"added", QString::number(def.permissions & ~existing->permissions)},
                                                       {"removed", QString::number(existing->permissions & ~def.permissions)} };
        if (def.color != existing->color)
            auditDetails["color"] = QJsonObject{ {"from", static_cast<qint64>(existing->color)}, {"to", static_cast<qint64>(def.color)} };
        if (def.hoist != existing->hoist) auditDetails["hoist"] = def.hoist;
        if (def.mentionable != existing->mentionable) auditDetails["mentionable"] = def.mentionable;
        if (!auditDetails.isEmpty()) {
            audited = audit::RoleUpdate;
            auditDetails["role"] = def.name;
        }
    } else if (action == QLatin1String("delete")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return refuse("ROLE_NOT_FOUND");
        if (!canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");
        result = ctx.roles.deleteRole(roleId);
        touched = roleId;
        audited = audit::RoleDelete;
        auditDetails = { {"name", existing->name} };
    } else if (action == QLatin1String("reorder")) {
        QVector<quint64> order;
        for (const QJsonValue& v : obj["order"].toArray()) {
            const quint64 id = v.toString().toULongLong();
            if (id == 0 || order.contains(id)) return refuse("INVALID_FORMAT");
            const auto existing = ctx.roles.role(id);
            if (!existing) return refuse("ROLE_NOT_FOUND");
            // The listed roles swap among the slots they already hold, all of
            // which are below the actor, so nothing rises above them.
            if (!canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");
            order.append(id);
        }
        if (order.isEmpty()) return refuse("INVALID_FORMAT");
        result = ctx.roles.reorder(order);
        audited = audit::RoleReorder;
    } else {
        return refuse("UNKNOWN_ACTION");
    }

    if (!result.isEmpty()) return refuse(result.toLatin1().constData());
    if (!audited.isEmpty())
        recordAudit(ctx, actorId, audited, audited == audit::RoleReorder ? AuditTarget::None : AuditTarget::Role,
              audited == audit::RoleReorder ? 0 : touched, auditDetails);

    qInfo() << client.user.username() << "changed roles:" << action << (touched ? QString::number(touched) : QString());
    secureLayer->sendSecure(clientSocket, MAGIC_ROLE_MANAGE_RESPONSE, 0,
                            {{"status", "success"}, {"action", action}, {"roleId", QString::number(touched)}});
    announceRoleChange(ctx);
}

void RoleHandler::handleSettingsRequest(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, Administrator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_RESPONSE, 0,
                            {{"status", "success"}, {"settings", ctx.services.settings.describe()}});
}

void RoleHandler::handleSettingsUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, Administrator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.queryLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_SETTINGS_UPDATE_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString name = obj.value("name").toString();
    // A whole number, said as one: 50.5 and "50" are not.
    const QJsonValue given = obj.value("value");
    const double asked = given.toDouble(-1);
    if (!given.isDouble() || asked != static_cast<double>(static_cast<int>(asked))) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    int previous = 0;
    if (!ctx.services.settings.set(name, static_cast<int>(asked), &previous)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    if (previous != static_cast<int>(asked)) {
        recordAudit(ctx, actorId, audit::SettingsUpdate, AuditTarget::None, 0,
                    { {"name", name}, {"from", previous}, {"to", static_cast<int>(asked)} });
        ctx.messageController.broadcastLimits(ctx.services.settings.values());
    }
    secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 0,
                            {{"status", "success"}, {"settings", ctx.services.settings.describe()}});
}

void RoleHandler::handleInviteCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_CREATE_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, CreateInvites)) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // Each code minted rewrites the invite file.
    if (!requestBudget(ctx.services.queryLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_CREATE_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    int hours = obj["hours"].toInt(72);
    if (hours < 1 || hours > 720) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QString code = ctx.services.invites.generate(hours);
    // How long it lasts, never the code: whoever reads the log could register with it.
    recordAudit(ctx, actorId, audit::InviteCreate, AuditTarget::Invite, 0, { {"hours", hours} });
    qInfo() << client.user.username() << "created an invite code, valid" << hours << "h";
    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 0, {
        {"status", "success"},
        {"code", code},
        {"expiresAt", QDateTime::currentDateTimeUtc().addSecs(qint64(hours) * 3600).toString(Qt::ISODate)}
    });
}

}
