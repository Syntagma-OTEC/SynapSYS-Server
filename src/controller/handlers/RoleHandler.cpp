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
        if (obj.contains("name"))        base.name        = stripFormatChars(obj["name"].toString()).trimmed();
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

    if (action == QLatin1String("create")) {
        const RoleDef def = readRole(obj, RoleDef{});
        // Only what the actor holds: a role is a way to hand permissions on.
        if (!canGrant(actorPerms, def.permissions)) return refuse("CANNOT_GRANT");
        result = ctx.roles.createRole(def, &touched);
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
    } else if (action == QLatin1String("delete")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return refuse("ROLE_NOT_FOUND");
        if (!canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");
        result = ctx.roles.deleteRole(roleId);
        touched = roleId;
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
    } else {
        return refuse("UNKNOWN_ACTION");
    }

    if (!result.isEmpty()) return refuse(result.toLatin1().constData());

    qInfo() << client.user.username() << "changed roles:" << action << (touched ? QString::number(touched) : QString());
    secureLayer->sendSecure(clientSocket, MAGIC_ROLE_MANAGE_RESPONSE, 0,
                            {{"status", "success"}, {"action", action}, {"roleId", QString::number(touched)}});
    announceRoleChange(ctx);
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
    qInfo() << client.user.username() << "created an invite code, valid" << hours << "h";
    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 0, {
        {"status", "success"},
        {"code", code},
        {"expiresAt", QDateTime::currentDateTimeUtc().addSecs(qint64(hours) * 3600).toString(Qt::ISODate)}
    });
}

}
