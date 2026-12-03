#include "src/handlers/admin/RoleHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/services/PresenceController.h"
#include "src/shared/SecureProtocol.h"
#include "src/model/Expressions.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/GifSanitizer.h"
#include "src/utils/ImageUtils.h"
#include "src/utils/UploadedPicture.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QRegularExpression>
#include <QJsonDocument>
#include <QJsonObject>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {
    using synapsys::json::parseObject;

    /** @brief Reads a role's editable fields from a request, over an existing role. */
    RoleDef readRole(const QJsonObject& obj, RoleDef base) {
        if (obj.contains("name"))        base.name        = cleanName(obj["name"].toString());
        if (obj.contains("color"))       base.color       = static_cast<quint32>(obj["color"].toInteger()) & 0xFFFFFF;
        if (obj.contains("permissions")) base.permissions = obj["permissions"].toString().toULongLong() & kAllPermissions;
        if (obj.contains("hoist"))       base.hoist       = obj["hoist"].toBool();
        if (obj.contains("mentionable")) base.mentionable = obj["mentionable"].toBool();
        if (obj.contains("selfAssignable")) base.selfAssignable = obj["selfAssignable"].toBool();
        return base;
    }
}

namespace {
    namespace ex = synapsys::model::expressions;

    /** @brief Everyone's list of the server's emoji and stickers, as it is now. */
    QJsonArray expressionList(ServerContext& ctx) {
        QJsonArray out;
        for (const auto& e : ctx.userDatabase.expressions()) out.append(e.toJson());
        return out;
    }

    enum class Picture { Ok, TooLarge, Invalid };

    /**
     * @brief Replaces an uploaded picture with what may be stored in its place.
     * @param animated Set to whether it is a GIF.
     */
    Picture normalizeExpression(QString& base64, ex::Kind kind, bool& animated) {
        const qint64 maxBytes = ex::maxBytesOf(kind);
        const int edge = ex::edgeOf(kind);
        if (base64.size() > base64Size(maxBytes)) return Picture::TooLarge;
        const auto result = QByteArray::fromBase64Encoding(base64.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!result || result.decoded.isEmpty()) return Picture::Invalid;

        if (synapsys::gif::looksLikeGif(result.decoded)) {
            QByteArray rebuilt;
            if (!synapsys::gif::sanitize(result.decoded, edge, edge, rebuilt)) return Picture::Invalid;
            if (rebuilt.size() > maxBytes) return Picture::TooLarge;
            animated = true;
            base64 = QString::fromLatin1(rebuilt.toBase64());
            return Picture::Ok;
        }

        QString normalized;
        if (!normalizeExpressionBase64(base64, edge, normalized)) return Picture::Invalid;
        if (normalized.size() > base64Size(maxBytes)) return Picture::TooLarge;
        animated = false;
        base64 = normalized;
        return Picture::Ok;
    }

    /** @brief The setting that bounds how many of one kind there may be. */
    QString slotSetting(ex::Kind kind, bool animated) {
        if (kind == ex::Kind::Sticker) return ex::kMaxStickersSetting;
        return animated ? ex::kMaxAnimatedEmojiSetting : ex::kMaxStillEmojiSetting;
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

    const QJsonObject obj = parseObject(message);
    const QString action = obj["action"].toString();
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_ROLE_MANAGE_RESPONSE, 1, {{"action", action}, {"error", code}});
    };

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    if (!hasPermission(actorPerms, ManageRoles)) return refuse("FORBIDDEN");

    // Every change here is broadcast to everyone, and reordering renumbers the table.
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(actorId), clientSocket, secureLayer, MAGIC_ROLE_MANAGE_RESPONSE)) return;

    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    QString result;
    quint64 touched = 0;
    QVector<uint64_t> formerHolders;
    QString audited;
    QJsonObject auditDetails;

    if (action == QLatin1String("create")) {
        if (obj.contains("divider") && !obj["divider"].isBool()) return refuse("INVALID_FORMAT");

        RoleDef def = readRole(obj, RoleDef{});
        def.divider = obj["divider"].toBool();

        // A divider gives nothing; the service makes sure of it whatever came.
        if (def.divider) {
            RoleDef bare;
            bare.name = def.name;
            bare.divider = true;
            def = bare;
        }

        // Only what the actor holds: a role is a way to hand permissions on.
        if (!canGrant(actorPerms, def.permissions)) return refuse("CANNOT_GRANT");
        result = ctx.roles.createRole(def, &touched);
        audited = audit::RoleCreate;
        auditDetails = { {"name", def.name}, {"permissions", QString::number(def.permissions)},
                         {"color", static_cast<qint64>(def.color)}, {"hoist", def.hoist}, {"mentionable", def.mentionable} };
        if (def.divider) auditDetails["divider"] = true;
    } else if (action == QLatin1String("update")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return refuse("ROLE_NOT_FOUND");
        // The owner role is nobody's to manage, but its holder may give it
        // a name and a colour; the service keeps everything else fixed.
        if (existing->isOwner() ? !actorOwner : !canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");

        // A divider takes a new name and nothing else, so nothing else is read or logged.
        RoleDef def = *existing;
        if (existing->divider) {
            if (obj.contains("name")) def.name = cleanName(obj["name"].toString());
        } else {
            def = readRole(obj, *existing);
        }

        // Permissions being added, not ones the role already had.
        if (!canGrant(actorPerms, def.permissions & ~existing->permissions)) return refuse("CANNOT_GRANT");

        if (obj.contains("selfAssignable") && !obj["selfAssignable"].isBool()) return refuse("INVALID_FORMAT");
        result = ctx.roles.updateRole(def, &*existing);
        touched = roleId;

        // Whether members may pick it now: as asked, or no longer because it was given more.
        const auto stored = ctx.roles.role(roleId);
        const bool picks = stored && stored->selfAssignable;
        if (result.isEmpty() && picks != existing->selfAssignable) auditDetails["selfAssignable"] = picks;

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

        // Its denying overwrites go with it, for everyone who held it.
        if (!mayApplyOverwritesOf(ctx, actorId, roleId, false)) return refuse("CANNOT_GRANT");

        result = ctx.roles.deleteRole(roleId);
        touched = roleId;
        audited = audit::RoleDelete;
        auditDetails = { {"name", existing->name} };
    } else if (action == QLatin1String("to_divider")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return refuse("ROLE_NOT_FOUND");
        if (!canManageRole(actorTop, actorOwner, *existing)) return refuse("FORBIDDEN");
        if (!obj["name"].isString()) return refuse("INVALID_FORMAT");

        const QString name = cleanName(obj["name"].toString());
        result = ctx.roles.toDivider(roleId, name, &formerHolders);
        touched = roleId;

        audited = audit::RoleUpdate;
        auditDetails = { {"role", name}, {"divider", true}, {"holders", formerHolders.size()} };
        if (name != existing->name) auditDetails["name"] = QJsonObject{ {"from", existing->name}, {"to", name} };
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

    // Whoever held a role that became a divider holds it no more.
    for (uint64_t holder : std::as_const(formerHolders)) syncRolesToLiveClients(ctx, holder);

    announceRoleChange(ctx);
}

void RoleHandler::handleSettingsRequest(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    // Only while the session stands: one being ended (banned, kicked, its password
    // changed) is out of the clients at once, though its last frames may still arrive.
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SETTINGS_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, Administrator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_RESPONSE, 0,
                            {{"status", "success"}, {"settings", ctx.services.settings.describe()}});
}

void RoleHandler::handleSettingsUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SETTINGS_UPDATE_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, Administrator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_SETTINGS_UPDATE_RESPONSE)) return;

    const QJsonObject obj = parseObject(message);
    const QString name = obj.value("name").toString();

    // What lets reflexes make channels is the owner's alone: it is a way to add channels without holding Manage Channels.
    if (name.startsWith(QLatin1String("reflexChannel")) && !ctx.roles.isOwner(actorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_SETTINGS_UPDATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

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

void RoleHandler::handleServerProfileUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    constexpr quint32 kAnswer = MAGIC_SERVER_PROFILE_UPDATE_RESPONSE;
    if (!requireLogin(ctx, clientSocket, secureLayer, kAnswer)) return;

    // How the server presents itself to everyone, before they have signed in too: the owner's alone.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actorId)) {
        secureLayer->sendSecure(clientSocket, kAnswer, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.limiters[app::Limit::Profile], QString::number(actorId), clientSocket, secureLayer, kAnswer)) return;

    const QJsonObject obj = parseObject(message);
    const auto refuse = [&](const char* error) { secureLayer->sendSecure(clientSocket, kAnswer, 1, {{"error", error}}); };
    for (const char* key : { "name", "motd", "picture", "still" })
        if (obj.contains(QLatin1String(key)) && !obj.value(QLatin1String(key)).isString()) return refuse("INVALID_FORMAT");

    const auto now = ctx.services.profile.current();
    using services::ServerProfile;

    // One line each, nothing invisible in them, within bounds.
    QString name = now->name;
    if (obj.contains("name")) {
        name = cleanName(obj.value("name").toString());
        if (name.size() < ServerProfile::kMinName || name.size() > ServerProfile::kMaxName) return refuse("NAME_INVALID");
    }
    QString motd = now->motd;
    if (obj.contains("motd")) {
        motd = cleanName(obj.value("motd").toString());
        if (motd.size() > ServerProfile::kMaxMotd) return refuse("MOTD_TOO_LONG");
    }

    // The picture: kept, taken away (""), or a new one made by the server: a still PNG, or a GIF with its first frame.
    QByteArray icon = now->icon;
    QByteArray animated = now->animated;
    if (obj.contains("picture")) {
        QString upload = obj.value("picture").toString();
        if (upload.isEmpty()) {
            icon.clear();
            animated.clear();
        } else {
            bool isGif = false;
            const picture::Result made = picture::normalize(upload, picture::avatar(), &isGif);
            if (made != picture::Result::Ok) return refuse(made == picture::Result::TooLarge ? "PICTURE_TOO_LARGE" : "PICTURE_INVALID");

            QString still = isGif ? obj.value("still").toString() : upload;
            if (isGif) {
                // Its still frame is what is sent before sign-in: a PNG the server makes, like any still picture.
                bool stillIsGif = false;
                if (still.isEmpty()) return refuse("PICTURE_INVALID");
                const picture::Result stillMade = picture::normalize(still, picture::avatar(), &stillIsGif);
                if (stillMade != picture::Result::Ok || stillIsGif)
                    return refuse(stillMade == picture::Result::TooLarge ? "PICTURE_TOO_LARGE" : "PICTURE_INVALID");
            }

            icon = QByteArray::fromBase64(still.toLatin1());
            animated = isGif ? QByteArray::fromBase64(upload.toLatin1()) : QByteArray();
            if (icon.size() > ServerProfile::kMaxIconBytes) return refuse("PICTURE_TOO_LARGE");
        }
    }

    const bool nameChanged = name != now->name;
    const bool motdChanged = motd != now->motd;
    const bool pictureChanged = icon != now->icon || animated != now->animated;
    if (nameChanged || motdChanged || pictureChanged) {
        if (!ctx.services.profile.store(name, motd, icon, animated)) return refuse("ACTION_FAILED");

        // Linked servers show the new name and icon on their members' badges.
        if (ctx.plexusDm) ctx.plexusDm->serverProfileChanged();

        QJsonObject details;
        if (nameChanged) {
            details["from"] = now->name;
            details["to"] = name;
        }
        if (motdChanged) details["motd"] = true;
        if (pictureChanged) details["picture"] = icon.isEmpty() ? QStringLiteral("removed") : QStringLiteral("set");
        recordAudit(ctx, actorId, audit::SettingsServerProfile, AuditTarget::None, 0, details);

        // Everyone online at once; the still picture only when it changed (up to 256 KB to each of them), the
        // animated one asked for by its hash.
        const auto saved = ctx.services.profile.current();
        QJsonObject changed{ {"name", saved->name}, {"motd", saved->motd}, {"animated", saved->animatedHash} };
        if (pictureChanged) changed["icon"] = saved->iconBase64;
        ctx.messageController.broadcastServerProfile(changed);
    }

    secureLayer->sendSecure(clientSocket, kAnswer, 0, {{"status", "success"}});
}

void RoleHandler::handleServerPictureRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    constexpr quint32 kAnswer = MAGIC_SERVER_PICTURE_RESPONSE;
    if (!requireLogin(ctx, clientSocket, secureLayer, kAnswer)) return;
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(client.user.userId()), clientSocket, secureLayer, kAnswer)) return;

    // Only the picture there is now: a hash from before a save gets nothing.
    const QString hash = parseObject(message).value("hash").toString();
    const auto now = ctx.services.profile.current();
    if (hash.isEmpty() || now->animated.isEmpty() || hash != now->animatedHash) {
        secureLayer->sendSecure(clientSocket, kAnswer, 1, {{"error", "NOT_FOUND"}, {"hash", hash.left(128)}});
        return;
    }

    // Once a connection: a client keeps what it was sent, and asking again and again would make this server send
    // up to a megabyte each time.
    if (client.servedPictureHash == hash) {
        secureLayer->sendSecure(clientSocket, kAnswer, 1, {{"error", "ALREADY_SENT"}, {"hash", hash}});
        return;
    }
    client.servedPictureHash = hash;
    secureLayer->sendSecure(clientSocket, kAnswer, 0, {{"hash", hash}, {"gif", QString::fromLatin1(now->animated.toBase64())}});
}

void RoleHandler::handleInviteCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_CREATE_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, CreateInvites)) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // Each code minted rewrites the invite file.
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_CREATE_RESPONSE)) return;

    const QJsonObject obj = parseObject(message);
    int hours = obj["hours"].toInt(72);
    if (hours < 1 || hours > 720) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QString code = ctx.services.invites.generate(hours, QString::number(actorId));
    if (code.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 1, {{"error", "TOO_MANY_INVITES"}});
        return;
    }

    // How long it lasts, never the code: whoever reads the log could register with it.
    recordAudit(ctx, actorId, audit::InviteCreate, AuditTarget::Invite, 0, { {"hours", hours} });
    qInfo() << client.user.username() << "created an invite code, valid" << hours << "h";

    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_CREATE_RESPONSE, 0, {
        {"status", "success"},
        {"code", code},
        {"expiresAt", QDateTime::currentDateTimeUtc().addSecs(qint64(hours) * 3600).toString(Qt::ISODate)}
    });
    broadcastInvites(ctx);
}

void RoleHandler::handleInviteList(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_LIST_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, CreateInvites)) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_LIST_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_LIST_RESPONSE)) return;

    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_LIST_RESPONSE, 0, {{"status", "success"}, {"invites", liveInvitesJson(ctx)}});
}

void RoleHandler::handleInviteRevoke(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_REVOKE_RESPONSE)) return;
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_REVOKE_RESPONSE, 1, {{"error", error}});
    };

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, CreateInvites)) { fail("FORBIDDEN"); return; }

    // Each one rewrites the invite file.
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_REVOKE_RESPONSE)) return;

    // A code is nine letters and a dash; anything else names none.
    const QString code = parseObject(message)["code"].toString();
    static const QRegularExpression shape(QStringLiteral("\\A[A-Z0-9]{4}-[A-Z0-9]{5}\\z"));
    if (!shape.match(code).hasMatch()) { fail("INVALID_FORMAT"); return; }

    // Whoever made a code withdraws it; so does someone above them, and the owner and administrators any.
    // A code of the console's, made by nobody, is for those last alone.
    const auto creator = ctx.services.invites.creatorOf(code);
    if (!creator) { fail("INVITE_INVALID"); return; }

    const uint64_t creatorId = creator->toULongLong();
    const bool sees = ctx.roles.isOwner(actorId) || hasServerPermission(ctx, actorId, Administrator);
    if (!sees && creatorId != actorId && (creatorId == 0 || !mayModerateAuthor(ctx, actorId, creatorId))) { fail("FORBIDDEN"); return; }

    if (!ctx.services.invites.revoke(code)) { fail("INVITE_INVALID"); return; }

    // Never the code itself: whoever reads the log could not use it now, but it says nothing they need.
    // Whose it was is on the record, unless it was nobody's.
    QJsonObject detail;
    if (creatorId != 0) detail["member"] = QJsonObject{ {"id", QString::number(creatorId)} };
    recordAudit(ctx, actorId, audit::InviteRevoke, AuditTarget::Invite, 0, detail);
    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_REVOKE_RESPONSE, 0, {{"status", "success"}, {"code", code}});
    broadcastInvites(ctx);
}

void RoleHandler::handleInvitePause(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_PAUSE_RESPONSE)) return;
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_PAUSE_RESPONSE, 1, {{"error", error}});
    };

    // Stopping registration is a raid measure: for whoever may ban.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, BanMembers)) { fail("FORBIDDEN"); return; }
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_PAUSE_RESPONSE)) return;

    const QJsonObject obj = parseObject(message);
    const QString action = obj["action"].toString();

    if (action == QLatin1String("resume")) {
        if (!ctx.services.invitePause.resume()) { fail("NOT_PAUSED"); return; }

        ctx.services.scheduler.cancel(QStringLiteral("invite-pause"));
        recordAudit(ctx, actorId, audit::InviteResume, AuditTarget::None, 0, {});
    } else if (action == QLatin1String("pause")) {
        // A whole number of minutes: 0 lasts until someone resumes, else up to a day.
        const QJsonValue minutesValue = obj["minutes"];
        const double minutes = minutesValue.toDouble(-1);
        if (!minutesValue.isDouble() || minutes != static_cast<double>(static_cast<int>(minutes))
            || minutes < 0 || minutes > kLockMaxMinutes) {
            fail("INVALID_DURATION");
            return;
        }

        const bool indefinite = minutes == 0;
        const qint64 until = indefinite ? 0 : QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(minutes) * 60 * 1000;
        const QString result = ctx.services.invitePause.pause(until, indefinite, actorId);
        if (!result.isEmpty()) { fail(result.toLatin1().constData()); return; }

        if (indefinite) ctx.services.scheduler.cancel(QStringLiteral("invite-pause"));
        else scheduleInvitePauseEnd(ctx, until);
        recordAudit(ctx, actorId, audit::InvitePause, AuditTarget::None, 0,
                    { {"minutes", static_cast<int>(minutes)}, {"until", QString::number(until)} });
    } else {
        fail("INVALID_FORMAT");
        return;
    }

    QJsonObject res = ctx.services.invitePause.json();
    res["status"] = "success";
    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_PAUSE_RESPONSE, 0, res);
    broadcastInvitePause(ctx);
}

void RoleHandler::handleInvitePauseGet(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_INVITE_PAUSE_GET_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!hasServerPermission(ctx, actorId, CreateInvites) && !hasServerPermission(ctx, actorId, BanMembers)) {
        secureLayer->sendSecure(clientSocket, MAGIC_INVITE_PAUSE_GET_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_INVITE_PAUSE_GET_RESPONSE)) return;

    QJsonObject res = ctx.services.invitePause.json();
    res["status"] = "success";
    secureLayer->sendSecure(clientSocket, MAGIC_INVITE_PAUSE_GET_RESPONSE, 0, res);
}

void RoleHandler::handleExpressionAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EXPRESSION_ADD_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_ADD_RESPONSE, 1, extra);
    };
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) { fail("FORBIDDEN"); return; }
    if (!requestBudget(ctx.services.limiters[app::Limit::Upload], QString::number(actorId), clientSocket, secureLayer, MAGIC_EXPRESSION_ADD_RESPONSE)) return;

    const QJsonObject obj = parseObject(message);
    const auto kind = ex::kindFromName(obj.value("kind").toString());
    const QString name = obj.value("name").toString();
    QString image = obj.value("image").toString();
    if (!kind || image.isEmpty()) { fail("MISSING_FIELDS"); return; }
    if (!ex::isValidName(name)) { fail("INVALID_NAME"); return; }

    bool animated = false;
    switch (normalizeExpression(image, *kind, animated)) {
    case Picture::TooLarge: fail("IMAGE_TOO_LARGE"); return;
    case Picture::Invalid:  fail("IMAGE_INVALID"); return;
    case Picture::Ok:       break;
    }

    // Counted first: two uploads at the same moment can overshoot by one,
    // which is one too many, not a way past the limit.
    const QString setting = slotSetting(*kind, animated);
    const int max = ctx.services.settings.value(setting);
    int held = 0;
    for (const auto& e : ctx.userDatabase.expressions())
        if (e.kind == *kind && (e.kind == ex::Kind::Sticker || e.animated == animated)) ++held;
    if (held >= max) { fail("SLOTS_FULL", QJsonObject{ {"max", max}, {"animated", animated} }); return; }

    ex::Expression e;
    e.id = generateSnowflake();
    e.kind = *kind;
    e.animated = animated;
    e.name = name;
    e.hash = User::avatarHashOf(image);
    e.createdBy = actorId;

    switch (ctx.userDatabase.addExpression(e, image)) {
    case services::UserDatabase::ExpressionWrite::NameTaken: fail("NAME_TAKEN"); return;
    case services::UserDatabase::ExpressionWrite::Done:      break;
    default:                                                 fail("SERVER_ERROR"); return;
    }

    recordAudit(ctx, actorId, audit::ExpressionAdd, AuditTarget::None, 0,
                { {"name", e.name}, {"kind", ex::kindName(e.kind)}, {"animated", e.animated} });

    secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_ADD_RESPONSE, 0, {{"status", "success"}, {"expression", e.toJson()}});

    ctx.messageController.broadcastExpressions(expressionList(ctx));
}

void RoleHandler::handleExpressionRename(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EXPRESSION_RENAME_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_RENAME_RESPONSE, 1, {{"error", error}});
    };
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) { fail("FORBIDDEN"); return; }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_EXPRESSION_RENAME_RESPONSE)) return;

    const QJsonObject obj = parseObject(message);
    const quint64 id = obj.value("id").toString().toULongLong();
    const QString name = obj.value("name").toString();
    if (id == 0) { fail("MISSING_FIELDS"); return; }
    if (!ex::isValidName(name)) { fail("INVALID_NAME"); return; }

    QString before;
    for (const auto& e : ctx.userDatabase.expressions())
        if (e.id == id) before = e.name;

    ex::Expression renamed;
    switch (ctx.userDatabase.renameExpression(id, name, &renamed)) {
    case services::UserDatabase::ExpressionWrite::Done:      break;
    case services::UserDatabase::ExpressionWrite::NameTaken: fail("NAME_TAKEN"); return;
    case services::UserDatabase::ExpressionWrite::NotFound:  fail("EXPRESSION_NOT_FOUND"); return;
    default:                                                 fail("SERVER_ERROR"); return;
    }

    if (before != renamed.name) {
        recordAudit(ctx, actorId, audit::ExpressionRename, AuditTarget::None, 0,
                    { {"from", before}, {"to", renamed.name}, {"kind", ex::kindName(renamed.kind)} });
        ctx.messageController.broadcastExpressions(expressionList(ctx));
    }

    secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_RENAME_RESPONSE, 0, {{"status", "success"}, {"expression", renamed.toJson()}});
}

void RoleHandler::handleExpressionDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EXPRESSION_DELETE_RESPONSE)) return;

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_DELETE_RESPONSE, 1, {{"error", error}});
    };
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) { fail("FORBIDDEN"); return; }
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(actorId), clientSocket, secureLayer, MAGIC_EXPRESSION_DELETE_RESPONSE)) return;

    const quint64 id = parseObject(message).value("id").toString().toULongLong();
    if (id == 0) { fail("MISSING_FIELDS"); return; }

    ex::Expression removed;
    switch (ctx.userDatabase.removeExpression(id, &removed)) {
    case services::UserDatabase::ExpressionWrite::Done:     break;
    case services::UserDatabase::ExpressionWrite::NotFound: fail("EXPRESSION_NOT_FOUND"); return;
    default:                                                fail("SERVER_ERROR"); return;
    }

    // Reactions with it go with it; the messages that name it keep its name in its place.
    if (removed.kind == ex::Kind::Emoji) ctx.messageController.removeReactionKey(ex::customReactionKey(removed.id));

    recordAudit(ctx, actorId, audit::ExpressionDelete, AuditTarget::None, 0,
                { {"name", removed.name}, {"kind", ex::kindName(removed.kind)}, {"animated", removed.animated} });

    secureLayer->sendSecure(clientSocket, MAGIC_EXPRESSION_DELETE_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});

    ctx.messageController.broadcastExpressions(expressionList(ctx));
}

}
