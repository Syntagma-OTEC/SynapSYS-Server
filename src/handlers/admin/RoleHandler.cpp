#include "src/handlers/admin/RoleHandler.h"
#include "src/channels/MessageController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/base/Timers.h"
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

#include <optional>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {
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

void RoleHandler::announceRoleChange(ServerContext& ctx) {
    ctx.messageController.broadcastToChannel(QJsonObject{ {"roles", ctx.roles.rolesJson()} }, MAGIC_ROLE_LIST, 0);
    // Visibility may have changed for anyone, so everyone's tree goes again.
    ctx.channels.broadcastChannelStructure();
    if (ctx.presence) ctx.presence->refreshUserList();
}

void RoleHandler::handleManage(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const QString action = r.echoed("action");

    const uint64_t actorId = r.userId;
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    if (!hasPermission(actorPerms, ManageRoles)) return r.fail(ErrorCode::Forbidden);

    // Every change here is broadcast to everyone, and reordering renumbers the table.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    QString result;
    quint64 touched = 0;
    QVector<uint64_t> formerHolders;
    std::optional<AuditAction> audited;
    QJsonObject auditDetails;

    if (action == QLatin1String("create")) {
        if (obj.contains("divider") && !obj["divider"].isBool()) return r.fail(ErrorCode::InvalidFormat);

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
        if (!canGrant(actorPerms, def.permissions)) return r.fail(ErrorCode::CannotGrant);
        result = ctx.roles.createRole(def, &touched);
        audited = AuditAction::RoleCreate;
        auditDetails = { {"name", def.name}, {"permissions", QString::number(def.permissions)},
                         {"color", static_cast<qint64>(def.color)}, {"hoist", def.hoist}, {"mentionable", def.mentionable} };
        if (def.divider) auditDetails["divider"] = true;
    } else if (action == QLatin1String("update")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return r.fail(ErrorCode::RoleNotFound);
        // The owner role is nobody's to manage, but its holder may give it
        // a name and a colour; the service keeps everything else fixed.
        if (existing->isOwner() ? !actorOwner : !canManageRole(actorTop, actorOwner, *existing)) return r.fail(ErrorCode::Forbidden);

        // A divider takes a new name and nothing else, so nothing else is read or logged.
        RoleDef def = *existing;
        if (existing->divider) {
            if (obj.contains("name")) def.name = cleanName(obj["name"].toString());
        } else {
            def = readRole(obj, *existing);
        }

        // Permissions being added, not ones the role already had.
        if (!canGrant(actorPerms, def.permissions & ~existing->permissions)) return r.fail(ErrorCode::CannotGrant);

        if (obj.contains("selfAssignable") && !obj["selfAssignable"].isBool()) return r.fail(ErrorCode::InvalidFormat);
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
            audited = AuditAction::RoleUpdate;
            auditDetails["role"] = def.name;
        }
    } else if (action == QLatin1String("delete")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return r.fail(ErrorCode::RoleNotFound);
        if (!canManageRole(actorTop, actorOwner, *existing)) return r.fail(ErrorCode::Forbidden);

        // Its denying overwrites go with it, for everyone who held it.
        if (!mayApplyOverwritesOf(ctx, actorId, roleId, false)) return r.fail(ErrorCode::CannotGrant);

        result = ctx.roles.deleteRole(roleId);
        touched = roleId;
        audited = AuditAction::RoleDelete;
        auditDetails = { {"name", existing->name} };
    } else if (action == QLatin1String("to_divider")) {
        const quint64 roleId = obj["roleId"].toString().toULongLong();
        const auto existing = ctx.roles.role(roleId);
        if (!existing) return r.fail(ErrorCode::RoleNotFound);
        if (!canManageRole(actorTop, actorOwner, *existing)) return r.fail(ErrorCode::Forbidden);
        if (!obj["name"].isString()) return r.fail(ErrorCode::InvalidFormat);

        const QString name = cleanName(obj["name"].toString());
        result = ctx.roles.toDivider(roleId, name, &formerHolders);
        touched = roleId;

        audited = AuditAction::RoleUpdate;
        auditDetails = { {"role", name}, {"divider", true}, {"holders", formerHolders.size()} };
        if (name != existing->name) auditDetails["name"] = QJsonObject{ {"from", existing->name}, {"to", name} };
    } else if (action == QLatin1String("reorder")) {
        QVector<quint64> order;
        for (const QJsonValue& v : obj["order"].toArray()) {
            const quint64 id = v.toString().toULongLong();
            if (id == 0 || order.contains(id)) return r.fail(ErrorCode::InvalidFormat);
            const auto existing = ctx.roles.role(id);
            if (!existing) return r.fail(ErrorCode::RoleNotFound);
            // The listed roles swap among the slots they already hold, all of
            // which are below the actor, so nothing rises above them.
            if (!canManageRole(actorTop, actorOwner, *existing)) return r.fail(ErrorCode::Forbidden);
            order.append(id);
        }

        if (order.isEmpty()) return r.fail(ErrorCode::InvalidFormat);
        result = ctx.roles.reorder(order);
        audited = AuditAction::RoleReorder;
    } else {
        return r.fail(ErrorCode::UnknownAction);
    }

    if (!result.isEmpty()) return r.fail(result);

    if (audited)
        recordAudit(ctx, actorId, *audited, audited == AuditAction::RoleReorder ? AuditTarget::None : AuditTarget::Role,
              audited == AuditAction::RoleReorder ? 0 : touched, auditDetails);

    qInfo() << r.client.user.username() << "changed roles:" << action << (touched ? QString::number(touched) : QString());
    r.ok({{"status", "success"}, {"action", action}, {"roleId", QString::number(touched)}});

    // Whoever held a role that became a divider holds it no more.
    for (uint64_t holder : std::as_const(formerHolders)) syncRolesToLiveClients(ctx, holder);

    announceRoleChange(ctx);
}

void RoleHandler::handleSettingsRequest(ClientRequest& r) {
    // Only while the session stands: one being ended (banned, kicked, its password
    // changed) is out of the clients at once, though its last frames may still arrive.
    if (!r.loggedIn()) return;
    if (!hasServerPermission(ctx, r.userId, Administrator)) return r.fail(ErrorCode::Forbidden);

    r.ok({{"status", "success"}, {"settings", ctx.services.settings.describe()}});
}

void RoleHandler::handleSettingsUpdate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, Administrator)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const QString name = r.body.value("name").toString();

    // What lets reflexes make channels is the owner's alone: it is a way to add channels without holding Manage Channels.
    if (name.startsWith(QLatin1String("reflexChannel")) && !ctx.roles.isOwner(actorId)) return r.fail(ErrorCode::Forbidden);

    // A whole number, said as one: 50.5 and "50" are not.
    const QJsonValue given = r.body.value("value");
    const double asked = given.toDouble(-1);
    if (!given.isDouble() || asked != static_cast<double>(static_cast<int>(asked))) return r.fail(ErrorCode::InvalidFormat);

    int previous = 0;
    if (!ctx.services.settings.set(name, static_cast<int>(asked), &previous)) return r.fail(ErrorCode::InvalidFormat);

    if (previous != static_cast<int>(asked)) {
        recordAudit(ctx, actorId, AuditAction::SettingsUpdate, AuditTarget::None, 0,
                    { {"name", name}, {"from", previous}, {"to", static_cast<int>(asked)} });
        ctx.messageController.broadcastLimits(ctx.services.settings.values());
    }

    r.ok({{"status", "success"}, {"settings", ctx.services.settings.describe()}});
}

void RoleHandler::handleServerProfileUpdate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // How the server presents itself to everyone, before they have signed in too: the owner's alone.
    const uint64_t actorId = r.userId;
    if (!ctx.roles.isOwner(actorId)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Profile])) return;

    const QJsonObject& obj = r.body;
    for (const char* key : { "name", "motd", "picture", "still" })
        if (obj.contains(QLatin1String(key)) && !obj.value(QLatin1String(key)).isString()) return r.fail(ErrorCode::InvalidFormat);

    const auto now = ctx.services.profile.current();
    using services::ServerProfile;

    // One line each, nothing invisible in them, within bounds.
    QString name = now->name;
    if (obj.contains("name")) {
        name = cleanName(obj.value("name").toString());
        if (name.size() < ServerProfile::kMinName || name.size() > ServerProfile::kMaxName) return r.fail(ErrorCode::NameInvalid);
    }
    QString motd = now->motd;
    if (obj.contains("motd")) {
        motd = cleanName(obj.value("motd").toString());
        if (motd.size() > ServerProfile::kMaxMotd) return r.fail(ErrorCode::MotdTooLong);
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
            if (made != picture::Result::Ok) return r.fail(made == picture::Result::TooLarge ? ErrorCode::PictureTooLarge : ErrorCode::PictureInvalid);

            QString still = isGif ? obj.value("still").toString() : upload;
            if (isGif) {
                // Its still frame is what is sent before sign-in: a PNG the server makes, like any still picture.
                bool stillIsGif = false;
                if (still.isEmpty()) return r.fail(ErrorCode::PictureInvalid);
                const picture::Result stillMade = picture::normalize(still, picture::avatar(), &stillIsGif);
                if (stillMade != picture::Result::Ok || stillIsGif)
                    return r.fail(stillMade == picture::Result::TooLarge ? ErrorCode::PictureTooLarge : ErrorCode::PictureInvalid);
            }

            icon = QByteArray::fromBase64(still.toLatin1());
            animated = isGif ? QByteArray::fromBase64(upload.toLatin1()) : QByteArray();
            if (icon.size() > ServerProfile::kMaxIconBytes) return r.fail(ErrorCode::PictureTooLarge);
        }
    }

    const bool nameChanged = name != now->name;
    const bool motdChanged = motd != now->motd;
    const bool pictureChanged = icon != now->icon || animated != now->animated;
    if (nameChanged || motdChanged || pictureChanged) {
        if (!ctx.services.profile.store(name, motd, icon, animated)) return r.fail(ErrorCode::ActionFailed);

        // Linked servers show the new name and icon on their members' badges.
        if (ctx.plexusDm) ctx.plexusDm->serverProfileChanged();

        QJsonObject details;
        if (nameChanged) {
            details["from"] = now->name;
            details["to"] = name;
        }
        if (motdChanged) details["motd"] = true;
        if (pictureChanged) details["picture"] = icon.isEmpty() ? QStringLiteral("removed") : QStringLiteral("set");
        recordAudit(ctx, actorId, AuditAction::SettingsServerProfile, AuditTarget::None, 0, details);

        // Everyone online at once; the still picture only when it changed (up to 256 KB to each of them), the
        // animated one asked for by its hash.
        const auto saved = ctx.services.profile.current();
        QJsonObject changed{ {"name", saved->name}, {"motd", saved->motd}, {"animated", saved->animatedHash} };
        if (pictureChanged) changed["icon"] = saved->iconBase64;
        ctx.messageController.broadcastServerProfile(changed);
    }

    r.ok({{"status", "success"}});
}

void RoleHandler::handleServerPictureRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Only the picture there is now: a hash from before a save gets nothing.
    const QString hash = r.body.value("hash").toString();
    const auto now = ctx.services.profile.current();
    if (hash.isEmpty() || now->animated.isEmpty() || hash != now->animatedHash)
        return r.fail(ErrorCode::NotFound, {{"hash", hash.left(128)}});

    // Once a connection: a client keeps what it was sent, and asking again and again would make this server send
    // up to a megabyte each time.
    if (r.client.servedPictureHash == hash) return r.fail(ErrorCode::AlreadySent, {{"hash", hash}});
    r.client.servedPictureHash = hash;
    r.ok({{"hash", hash}, {"gif", QString::fromLatin1(now->animated.toBase64())}});
}

void RoleHandler::handleInviteCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, CreateInvites)) return r.fail(ErrorCode::Forbidden);

    // Each code minted rewrites the invite file.
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const int hours = r.body["hours"].toInt(72);
    if (hours < 1 || hours > 720) return r.fail(ErrorCode::InvalidFormat);

    const QString code = ctx.services.invites.generate(hours, QString::number(actorId));
    if (code.isEmpty()) return r.fail(ErrorCode::TooManyInvites);

    // How long it lasts, never the code: whoever reads the log could register with it.
    recordAudit(ctx, actorId, AuditAction::InviteCreate, AuditTarget::Invite, 0, { {"hours", hours} });
    qInfo() << r.client.user.username() << "created an invite code, valid" << hours << "h";

    r.ok({
        {"status", "success"},
        {"code", code},
        {"expiresAt", QDateTime::currentDateTimeUtc().addSecs(qint64(hours) * 3600).toString(Qt::ISODate)}
    });
    broadcastInvites(ctx);
}

void RoleHandler::handleInviteList(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!hasServerPermission(ctx, r.userId, CreateInvites)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    r.ok({{"status", "success"}, {"invites", liveInvitesJson(ctx)}});
}

void RoleHandler::handleInviteRevoke(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, CreateInvites)) return r.fail(ErrorCode::Forbidden);

    // Each one rewrites the invite file.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A code is nine letters and a dash; anything else names none.
    const QString code = r.body["code"].toString();
    static const QRegularExpression shape(QStringLiteral("\\A[A-Z0-9]{4}-[A-Z0-9]{5}\\z"));
    if (!shape.match(code).hasMatch()) return r.fail(ErrorCode::InvalidFormat);

    // Whoever made a code withdraws it; so does someone above them, and the owner and administrators any.
    // A code of the console's, made by nobody, is for those last alone.
    const auto creator = ctx.services.invites.creatorOf(code);
    if (!creator) return r.fail(ErrorCode::InviteInvalid);

    const uint64_t creatorId = creator->toULongLong();
    const bool sees = ctx.roles.isOwner(actorId) || hasServerPermission(ctx, actorId, Administrator);
    if (!sees && creatorId != actorId && (creatorId == 0 || !mayModerateAuthor(ctx, actorId, creatorId))) return r.fail(ErrorCode::Forbidden);

    if (!ctx.services.invites.revoke(code)) return r.fail(ErrorCode::InviteInvalid);

    // Never the code itself: whoever reads the log could not use it now, but it says nothing they need.
    // Whose it was is on the record, unless it was nobody's.
    QJsonObject detail;
    if (creatorId != 0) detail["member"] = QJsonObject{ {"id", QString::number(creatorId)} };
    recordAudit(ctx, actorId, AuditAction::InviteRevoke, AuditTarget::Invite, 0, detail);
    r.ok({{"status", "success"}, {"code", code}});
    broadcastInvites(ctx);
}

void RoleHandler::handleInvitePause(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Stopping registration is a raid measure: for whoever may ban.
    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, BanMembers)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const QString action = r.body["action"].toString();

    if (action == QLatin1String("resume")) {
        if (!ctx.services.invitePause.resume()) return r.fail(ErrorCode::NotPaused);

        ctx.services.scheduler.cancel(QStringLiteral("invite-pause"));
        recordAudit(ctx, actorId, AuditAction::InviteResume, AuditTarget::None, 0, {});
    } else if (action == QLatin1String("pause")) {
        // A whole number of minutes: 0 lasts until someone resumes, else up to a day.
        const QJsonValue minutesValue = r.body["minutes"];
        const double minutes = minutesValue.toDouble(-1);
        if (!minutesValue.isDouble() || minutes != static_cast<double>(static_cast<int>(minutes))
            || minutes < 0 || minutes > kLockMaxMinutes)
            return r.fail(ErrorCode::InvalidDuration);

        const bool indefinite = minutes == 0;
        const qint64 until = indefinite ? 0 : QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(minutes) * 60 * 1000;
        const QString result = ctx.services.invitePause.pause(until, indefinite, actorId);
        if (!result.isEmpty()) return r.fail(result);

        if (indefinite) ctx.services.scheduler.cancel(QStringLiteral("invite-pause"));
        else scheduleInvitePauseEnd(ctx, until);
        recordAudit(ctx, actorId, AuditAction::InvitePause, AuditTarget::None, 0,
                    { {"minutes", static_cast<int>(minutes)}, {"until", QString::number(until)} });
    } else {
        return r.fail(ErrorCode::InvalidFormat);
    }

    QJsonObject res = ctx.services.invitePause.json();
    res["status"] = "success";
    r.ok(res);
    broadcastInvitePause(ctx);
}

void RoleHandler::handleInvitePauseGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, CreateInvites) && !hasServerPermission(ctx, actorId, BanMembers))
        return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    QJsonObject res = ctx.services.invitePause.json();
    res["status"] = "success";
    r.ok(res);
}

void RoleHandler::handleExpressionAdd(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Upload])) return;

    const auto kind = ex::kindFromName(r.body.value("kind").toString());
    const QString name = r.body.value("name").toString();
    QString image = r.body.value("image").toString();
    if (!kind || image.isEmpty()) return r.fail(ErrorCode::MissingFields);
    if (!ex::isValidName(name)) return r.fail(ErrorCode::InvalidName);

    bool animated = false;
    switch (normalizeExpression(image, *kind, animated)) {
    case Picture::TooLarge: return r.fail(ErrorCode::ImageTooLarge);
    case Picture::Invalid:  return r.fail(ErrorCode::ImageInvalid);
    case Picture::Ok:       break;
    }

    // Counted first: two uploads at the same moment can overshoot by one,
    // which is one too many, not a way past the limit.
    const QString setting = slotSetting(*kind, animated);
    const int max = ctx.services.settings.value(setting);
    int held = 0;
    for (const auto& e : ctx.userDatabase.expressions())
        if (e.kind == *kind && (e.kind == ex::Kind::Sticker || e.animated == animated)) ++held;
    if (held >= max) return r.fail(ErrorCode::SlotsFull, { {"max", max}, {"animated", animated} });

    ex::Expression e;
    e.id = generateSnowflake();
    e.kind = *kind;
    e.animated = animated;
    e.name = name;
    e.hash = User::avatarHashOf(image);
    e.createdBy = actorId;

    switch (ctx.userDatabase.addExpression(e, image)) {
    case services::UserDatabase::ExpressionWrite::NameTaken: return r.fail(ErrorCode::NameTaken);
    case services::UserDatabase::ExpressionWrite::Done:      break;
    default:                                                 return r.fail(ErrorCode::ServerError);
    }

    recordAudit(ctx, actorId, AuditAction::ExpressionAdd, AuditTarget::None, 0,
                { {"name", e.name}, {"kind", ex::kindName(e.kind)}, {"animated", e.animated} });

    r.ok({{"status", "success"}, {"expression", e.toJson()}});

    ctx.messageController.broadcastExpressions(expressionList(ctx));
}

void RoleHandler::handleExpressionRename(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const quint64 id = r.body.value("id").toString().toULongLong();
    const QString name = r.body.value("name").toString();
    if (id == 0) return r.fail(ErrorCode::MissingFields);
    if (!ex::isValidName(name)) return r.fail(ErrorCode::InvalidName);

    QString before;
    for (const auto& e : ctx.userDatabase.expressions())
        if (e.id == id) before = e.name;

    ex::Expression renamed;
    switch (ctx.userDatabase.renameExpression(id, name, &renamed)) {
    case services::UserDatabase::ExpressionWrite::Done:      break;
    case services::UserDatabase::ExpressionWrite::NameTaken: return r.fail(ErrorCode::NameTaken);
    case services::UserDatabase::ExpressionWrite::NotFound:  return r.fail(ErrorCode::ExpressionNotFound);
    default:                                                 return r.fail(ErrorCode::ServerError);
    }

    if (before != renamed.name) {
        recordAudit(ctx, actorId, AuditAction::ExpressionRename, AuditTarget::None, 0,
                    { {"from", before}, {"to", renamed.name}, {"kind", ex::kindName(renamed.kind)} });
        ctx.messageController.broadcastExpressions(expressionList(ctx));
    }

    r.ok({{"status", "success"}, {"expression", renamed.toJson()}});
}

void RoleHandler::handleExpressionDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t actorId = r.userId;
    if (!hasServerPermission(ctx, actorId, ManageExpressions)) return r.fail(ErrorCode::Forbidden);
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const quint64 id = r.body.value("id").toString().toULongLong();
    if (id == 0) return r.fail(ErrorCode::MissingFields);

    ex::Expression removed;
    switch (ctx.userDatabase.removeExpression(id, &removed)) {
    case services::UserDatabase::ExpressionWrite::Done:     break;
    case services::UserDatabase::ExpressionWrite::NotFound: return r.fail(ErrorCode::ExpressionNotFound);
    default:                                                return r.fail(ErrorCode::ServerError);
    }

    // Reactions with it go with it; the messages that name it keep its name in its place.
    if (removed.kind == ex::Kind::Emoji) ctx.messages.removeReactionKey(ex::customReactionKey(removed.id));

    recordAudit(ctx, actorId, AuditAction::ExpressionDelete, AuditTarget::None, 0,
                { {"name", removed.name}, {"kind", ex::kindName(removed.kind)}, {"animated", removed.animated} });

    r.ok({{"status", "success"}, {"id", QString::number(id)}});

    ctx.messageController.broadcastExpressions(expressionList(ctx));
}

}
