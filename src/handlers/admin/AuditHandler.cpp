#include "src/handlers/admin/AuditHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {
    /** @brief Longest reference a client may have echoed back. */
    constexpr int kMaxRefLength = 64;

    /**
     * @brief An id as the protocol sends ids: decimal text.
     * @param value The field; missing, null or empty for none.
     * @param ok Set to false when it is there but not an id.
     * @return The id, or 0 for none.
     */
    uint64_t optionalId(const QJsonValue& value, bool& ok) {
        ok = true;
        if (value.isUndefined() || value.isNull()) return 0;
        if (!value.isString()) { ok = false; return 0; }
        const QString text = value.toString();
        if (text.isEmpty()) return 0;
        if (text.size() > 20) { ok = false; return 0; }
        for (const QChar c : text)
            if (c < u'0' || c > u'9') { ok = false; return 0; }
        const uint64_t id = text.toULongLong(&ok);
        return ok ? id : 0;
    }

    /** @brief The names of every channel and category there is, from one read of the tree. */
    struct Tree {
        QHash<uint64_t, QString> channels;
        QHash<uint64_t, QString> categories;
    };

    Tree readTree(ServerContext& ctx) {
        Tree tree;
        for (const QJsonValue& catVal : ctx.messageController.returnChannelStructure()) {
            const QJsonObject cat = catVal.toObject();
            tree.categories.insert(cat["id"].toString().toULongLong(), cat["name"].toString());
            for (const QJsonValue& chVal : cat["channels"].toArray()) {
                const QJsonObject ch = chVal.toObject();
                tree.channels.insert(ch["id"].toString().toULongLong(), ch["name"].toString());
            }
        }
        return tree;
    }

    /** @brief What one reader may be told about channels and categories. */
    class Sight {
    public:
        Sight(ServerContext& ctx, uint64_t viewerId, quint64 viewerPerms)
            : ctx_(ctx), viewer_(viewerId), admin_((viewerPerms & Administrator) != 0),
              managesPermissions_(hasPermission(viewerPerms, ManagePermissions)), tree_(readTree(ctx)) {}

        /**
         * @brief A channel or category as this reader may know it.
         * @param category True for a category.
         * @param id Its id.
         * @param storedName Its name when the entry was written.
         * @return {id, name} when it may be named; {hidden} for one they
         *         cannot see, not even its id, which is all it takes to act
         *         on it; {id, deleted, name?} for one that is gone, named to
         *         administrators only.
         */
        QJsonObject ref(bool category, uint64_t id, const QString& storedName) {
            QJsonObject out{ {"id", QString::number(id)} };
            const QHash<uint64_t, QString>& names = category ? tree_.categories : tree_.channels;
            const auto it = names.constFind(id);

            // A thread, which the tree does not list: told as its channel is,
            // so one in a channel the reader cannot see stays hidden.
            if (!category && it == names.constEnd()) {
                const uint64_t parent = ctx_.messageController.parentOf(id);
                if (parent != 0) return ref(false, parent, QString());
            }

            if (it == names.constEnd()) {
                out["deleted"] = true;
                if (admin_ && !storedName.isEmpty()) out["name"] = storedName;
                return out;
            }
            if (!visible(category, id)) return QJsonObject{ {"hidden", true} };
            out["name"] = *it;
            return out;
        }

        /** @return Whether the reader may see an existing channel or category. */
        bool visible(bool category, uint64_t id) {
            const QString key = (category ? QStringLiteral("c") : QStringLiteral("h")) + QString::number(id);
            const auto it = seen_.constFind(key);
            if (it != seen_.constEnd()) return *it;
            const bool can = category ? ctx_.messageController.showsCategory(viewer_, id)
                                      : ctx_.messageController.canView(viewer_, id);
            seen_.insert(key, can);
            return can;
        }

        /** @return Whether the reader is an administrator, who may read a deleted item's name. */
        bool admin() const { return admin_; }

        /**
         * @return Whether the reader may read the overwrite tables, which
         *         say who is let into or kept out of what: as for the tree.
         */
        bool managesPermissions() const { return managesPermissions_; }

    private:
        ServerContext& ctx_;
        uint64_t viewer_;
        bool admin_;
        bool managesPermissions_;
        Tree tree_;
        QHash<QString, bool> seen_;
    };

    /**
     * @brief An entry's details as this reader may read them.
     *
     * A channel or category named inside, under a key ending in Channel or
     * Category, is resolved like the target. Nothing else in details names
     * a place, and nothing at all names a person.
     */
    QJsonObject readableDetails(const QJsonObject& details, Sight& sight) {
        QJsonObject out = details;
        for (auto it = details.constBegin(); it != details.constEnd(); ++it) {
            const bool isChannel = it.key().endsWith(QLatin1String("Channel"));
            const bool isCategory = it.key().endsWith(QLatin1String("Category"));
            if (!isChannel && !isCategory) continue;
            const QJsonObject stored = it.value().toObject();
            out[it.key()] = sight.ref(isCategory, stored["id"].toString().toULongLong(), stored["name"].toString());
        }
        return out;
    }
}

AuditHandler::AuditHandler(ServerContext& context)
    : ctx(context) {}

void AuditHandler::handleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_AUDIT_LOG_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QJsonObject obj = doc.isObject() ? doc.object() : QJsonObject();
    QString ref = obj["ref"].toString();
    if (ref.size() > kMaxRefLength) ref.clear();
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_AUDIT_LOG_RESPONSE, 1, {{"ref", ref}, {"error", code}});
    };

    // Read live: a permission taken away a moment ago is gone now.
    const uint64_t viewerId = static_cast<uint64_t>(client.user.userId());
    const quint64 viewerPerms = serverPermissions(ctx, viewerId);
    if (!hasPermission(viewerPerms, ViewAuditLog)) return refuse("FORBIDDEN");

    // Each page is a database read and a lookup of names.
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(viewerId), clientSocket, secureLayer, MAGIC_AUDIT_LOG_RESPONSE)) return;
    if (!doc.isObject()) return refuse("INVALID_FORMAT");

    // Every filter is one there is, or the request is refused: nothing a
    // client sends goes further than a value bound into a prepared query.
    AuditQuery query;
    bool ok = true;
    query.before = optionalId(obj["before"], ok);
    if (!ok) return refuse("INVALID_FORMAT");
    query.actorId = optionalId(obj["actorId"], ok);
    if (!ok) return refuse("INVALID_FORMAT");
    query.limit = std::clamp(obj["limit"].toInt(50), 1, 100);

    const QString group = obj["group"].toString();
    const QString action = obj["action"].toString();
    if (!group.isEmpty()) {
        if (!auditGroups().contains(group)) return refuse("INVALID_FORMAT");
        query.actions = auditActionsIn(group);
    }

    if (!action.isEmpty()) {
        if (!auditActions().contains(action) || (!group.isEmpty() && !query.actions.contains(action)))
            return refuse("INVALID_FORMAT");
        query.actions = { action };
    }

    // The whole log leaves out what members picked for themselves; its own filter shows it.
    if (group.isEmpty() && action.isEmpty()) query.actions = auditActionsShownByDefault();

    bool more = false;
    const std::vector<AuditEntry> entries = ctx.userDatabase.auditEntries(query, &more);

    // People by their names now, in one lookup.
    QSet<uint64_t> userIds;
    for (const AuditEntry& e : entries) {
        if (e.actorId > kAuditConsole) userIds.insert(e.actorId);
        if (e.targetKind == AuditTarget::User && e.targetId != 0) userIds.insert(e.targetId);
        if (const uint64_t member = e.details["member"].toObject()["id"].toString().toULongLong(); member != 0) userIds.insert(member);
    }

    const QHash<uint64_t, User> users = ctx.userDatabase.getUsersByIds(userIds);
    auto person = [&](uint64_t id, uint64_t alias) {
        QJsonObject out{ {"id", QString::number(id)} };
        if (id == 0) {
            // Forgotten: no id and no name, only a few digits of its alias,
            // so that what one deleted account did still reads as one.
            out["forgotten"] = true;
            if (alias != 0) out["alias"] = QString::number(alias, 16).left(6).toUpper();
            return out;
        }
        if (id == kAuditConsole) { out["console"] = true; return out; }
        const auto it = users.constFind(id);
        if (it == users.constEnd() || it->username().isEmpty()) out["deleted"] = true;
        else out["name"] = it->username();
        return out;
    };

    Sight sight(ctx, viewerId, viewerPerms);
    QJsonArray out;
    for (const AuditEntry& e : entries) {
        QJsonObject entry{
            {"id", QString::number(e.id)},
            {"at", e.at.toString(Qt::ISODateWithMs)},
            {"action", e.action},
            {"actor", person(e.actorId, e.actorAlias)},
        };

        QJsonObject details = readableDetails(e.details, sight);
        // Who was let in or kept out, and of what, is for those who could
        // read the overwrite tables themselves.
        if (e.action.startsWith(QLatin1String("overwrite.")) && !sight.managesPermissions()) {
            for (const char* key : { "role", "member", "allow", "deny", "allowBefore", "denyBefore", "detached" })
                details.remove(QLatin1String(key));
        } else if (details["member"].isObject() && !details["member"].toObject()["forgotten"].toBool()) {
            // A member by their name now, as an actor is.
            details["member"] = person(details["member"].toObject()["id"].toString().toULongLong(), 0);
        }

        switch (e.targetKind) {
            case AuditTarget::User:
                // A message deleted somewhere the reader cannot see says
                // nothing of whose it was: that they post there is not theirs to learn.
                if (details["inChannel"].toObject()["hidden"].toBool()) entry["target"] = QJsonObject{ {"hidden", true} };
                else entry["target"] = person(e.targetId, 0);
                break;

            case AuditTarget::Role: {
                // Every role is in everyone's role list, so its name is no secret.
                const auto role = ctx.roles.role(e.targetId);
                QJsonObject target{ {"id", QString::number(e.targetId)} };
                if (role) target["name"] = role->name;
                else { target["deleted"] = true; target["name"] = e.details["name"].toString(e.details["role"].toString()); }
                entry["target"] = target;
                break;
            }

            case AuditTarget::Channel:
            case AuditTarget::Category: {
                const bool category = e.targetKind == AuditTarget::Category;
                const QJsonObject target = sight.ref(category, e.targetId, e.details["name"].toString());
                // Hidden from this reader: that something happened there, and nothing of what.
                if (target["hidden"].toBool()) details = QJsonObject();
                // Gone, and the reader not one who may read the name it had.
                else if (target["deleted"].toBool() && !sight.admin())
                    for (const char* key : { "name", "from", "to", "channels" }) details.remove(QLatin1String(key));
                entry["target"] = target;
                break;
            }

            case AuditTarget::Invite:
            case AuditTarget::None:
                break;
        }

        entry["targetKind"] = static_cast<int>(e.targetKind);
        entry["details"] = details;
        out.append(entry);
    }

    secureLayer->sendSecure(clientSocket, MAGIC_AUDIT_LOG_RESPONSE, 0,
                            {{"ref", ref}, {"entries", out}, {"hasMore", more}});
}

}
