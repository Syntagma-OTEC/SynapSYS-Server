#include "ChatHandler.h"

#include "AttachmentHandler.h"
#include "HandlerSupport.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <algorithm>
#include <mutex>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QVector>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {
    // Author names are resolved at read time, from user_id, in one batched
    // lookup rather than one per message; the role shown is the top one they
    // hold now, from memory.
    QJsonArray messagesToJson(ServerContext& ctx, std::vector<Message>& messages) {
        QSet<uint64_t> authorIds;
        for (const auto& msg : messages)
            if (msg.userId() != 0) authorIds.insert(msg.userId());

        QHash<uint64_t, User> authors = ctx.userDatabase.getUsersByIds(authorIds);
        QHash<uint64_t, QString> topRoles;

        QJsonArray msgArray;
        for (auto& msg : messages) {
            auto it = authors.find(msg.userId());
            if (it != authors.end()) {
                msg.setUsername(it->username());
                auto top = topRoles.constFind(msg.userId());
                if (top == topRoles.constEnd()) top = topRoles.insert(msg.userId(), ctx.roles.topRole(msg.userId()).name);
                msg.setAuthorRole(*top);
            }
            msgArray.append(msg.toJsonObject());
        }
        return msgArray;
    }

    bool isMessageId(const QString& s) {
        bool ok = false;
        return !s.isEmpty() && s.toLongLong(&ok) > 0 && ok;
    }

    /** @brief Whether a channel batch operation changes the tree rather than its permissions. */
    bool isStructureOp(const QString& type) {
        return type != QLatin1String("set_permissions") && type != QLatin1String("clear_permissions");
    }

    /** @brief The overwrites a batch leaves on categories, by id or client id, up to the operation being checked. */
    using PendingOverwrites = QHash<QString, QVector<Overwrite>>;

    /**
     * @brief Whether an actor may arrange the tree as one set_layout operation says.
     *
     * Reordering asks for nothing beyond ManageChannels, which the caller has
     * checked, and sight of every category and channel named. Moving a channel to another
     * category swaps the category overwrites it inherits, a permission change
     * in all but name, so it is held to what making that change by hand
     * would be: ManagePermissions, sight of the channel and of where it
     * goes, a role below the actor's for every overwrite that differs, and
     * only bits the actor holds in the channel both before and after.
     *
     * @param ctx The server.
     * @param op The set_layout operation.
     * @param actorId Who sent it.
     * @param actorPerms Their server-wide permissions.
     * @param actorTop The position of their highest role.
     * @param actorOwner Whether they own the server.
     * @param pending Category overwrites set earlier in the same batch.
     * @return An error code for the client, empty when allowed.
     */
    QString checkLayout(ServerContext& ctx, const QJsonObject& op, uint64_t actorId, quint64 actorPerms,
                        int actorTop, bool actorOwner, const PendingOverwrites& pending) {
        // A tree far larger than any server has, and each entry is a write.
        static constexpr int kMaxLayoutCategories = 500;
        static constexpr int kMaxLayoutChannels = 2000;
        const QString invalid = QStringLiteral("INVALID_FORMAT");
        const QString forbidden = QStringLiteral("FORBIDDEN");

        if (!op["layout"].isArray()) return invalid;
        const QJsonArray layout = op["layout"].toArray();
        if (layout.size() > kMaxLayoutCategories) return invalid;
        int listed = 0;
        for (const QJsonValue& entryVal : layout) {
            if (!entryVal.isObject()) return invalid;
            const QJsonObject entry = entryVal.toObject();
            const QString targetStr = entry["category"].toString();
            if (targetStr.isEmpty() || !entry["channels"].isArray()) return invalid;
            const bool targetNew = targetStr.startsWith(QLatin1String("temp-"));
            uint64_t target = 0;
            if (!targetNew) {
                bool ok = false;
                target = targetStr.toULongLong(&ok);
                if (!ok || target == 0) return invalid;
            }
            const QString targetKey = targetNew ? targetStr : QString::number(target);
            // Nor a category missing from their own tree, even just to order it.
            if (!targetNew && !ctx.messageController.showsCategory(actorId, target)) return forbidden;

            const QJsonArray channels = entry["channels"].toArray();
            listed += channels.size();
            if (listed > kMaxLayoutChannels) return invalid;
            for (const QJsonValue& chVal : channels) {
                if (!chVal.isString()) return invalid;
                // One made in this same batch has nothing said in it and
                // nothing to inherit yet; it was made with ManageChannels.
                if (chVal.toString().startsWith(QLatin1String("temp-"))) continue;
                bool ok = false;
                const uint64_t channel = chVal.toString().toULongLong(&ok);
                if (!ok || channel == 0) return invalid;
                const uint64_t from = ctx.messageController.categoryOf(channel);
                if (from == 0) return invalid;

                // Nobody arranges what they cannot see.
                const quint64 before = ctx.roles.channelPermissions(actorId, channel, from);
                if (!hasPermission(before, ViewChannel)) return forbidden;
                if (!targetNew && target == from) continue;

                if (!hasPermission(actorPerms, ManagePermissions)) return forbidden;
                // Where it goes, as for an overwrite on a category not made yet.
                quint64 after = actorPerms;
                if (!targetNew) {
                    if (!hasPermission(ctx.roles.channelPermissions(actorId, 0, target), ViewChannel)) return forbidden;
                    after = ctx.roles.channelPermissions(actorId, channel, target);
                }

                const QString fromKey = QString::number(from);
                const QVector<Overwrite> was = pending.contains(fromKey) ? pending.value(fromKey)
                                                                         : ctx.roles.overwrites(from, true);
                const QVector<Overwrite> will = pending.contains(targetKey) ? pending.value(targetKey)
                                              : targetNew ? QVector<Overwrite>() : ctx.roles.overwrites(target, true);
                QSet<quint64> roleIds;
                for (const Overwrite& w : was) roleIds.insert(w.roleId);
                for (const Overwrite& w : will) roleIds.insert(w.roleId);
                quint64 changed = 0;
                for (quint64 roleId : roleIds) {
                    Overwrite a, b;
                    for (const Overwrite& w : was) if (w.roleId == roleId) a = w;
                    for (const Overwrite& w : will) if (w.roleId == roleId) b = w;
                    const quint64 flipped = (a.allow ^ b.allow) | (a.deny ^ b.deny);
                    if (flipped == 0) continue;
                    const auto role = ctx.roles.role(roleId);
                    // An overwrite for a role that is gone applies to nobody.
                    if (!role) continue;
                    if (!role->isEveryone() && !canManageRole(actorTop, actorOwner, *role)) return forbidden;
                    changed |= flipped;
                }
                if (!canGrant(before & after, changed)) return QStringLiteral("CANNOT_GRANT");
            }
        }
        return {};
    }
}

ChatHandler::ChatHandler(ServerContext& context)
    : ctx(context) {}

void ChatHandler::handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    // Every message counts, accepted or not: what is being bounded is how
    // often one account can make the server store and broadcast.
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.chatLimiter.isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", ctx.services.chatLimiter.secondsUntilUnlocked(limiterKey)}});
        return;
    }
    ctx.services.chatLimiter.recordFailure(limiterKey);

    const QString content = obj["content"].toString();
    if (!isAcceptableChatContent(content)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1,
            {{"error", content.size() > kMaxChatContentLength ? "MESSAGE_TOO_LONG" : "CONTENT_INVALID"}});
        return;
    }

    // A channel that exists. Anything else would be stored under a name no
    // client can open and broadcast to everyone regardless.
    // The id is stored in the form every other message has it, so "007"
    // and "7" cannot land in two channels.
    const QString givenChannel = obj["channelId"].toString();
    if (!isMessageId(givenChannel) || !ctx.messageController.channelExists(givenChannel.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }
    const QString channelId = QString::number(givenChannel.toULongLong());

    // What this account may do here, decided once and stamped on the message
    // where it matters: the text is opaque, so whether "@everyone" in it is a
    // ping or a word is recorded now rather than guessed at later.
    const uint64_t authorId = static_cast<uint64_t>(client.user.userId());
    const quint64 perms = channelPermissions(ctx, authorId, channelId);
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    // The files the message shows, by id only: their keys are inside the
    // encrypted text. Each must be one of this author's own uploads, not yet
    // sent, so a message cannot claim somebody else's file or keep one alive
    // that another message already owns.
    const QJsonArray named = obj["attachments"].toArray();
    QVector<QString> attachmentIds;
    for (const QJsonValue& v : named) {
        const QString id = v.toString();
        if (!AttachmentHandler::isAttachmentId(id) || attachmentIds.contains(id)) {
            attachmentIds.clear();
            break;
        }
        attachmentIds.append(id);
    }
    if (!attachmentIds.isEmpty() && !hasPermission(perms, AttachFiles)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "FORBIDDEN"}});
        return;
    }
    if (attachmentIds.size() != named.size() || attachmentIds.size() > kMaxAttachmentsPerMessage
        || !ctx.messageController.attachments().areUnsentChannelUploads(attachmentIds, authorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }

    // The roles it may ping, out of the ones it says it names: each must
    // exist and be mentionable, unless the author may ping everyone here.
    // The text is opaque to the server, so this is the only say it has.
    static constexpr int kMaxRoleMentions = 20;
    QVector<quint64> mentionRoles;
    const bool mayPingAny = hasPermission(perms, MentionEveryone);
    for (const QJsonValue& v : obj["mentionRoles"].toArray()) {
        if (mentionRoles.size() >= kMaxRoleMentions) break;
        const quint64 id = v.toString().toULongLong();
        if (id == 0 || mentionRoles.contains(id)) continue;
        const auto role = ctx.roles.role(id);
        if (!role || role->isEveryone()) continue;
        if (role->mentionable || mayPingAny) mentionRoles.append(id);
    }

    Message msg(client.user.username(), content, channelId);
    msg.setUserId(authorId);
    msg.setAuthorRole(ctx.roles.topRole(authorId).name);
    msg.setMentionEveryone(mayPingAny);
    msg.setMentionRoles(mentionRoles);
    // Two sends can race for one upload; the loser is told, not stored.
    if (!ctx.messageController.handleClientMessage(msg, attachmentIds))
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
}

void ChatHandler::handleChannelUpdates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("ops") || !doc.object()["ops"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    // The client only shows channel management to those who may use it.
    // Enforced here, per operation, because the client is not where the
    // structure is protected: the tree needs ManageChannels, an overwrite
    // needs ManagePermissions and a role below the actor, and may only
    // allow what the actor could do there anyway.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const quint64 actorPerms = serverPermissions(ctx, actorId);
    const bool actorOwner = ctx.roles.isOwner(actorId);
    const int actorTop = ctx.roles.topPosition(actorId);

    // A batch ends in a tree for everyone, and each operation is a write.
    static constexpr int kMaxOps = 200;
    QJsonArray opsArray = doc.object()["ops"].toArray();
    if (opsArray.size() > kMaxOps) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "TOO_MANY_OPS"}});
        return;
    }
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CHANNEL_RESPONSE)) return;

    PendingOverwrites pending;
    bool laidOut = false;
    for (const QJsonValue& v : opsArray) {
        const QJsonObject op = v.toObject();
        const QString type = op["type"].toString();
        if (isStructureOp(type)) {
            if (!hasPermission(actorPerms, ManageChannels)) {
                secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
                return;
            }
            if (type == QLatin1String("set_layout")) {
                // One per batch: a second would be checked against where the
                // first had not yet put anything.
                const QString refusal = laidOut ? QStringLiteral("INVALID_FORMAT")
                                                : checkLayout(ctx, op, actorId, actorPerms, actorTop, actorOwner, pending);
                laidOut = true;
                if (!refusal.isEmpty()) {
                    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", refusal}});
                    return;
                }
            }
            continue;
        }
        if (!hasPermission(actorPerms, ManagePermissions)) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
            return;
        }
        const auto role = ctx.roles.role(op["roleId"].toString().toULongLong());
        if (!role || (!role->isEveryone() && !canManageRole(actorTop, actorOwner, *role))) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
            return;
        }
        // What the actor may hand out is bounded by what they hold where the
        // overwrite lands: in the channel, or in the category, or server-wide
        // for one that does not exist yet. Somewhere they cannot see is off
        // limits altogether. Every bit the change flips, allowed or denied,
        // set or cleared, is one the actor must hold: taking a permission
        // away from a role above one's own is as much a change as granting.
        const QString kind = op["kind"].toString();
        const bool category = kind == QLatin1String("category");
        const bool existing = op.contains("id") && !op.contains("client_id");
        quint64 held = actorPerms;
        QVector<Overwrite> current;
        if (existing) {
            const uint64_t id = op["id"].toString().toULongLong();
            held = category ? ctx.roles.channelPermissions(actorId, 0, id)
                            : channelPermissions(ctx, actorId, op["id"].toString());
            if (!hasPermission(held, ViewChannel)) {
                secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
                return;
            }
            current = ctx.roles.overwrites(id, category);
        }
        quint64 oldAllow = 0, oldDeny = 0;
        for (const Overwrite& w : current)
            if (w.roleId == role->id) { oldAllow = w.allow; oldDeny = w.deny; }
        quint64 changed = oldAllow | oldDeny;
        if (type == QLatin1String("set_permissions")) {
            const quint64 allow = op["allow"].toString().toULongLong() & kChannelPermissions;
            const quint64 deny  = op["deny"].toString().toULongLong() & kChannelPermissions;
            changed = (oldAllow ^ allow) | (oldDeny ^ deny);
        }
        if (!canGrant(held, changed)) {
            secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "CANNOT_GRANT"}});
            return;
        }

        // What this leaves on a category, for a move later in the batch to be checked against.
        if (category) {
            const QString key = existing ? QString::number(op["id"].toString().toULongLong()) : op["client_id"].toString();
            QVector<Overwrite> after = pending.contains(key) ? pending.value(key) : current;
            after.erase(std::remove_if(after.begin(), after.end(), [&](const Overwrite& w) { return w.roleId == role->id; }), after.end());
            if (type == QLatin1String("set_permissions"))
                after.append({ role->id, op["allow"].toString().toULongLong() & kChannelPermissions,
                               op["deny"].toString().toULongLong() & kChannelPermissions });
            pending.insert(key, after);
        }
    }

    QHash<QString, uint64_t> tempToReal;
    QString errorReason;
    std::vector<model::AuditEntry> applied;

    bool success = ctx.messageController.applyChannelBatch(opsArray, tempToReal, errorReason, &applied);
    // Whatever took effect, the part before a failure included.
    for (const model::AuditEntry& e : applied) recordAudit(ctx, actorId, e.action, e.targetKind, e.targetId, e.details);

    QJsonObject res;
    if (success) {
        res["success"] = true;
        QJsonObject mappings;
        for (auto it = tempToReal.constBegin(); it != tempToReal.constEnd(); ++it) {
            mappings[it.key()] = QString::number(it.value());
        }
        res["mappings"] = mappings;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 0, res);

        // After the answer, so the admin's client has its mappings before the
        // tree they describe arrives.
        ctx.messageController.broadcastChannelStructure();
    } else {
        res["success"] = false;
        res["error"] = errorReason;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, res);

        // A batch is not a transaction: whatever came before the operation
        // that failed has been applied, and every tree has to show it.
        ctx.messageController.broadcastChannelStructure();
    }
}

void ChatHandler::handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("channelId")) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 1, {{"error", "NO_CHANNELID"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString channelId = obj["channelId"].toString();
    QString before = obj["before"].toString();
    // Zero would mean "no limit" to the database.
    const int limit = std::clamp(obj.value("limit").toInt(50), 1, 100);

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CHANNEL_HISTORY)) return;

    // A channel one may not view has no history, as far as they are concerned.
    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 1, {{"channelId", channelId}, {"error", "FORBIDDEN"}});
        return;
    }

    auto messages = ctx.messageController.returnChannelHistory(channelId, before, limit);
    const int returned = static_cast<int>(messages.size());

    QJsonObject payload;
    payload["channelId"] = channelId;
    payload["messages"] = messagesToJson(ctx, messages);
    payload["hasMore"] = (returned == std::min(limit, 100));
    payload["before"] = before;

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 0, payload);
}

void ChatHandler::handleChannelUnreadQuery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_UNREAD_RESPONSE)) return;

    static constexpr int kMaxChannels   = 200;
    static constexpr int kMaxPerChannel = 100;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object()["channels"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QJsonArray requested = doc.object()["channels"].toArray();
    if (requested.size() > kMaxChannels) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 1, {{"error", "TOO_MANY_CHANNELS"}});
        return;
    }

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CHANNEL_UNREAD_RESPONSE)) return;

    QJsonArray result;
    for (const QJsonValue& v : requested) {
        const QJsonObject entry = v.toObject();
        const QString channelId = entry["channelId"].toString();
        const QString after     = entry["after"].toString();
        if (!isMessageId(channelId)) continue;

        QJsonObject out;
        out["channelId"] = channelId;

        // A channel this account may not see answers exactly like one that
        // does not exist, so the answer says nothing about which it is.
        if (!ctx.messageController.canView(userId, channelId.toULongLong())) {
            out["newestId"] = QString();
            out["messages"] = QJsonArray();
            out["more"]     = false;
            result.append(out);
            continue;
        }

        out["newestId"]  = ctx.messageController.returnNewestMessageId(channelId);

        // No position means the client has never read this channel; it only
        // needs the newest id to start from.
        bool more = false;
        std::vector<Message> messages;
        if (isMessageId(after))
            messages = ctx.messageController.returnMessagesAfter(channelId, after, kMaxPerChannel, more);

        out["messages"] = messagesToJson(ctx, messages);
        out["more"]     = more;
        result.append(out);
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_UNREAD_RESPONSE, 0, {{"channels", result}});
}

void ChatHandler::handleMessageLookup(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MSG_LOOKUP_RESPONSE)) return;

    static constexpr int kMaxIds = 50;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object()["ids"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QJsonArray requested = doc.object()["ids"].toArray();
    if (requested.size() > kMaxIds) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    QVector<int64_t> ids;
    QSet<QString> wanted;
    for (const QJsonValue& v : requested) {
        const QString id = v.toString();
        if (!isMessageId(id) || wanted.contains(id)) continue;
        wanted.insert(id);
        ids.append(id.toLongLong());
    }

    // A message in a channel the asker may not view is reported missing,
    // which is what it is to them.
    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_MSG_LOOKUP_RESPONSE)) return;
    auto all = ctx.messageController.returnMessagesByIds(ids);
    std::vector<Message> messages;
    for (auto& msg : all) {
        if (!ctx.messageController.canView(userId, msg.channelId().toULongLong())) continue;
        wanted.remove(msg.id());
        messages.push_back(std::move(msg));
    }

    QJsonArray missing;
    for (const QString& id : wanted) missing.append(id);

    QJsonObject payload;
    payload["messages"] = messagesToJson(ctx, messages);
    payload["missing"]  = missing;
    secureLayer->sendSecure(clientSocket, MAGIC_MSG_LOOKUP_RESPONSE, 0, payload);
}

void ChatHandler::handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj    = doc.object();
    QString messageId  = obj["messageId"].toString();
    QString newContent = obj["content"].toString();
    QString channelId  = obj["channelId"].toString();

    if (messageId.isEmpty() || newContent.isEmpty() || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }
    if (!isAcceptableChatContent(newContent)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1,
            {{"error", newContent.size() > kMaxChatContentLength ? "MESSAGE_TOO_LONG" : "CONTENT_INVALID"}});
        return;
    }

    const uint64_t requesterUserId = userIdOn(ctx, clientSocket);
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }
    // An edit is a write and a broadcast, like a message.
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_EDIT)) return;

    // The channel the message is actually in, not the one the request
    // named: the broadcast tells every client where to apply the change.
    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);
    if (actualChannel.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }
    // Only the author edits (the database checks that); and only somewhere
    // they may still see and write.
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    if (!ctx.messageController.editMessage(messageId, newContent, requesterUserId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "EDIT_FAILED"}});
        return;
    }

    QJsonObject broadcast;
    broadcast["messageId"]  = messageId;
    broadcast["channelId"]  = actualChannel;
    broadcast["content"]    = newContent;
    broadcast["editedAt"]   = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    ctx.messageController.broadcastMessageEdit(broadcast);
}

void ChatHandler::handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj   = doc.object();
    QString messageId = obj["messageId"].toString();
    QString channelId = obj["channelId"].toString();

    if (messageId.isEmpty() || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t requesterUserId = userIdOn(ctx, clientSocket);
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_DELETE)) return;

    uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
    if (authorUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }
    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);

    // Your own, anywhere you can still see; anyone else's, only where you
    // may manage messages. Identity comes from the connection, authority
    // from the role service.
    const bool isOwnMessage = (authorUserId == requesterUserId);
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    if (!hasPermission(perms, ViewChannel) || (!isOwnMessage && !hasPermission(perms, ManageMessages))) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "DELETE_FAILED"}});
        return;
    }
    // Someone else's is moderation; one's own is nobody's business.
    if (!isOwnMessage)
        recordAudit(ctx, requesterUserId, model::audit::MessageDelete, model::AuditTarget::User, authorUserId,
              { {"inChannel", QJsonObject{ {"id", actualChannel},
                                           {"name", ctx.messageController.itemName(actualChannel.toULongLong(), false)} }} });

    QJsonObject broadcast;
    broadcast["messageId"] = messageId;
    broadcast["channelId"] = actualChannel.isEmpty() ? channelId : actualChannel;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastMessageDelete(broadcast);
}

void ChatHandler::handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping) {
     if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    QString channelId = doc.object()["channelId"].toString();
    if (channelId.isEmpty()) return;

    // Dropped past the limit, without an answer: a typing notice is not
    // something a client waits on, and a flood of them is a broadcast flood.
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.typingLimiter.isAllowed(limiterKey)) return;
    ctx.services.typingLimiter.recordFailure(limiterKey);

    // Only where they could actually type.
    if (!hasChannelPermission(ctx, static_cast<uint64_t>(client.user.userId()), channelId, SendMessages)) return;

    QJsonObject payload;
    payload["channelId"] = channelId;
    payload["username"]  = client.user.username();
    payload["isTyping"]  = isTyping;
    ctx.messageController.broadcastTypingStatus(payload);
}

void ChatHandler::handleMessageBulkDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QJsonArray idsArray = obj["messageIds"].toArray();
    if (idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_DELETE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    const uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_BULK_DELETE)) return;

    // Each message is judged in the channel it is actually in; the same
    // channel is asked about once.
    QHash<QString, quint64> permsByChannel;
    auto permsIn = [&](const QString& ch) {
        auto it = permsByChannel.constFind(ch);
        if (it == permsByChannel.constEnd()) it = permsByChannel.insert(ch, channelPermissions(ctx, requesterUserId, ch));
        return *it;
    };

    // The channels that lost something are the ones told, and only those:
    // the request's own idea of the channel is not consulted, so nobody can
    // make one channel's readers reload over a deletion somewhere else.
    QSet<QString> touched;
    QHash<QString, int> othersDeleted;
    for (const auto& v : idsArray) {
        QString messageId = v.toString();
        if (!isMessageId(messageId)) continue;

        uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
        if (authorUserId == 0) continue;

        const QString channel = ctx.messageController.getChannelIdForMessage(messageId);
        if (channel.isEmpty()) continue;
        const quint64 perms = permsIn(channel);
        if (!hasPermission(perms, ViewChannel)) continue;
        if (authorUserId != requesterUserId && !hasPermission(perms, ManageMessages)) continue;

        if (ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete)) {
            touched.insert(channel);
            if (authorUserId != requesterUserId) ++othersDeleted[channel];
        }
    }

    // One entry per channel, for the messages that were not the requester's own.
    for (auto it = othersDeleted.constBegin(); it != othersDeleted.constEnd(); ++it)
        recordAudit(ctx, requesterUserId, model::audit::MessageBulkDelete, model::AuditTarget::Channel, it.key().toULongLong(),
              { {"name", ctx.messageController.itemName(it.key().toULongLong(), false)}, {"count", it.value()} });

    for (const QString& channel : touched) {
        QJsonObject broadcast;
        broadcast["channelId"] = channel;
        broadcast["hard"]      = ctx.state.hardDelete;
        ctx.messageController.broadcastBulkDelete(broadcast);
    }
}

void ChatHandler::handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const QString givenTarget = obj["targetChannelId"].toString();
    QJsonArray itemsArray = obj["items"].toArray();
    if (!isMessageId(givenTarget) || itemsArray.isEmpty()) return;
    // Stored in the form every message has it, and only somewhere that exists.
    const QString targetChannelId = QString::number(givenTarget.toULongLong());
    if (!ctx.messageController.channelExists(targetChannelId.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "CHANNEL_NOT_FOUND"}});
        return;
    }

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    // Moving is managing messages at both ends.
    const uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(requesterUserId), clientSocket, secureLayer, MAGIC_MSG_BULK_MOVE)) return;
    if (!hasChannelPermission(ctx, requesterUserId, targetChannelId, ManageMessages)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    QVector<QPair<QString, QString>> items; // messageId -> new (target-channel) ciphertext
    QString sourceChannelId;
    for (const auto& v : itemsArray) {
        if (!v.isObject()) continue;
        QJsonObject itemObj = v.toObject();
        QString id      = itemObj["messageId"].toString();
        QString content = itemObj["content"].toString();
        if (id.isEmpty() || !isAcceptableChatContent(content)) continue;

        // One source channel per move. The broadcast names a single source,
        // so a batch drawn from several would leave clients showing stale
        // history for all but one of them.
        const QString from = ctx.messageController.getChannelIdForMessage(id);
        if (from.isEmpty() || from == targetChannelId) continue;
        if (sourceChannelId.isEmpty()) {
            if (!hasChannelPermission(ctx, requesterUserId, from, ManageMessages)) {
                secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
                return;
            }
            sourceChannelId = from;
        }
        if (from != sourceChannelId) continue;

        items.push_back({id, content});
    }
    if (items.isEmpty()) return;

    auto movedIds = ctx.messageController.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;
    recordAudit(ctx, requesterUserId, model::audit::MessageBulkMove, model::AuditTarget::Channel, sourceChannelId.toULongLong(), {
        {"name", ctx.messageController.itemName(sourceChannelId.toULongLong(), false)},
        {"toChannel", QJsonObject{ {"id", targetChannelId},
                                   {"name", ctx.messageController.itemName(targetChannelId.toULongLong(), false)} }},
        {"count", static_cast<int>(movedIds.size())},
    });

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}

} // namespace synapsys::controller
