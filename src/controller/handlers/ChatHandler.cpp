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

namespace synapsys::controller {

namespace {
    // Author names and roles are resolved at read time, from user_id, in one
    // batched lookup rather than one per message.
    QJsonArray messagesToJson(ServerContext& ctx, std::vector<Message>& messages) {
        QSet<uint64_t> authorIds;
        for (const auto& msg : messages)
            if (msg.userId() != 0) authorIds.insert(msg.userId());

        QHash<uint64_t, User> authors = ctx.userDatabase.getUsersByIds(authorIds);

        QJsonArray msgArray;
        for (auto& msg : messages) {
            auto it = authors.find(msg.userId());
            if (it != authors.end()) {
                msg.setUsername(it->username());
                msg.setAuthorRole(it->role());
            }
            msgArray.append(msg.toJsonObject());
        }
        return msgArray;
    }

    bool isMessageId(const QString& s) {
        bool ok = false;
        return !s.isEmpty() && s.toLongLong(&ok) > 0 && ok;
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
    const QString channelId = obj["channelId"].toString();
    if (!isMessageId(channelId) || !ctx.messageController.channelExists(channelId.toULongLong())) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "CHANNEL_NOT_FOUND"}});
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
    const uint64_t authorId = static_cast<uint64_t>(client.user.userId());
    if (attachmentIds.size() != named.size() || attachmentIds.size() > kMaxAttachmentsPerMessage
        || !ctx.messageController.attachments().areUnsentChannelUploads(attachmentIds, authorId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "ATTACHMENT_INVALID"}});
        return;
    }

    Message msg(client.user.username(), content, channelId);
    msg.setUserId(authorId);
    // Live rather than cached: this role is stored with the message, so a
    // stale one is wrong in the history for good, not just on screen.
    msg.setAuthorRole(model::roleToString(currentRole(ctx, authorId)));
    ctx.messageController.handleClientMessage(msg, attachmentIds);
}

void ChatHandler::handleChannelUpdates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CHANNEL_RESPONSE)) return;

    // The client only shows channel management to administrators. Enforced
    // here, because the client is not where the structure is protected.
    using namespace synapsys::model;
    if (!roleAtLeast(currentRole(ctx, static_cast<uint64_t>(client.user.userId())), Role::Administrator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("ops") || !doc.object()["ops"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    QJsonArray opsArray = doc.object()["ops"].toArray();
    QHash<QString, uint64_t> tempToReal;
    QString errorReason;

    bool success = ctx.messageController.applyChannelBatch(opsArray, tempToReal, errorReason);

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

    QJsonArray result;
    for (const QJsonValue& v : requested) {
        const QJsonObject entry = v.toObject();
        const QString channelId = entry["channelId"].toString();
        const QString after     = entry["after"].toString();
        if (!isMessageId(channelId)) continue;

        QJsonObject out;
        out["channelId"] = channelId;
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

    auto messages = ctx.messageController.returnMessagesByIds(ids);
    for (const auto& msg : messages) wanted.remove(msg.id());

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

    uint64_t requesterUserId = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (c.socket == clientSocket) {
                requesterUserId = static_cast<uint64_t>(c.user.userId());
                break;
            }
        }
    }
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }

    // The channel the message is actually in, not the one the request
    // named: the broadcast tells every client where to apply the change.
    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);
    if (actualChannel.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MESSAGE_NOT_FOUND"}});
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

    uint64_t requesterUserId = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (c.socket == clientSocket) {
                requesterUserId = static_cast<uint64_t>(c.user.userId());
                break;
            }
        }
    }
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }

    // Identity comes from the connection, authority from the database.
    const QString requesterRoleStr = model::roleToString(currentRole(ctx, requesterUserId));

    uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
    if (authorUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }

    bool isOwnMessage = (authorUserId == requesterUserId);

    if (!isOwnMessage) {
        // The role and nothing else. This used to be getUserAnyStatus, which
        // reads the avatar, the password hash and the backup codes to answer
        // a question about one column.
        const QString authorRoleStr = ctx.userDatabase.getUserRoleAnyStatus(authorUserId);
        if (authorRoleStr.isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
            return;
        }

        using namespace synapsys::model;
        Role requesterRole = roleFromString(requesterRoleStr);
        Role authorRole    = roleFromString(authorRoleStr);

        if (!roleCanTarget(requesterRole, authorRole)) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "FORBIDDEN"}});
            return;
        }
    }

    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "DELETE_FAILED"}});
        return;
    }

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

    QString channelId = obj["channelId"].toString();
    QJsonArray idsArray = obj["messageIds"].toArray();
    if (channelId.isEmpty() || idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_DELETE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    using namespace synapsys::model;
    uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());
    Role requesterRole = currentRole(ctx, requesterUserId);

    // A bulk delete is nearly always one author's messages, so without this
    // the same row is read two hundred times. Empty is cached too: it means
    // the user no longer exists.
    QHash<uint64_t, QString> authorRoles;


    for (const auto& v : idsArray) {
        QString messageId = v.toString();
        if (messageId.isEmpty()) continue;

        uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
        if (authorUserId == 0) continue;

        if (authorUserId != requesterUserId) {
            auto cached = authorRoles.constFind(authorUserId);
            if (cached == authorRoles.constEnd())
                cached = authorRoles.insert(
                    authorUserId, ctx.userDatabase.getUserRoleAnyStatus(authorUserId));

            if (cached.value().isEmpty() ||
                !roleCanTarget(requesterRole, roleFromString(cached.value())))
                continue;
        }

        ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete);
    }

    QJsonObject broadcast;
    broadcast["channelId"] = channelId;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastBulkDelete(broadcast);
}

void ChatHandler::handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString targetChannelId = obj["targetChannelId"].toString();
    QJsonArray itemsArray = obj["items"].toArray();
    if (targetChannelId.isEmpty() || itemsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    using namespace synapsys::model;
    if (!roleAtLeast(currentRole(ctx, static_cast<uint64_t>(client.user.userId())), Role::Moderator)) {        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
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
        if (sourceChannelId.isEmpty()) sourceChannelId = from;
        if (from != sourceChannelId) continue;

        items.push_back({id, content});
    }
    if (items.isEmpty()) return;

    auto movedIds = ctx.messageController.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}

} // namespace synapsys::controller
