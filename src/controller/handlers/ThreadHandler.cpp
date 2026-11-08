#include "ThreadHandler.h"

#include "HandlerSupport.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Role.h"
#include "../../model/Thread.h"
#include "../../network/SecureProtocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @return A thread's name as given, cleaned, or empty when it is no name. */
    QString threadName(const QJsonValue& v) {
        if (!v.isString()) return {};
        const QString name = cleanName(v.toString());
        return name.size() > kThreadNameMax ? QString() : name;
    }
}

ThreadHandler::ThreadHandler(ServerContext& context) : ctx(context) {}

void ThreadHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_THREAD_CREATE_RESPONSE)) return;
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_CREATE_RESPONSE, 1, {{"error", error}});
    };

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const QString name = threadName(obj["name"]);
    const uint64_t starter = obj.contains("messageId") ? idFrom(obj["messageId"]) : 0;
    if (channel == 0 || name.isEmpty() || (obj.contains("messageId") && starter == 0)) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_THREAD_CREATE_RESPONSE)) return;

    // In a channel that holds messages, and not in a thread: threads do not branch.
    const quint64 perms = channelPermissions(ctx, actorId, QString::number(channel));
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(actorId)) { fail("RULES_NOT_AGREED"); return; }
    if (ctx.messageController.parentOf(channel) != 0 || !holdsMessages(ctx.messageController.channelType(channel))
        || !hasPermission(perms, SendMessages)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(channel));
        fail(held.isEmpty() ? "FORBIDDEN" : held.toLatin1().constData());
        return;
    }

    // In an announcements channel a thread is a post's comments, and in a media
    // channel an item's: it starts from one. In a forum each post's replies come
    // with it, and nothing else starts one.
    const ChannelType type = ctx.messageController.channelType(channel);
    if (((type == ChannelType::Announcements || type == ChannelType::Media) && starter == 0) || type == ChannelType::Forum) {
        fail("FORBIDDEN");
        return;
    }

    // A thread is a write under the channel's slow mode, and the last check: the turn is used when taken.
    if (const int wait = takeSlowModeTurn(ctx, actorId, QString::number(channel), perms); wait > 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_CREATE_RESPONSE, 1, {{"error", "SLOW_MODE"}, {"retryAfterSeconds", wait}});
        return;
    }

    Thread made;
    switch (ctx.messageController.createThread(channel, name, starter, actorId, &made)) {
        case services::MessageDatabase::ThreadStart::NoStarter: fail("MESSAGE_NOT_FOUND"); return;
        case services::MessageDatabase::ThreadStart::Taken:     fail("THREAD_EXISTS");     return;
        case services::MessageDatabase::ThreadStart::Full:      fail("THREAD_LIMIT");      return;
        case services::MessageDatabase::ThreadStart::Done:      break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_CREATE_RESPONSE, 0, {{"status", "success"}, {"thread", made.toJson()}});
    ctx.messageController.broadcastThread(made, QStringLiteral("created"));
}

void ThreadHandler::handleList(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_THREAD_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const int offset = obj["offset"].toInt(0);

    // Or some threads by id, as the messages they started from name them.
    std::vector<uint64_t> ids;
    bool idsBad = obj.contains("ids") && (!obj["ids"].isArray() || obj["ids"].toArray().size() > kThreadPageSize);
    if (!idsBad && obj.contains("ids")) {
        for (const QJsonValue& v : obj["ids"].toArray()) {
            const uint64_t id = idFrom(v);
            if (id == 0) { idsBad = true; break; }
            ids.push_back(id);
        }
        idsBad = idsBad || ids.empty();
    }

    if (channel == 0 || offset < 0 || offset > 100000 || idsBad) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_LIST_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const uint64_t userId = userIdOn(ctx, clientSocket);
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_THREAD_LIST_RESPONSE)) return;

    if (!hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel) || ctx.messageController.parentOf(channel) != 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_LIST_RESPONSE, 1,
                                {{"channelId", QString::number(channel)}, {"error", "FORBIDDEN"}});
        return;
    }

    bool more = false;
    QJsonArray threads;

    if (!ids.empty()) {
        for (const Thread& t : ctx.messageController.threadsByIds(channel, ids)) threads.append(t.toJson());
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_LIST_RESPONSE, 0, {
            {"status", "success"}, {"channelId", QString::number(channel)}, {"byId", true}, {"threads", threads}
        });
        return;
    }

    for (const Thread& t : ctx.messageController.threadsOf(channel, offset, kThreadPageSize, &more)) threads.append(t.toJson());
    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_LIST_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"offset", offset},
        {"threads", threads}, {"more", more}
    });
}

void ThreadHandler::handleRename(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_THREAD_RENAME_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["threadId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_RENAME_RESPONSE, 1, {{"threadId", QString::number(id)}, {"error", error}});
    };
    const QString name = threadName(obj["name"]);
    if (id == 0 || name.isEmpty()) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_THREAD_RENAME_RESPONSE)) return;

    auto thread = ctx.messageController.thread(id);
    const quint64 perms = thread ? channelPermissions(ctx, actorId, QString::number(thread->channelId)) : 0;
    if (!thread || !hasPermission(perms, ViewChannel)) { fail("THREAD_NOT_FOUND"); return; }
    if (thread->createdBy != actorId && !hasPermission(perms, ManageMessages)) { fail("FORBIDDEN"); return; }

    // Somebody else's only if the moderator outranks whoever started it, as for their messages.
    if (!mayModerateAuthor(ctx, actorId, thread->createdBy)) { fail("FORBIDDEN"); return; }

    // Renaming one's own is writing for everyone to read: not while timed out or locked out.
    if (thread->createdBy == actorId && !hasPermission(perms, ManageMessages)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(thread->channelId));
        if (!held.isEmpty()) { fail(held.toLatin1().constData()); return; }
    }

    if (!ctx.messageController.renameThread(id, name)) { fail("THREAD_NOT_FOUND"); return; }
    const QString before = thread->name;
    thread->name = name;

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_RENAME_RESPONSE, 0, {{"status", "success"}, {"threadId", QString::number(id)}});
    ctx.messageController.broadcastThread(*thread, QStringLiteral("renamed"));

    // Somebody else's, renamed by a moderator, is something to account for.
    if (thread->createdBy != actorId)
        recordAudit(ctx, actorId, audit::ThreadRename, AuditTarget::Channel, thread->channelId,
                    { {"name", ctx.messageController.itemName(thread->channelId, false)}, {"from", before}, {"to", name} });
}

void ThreadHandler::handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_THREAD_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["threadId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_DELETE_RESPONSE, 1, {{"threadId", QString::number(id)}, {"error", error}});
    };
    if (id == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_THREAD_DELETE_RESPONSE)) return;

    const auto thread = ctx.messageController.thread(id);
    const quint64 perms = thread ? channelPermissions(ctx, actorId, QString::number(thread->channelId)) : 0;
    if (!thread || !hasPermission(perms, ViewChannel)) { fail("THREAD_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageMessages)) { fail("FORBIDDEN"); return; }

    // A forum post's replies go with the post, not on their own.
    const ChannelType type = ctx.messageController.channelType(thread->channelId);
    if (type == ChannelType::Forum) { fail("FORBIDDEN"); return; }

    // Everything in it goes: only if the moderator could delete each of its
    // messages one by one, so outranks its starter and every author in it.
    if (!mayModerateAuthor(ctx, actorId, thread->createdBy)) { fail("FORBIDDEN"); return; }
    for (const uint64_t author : ctx.messageController.authorsIn(id))
        if (!mayModerateAuthor(ctx, actorId, author)) { fail("FORBIDDEN"); return; }

    // A list item's comments may go; the item stays, and its next comment starts a new thread.
    if (type == ChannelType::List) ctx.messageController.detachListThread(id);
    if (type == ChannelType::Calendar) ctx.messageController.detachEventThread(id);

    const auto gone = ctx.messageController.deleteThread(id);
    if (!gone) { fail("THREAD_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_DELETE_RESPONSE, 0, {{"status", "success"}, {"threadId", QString::number(id)}});
    ctx.messageController.broadcastThreadDeleted(id, gone->channelId);

    recordAudit(ctx, actorId, audit::ThreadDelete, AuditTarget::Channel, gone->channelId,
                { {"name", ctx.messageController.itemName(gone->channelId, false)}, {"thread", gone->name},
                  {"messages", thread->messageCount} });
}

void ThreadHandler::handleFollow(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_THREAD_FOLLOW_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["threadId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_THREAD_FOLLOW_RESPONSE, 1, {{"threadId", QString::number(id)}, {"error", error}});
    };
    if (id == 0 || !obj["on"].isBool()) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_THREAD_FOLLOW_RESPONSE)) return;

    const auto thread = ctx.messageController.thread(id);
    if (!thread || !hasChannelPermission(ctx, actorId, QString::number(thread->channelId), ViewChannel)) {
        fail("THREAD_NOT_FOUND");
        return;
    }

    const auto now = ctx.messageController.setFollowing(id, actorId, obj["on"].toBool());
    if (!now) { fail("THREAD_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_FOLLOW_RESPONSE, 0, {{"status", "success"}, {"thread", now->toJson()}});
    ctx.messageController.broadcastThread(*now, QStringLiteral("updated"), actorId);
}

}
