#include "src/handlers/chat/ThreadHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Forum.h"
#include "src/model/Role.h"
#include "src/model/Thread.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    using synapsys::json::idFrom;

    using synapsys::json::idListIn;

    /** @brief Private threads one member keeps going in one channel: past it a new one is refused, so none crowds out the rest. */
    constexpr int kMaxActivePrivateThreads = 20;

    /** @return Which kind of thread moderating takes: a private one's own permission. */
    Permission managing(const Thread& thread) {
        return thread.isPrivate ? ManagePrivateThreads : ManagePublicThreads;
    }

    /** @return A thread's name as given, cleaned, or empty when it is no name. */
    QString threadName(const QJsonValue& v) {
        if (!v.isString()) return {};
        const QString name = cleanName(v.toString());
        return name.size() > kThreadNameMax ? QString() : name;
    }
}

QString ThreadHandler::checkAudience(const QVector<quint64>& roles, const QVector<quint64>& members, uint64_t starter,
                                     const QVector<quint64>& had) {
    // Roles there are, never @everyone: a private thread for everyone is a thread.
    for (quint64 role : roles)
        if (role == kEveryoneRoleId || !ctx.roles.role(role)) return text(ErrorCode::RoleNotFound);

    // Accounts there are, looked up only when new, all at once from memory; the starter is in it anyway.
    QSet<uint64_t> fresh;
    for (quint64 member : members) {
        if (member == starter) return text(ErrorCode::InvalidFormat);
        if (!had.contains(member)) fresh.insert(member);
    }
    if (fresh.isEmpty()) return {};

    const QHash<uint64_t, User> known = ctx.userDatabase.getUsersByIds(fresh);
    for (uint64_t member : fresh) {
        const auto it = known.constFind(member);
        if (it == known.constEnd() || !it->isActive()) return text(ErrorCode::UserNotFound);
    }
    return {};
}

void ThreadHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t channel = idFrom(obj["channelId"]);
    const QString name = threadName(obj["name"]);
    const uint64_t starter = obj.contains("messageId") ? idFrom(obj["messageId"]) : 0;
    if (channel == 0 || name.isEmpty() || (obj.contains("messageId") && starter == 0)) return r.fail(ErrorCode::InvalidFormat);

    // Private: only its starter, the roles and people named, and whoever manages private threads there.
    const bool isPrivate = obj.value("private").toBool();
    const auto roles = isPrivate ? idListIn(obj.value("roles").isUndefined() ? QJsonArray() : obj.value("roles"), kMaxPrivateThreadRoles)
                                 : QVector<quint64>();
    const auto members = isPrivate ? idListIn(obj.value("members").isUndefined() ? QJsonArray() : obj.value("members"),
                                             kMaxPrivateThreadMembers)
                                   : QVector<quint64>();
    if ((obj.contains("private") && !obj.value("private").isBool()) || !roles || !members) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // In a channel that holds messages, and not in a thread: threads do not branch.
    const quint64 perms = channelPermissions(ctx, actorId, QString::number(channel));
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (ctx.messageController.mustAgreeToRules(actorId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (ctx.messageController.parentOf(channel) != 0 || !holdsMessages(ctx.messageController.channelType(channel))
        || !hasPermission(perms, SendMessages)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(channel));
        return r.fail(held.isEmpty() ? text(ErrorCode::Forbidden) : held);
    }

    // In an announcements channel a thread is a post's comments, and in a media
    // channel an item's: it starts from one. In a forum each post's replies come
    // with it, and nothing else starts one.
    const ChannelType type = ctx.messageController.channelType(channel);
    if (((type == ChannelType::Announcements || type == ChannelType::Media) && starter == 0) || type == ChannelType::Forum)
        return r.fail(ErrorCode::Forbidden);

    // Only a conversation of a chat channel may be private: a post's or an item's comments are its readers'.
    services::MessageDatabase::ThreadAudience audience{ actorId, *roles, *members };
    if (isPrivate) {
        if (!takesChat(type)) return r.fail(ErrorCode::Forbidden);
        if (const QString why = checkAudience(*roles, *members, actorId, {}); !why.isEmpty()) return r.fail(why);
        if (ctx.messageController.activePrivateThreadsOf(channel, actorId) >= kMaxActivePrivateThreads) return r.fail(ErrorCode::PrivateThreadLimit);
    }

    // A thread is a write under the channel's slow mode, and the last check: the turn is used when taken.
    if (const int wait = takeSlowModeTurn(ctx, actorId, QString::number(channel), perms); wait > 0)
        return r.fail(ErrorCode::SlowMode, {{"retryAfterSeconds", wait}});

    Thread made;
    switch (ctx.messageController.createThread(channel, name, starter, actorId, &made, isPrivate ? &audience : nullptr)) {
        case services::MessageDatabase::ThreadStart::NoStarter: return r.fail(ErrorCode::MessageNotFound);
        case services::MessageDatabase::ThreadStart::Taken:     return r.fail(ErrorCode::ThreadExists);
        case services::MessageDatabase::ThreadStart::Full:      return r.fail(ErrorCode::ThreadLimit);
        case services::MessageDatabase::ThreadStart::Done:      break;
    }

    r.ok({{"status", "success"}, {"thread", made.toJson()}});
    ctx.messageController.broadcastThread(made, QStringLiteral("created"));
}

void ThreadHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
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

    if (channel == 0 || offset < 0 || offset > 100000 || idsBad) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel) || ctx.messageController.parentOf(channel) != 0)
        return r.fail(ErrorCode::Forbidden, {{"channelId", QString::number(channel)}});

    bool more = false;
    QJsonArray threads;

    // A private thread they are not let into: by id only that it is there, for the message it started
    // from; in the list, not at all.
    if (!ids.empty()) {
        for (const Thread& t : ctx.messageController.threadsByIds(channel, ids))
            threads.append(ctx.messageController.letsIn(userId, t) ? t.toJson() : t.hiddenJson());
        return r.ok({{"status", "success"}, {"channelId", QString::number(channel)}, {"byId", true}, {"threads", threads}});
    }

    for (const Thread& t : ctx.messageController.threadsOf(channel, offset, kThreadPageSize, &more, userId))
        if (ctx.messageController.letsIn(userId, t)) threads.append(t.toJson());
    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}, {"offset", offset}, {"threads", threads}, {"more", more}});
}

void ThreadHandler::handleRename(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t id = r.named("threadId");
    const QString name = threadName(obj["name"]);
    if (id == 0 || name.isEmpty()) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Asked of the thread, not its channel: a private one is not there for whoever is not let in.
    auto thread = ctx.messageController.thread(id);
    const quint64 perms = thread ? channelPermissions(ctx, actorId, QString::number(thread->id)) : 0;
    if (!thread || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ThreadNotFound);
    const Permission manage = managing(*thread);
    if (thread->createdBy != actorId && !hasPermission(perms, manage)) return r.fail(ErrorCode::Forbidden);

    // Somebody else's only if the moderator outranks whoever started it, as for their messages.
    if (!mayModerateAuthor(ctx, actorId, thread->createdBy)) return r.fail(ErrorCode::Forbidden);

    // Renaming one's own is writing for everyone to read: not while timed out or locked out.
    if (thread->createdBy == actorId && !hasPermission(perms, manage)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(thread->channelId));
        if (!held.isEmpty()) return r.fail(held);
    }

    if (!ctx.messageController.renameThread(id, name)) return r.fail(ErrorCode::ThreadNotFound);
    const QString before = thread->name;
    thread->name = name;

    r.ok({{"status", "success"}, {"threadId", QString::number(id)}});
    ctx.messageController.broadcastThread(*thread, QStringLiteral("renamed"));

    // Somebody else's, renamed by a moderator, is something to account for.
    if (thread->createdBy != actorId)
        recordAudit(ctx, actorId, AuditAction::ThreadRename, AuditTarget::Channel, thread->channelId,
                    thread->isPrivate ? QJsonObject{ {"name", ctx.messageController.itemName(thread->channelId, false)}, {"private", true} }
                                      : QJsonObject{ {"name", ctx.messageController.itemName(thread->channelId, false)}, {"from", before}, {"to", name} });
}

void ThreadHandler::handleDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("threadId");
    if (id == 0) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto thread = ctx.messageController.thread(id);
    const quint64 perms = thread ? channelPermissions(ctx, actorId, QString::number(thread->id)) : 0;
    if (!thread || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ThreadNotFound);
    if (!hasPermission(perms, managing(*thread))) return r.fail(ErrorCode::Forbidden);

    // A forum post's replies go with the post, not on their own.
    const ChannelType type = ctx.messageController.channelType(thread->channelId);
    if (type == ChannelType::Forum) return r.fail(ErrorCode::Forbidden);

    // Everything in it goes: only if the moderator could delete each of its
    // messages one by one, so outranks its starter and every author in it.
    if (!mayModerateAuthor(ctx, actorId, thread->createdBy)) return r.fail(ErrorCode::Forbidden);
    for (const uint64_t author : ctx.messageController.authorsIn(id))
        if (!mayModerateAuthor(ctx, actorId, author)) return r.fail(ErrorCode::Forbidden);

    // A list item's comments may go; the item stays, and its next comment starts a new thread.
    if (type == ChannelType::List) ctx.messageController.detachListThread(id);
    if (type == ChannelType::Calendar) ctx.messageController.detachEventThread(id);

    const auto gone = ctx.messageController.deleteThread(id);
    if (!gone) return r.fail(ErrorCode::ThreadNotFound);

    r.ok({{"status", "success"}, {"threadId", QString::number(id)}});
    ctx.messageController.broadcastThreadDeleted(id, gone->channelId, &*gone);

    recordAudit(ctx, actorId, AuditAction::ThreadDelete, AuditTarget::Channel, gone->channelId,
                withThread({ {"name", ctx.messageController.itemName(gone->channelId, false)}, {"messages", thread->messageCount} }, *gone));
}

void ThreadHandler::handleFollow(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t id = r.named("threadId");
    if (id == 0 || !obj["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto thread = ctx.messageController.thread(id);
    if (!thread || !hasChannelPermission(ctx, actorId, QString::number(thread->id), ViewChannel))
        return r.fail(ErrorCode::ThreadNotFound);

    const auto now = ctx.messageController.setFollowing(id, actorId, obj["on"].toBool());
    if (!now) return r.fail(ErrorCode::ThreadNotFound);

    r.ok({{"status", "success"}, {"thread", now->toJson()}});
    ctx.messageController.broadcastThread(*now, QStringLiteral("updated"), actorId);
}


// --- Locking, archiving, and a forum post ---------------------------------------------

namespace {
    /** @brief Who may do what to a thread: whether it is theirs, and whether they manage threads where it is and outrank its starter. */
    struct ThreadAccess {
        std::optional<Thread> thread;
        quint64 perms = 0;
        bool own = false;
        bool manager = false;
    };

    ThreadAccess threadAccess(ServerContext& ctx, uint64_t id, uint64_t actorId) {
        ThreadAccess a;
        a.thread = ctx.messageController.thread(id);
        if (!a.thread) return a;
        a.perms = channelPermissions(ctx, actorId, QString::number(a.thread->id));
        if (!hasPermission(a.perms, ViewChannel)) {
            a.thread.reset();
            return a;
        }
        a.own = a.thread->createdBy == actorId;
        a.manager = hasPermission(a.perms, managing(*a.thread)) && mayModerateAuthor(ctx, actorId, a.thread->createdBy);
        return a;
    }
}

void ThreadHandler::handleMark(ClientRequest& r, bool archive) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t id = r.named("threadId");
    if (id == 0 || !obj["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool on = obj["on"].toBool();

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const ThreadAccess a = threadAccess(ctx, id, actorId);
    if (!a.thread) return r.fail(ErrorCode::ThreadNotFound);

    // A forum post's replies have the post's own lock; everything else's thread may be locked or archived.
    if (ctx.messageController.channelType(a.thread->channelId) == ChannelType::Forum) return r.fail(ErrorCode::Forbidden);

    // Its starter, for their own, unless a manager put it so; whoever manages threads here, for anyone's they outrank.
    const bool isOn = archive ? a.thread->archived : a.thread->locked;
    const bool managers = archive ? a.thread->archivedByManager : a.thread->lockedByManager;
    if (!a.manager && !(a.own && !(isOn && managers))) return r.fail(ErrorCode::Forbidden);

    // Its starter's own is writing for everyone: not while timed out or locked out.
    if (!a.manager) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(a.thread->channelId));
        if (!held.isEmpty()) return r.fail(held);
    }

    // A thread that became a forum post stays locked: it says where its words went.
    if (!archive && !on && a.thread->movedToPost != 0) return r.fail(ErrorCode::Forbidden);

    const bool done = archive ? ctx.messageController.setThreadArchive(id, on, a.manager)
                              : ctx.messageController.setThreadLock(id, on, a.manager);
    if (!done) return r.fail(ErrorCode::ThreadNotFound);
    r.ok({{"status", "success"}, {"threadId", QString::number(id)}});

    // Somebody else's, by a moderator, is something to account for.
    if (!a.own)
        recordAudit(ctx, actorId, archive ? (on ? AuditAction::ThreadArchive : AuditAction::ThreadUnarchive) : (on ? AuditAction::ThreadLock : AuditAction::ThreadUnlock),
                    AuditTarget::Channel, a.thread->channelId,
                    withThread({ {"name", ctx.messageController.itemName(a.thread->channelId, false)} }, *a.thread));
}

void ThreadHandler::handleToForum(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("threadId");
    const uint64_t forum = idFrom(r.body["forumId"]);
    const auto tags = forum::tagIdsFrom(r.body.value("tags"), forum::kMaxTagsPerPost);
    if (id == 0 || forum == 0 || !tags) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A thread of somebody they outrank, where they manage threads; never a forum post's replies, nor one moved already.
    const ThreadAccess a = threadAccess(ctx, id, actorId);
    if (!a.thread) return r.fail(ErrorCode::ThreadNotFound);
    if (a.thread->isPrivate) return r.fail(ErrorCode::PrivateThread);
    if (!a.manager || ctx.messageController.channelType(a.thread->channelId) == ChannelType::Forum) return r.fail(ErrorCode::Forbidden);
    if (a.thread->movedToPost != 0) return r.fail(ErrorCode::AlreadyMoved);

    // Into a forum they may post in, with tags it offers, as a post of theirs would need.
    const quint64 inForum = channelPermissions(ctx, actorId, QString::number(forum));
    if (!ctx.messageController.channelExists(forum) || ctx.messageController.parentOf(forum) != 0
        || ctx.messageController.channelType(forum) != ChannelType::Forum || !hasPermission(inForum, ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(inForum, CreateForumPosts)) return r.fail(ErrorCode::Forbidden);
    const auto settings = ctx.messageController.forumSettings(forum);
    const QStringList offered = settings ? settings->tagIds : QStringList();
    for (const QString& tag : *tags)
        if (!offered.contains(tag)) return r.fail(ErrorCode::TagUnknown);
    if (!offered.isEmpty() && tags->isEmpty()) return r.fail(ErrorCode::TagsRequired);

    uint64_t post = 0;
    switch (ctx.messageController.moveThreadToForum(*a.thread, forum, *tags, actorId, &post)) {
        case MessageController::ThreadMoveResult::NothingToMove: return r.fail(ErrorCode::NothingToMove);
        case MessageController::ThreadMoveResult::TooLong:       return r.fail(ErrorCode::TooLong);
        case MessageController::ThreadMoveResult::ThreadLimit:   return r.fail(ErrorCode::ThreadLimit);
        case MessageController::ThreadMoveResult::Done:          break;
    }

    r.ok({{"status", "success"}, {"threadId", QString::number(id)}, {"forumId", QString::number(forum)}, {"postId", QString::number(post)}});
    recordAudit(ctx, actorId, AuditAction::ThreadToForum, AuditTarget::Channel, a.thread->channelId,
                { {"name", ctx.messageController.itemName(a.thread->channelId, false)}, {"thread", a.thread->name},
                  {"forum", ctx.messageController.itemName(forum, false)} });
}

void ThreadHandler::handleAudience(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t id = r.named("threadId");

    // Either leaving it, or who is in it as a whole.
    const bool leave = obj.value("leave").toBool();
    const auto roles = leave ? QVector<quint64>() : idListIn(obj.value("roles"), kMaxPrivateThreadRoles);
    const auto members = leave ? QVector<quint64>() : idListIn(obj.value("members"), kMaxPrivateThreadMembers);
    if (id == 0 || (obj.contains("leave") && !obj.value("leave").isBool()) || !roles || !members) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const ThreadAccess a = threadAccess(ctx, id, actorId);
    if (!a.thread) return r.fail(ErrorCode::ThreadNotFound);
    if (!a.thread->isPrivate) return r.fail(ErrorCode::Forbidden);

    // Whoever was put in by name may go; its starter stays.
    if (leave) {
        if (!a.thread->members.contains(actorId)) return r.fail(ErrorCode::Forbidden);
        QVector<quint64> rest = a.thread->members;
        rest.removeAll(actorId);
        if (!ctx.messageController.setThreadAudience(*a.thread, a.thread->roles, rest)) return r.fail(ErrorCode::ThreadNotFound);
        return r.ok({{"status", "success"}, {"threadId", QString::number(id)}});
    }

    // Its starter, or whoever manages private threads there and outranks them.
    if (!a.own && !a.manager) return r.fail(ErrorCode::Forbidden);
    if (!a.manager) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(a.thread->channelId));
        if (!held.isEmpty()) return r.fail(held);
    }
    if (const QString why = checkAudience(*roles, *members, a.thread->createdBy, a.thread->members); !why.isEmpty())
        return r.fail(why);

    const auto after = ctx.messageController.setThreadAudience(*a.thread, *roles, *members);
    if (!after) return r.fail(ErrorCode::ThreadNotFound);
    r.ok({{"status", "success"}, {"threadId", QString::number(id)}});

    // Somebody else's, changed by a moderator, is something to account for: how many came and went.
    if (!a.own) {
        int added = 0, removed = 0;
        for (quint64 m : *members) added += a.thread->members.contains(m) ? 0 : 1;
        for (quint64 m : a.thread->members) removed += members->contains(m) ? 0 : 1;
        for (quint64 role : *roles) added += a.thread->roles.contains(role) ? 0 : 1;
        for (quint64 role : a.thread->roles) removed += roles->contains(role) ? 0 : 1;
        recordAudit(ctx, actorId, AuditAction::ThreadAudience, AuditTarget::Channel, a.thread->channelId,
                    withThread({ {"name", ctx.messageController.itemName(a.thread->channelId, false)}, {"added", added},
                                 {"removed", removed} }, *a.thread));
    }
}

}
