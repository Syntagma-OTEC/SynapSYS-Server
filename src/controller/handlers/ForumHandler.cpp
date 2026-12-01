#include "src/controller/handlers/ForumHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Forum.h"
#include "src/model/Role.h"
#include "src/model/SearchText.h"
#include "src/shared/SecureProtocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @brief The longest search a forum's list takes, in characters. */
    constexpr int kMaxQueryChars = 200;
    /** @brief How far into a forum's list a page may start. */
    constexpr int kMaxOffset = 100000;

    /** @return Whether @p channel is a forum: a channel of that kind, not a thread. */
    bool isForum(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Forum;
    }

    /** @return The message with @p id as stored, if there is one. */
    std::optional<Message> messageById(ServerContext& ctx, uint64_t id) {
        std::vector<Message> found = ctx.messageController.returnMessagesByIds({ static_cast<int64_t>(id) });
        if (found.empty()) return std::nullopt;
        return found.front();
    }

    /** @return The tags a forum offers. */
    QStringList offeredTags(ServerContext& ctx, uint64_t channel) {
        const auto settings = ctx.messageController.forumSettings(channel);
        return settings ? settings->tagIds : QStringList();
    }
}

ForumHandler::ForumHandler(ServerContext& context) : ctx(context) {}

void ForumHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["channelId"] = QString::number(channel);
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_LIST_RESPONSE, 1, extra);
    };
    const QString tag = obj["tag"].toString();
    const QString query = obj["query"].toString();
    const int offset = obj["offset"].toInt(0);
    if (channel == 0 || (!tag.isEmpty() && !forum::isTagId(tag)) || query.size() > kMaxQueryChars
        || offset < 0 || offset > kMaxOffset) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_FORUM_LIST_RESPONSE)) return;
    if (!isForum(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    const forum::Sort sort = forum::sortFromKey(obj["sort"].toString());

    // Words to match: the posts the search index finds for them here, newest
    // first, as many as a page of it holds at a time, up to a ceiling.
    std::optional<std::vector<uint64_t>> among;
    if (!search::terms(query).isEmpty()) {
        services::SearchIndex& index = ctx.messageController.searchIndex();
        services::SearchIndex::Query q;
        q.text = query;
        q.channels.insert(channel);

        // One pass for all of them: each run reads every posting that matches, so five runs of a hundred cost five times one.
        q.wide = true;
        q.limit = forum::kMaxSearchHits;
        const auto found = index.search(q);
        if (!found) {
            fail("INDEXING", QJsonObject{ {"progress", index.progress()} });
            return;
        }
        among = found->ids;
    }

    bool more = false;
    const std::vector<uint64_t> ids = ctx.messageController.forumList(channel, sort, tag, among, offset, forum::kPageSize, &more);
    QVector<int64_t> wanted;
    for (uint64_t id : ids) wanted.append(static_cast<int64_t>(id));
    std::vector<Message> stored = ctx.messageController.returnMessagesByIds(wanted);

    // In the list's order; a post withdrawn meanwhile is left out.
    QHash<uint64_t, Message> byId;
    for (Message& m : stored) byId.insert(m.id().toULongLong(), std::move(m));
    std::vector<Message> posts;
    for (uint64_t id : ids)
        if (const auto it = byId.constFind(id); it != byId.constEnd() && !it->deleted()) posts.push_back(*it);

    const auto counts = ctx.messageController.forumCounts(channel);
    QJsonObject answer{
        {"status", "success"}, {"channelId", QString::number(channel)}, {"sort", forum::sortKey(sort)}, {"tag", tag},
        {"query", query}, {"offset", offset}, {"posts", messagesToJson(ctx, posts, userId)}, {"more", more},
        {"total", static_cast<qint64>(counts.first)}, {"solved", static_cast<qint64>(counts.second)}
    };

    // A picker's page is told from the list's by this, said back as it came and nothing else.
    if (obj["for"].toString() == QLatin1String("pick")) answer["for"] = QStringLiteral("pick");
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_LIST_RESPONSE, 0, answer);
}

void ForumHandler::handlePost(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_POST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_POST_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    if (postId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_FORUM_POST_RESPONSE)) return;

    // One answer for a post that is not there and one this account may not see.
    const auto post = ctx.messageController.forumPost(postId);
    if (!post || !hasChannelPermission(ctx, userId, QString::number(post->channelId), ViewChannel)) {
        fail("POST_NOT_FOUND");
        return;
    }
    const auto stored = messageById(ctx, postId);
    if (!stored || stored->deleted()) { fail("POST_NOT_FOUND"); return; }

    std::vector<Message> one{ *stored };
    const QJsonArray json = messagesToJson(ctx, one, userId);

    QJsonArray participants;
    for (uint64_t id : ctx.messageController.forumParticipants(post->state.threadId, post->authorId, forum::kMaxParticipants))
        participants.append(QString::number(id));

    QJsonObject answer{ {"status", "success"}, {"post", json.isEmpty() ? QJsonObject() : json.first().toObject()},
                        {"participants", participants} };
    if (const auto thread = ctx.messageController.thread(post->state.threadId)) answer["thread"] = thread->toJson();
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_POST_RESPONSE, 0, answer);
}

void ForumHandler::handleSolve(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_SOLVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SOLVE_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    // A reply's id, or "0" to reopen it.
    const bool reopen = obj["solutionId"].toString() == QLatin1String("0");
    const uint64_t solutionId = reopen ? 0 : idFrom(obj["solutionId"]);
    if (postId == 0 || (!reopen && solutionId == 0)) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_SOLVE_RESPONSE)) return;

    const auto post = ctx.messageController.forumPost(postId);
    const quint64 perms = post ? channelPermissions(ctx, actorId, QString::number(post->channelId)) : 0;
    if (!post || !hasPermission(perms, ViewChannel)) { fail("POST_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(actorId)) { fail("RULES_NOT_AGREED"); return; }
    // Its author, who knows what solved it; or whoever manages posts there and outranks the author.
    if (post->authorId != actorId && (!hasPermission(perms, ManageForumPosts) || !mayModerateAuthor(ctx, actorId, post->authorId))) {
        fail("FORBIDDEN");
        return;
    }

    // Settling one's own post changes what everyone reads: not while timed out or locked out.
    if (!hasPermission(perms, ManageForumPosts)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(post->channelId));
        if (!held.isEmpty()) { fail(held.toLatin1().constData()); return; }
    }

    uint64_t solvedBy = 0;
    if (!reopen) {
        // A reply to it, there now: not a message of somewhere else, nor a notice.
        const auto reply = messageById(ctx, solutionId);
        if (!reply || reply->deleted() || reply->channelId().toULongLong() != post->state.threadId || reply->isNotice()) {
            fail("MESSAGE_NOT_FOUND");
            return;
        }
        solvedBy = reply->userId();
    }

    if (!ctx.messageController.setForumSolution(postId, solutionId, solvedBy)) { fail("POST_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SOLVE_RESPONSE, 0, {{"status", "success"}, {"postId", QString::number(postId)}});

    // Somebody else's post, settled or reopened by a moderator: on the record.
    if (post->authorId != actorId)
        recordAudit(ctx, actorId, audit::MessageForumSolve, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)},
                      {"messageId", QString::number(postId)}, {"solved", !reopen} });
}

void ForumHandler::handleTags(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_TAGS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_TAGS_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    const auto tags = forum::tagIdsFrom(obj.value("tags"), forum::kMaxTagsPerPost);
    if (postId == 0 || !tags) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_TAGS_RESPONSE)) return;

    const auto post = ctx.messageController.forumPost(postId);
    const quint64 perms = post ? channelPermissions(ctx, actorId, QString::number(post->channelId)) : 0;
    if (!post || !hasPermission(perms, ViewChannel)) { fail("POST_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(actorId)) { fail("RULES_NOT_AGREED"); return; }
    if (post->authorId != actorId && (!hasPermission(perms, ManageForumPosts) || !mayModerateAuthor(ctx, actorId, post->authorId))) {
        fail("FORBIDDEN");
        return;
    }

    // Retagging one's own post changes what everyone reads: not while timed out or locked out.
    if (!hasPermission(perms, ManageForumPosts)) {
        const QString held = interactionRefusal(ctx, actorId, QString::number(post->channelId));
        if (!held.isEmpty()) { fail(held.toLatin1().constData()); return; }
    }

    // Tags the forum has, at least one of them when it has any.
    const QStringList offered = offeredTags(ctx, post->channelId);
    for (const QString& tag : *tags)
        if (!offered.contains(tag)) { fail("TAG_UNKNOWN"); return; }
    if (!offered.isEmpty() && tags->isEmpty()) { fail("TAGS_REQUIRED"); return; }

    if (!ctx.messageController.setForumTags(postId, *tags)) { fail("POST_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_TAGS_RESPONSE, 0, {{"status", "success"}, {"postId", QString::number(postId)}});

    if (post->authorId != actorId)
        recordAudit(ctx, actorId, audit::MessageForumTags, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)}, {"messageId", QString::number(postId)} });
}

void ForumHandler::handleSettingsGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_SETTINGS_GET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SETTINGS_GET_RESPONSE, 1,
                                {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_FORUM_SETTINGS_GET_RESPONSE)) return;
    if (!isForum(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    const auto settings = ctx.messageController.forumSettings(channel);
    const auto counts = ctx.messageController.forumCounts(channel);
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SETTINGS_GET_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"content", settings ? settings->content : QString()},
        {"tagIds", QJsonArray::fromStringList(settings ? settings->tagIds : QStringList())},
        {"qa", settings && settings->qa},
        {"posts", static_cast<qint64>(counts.first)}, {"solved", static_cast<qint64>(counts.second)}
    });
}

void ForumHandler::handleSettingsSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_SETTINGS_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SETTINGS_SAVE_RESPONSE, 1,
                                {{"channelId", QString::number(channel)}, {"error", error}});
    };
    const QString content = obj["content"].toString();
    const auto tagIds = forum::tagIdsFrom(obj.value("tagIds"), forum::kMaxTags);
    // Sealed words: the transform keeps two code points of its own.
    if (channel == 0 || !obj["content"].isString() || content.size() > forum::kMaxSettingsContentChars
        || content.toUcs4().size() < 3 || !tagIds || !obj.value("qa").isBool()) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_SETTINGS_SAVE_RESPONSE)) return;
    const quint64 perms = channelPermissions(ctx, actorId, QString::number(channel));
    if (!isForum(ctx, channel) || !hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    const bool qa = obj.value("qa").toBool();
    ctx.messageController.saveForumSettings(channel, content, *tagIds, qa, actorId);

    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SETTINGS_SAVE_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});

    recordAudit(ctx, actorId, audit::ChannelForum, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"tags", static_cast<int>(tagIds->size())}, {"qa", qa} });
}

void ForumHandler::handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_VOTE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t replyId = idFrom(obj["replyId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_VOTE_RESPONSE, 1, {{"replyId", QString::number(replyId)}, {"error", error}});
    };
    if (replyId == 0 || !obj.value("on").isBool()) { fail("INVALID_FORMAT"); return; }
    const bool on = obj.value("on").toBool();

    const uint64_t voterId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(voterId), clientSocket, secureLayer, MAGIC_FORUM_VOTE_RESPONSE)) return;

    // A reply written in a post's thread, there now; one answer for one this account may not see.
    const auto reply = messageById(ctx, replyId);
    const uint64_t thread = reply ? reply->channelId().toULongLong() : 0;
    const auto post = thread != 0 ? ctx.messageController.forumPostByThread(thread) : std::nullopt;
    const quint64 perms = post ? channelPermissions(ctx, voterId, QString::number(thread)) : 0;
    if (!reply || reply->deleted() || reply->isNotice() || !reply->kind().isEmpty() || !post || !hasPermission(perms, ViewChannel)) {
        fail("MESSAGE_NOT_FOUND");
        return;
    }
    if (!ctx.messageController.forumQa(post->channelId)) { fail("NOT_QA"); return; }
    if (ctx.messageController.mustAgreeToRules(voterId)) { fail("RULES_NOT_AGREED"); return; }

    // Only others' answers, and by whoever may answer there; not while timed out or locked out.
    if (reply->userId() == voterId) { fail("OWN_ANSWER"); return; }
    if (!hasPermission(perms, SendMessages)) {
        const QString held = interactionRefusal(ctx, voterId, QString::number(thread));
        fail(held.isEmpty() ? "FORBIDDEN" : held.toLatin1().constData());
        return;
    }

    const auto votes = ctx.messageController.setForumVote(*post, replyId, voterId, on);
    if (!votes) { fail("MESSAGE_NOT_FOUND"); return; }
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_VOTE_RESPONSE, 0,
                            {{"status", "success"}, {"replyId", QString::number(replyId)}, {"votes", *votes}, {"voted", on}});
}

namespace {
    /**
     * @return The post with @p postId, if @p actorId sees it, manages its forum's posts and outranks its
     *         author; @p error set to why not otherwise.
     */
    std::optional<services::MessageDatabase::ForumPostRecord> moderatedPost(ServerContext& ctx, uint64_t postId, uint64_t actorId,
                                                                           const char** error) {
        const auto post = ctx.messageController.forumPost(postId);
        const quint64 perms = post ? channelPermissions(ctx, actorId, QString::number(post->channelId)) : 0;
        const auto stored = post ? messageById(ctx, postId) : std::nullopt;
        if (!post || !hasPermission(perms, ViewChannel) || !stored || stored->deleted()) {
            *error = "POST_NOT_FOUND";
            return std::nullopt;
        }
        if (!hasPermission(perms, ManageForumPosts) || !mayModerateAuthor(ctx, actorId, post->authorId)) {
            *error = "FORBIDDEN";
            return std::nullopt;
        }
        return post;
    }
}

void ForumHandler::handleLock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_LOCK_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_LOCK_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    if (postId == 0 || !obj.value("locked").isBool()) { fail("INVALID_FORMAT"); return; }
    const bool locked = obj.value("locked").toBool();

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_LOCK_RESPONSE)) return;

    const char* error = nullptr;
    const auto post = moderatedPost(ctx, postId, actorId, &error);
    if (!post) { fail(error); return; }
    // A duplicate stays locked until it is reopened.
    if (!locked && post->state.duplicateOf != 0) { fail("DUPLICATE"); return; }

    if (!ctx.messageController.setForumLock(postId, locked, std::nullopt)) { fail("POST_NOT_FOUND"); return; }
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_LOCK_RESPONSE, 0, {{"status", "success"}, {"postId", QString::number(postId)}});

    if (locked != post->state.locked)
        recordAudit(ctx, actorId, audit::MessageForumLock, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)},
                      {"messageId", QString::number(postId)}, {"locked", locked} });
}

void ForumHandler::handleDuplicate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_DUPLICATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_DUPLICATE_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    // Another post's id, or "0" to reopen it.
    const bool reopen = obj["originalId"].toString() == QLatin1String("0");
    const uint64_t originalId = reopen ? 0 : idFrom(obj["originalId"]);
    if (postId == 0 || (!reopen && originalId == 0)) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_DUPLICATE_RESPONSE)) return;

    const char* error = nullptr;
    const auto post = moderatedPost(ctx, postId, actorId, &error);
    if (!post) { fail(error); return; }

    // The original: another post of the same forum, there now, and not a duplicate itself.
    if (!reopen) {
        const auto original = ctx.messageController.forumPost(originalId);
        const auto stored = original ? messageById(ctx, originalId) : std::nullopt;
        if (!original || original->channelId != post->channelId || originalId == postId || !stored || stored->deleted()) {
            fail("ORIGINAL_NOT_FOUND");
            return;
        }
        if (original->state.duplicateOf != 0) { fail("ORIGINAL_DUPLICATE"); return; }
    } else if (post->state.duplicateOf == 0) {
        // Not one: nothing to reopen.
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_DUPLICATE_RESPONSE, 0, {{"status", "success"}, {"postId", QString::number(postId)}});
        return;
    }

    if (!ctx.messageController.setForumLock(postId, !reopen, originalId)) { fail("POST_NOT_FOUND"); return; }
    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_DUPLICATE_RESPONSE, 0, {{"status", "success"}, {"postId", QString::number(postId)}});

    QJsonObject details{ {"name", ctx.messageController.itemName(post->channelId, false)},
                         {"messageId", QString::number(postId)}, {"duplicate", !reopen} };
    if (!reopen) details["originalId"] = QString::number(originalId);
    recordAudit(ctx, actorId, audit::MessageForumDuplicate, AuditTarget::Channel, post->channelId, details);
}

void ForumHandler::handleMerge(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_MERGE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t postId = idFrom(obj["postId"]);
    const uint64_t intoId = idFrom(obj["intoId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_MERGE_RESPONSE, 1, {{"postId", QString::number(postId)}, {"error", error}});
    };
    if (postId == 0 || intoId == 0 || postId == intoId) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_FORUM_MERGE_RESPONSE)) return;

    const char* error = nullptr;
    const auto post = moderatedPost(ctx, postId, actorId, &error);
    if (!post) { fail(error); return; }

    // Into another post of the same forum only: its readers are the same.
    const auto into = ctx.messageController.forumPost(intoId);
    const auto stored = into ? messageById(ctx, intoId) : std::nullopt;
    if (!into || into->channelId != post->channelId || !stored || stored->deleted()) { fail("TARGET_NOT_FOUND"); return; }

    int moved = 0;
    switch (ctx.messageController.mergeForumPost(*post, *into, ctx.state.hardDelete, &moved)) {
        case MessageController::ForumMergeResult::Done:     break;
        case MessageController::ForumMergeResult::TooLarge: fail("TOO_LARGE"); return;
        case MessageController::ForumMergeResult::Failed:   fail("POST_NOT_FOUND"); return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_MERGE_RESPONSE, 0, {
        {"status", "success"}, {"postId", QString::number(postId)}, {"intoId", QString::number(intoId)}, {"moved", moved}
    });

    recordAudit(ctx, actorId, audit::MessageForumMerge, AuditTarget::Channel, post->channelId,
                { {"name", ctx.messageController.itemName(post->channelId, false)}, {"messageId", QString::number(postId)},
                  {"intoId", QString::number(intoId)}, {"count", moved} });
}

void ForumHandler::handleSimilar(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_FORUM_SIMILAR_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["channelId"] = QString::number(channel);
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SIMILAR_RESPONSE, 1, extra);
    };
    // Looked for and forgotten: the title is never kept, nor written to any log.
    const QString title = obj["title"].toString();
    const int length = static_cast<int>(title.trimmed().size());
    if (channel == 0 || !obj["title"].isString() || length < forum::kSimilarMinChars || title.size() > forum::kSimilarMaxChars) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_FORUM_SIMILAR_RESPONSE)) return;
    if (!isForum(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.similar(title, channel, 3 * forum::kMaxSimilar);
    if (!found) {
        fail("INDEXING", QJsonObject{ {"progress", index.progress()} });
        return;
    }

    // Posts that stand, not closed as duplicates of others: those point the way themselves.
    QVector<int64_t> wanted;
    for (uint64_t id : *found) wanted.append(static_cast<int64_t>(id));
    std::vector<Message> stored = ctx.messageController.returnMessagesByIds(wanted);
    QHash<uint64_t, Message> byId;
    for (Message& m : stored) byId.insert(m.id().toULongLong(), std::move(m));

    std::vector<Message> posts;
    for (uint64_t id : *found) {
        const auto it = byId.constFind(id);
        if (it == byId.constEnd() || it->deleted() || it->kind() != forum::kForum) continue;
        const auto post = ctx.messageController.forumPost(id);
        if (!post || post->channelId != channel || post->state.duplicateOf != 0) continue;
        posts.push_back(*it);
        if (static_cast<int>(posts.size()) >= forum::kMaxSimilar) break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_FORUM_SIMILAR_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"title", title},
        {"posts", messagesToJson(ctx, posts, userId)}
    });
}

}
