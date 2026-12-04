#include "src/handlers/channels/ForumHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Forum.h"
#include "src/model/Role.h"
#include "src/model/SearchText.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    using synapsys::json::idFrom;

    /** @brief The longest search a forum's list takes, in characters. */
    constexpr int kMaxQueryChars = 200;
    /** @brief How far into a forum's list a page may start. */
    constexpr int kMaxOffset = 100000;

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

    /** @brief A post its author, or a moderator who outranks the author, may settle; refused over budget, unseen, before the rules, or while its author is held. */
    std::optional<services::MessageDatabase::ForumPostRecord> settleable(ClientRequest& r, uint64_t postId) {
        ServerContext& ctx = r.ctx;
        if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return std::nullopt;

        const auto post = ctx.messageController.forumPost(postId);
        const quint64 perms = post ? channelPermissions(ctx, r.userId, QString::number(post->channelId)) : 0;
        if (!post || !hasPermission(perms, ViewChannel)) { r.fail(ErrorCode::PostNotFound); return std::nullopt; }
        if (ctx.messageController.mustAgreeToRules(r.userId)) { r.fail(ErrorCode::RulesNotAgreed); return std::nullopt; }
        const bool manages = hasPermission(perms, ManageForumPosts);
        if (post->authorId != r.userId && (!manages || !mayModerateAuthor(ctx, r.userId, post->authorId))) {
            r.fail(ErrorCode::Forbidden);
            return std::nullopt;
        }

        const QString held = manages ? QString() : interactionRefusal(ctx, r.userId, QString::number(post->channelId));
        if (!held.isEmpty()) { r.fail(held); return std::nullopt; }
        return post;
    }

}

void ForumHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    const QString tag = r.body["tag"].toString();
    const QString query = r.body["query"].toString();
    const int offset = r.body["offset"].toInt(0);
    if (channel == 0 || (!tag.isEmpty() && !forum::isTagId(tag)) || query.size() > kMaxQueryChars
        || offset < 0 || offset > kMaxOffset)
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!ctx.messageController.channelOfType(channel, ChannelType::Forum) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    const forum::Sort sort = forum::sortFromKey(r.body["sort"].toString());

    // The posts the search index finds here for the words, newest first, a page at a time up to a ceiling.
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
        if (!found) return r.fail(ErrorCode::Indexing, QJsonObject{ {"progress", index.progress()} });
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
        {"query", query}, {"offset", offset}, {"posts", messagesToJson(ctx, posts, r.userId)}, {"more", more},
        {"total", static_cast<qint64>(counts.first)}, {"solved", static_cast<qint64>(counts.second)}
    };

    // A picker's page is told from the list's by this, said back as it came and nothing else.
    if (r.body["for"].toString() == QLatin1String("pick")) answer["for"] = QStringLiteral("pick");
    r.ok(answer);
}

void ForumHandler::handlePost(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = r.named("postId");
    if (postId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for a post that is not there and one this account may not see.
    const auto post = ctx.messageController.forumPost(postId);
    if (!post || !hasChannelPermission(ctx, r.userId, QString::number(post->channelId), ViewChannel))
        return r.fail(ErrorCode::PostNotFound);
    const auto stored = messageById(ctx, postId);
    if (!stored || stored->deleted()) return r.fail(ErrorCode::PostNotFound);

    std::vector<Message> one{ *stored };
    const QJsonArray json = messagesToJson(ctx, one, r.userId);

    QJsonArray participants;
    for (uint64_t id : ctx.messageController.forumParticipants(post->state.threadId, post->authorId, forum::kMaxParticipants))
        participants.append(QString::number(id));

    QJsonObject answer{ {"status", "success"}, {"post", json.isEmpty() ? QJsonObject() : json.first().toObject()},
                        {"participants", participants} };
    if (const auto thread = ctx.messageController.thread(post->state.threadId)) answer["thread"] = thread->toJson();
    r.ok(answer);
}

void ForumHandler::handleSolve(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = r.named("postId");
    // A reply's id, or "0" to reopen it.
    const bool reopen = r.body["solutionId"].toString() == QLatin1String("0");
    const uint64_t solutionId = reopen ? 0 : idFrom(r.body["solutionId"]);
    if (postId == 0 || (!reopen && solutionId == 0)) return r.fail(ErrorCode::InvalidFormat);

    const auto post = settleable(r, postId);
    if (!post) return;

    uint64_t solvedBy = 0;
    if (!reopen) {
        // A reply to it, there now: not a message of somewhere else, nor a notice.
        const auto reply = messageById(ctx, solutionId);
        if (!reply || reply->deleted() || reply->channelId().toULongLong() != post->state.threadId || reply->isNotice())
            return r.fail(ErrorCode::MessageNotFound);
        solvedBy = reply->userId();
    }

    if (!ctx.messageController.setForumSolution(postId, solutionId, solvedBy)) return r.fail(ErrorCode::PostNotFound);

    r.ok({{"status", "success"}, {"postId", QString::number(postId)}});

    // Somebody else's post, settled or reopened by a moderator: on the record.
    if (post->authorId != r.userId)
        recordAudit(ctx, r.userId, AuditAction::MessageForumSolve, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)},
                      {"messageId", QString::number(postId)}, {"solved", !reopen} });
}

void ForumHandler::handleTags(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = r.named("postId");
    const auto tags = forum::tagIdsFrom(r.body.value("tags"), forum::kMaxTagsPerPost);
    if (postId == 0 || !tags) return r.fail(ErrorCode::InvalidFormat);

    const auto post = settleable(r, postId);
    if (!post) return;

    // Tags the forum has, at least one of them when it has any.
    const QStringList offered = offeredTags(ctx, post->channelId);
    for (const QString& tag : *tags)
        if (!offered.contains(tag)) return r.fail(ErrorCode::TagUnknown);
    if (!offered.isEmpty() && tags->isEmpty()) return r.fail(ErrorCode::TagsRequired);

    if (!ctx.messageController.setForumTags(postId, *tags)) return r.fail(ErrorCode::PostNotFound);

    r.ok({{"status", "success"}, {"postId", QString::number(postId)}});

    if (post->authorId != r.userId)
        recordAudit(ctx, r.userId, AuditAction::MessageForumTags, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)}, {"messageId", QString::number(postId)} });
}

void ForumHandler::handleSettingsGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!ctx.messageController.channelOfType(channel, ChannelType::Forum) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    const auto settings = ctx.messageController.forumSettings(channel);
    const auto counts = ctx.messageController.forumCounts(channel);
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"content", settings ? settings->content : QString()},
        {"tagIds", QJsonArray::fromStringList(settings ? settings->tagIds : QStringList())},
        {"qa", settings && settings->qa},
        {"posts", static_cast<qint64>(counts.first)}, {"solved", static_cast<qint64>(counts.second)}
    });
}

void ForumHandler::handleSettingsSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    const QString content = r.body["content"].toString();
    const auto tagIds = forum::tagIdsFrom(r.body.value("tagIds"), forum::kMaxTags);
    // Sealed words: the transform keeps two code points of its own.
    if (channel == 0 || !r.body["content"].isString() || content.size() > forum::kMaxSettingsContentChars
        || content.toUcs4().size() < 3 || !tagIds || !r.body.value("qa").isBool())
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    const quint64 perms = channelPermissions(ctx, r.userId, QString::number(channel));
    if (!ctx.messageController.channelOfType(channel, ChannelType::Forum) || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    const bool qa = r.body.value("qa").toBool();
    ctx.messageController.saveForumSettings(channel, content, *tagIds, qa, r.userId);

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}});

    recordAudit(ctx, r.userId, AuditAction::ChannelForum, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"tags", static_cast<int>(tagIds->size())}, {"qa", qa} });
}

void ForumHandler::handleVote(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t replyId = r.named("replyId");
    if (replyId == 0 || !r.body.value("on").isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool on = r.body.value("on").toBool();

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A reply written in a post's thread, there now; one answer for one this account may not see.
    const auto reply = messageById(ctx, replyId);
    const uint64_t thread = reply ? reply->channelId().toULongLong() : 0;
    const auto post = thread != 0 ? ctx.messageController.forumPostByThread(thread) : std::nullopt;
    const quint64 perms = post ? channelPermissions(ctx, r.userId, QString::number(thread)) : 0;
    if (!reply || reply->deleted() || reply->isNotice() || !reply->kind().isEmpty() || !post || !hasPermission(perms, ViewChannel))
        return r.fail(ErrorCode::MessageNotFound);
    if (!ctx.messageController.forumQa(post->channelId)) return r.fail(ErrorCode::NotQa);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);

    // Only others' answers, and by whoever may answer there; not while timed out or locked out.
    if (reply->userId() == r.userId) return r.fail(ErrorCode::OwnAnswer);
    if (!hasPermission(perms, SendMessages)) {
        const QString held = interactionRefusal(ctx, r.userId, QString::number(thread));
        return held.isEmpty() ? r.fail(ErrorCode::Forbidden) : r.fail(held);
    }

    const auto votes = ctx.messageController.setForumVote(*post, replyId, r.userId, on);
    if (!votes) return r.fail(ErrorCode::MessageNotFound);
    r.ok({{"status", "success"}, {"replyId", QString::number(replyId)}, {"votes", *votes}, {"voted", on}});
}

namespace {
    /**
     * @return The post with @p postId, if @p actorId sees it, manages its forum's posts and outranks its
     *         author; @p error set to why not otherwise.
     */
    std::optional<services::MessageDatabase::ForumPostRecord> moderatedPost(ServerContext& ctx, uint64_t postId, uint64_t actorId,
                                                                           ErrorCode* error) {
        const auto post = ctx.messageController.forumPost(postId);
        const quint64 perms = post ? channelPermissions(ctx, actorId, QString::number(post->channelId)) : 0;
        const auto stored = post ? messageById(ctx, postId) : std::nullopt;
        if (!post || !hasPermission(perms, ViewChannel) || !stored || stored->deleted()) {
            *error = ErrorCode::PostNotFound;
            return std::nullopt;
        }
        if (!hasPermission(perms, ManageForumPosts) || !mayModerateAuthor(ctx, actorId, post->authorId)) {
            *error = ErrorCode::Forbidden;
            return std::nullopt;
        }
        return post;
    }
}

void ForumHandler::handleLock(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = r.named("postId");
    if (postId == 0 || !r.body.value("locked").isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool locked = r.body.value("locked").toBool();

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    ErrorCode error{};
    const auto post = moderatedPost(ctx, postId, r.userId, &error);
    if (!post) return r.fail(error);
    // A duplicate stays locked until it is reopened.
    if (!locked && post->state.duplicateOf != 0) return r.fail(ErrorCode::Duplicate);

    if (!ctx.messageController.setForumLock(postId, locked, std::nullopt)) return r.fail(ErrorCode::PostNotFound);
    r.ok({{"status", "success"}, {"postId", QString::number(postId)}});

    if (locked != post->state.locked)
        recordAudit(ctx, r.userId, AuditAction::MessageForumLock, AuditTarget::Channel, post->channelId,
                    { {"name", ctx.messageController.itemName(post->channelId, false)},
                      {"messageId", QString::number(postId)}, {"locked", locked} });
}

void ForumHandler::handleDuplicate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = r.named("postId");
    // Another post's id, or "0" to reopen it.
    const bool reopen = r.body["originalId"].toString() == QLatin1String("0");
    const uint64_t originalId = reopen ? 0 : idFrom(r.body["originalId"]);
    if (postId == 0 || (!reopen && originalId == 0)) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    ErrorCode error{};
    const auto post = moderatedPost(ctx, postId, r.userId, &error);
    if (!post) return r.fail(error);

    // The original: another post of the same forum, there now, and not a duplicate itself.
    if (!reopen) {
        const auto original = ctx.messageController.forumPost(originalId);
        const auto stored = original ? messageById(ctx, originalId) : std::nullopt;
        if (!original || original->channelId != post->channelId || originalId == postId || !stored || stored->deleted())
            return r.fail(ErrorCode::OriginalNotFound);
        if (original->state.duplicateOf != 0) return r.fail(ErrorCode::OriginalDuplicate);
    } else if (post->state.duplicateOf == 0) {
        // Not one: nothing to reopen.
        return r.ok({{"status", "success"}, {"postId", QString::number(postId)}});
    }

    if (!ctx.messageController.setForumLock(postId, !reopen, originalId)) return r.fail(ErrorCode::PostNotFound);
    r.ok({{"status", "success"}, {"postId", QString::number(postId)}});

    QJsonObject details{ {"name", ctx.messageController.itemName(post->channelId, false)},
                         {"messageId", QString::number(postId)}, {"duplicate", !reopen} };
    if (!reopen) details["originalId"] = QString::number(originalId);
    recordAudit(ctx, r.userId, AuditAction::MessageForumDuplicate, AuditTarget::Channel, post->channelId, details);
}

void ForumHandler::handleMerge(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t postId = idFrom(r.body["postId"]);
    const uint64_t intoId = idFrom(r.body["intoId"]);
    r.echo("postId", QString::number(postId));
    if (postId == 0 || intoId == 0 || postId == intoId) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    ErrorCode error{};
    const auto post = moderatedPost(ctx, postId, r.userId, &error);
    if (!post) return r.fail(error);

    // Into another post of the same forum only: its readers are the same.
    const auto into = ctx.messageController.forumPost(intoId);
    const auto stored = into ? messageById(ctx, intoId) : std::nullopt;
    if (!into || into->channelId != post->channelId || !stored || stored->deleted()) return r.fail(ErrorCode::TargetNotFound);

    int moved = 0;
    switch (ctx.messageController.mergeForumPost(*post, *into, ctx.state.hardDelete, &moved)) {
        case MessageController::ForumMergeResult::Done:     break;
        case MessageController::ForumMergeResult::TooLarge: return r.fail(ErrorCode::TooLarge);
        case MessageController::ForumMergeResult::Failed:   return r.fail(ErrorCode::PostNotFound);
    }

    r.ok({
        {"status", "success"}, {"postId", QString::number(postId)}, {"intoId", QString::number(intoId)}, {"moved", moved}
    });

    recordAudit(ctx, r.userId, AuditAction::MessageForumMerge, AuditTarget::Channel, post->channelId,
                { {"name", ctx.messageController.itemName(post->channelId, false)}, {"messageId", QString::number(postId)},
                  {"intoId", QString::number(intoId)}, {"count", moved} });
}

void ForumHandler::handleSimilar(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    // Looked for and forgotten: the title is never kept, nor written to any log.
    const QString title = r.body["title"].toString();
    const int length = static_cast<int>(title.trimmed().size());
    if (channel == 0 || !r.body["title"].isString() || length < forum::kSimilarMinChars || title.size() > forum::kSimilarMaxChars)
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!ctx.messageController.channelOfType(channel, ChannelType::Forum) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.similar(title, channel, 3 * forum::kMaxSimilar);
    if (!found) return r.fail(ErrorCode::Indexing, QJsonObject{ {"progress", index.progress()} });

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

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"title", title},
        {"posts", messagesToJson(ctx, posts, r.userId)}
    });
}

}
