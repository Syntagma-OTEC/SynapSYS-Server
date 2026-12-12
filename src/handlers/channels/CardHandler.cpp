#include "src/handlers/channels/CardHandler.h"
#include "src/channels/MessageController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <cmath>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;
namespace cards = synapsys::model::cards;
using services::MessageDatabase;

namespace {
    using synapsys::json::idFrom;

    /** @brief How many responses a page of a form's answers holds. */
    constexpr int kResponsePage = 100;

    /** @brief Answers a vote or a form response on card @p id by its @p result, and shows everyone the card's new state. */
    void answered(ClientRequest& r, uint64_t id, uint64_t channelId, MessageDatabase::CardAnswer result) {
        switch (result) {
            case MessageDatabase::CardAnswer::NotFound: return r.fail(ErrorCode::MessageNotFound);
            case MessageDatabase::CardAnswer::Closed:   return r.fail(ErrorCode::CardClosed);
            case MessageDatabase::CardAnswer::Done:     break;
        }

        r.ok({
            {"status", "success"}, {"messageId", QString::number(id)}, {"channelId", QString::number(channelId)},
            {"card", r.ctx.messages.cardStates({ id }, r.userId).value(id)}
        });

        r.ctx.messageController.broadcastCardUpdate(id, channelId);
    }

    /** @return Whether the caller may answer a card in @p channel: sees it, agreed to the rules, writes there, the thread open. */
    bool mayAnswer(ClientRequest& r, uint64_t channel) {
        const quint64 perms = channelPermissions(r.ctx, r.userId, QString::number(channel));
        if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound), false;
        if (r.ctx.channels.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed), false;
        if (!hasPermission(perms, SendMessages)) return r.fail(ErrorCode::Forbidden), false;
        if (const char* closed = threadWriteRefusal(r.ctx, channel, perms)) return r.fail(QString::fromLatin1(closed)), false;
        return true;
    }

}

void CardHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Counted like any message: a card is stored and sent to everyone like one.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t channel = idFrom(r.body["channelId"]);
    const QString kind = r.body["kind"].toString();
    const QString content = r.body["content"].toString();
    if (channel == 0 || !cards::isCardKind(kind) || !r.body["spec"].isObject() || !r.body["closesIn"].isDouble())
        return r.fail(ErrorCode::InvalidFormat);
    if (!isAcceptableChatContent(content))
        return r.fail(content.size() > kMaxChatContentLength ? ErrorCode::MessageTooLong : ErrorCode::ContentInvalid);

    // A whole number in range before it is made one: a double past qint64's range has none.
    const double closesIn = r.body["closesIn"].toDouble(-1);
    if (!std::isfinite(closesIn) || closesIn < 0 || closesIn > static_cast<double>(cards::closingChoices().last())
        || closesIn != std::floor(closesIn) || !cards::closingChoices().contains(static_cast<qint64>(closesIn)))
        return r.fail(ErrorCode::InvalidFormat);

    // Only the shape the server understands is kept, rebuilt from what it checked.
    bool ok = false;
    QJsonObject spec;
    if (kind == cards::kPoll) spec = cards::PollSpec::fromJson(r.body["spec"].toObject(), &ok).toJson();
    else                      spec = cards::FormSpec::fromJson(r.body["spec"].toObject(), &ok).toJson();
    if (!ok) return r.fail(ErrorCode::InvalidFormat);

    // Where the author may write, in a text channel or a thread.
    if (!ctx.channels.channelExists(channel)) return r.fail(ErrorCode::ChannelNotFound);
    const quint64 perms = channelPermissions(ctx, r.userId, QString::number(channel));
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (ctx.channels.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!hasPermission(perms, SendMessages)
        || (ctx.channels.parentOf(channel) == 0 && !takesChat(ctx.channels.channelType(channel))))
        return r.fail(ErrorCode::Forbidden);

    // In a thread a moderator locked or archived, as for any message.
    if (const char* closed = threadWriteRefusal(ctx, channel, perms)) return r.fail(QString::fromLatin1(closed));

    // A card is a message under the channel's slow mode, and the last check: the turn is used when taken.
    if (const int wait = takeSlowModeTurn(ctx, r.userId, QString::number(channel), perms); wait > 0)
        return r.fail(ErrorCode::SlowMode, {{"retryAfterSeconds", wait}});

    Message card(r.client.user.username(), content, QString::number(channel));
    card.setUserId(r.userId);
    card.setAuthorRole(ctx.roles.topRole(r.userId).name);
    card.setKind(kind, QString());
    const QDateTime closesAt = closesIn > 0 ? QDateTime::currentDateTimeUtc().addSecs(static_cast<qint64>(closesIn)) : QDateTime();
    const uint64_t id = ctx.messageController.createCard(card, spec, closesAt);

    r.ok({{"status", "success"}, {"messageId", QString::number(id)}});
}

void CardHandler::handleVote(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("messageId");
    if (id == 0 || !r.body["picks"].isArray()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto card = ctx.messages.card(id);
    if (!card || card->kind != cards::kPoll) return r.fail(ErrorCode::MessageNotFound);

    // Where the voter may write: whoever may not see the channel is told nothing more about it.
    if (!mayAnswer(r, card->channelId)) return;

    bool fits = false;
    const cards::PollSpec spec = cards::PollSpec::fromJson(card->spec, &fits);
    const QVector<int> picks = cards::checkVote(spec, r.body["picks"].toArray(), &fits);
    if (!fits) return r.fail(ErrorCode::InvalidFormat);

    answered(r, id, card->channelId, ctx.messages.vote(id, r.userId, picks));
}

void CardHandler::handleClose(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("messageId");
    if (id == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto card = ctx.messages.card(id);
    const quint64 perms = card ? channelPermissions(ctx, r.userId, QString::number(card->channelId)) : 0;
    if (!card || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);
    const uint64_t author = ctx.messages.getMessageAuthorUserId(QString::number(id));
    if (author != r.userId && !hasPermission(perms, ManageMessages)) return r.fail(ErrorCode::Forbidden);
    // Someone else's only below the moderator, as deleting it would be.
    if (!mayModerateAuthor(ctx, r.userId, author)) return r.fail(ErrorCode::InsufficientRank);
    if (card->closed(QDateTime::currentDateTimeUtc()) || !ctx.messages.closeCard(id)) return r.fail(ErrorCode::CardClosed);

    r.ok({{"status", "success"}, {"messageId", QString::number(id)}});

    ctx.messageController.broadcastCardUpdate(id, card->channelId);

    // Somebody else's, closed by a moderator, is something to account for.
    if (author != r.userId) {
        const uint64_t place = ctx.channels.parentOf(card->channelId);
        const uint64_t channel = place != 0 ? place : card->channelId;
        recordAudit(ctx, r.userId, AuditAction::MessageCardClose, AuditTarget::Channel, channel,
                    { {"name", ctx.messages.itemName(channel, false)}, {"kind", card->kind},
                      {"messageId", QString::number(id)} });
    }
}

void CardHandler::handleSubmit(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("messageId");
    if (id == 0 || !r.body["answers"].isArray()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto card = ctx.messages.card(id);
    if (!card || card->kind != cards::kForm) return r.fail(ErrorCode::MessageNotFound);
    if (!mayAnswer(r, card->channelId)) return;

    bool ok = false;
    const cards::FormSpec spec = cards::FormSpec::fromJson(card->spec, &ok);
    QString why;
    const QJsonArray answers = r.body["answers"].toArray();
    if (!ok || !cards::checkResponse(spec, answers, &why))
        return why.isEmpty() ? r.fail(ErrorCode::InvalidFormat) : r.fail(why);

    answered(r, id, card->channelId, ctx.messages.submit(id, r.userId, answers));
}

void CardHandler::handleMine(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("messageId");
    if (id == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const auto card = ctx.messages.card(id);
    if (!card || card->kind != cards::kForm
        || !hasChannelPermission(ctx, r.userId, QString::number(card->channelId), ViewChannel))
        return r.fail(ErrorCode::MessageNotFound);

    const auto answers = ctx.messages.answersBy(id, r.userId);
    r.ok({
        {"status", "success"}, {"messageId", QString::number(id)},
        {"answers", answers ? QJsonValue(*answers) : QJsonValue(QJsonValue::Null)}
    });
}

void CardHandler::handleAnswers(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t id = r.named("messageId");
    const int offset = r.body["offset"].toInt(0);
    if (id == 0 || offset < 0 || offset > 1000000) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const auto card = ctx.messages.card(id);
    const quint64 perms = card ? channelPermissions(ctx, r.userId, QString::number(card->channelId)) : 0;
    if (!card || card->kind != cards::kForm || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);

    // Its author's, and the channel's moderators': nobody else reads what others answered.
    if (ctx.messages.getMessageAuthorUserId(QString::number(id)) != r.userId && !hasPermission(perms, ManageMessages))
        return r.fail(ErrorCode::Forbidden);

    bool more = false;
    const QJsonArray responses = ctx.messages.responsesTo(id, offset, kResponsePage, &more);
    r.ok({
        {"status", "success"}, {"messageId", QString::number(id)}, {"channelId", QString::number(card->channelId)},
        {"offset", offset}, {"responses", responses}, {"more", more}, {"total", card->responses}
    });
}

}
