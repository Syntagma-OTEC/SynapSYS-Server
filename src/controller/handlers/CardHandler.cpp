#include "src/controller/handlers/CardHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"

#include <QJsonArray>
#include <cmath>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;
namespace cards = synapsys::model::cards;
using services::MessageDatabase;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @brief How many responses a page of a form's answers holds. */
    constexpr int kResponsePage = 100;
}

CardHandler::CardHandler(ServerContext& context) : ctx(context) {}

void CardHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_CREATE_RESPONSE)) return;

    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_CREATE_RESPONSE, 1, {{"error", error}});
    };

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t authorId = static_cast<uint64_t>(client.user.userId());

    // Counted like any message: a card is stored and sent to everyone like one.
    if (!requestBudget(ctx.services.chatLimiter, QString::number(authorId), clientSocket, secureLayer, MAGIC_CARD_CREATE_RESPONSE)) return;

    const uint64_t channel = idFrom(obj["channelId"]);
    const QString kind = obj["kind"].toString();
    const QString content = obj["content"].toString();
    if (channel == 0 || !cards::isCardKind(kind) || !obj["spec"].isObject() || !obj["closesIn"].isDouble()) {
        fail("INVALID_FORMAT");
        return;
    }
    if (!isAcceptableChatContent(content)) {
        fail(content.size() > kMaxChatContentLength ? "MESSAGE_TOO_LONG" : "CONTENT_INVALID");
        return;
    }

    // A whole number in range before it is made one: a double past qint64's range has none.
    const double closesIn = obj["closesIn"].toDouble(-1);
    if (!std::isfinite(closesIn) || closesIn < 0 || closesIn > static_cast<double>(cards::closingChoices().last())
        || closesIn != std::floor(closesIn) || !cards::closingChoices().contains(static_cast<qint64>(closesIn))) {
        fail("INVALID_FORMAT");
        return;
    }

    // Only the shape the server understands is kept, rebuilt from what it checked.
    bool ok = false;
    QJsonObject spec;
    if (kind == cards::kPoll) spec = cards::PollSpec::fromJson(obj["spec"].toObject(), &ok).toJson();
    else                      spec = cards::FormSpec::fromJson(obj["spec"].toObject(), &ok).toJson();
    if (!ok) { fail("INVALID_FORMAT"); return; }

    // Where the author may write, in a text channel or a thread.
    if (!ctx.messageController.channelExists(channel)) { fail("CHANNEL_NOT_FOUND"); return; }
    const quint64 perms = channelPermissions(ctx, authorId, QString::number(channel));
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(authorId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, SendMessages)
        || (ctx.messageController.parentOf(channel) == 0 && !takesChat(ctx.messageController.channelType(channel)))) {
        fail("FORBIDDEN");
        return;
    }

    // In a thread a moderator locked or archived, as for any message.
    if (const char* closed = threadWriteRefusal(ctx, channel, perms)) { fail(closed); return; }

    // A card is a message under the channel's slow mode, and the last check: the turn is used when taken.
    if (const int wait = takeSlowModeTurn(ctx, authorId, QString::number(channel), perms); wait > 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_CREATE_RESPONSE, 1, {{"error", "SLOW_MODE"}, {"retryAfterSeconds", wait}});
        return;
    }

    Message card(client.user.username(), content, QString::number(channel));
    card.setUserId(authorId);
    card.setAuthorRole(ctx.roles.topRole(authorId).name);
    card.setKind(kind, QString());
    const QDateTime closesAt = closesIn > 0 ? QDateTime::currentDateTimeUtc().addSecs(static_cast<qint64>(closesIn)) : QDateTime();
    const uint64_t id = ctx.messageController.createCard(card, spec, closesAt);

    secureLayer->sendSecure(clientSocket, MAGIC_CARD_CREATE_RESPONSE, 0, {{"status", "success"}, {"messageId", QString::number(id)}});
}

void CardHandler::handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_VOTE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_VOTE_RESPONSE, 1, {{"messageId", QString::number(id)}, {"error", error}});
    };
    if (id == 0 || !obj["picks"].isArray()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CARD_VOTE_RESPONSE)) return;

    const auto card = ctx.messageController.card(id);
    if (!card || card->kind != cards::kPoll) { fail("MESSAGE_NOT_FOUND"); return; }

    // Where the voter may write: whoever may not see the channel is told nothing more about it.
    const quint64 perms = channelPermissions(ctx, userId, QString::number(card->channelId));
    if (!hasPermission(perms, ViewChannel)) { fail("MESSAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, SendMessages)) { fail("FORBIDDEN"); return; }

    bool fits = false;
    const cards::PollSpec spec = cards::PollSpec::fromJson(card->spec, &fits);
    const QVector<int> picks = cards::checkVote(spec, obj["picks"].toArray(), &fits);
    if (!fits) { fail("INVALID_FORMAT"); return; }

    switch (ctx.messageController.vote(id, userId, picks)) {
        case MessageDatabase::CardAnswer::NotFound: fail("MESSAGE_NOT_FOUND"); return;
        case MessageDatabase::CardAnswer::Closed:   fail("CARD_CLOSED");       return;
        case MessageDatabase::CardAnswer::Done:     break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CARD_VOTE_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(id)}, {"channelId", QString::number(card->channelId)},
        {"card", ctx.messageController.cardStates({ id }, userId).value(id)}
    });

    ctx.messageController.broadcastCardUpdate(id, card->channelId);
}

void CardHandler::handleClose(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_CLOSE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_CLOSE_RESPONSE, 1, {{"messageId", QString::number(id)}, {"error", error}});
    };
    if (id == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CARD_CLOSE_RESPONSE)) return;

    const auto card = ctx.messageController.card(id);
    const quint64 perms = card ? channelPermissions(ctx, actorId, QString::number(card->channelId)) : 0;
    if (!card || !hasPermission(perms, ViewChannel)) { fail("MESSAGE_NOT_FOUND"); return; }
    const uint64_t author = ctx.messageController.getMessageAuthorUserId(QString::number(id));
    if (author != actorId && !hasPermission(perms, ManageMessages)) { fail("FORBIDDEN"); return; }
    // Someone else's only below the moderator, as deleting it would be.
    if (!mayModerateAuthor(ctx, actorId, author)) { fail("INSUFFICIENT_RANK"); return; }
    if (card->closed(QDateTime::currentDateTimeUtc()) || !ctx.messageController.closeCard(id)) { fail("CARD_CLOSED"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_CARD_CLOSE_RESPONSE, 0, {{"status", "success"}, {"messageId", QString::number(id)}});

    ctx.messageController.broadcastCardUpdate(id, card->channelId);

    // Somebody else's, closed by a moderator, is something to account for.
    if (author != actorId) {
        const uint64_t place = ctx.messageController.parentOf(card->channelId);
        const uint64_t channel = place != 0 ? place : card->channelId;
        recordAudit(ctx, actorId, audit::MessageCardClose, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)}, {"kind", card->kind},
                      {"messageId", QString::number(id)} });
    }
}

void CardHandler::handleSubmit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_SUBMIT_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["messageId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_SUBMIT_RESPONSE, 1, {{"messageId", QString::number(id)}, {"error", error}});
    };
    if (id == 0 || !obj["answers"].isArray()) { fail(QStringLiteral("INVALID_FORMAT")); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CARD_SUBMIT_RESPONSE)) return;

    const auto card = ctx.messageController.card(id);
    if (!card || card->kind != cards::kForm) { fail(QStringLiteral("MESSAGE_NOT_FOUND")); return; }
    const quint64 perms = channelPermissions(ctx, userId, QString::number(card->channelId));
    if (!hasPermission(perms, ViewChannel)) { fail(QStringLiteral("MESSAGE_NOT_FOUND")); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail(QStringLiteral("RULES_NOT_AGREED")); return; }
    if (!hasPermission(perms, SendMessages)) { fail(QStringLiteral("FORBIDDEN")); return; }

    bool ok = false;
    const cards::FormSpec spec = cards::FormSpec::fromJson(card->spec, &ok);
    QString why;
    const QJsonArray answers = obj["answers"].toArray();
    if (!ok || !cards::checkResponse(spec, answers, &why)) {
        fail(why.isEmpty() ? QStringLiteral("INVALID_FORMAT") : why);
        return;
    }

    switch (ctx.messageController.submit(id, userId, answers)) {
        case MessageDatabase::CardAnswer::NotFound: fail(QStringLiteral("MESSAGE_NOT_FOUND")); return;
        case MessageDatabase::CardAnswer::Closed:   fail(QStringLiteral("CARD_CLOSED"));       return;
        case MessageDatabase::CardAnswer::Done:     break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CARD_SUBMIT_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(id)}, {"channelId", QString::number(card->channelId)},
        {"card", ctx.messageController.cardStates({ id }, userId).value(id)}
    });

    ctx.messageController.broadcastCardUpdate(id, card->channelId);
}

void CardHandler::handleMine(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_MINE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_MINE_RESPONSE, 1, {{"messageId", QString::number(id)}, {"error", error}});
    };
    if (id == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CARD_MINE_RESPONSE)) return;

    const auto card = ctx.messageController.card(id);
    if (!card || card->kind != cards::kForm
        || !hasChannelPermission(ctx, userId, QString::number(card->channelId), ViewChannel)) {
        fail("MESSAGE_NOT_FOUND");
        return;
    }

    const auto answers = ctx.messageController.answersBy(id, userId);
    secureLayer->sendSecure(clientSocket, MAGIC_CARD_MINE_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(id)},
        {"answers", answers ? QJsonValue(*answers) : QJsonValue(QJsonValue::Null)}
    });
}

void CardHandler::handleAnswers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CARD_ANSWERS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t id = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CARD_ANSWERS_RESPONSE, 1, {{"messageId", QString::number(id)}, {"error", error}});
    };
    const int offset = obj["offset"].toInt(0);
    if (id == 0 || offset < 0 || offset > 1000000) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CARD_ANSWERS_RESPONSE)) return;

    const auto card = ctx.messageController.card(id);
    const quint64 perms = card ? channelPermissions(ctx, userId, QString::number(card->channelId)) : 0;
    if (!card || card->kind != cards::kForm || !hasPermission(perms, ViewChannel)) { fail("MESSAGE_NOT_FOUND"); return; }

    // Its author's, and the channel's moderators': nobody else reads what others answered.
    if (ctx.messageController.getMessageAuthorUserId(QString::number(id)) != userId && !hasPermission(perms, ManageMessages)) {
        fail("FORBIDDEN");
        return;
    }

    bool more = false;
    const QJsonArray responses = ctx.messageController.responsesTo(id, offset, kResponsePage, &more);
    secureLayer->sendSecure(clientSocket, MAGIC_CARD_ANSWERS_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(id)}, {"channelId", QString::number(card->channelId)},
        {"offset", offset}, {"responses", responses}, {"more", more}, {"total", card->responses}
    });
}

}
