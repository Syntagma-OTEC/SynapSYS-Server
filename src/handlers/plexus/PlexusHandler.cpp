#include "src/handlers/plexus/PlexusHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/plexus/link/PlexusLinks.h"
#include "src/rules/plexus/PlexusRules.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <optional>

#include <utility>
#include <vector>

using namespace synapsys::model;
using synapsys::services::PlexusLinks;

namespace synapsys::controller {

namespace {
    /** @brief Longest text taken for each field before it is checked: an alias, an address, a fingerprint. */
    constexpr int kMaxAliasText = 64;
    constexpr int kMaxAddressText = 300;
    constexpr int kMaxFingerprintText = 200;

    /** @brief The request as an object; empty for anything else. */
    QJsonObject parse(const std::string& message) {
        return QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    }

    /** @brief A string field of at most @p maxChars, or nothing. */
    std::optional<QString> text(const QJsonObject& o, const char* key, int maxChars) {
        const QJsonValue v = o.value(QLatin1String(key));
        if (!v.isString() || v.toString().size() > maxChars) return std::nullopt;
        return v.toString();
    }

    /** @brief The alias as an answer names it: as asked, cleaned and cut short. */
    QString namedAlias(const QJsonObject& o) {
        return services::plexus::normalizedAlias(o.value(QStringLiteral("alias")).toString().left(kMaxAliasText));
    }

    /** @brief The answer to one change: {status, ...naming} or {...naming, error}. */
    void answer(SecureLayer* layer, SocketType socket, quint32 magic, QJsonObject naming, const QString& error) {
        if (error.isEmpty()) {
            naming.insert(QStringLiteral("status"), QStringLiteral("success"));
            layer->sendSecure(socket, magic, 0, naming);
            return;
        }
        naming.insert(QStringLiteral("error"), error);
        layer->sendSecure(socket, magic, 1, naming);
    }
}

PlexusHandler::PlexusHandler(ServerContext& context) : ctx(context) {}

uint64_t PlexusHandler::admit(SocketType clientSocket, Client& client, SecureLayer* secureLayer, quint32 responseMagic,
                              const QJsonObject& naming) {
    // Every refusal names what was asked about, so the page knows which of its buttons to give back.
    if (userIdOn(ctx, clientSocket) == 0) {
        answer(secureLayer, clientSocket, responseMagic, naming, QStringLiteral("NOT_CONNECTED"));
        return 0;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actorId) && !hasServerPermission(ctx, actorId, Administrator)) {
        answer(secureLayer, clientSocket, responseMagic, naming, QStringLiteral("NO_PERMISSION"));
        return 0;
    }

    // The query budget, as every admin request is held to.
    const QString budgetKey = QString::number(actorId);
    if (!ctx.services.queryLimiter.isAllowed(budgetKey)) {
        QJsonObject refusal = naming;
        refusal.insert(QStringLiteral("retryAfterSeconds"), ctx.services.queryLimiter.secondsUntilUnlocked(budgetKey));
        answer(secureLayer, clientSocket, responseMagic, refusal, QStringLiteral("RATE_LIMITED"));
        return 0;
    }
    ctx.services.queryLimiter.recordFailure(budgetKey);

    if (!ctx.plexus) {
        answer(secureLayer, clientSocket, responseMagic, naming, QStringLiteral("SERVER_ERROR"));
        return 0;
    }
    return actorId;
}

void PlexusHandler::handleFetch(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_LINKS_FETCH_RESPONSE, {}) == 0) return;

    QJsonObject page = ctx.plexus->describe();
    page.insert(QStringLiteral("blockedUsers"), ctx.plexusDm ? ctx.plexusDm->blockedUsersJson() : QJsonArray());
    page.insert(QStringLiteral("status"), QStringLiteral("success"));
    secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_LINKS_FETCH_RESPONSE, 0, page);
}

void PlexusHandler::handleAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    const QJsonObject naming{ {"alias", namedAlias(o)} };

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_LINK_ADD_RESPONSE, naming);
    if (actorId == 0) return;

    const auto alias = text(o, "alias", kMaxAliasText);
    const auto address = text(o, "address", kMaxAddressText);
    const auto fingerprint = text(o, "fingerprint", kMaxFingerprintText);
    if (!alias || !address || !fingerprint) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_ADD_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const QString error = ctx.plexus->add(*alias, *address, *fingerprint, actorId);
    answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_ADD_RESPONSE, naming, error);
}

void PlexusHandler::handleRemove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    const QJsonObject naming{ {"alias", namedAlias(o)} };

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_LINK_REMOVE_RESPONSE, naming);
    if (actorId == 0) return;

    const auto alias = text(o, "alias", kMaxAliasText);
    if (!alias) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_REMOVE_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_REMOVE_RESPONSE, naming, ctx.plexus->remove(*alias, actorId));
}

void PlexusHandler::handlePause(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    QJsonObject naming{ {"alias", namedAlias(o)} };

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_LINK_PAUSE_RESPONSE, naming);
    if (actorId == 0) return;

    const auto alias = text(o, "alias", kMaxAliasText);
    const QJsonValue paused = o.value(QStringLiteral("paused"));
    if (!alias || !paused.isBool()) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_PAUSE_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    naming.insert(QStringLiteral("paused"), paused.toBool());
    answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_PAUSE_RESPONSE, naming, ctx.plexus->setPaused(*alias, paused.toBool(), actorId));
}

void PlexusHandler::handleApprove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    const QJsonObject naming{ {"alias", namedAlias(o)} };

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_LINK_APPROVE_RESPONSE, naming);
    if (actorId == 0) return;

    const auto alias = text(o, "alias", kMaxAliasText);
    const auto fingerprint = text(o, "fingerprint", kMaxFingerprintText);
    if (!alias || !fingerprint) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_APPROVE_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    answer(secureLayer, clientSocket, MAGIC_PLEXUS_LINK_APPROVE_RESPONSE, naming, ctx.plexus->approve(*alias, *fingerprint, actorId));
}

void PlexusHandler::handleBlock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    QJsonObject naming{ {"fingerprint", o.value(QStringLiteral("fingerprint")).toString().left(kMaxFingerprintText)} };

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE, naming);
    if (actorId == 0) return;

    const auto fingerprint = text(o, "fingerprint", kMaxFingerprintText);
    const QJsonValue blocked = o.value(QStringLiteral("blocked"));
    if (!fingerprint || !blocked.isBool()) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    // Named back as the server reads it, once it reads as one.
    QString shown;
    const QString error = ctx.plexus->setBlocked(*fingerprint, blocked.toBool(), actorId, false, &shown);
    if (!shown.isEmpty()) naming.insert(QStringLiteral("fingerprint"), shown);
    naming.insert(QStringLiteral("blocked"), blocked.toBool());
    answer(secureLayer, clientSocket, MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE, naming, error);
}

void PlexusHandler::handleUserBlock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QJsonObject o = parse(message);
    QJsonObject naming;
    if (o.value(QStringLiteral("fingerprint")).isString())
        naming.insert(QStringLiteral("fingerprint"), o.value(QStringLiteral("fingerprint")).toString().left(kMaxFingerprintText));

    const uint64_t actorId = admit(clientSocket, client, secureLayer, MAGIC_PLEXUS_USER_BLOCK_RESPONSE, naming);
    if (actorId == 0) return;

    // The server by fingerprint or by a link's alias; the person by a name their profile here has, or by id.
    const auto fingerprint = text(o, "fingerprint", kMaxFingerprintText);
    const auto alias = text(o, "alias", kMaxAliasText);
    const auto name = text(o, "name", 64);
    const auto userId = text(o, "userId", 20);
    const QJsonValue blocked = o.value(QStringLiteral("blocked"));
    if ((fingerprint.has_value() == alias.has_value()) || (name.has_value() == userId.has_value()) || !blocked.isBool() || !ctx.plexusDm) {
        answer(secureLayer, clientSocket, MAGIC_PLEXUS_USER_BLOCK_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    QJsonObject shown;
    const QString person = userId ? QStringLiteral("#") + *userId : *name;
    const QString error = ctx.plexusDm->setUserBlock(fingerprint ? *fingerprint : *alias, person, blocked.toBool(), actorId, &shown);
    if (!shown.isEmpty()) {
        naming.insert(QStringLiteral("fingerprint"), shown.value(QStringLiteral("fingerprint")));
        naming.insert(QStringLiteral("userId"), shown.value(QStringLiteral("userId")));
    }
    naming.insert(QStringLiteral("blocked"), blocked.toBool());
    answer(secureLayer, clientSocket, MAGIC_PLEXUS_USER_BLOCK_RESPONSE, naming, error);

    // Those who see the page fetch it again; a block takes the person out of every hub hosted here.
    if (error.isEmpty()) plexusLinksChanged(ctx);
    if (error.isEmpty() && blocked.toBool() && ctx.plexusHubs) hubsBlockUser(ctx, shown);
}

void PlexusHandler::handleTest(quint32 magic, const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const quint32 response = magic == kPlexusTestEnqueue ? kPlexusTestEnqueueResponse : kPlexusTestObservedResponse;
    if (admit(clientSocket, client, secureLayer, response, {}) == 0) return;

    if (magic == kPlexusTestObserved) {
        QJsonObject seen = ctx.plexus->testObserved();
        seen.insert(QStringLiteral("status"), QStringLiteral("success"));
        secureLayer->sendSecure(clientSocket, response, 0, seen);
        return;
    }

    const QJsonObject o = parse(message);
    const auto alias = text(o, "alias", kMaxAliasText);
    const auto kind = text(o, "kind", services::plexus::kMaxKindLength);
    const auto body = QByteArray::fromBase64Encoding(o.value(QStringLiteral("body")).toString().toLatin1(),
                                                     QByteArray::AbortOnBase64DecodingErrors);
    const int ttlSeconds = o.value(QStringLiteral("ttlSeconds")).toInt(0);
    if (!alias || !kind || !body || ttlSeconds < 0) {
        answer(secureLayer, clientSocket, response, {}, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const auto result = ctx.plexus->testEnqueue(*alias, *kind, body.decoded, static_cast<qint64>(ttlSeconds) * 1000);
    static const char* const kNames[] = { "OK", "NO_SUCH_LINK", "BLOCKED", "QUEUE_FULL", "TOO_LARGE", "INVALID_KIND", "STOPPED",
                                          "SERVER_ERROR" };
    if (result.status != PlexusLinks::Enqueued::Ok) {
        answer(secureLayer, clientSocket, response, {}, QString::fromLatin1(kNames[static_cast<int>(result.status)]));
        return;
    }
    answer(secureLayer, clientSocket, response, QJsonObject{ {"seq", static_cast<double>(result.seq)} }, {});
}

void hubsBlockUser(ServerContext& ctx, const QJsonObject& shown) {
    if (!ctx.plexusHubs) return;
    const auto fingerprint = services::plexus::parseFingerprint(shown.value(QStringLiteral("fingerprint")).toString());
    const auto userId = services::plexusdm::userIdIn(shown.value(QStringLiteral("userId")));
    if (fingerprint && userId) ctx.plexusHubs->userBlocked(*fingerprint, *userId);
}

void plexusLinksChanged(ServerContext& ctx) {
    // Who is online and on which connections, under the lock; who may see the page, outside it.
    std::vector<std::pair<uint64_t, std::shared_ptr<model::ClientChannel>>> online;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            const auto it = ctx.state.channels.find(c.socket);
            if (it != ctx.state.channels.end() && it->second && it->second->usable())
                online.emplace_back(static_cast<uint64_t>(c.user.userId()), it->second);
        }
    }

    QHash<uint64_t, bool> sees;
    for (const auto& [userId, channel] : online) {
        auto it = sees.find(userId);
        if (it == sees.end())
            it = sees.insert(userId, ctx.roles.isOwner(userId) || hasServerPermission(ctx, userId, Administrator));
        if (*it) channel->layer->sendSecure(channel->socket(), MAGIC_PLEXUS_LINKS_CHANGED, 0, QJsonObject{});
    }
}

}
