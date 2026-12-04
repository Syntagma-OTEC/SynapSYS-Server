#include "src/handlers/plexus/PlexusHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/plexus/link/PlexusLinks.h"
#include "src/rules/plexus/PlexusRules.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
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

    /** @brief The answer to one change: {status, ...shown}, or the refusal with what the request echoes. */
    void answer(ClientRequest& r, const QString& error, QJsonObject shown) {
        if (!error.isEmpty()) return r.fail(error);
        shown.insert(QStringLiteral("status"), QStringLiteral("success"));
        r.ok(shown);
    }
}

bool PlexusHandler::admit(ClientRequest& r) {
    // Every refusal names what was asked about, so the page knows which of its buttons to give back.
    if (userIdOn(ctx, r.socket) == 0) {
        r.fail(ErrorCode::NotConnected);
        return false;
    }

    if (!ctx.roles.isOwner(r.userId) && !hasServerPermission(ctx, r.userId, Administrator)) {
        r.fail(ErrorCode::NoPermission);
        return false;
    }

    // The query budget, as every admin request is held to.
    const QString budgetKey = QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Query].take(budgetKey)) {
        r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", ctx.services.limiters[app::Limit::Query].secondsUntilUnlocked(budgetKey)}});
        return false;
    }

    if (!ctx.plexus) {
        r.fail(ErrorCode::ServerError);
        return false;
    }
    return true;
}

void PlexusHandler::handleFetch(ClientRequest& r) {
    if (!admit(r)) return;

    QJsonObject page = ctx.plexus->describe();
    page.insert(QStringLiteral("blockedUsers"), ctx.plexusDm ? ctx.plexusDm->blockedUsersJson() : QJsonArray());
    page.insert(QStringLiteral("status"), QStringLiteral("success"));
    r.ok(page);
}

void PlexusHandler::handleAdd(ClientRequest& r) {
    const QString named = namedAlias(r.body);
    r.echo("alias", named);
    if (!admit(r)) return;

    const auto alias = text(r.body, "alias", kMaxAliasText);
    const auto address = text(r.body, "address", kMaxAddressText);
    const auto fingerprint = text(r.body, "fingerprint", kMaxFingerprintText);
    if (!alias || !address || !fingerprint) return r.fail(ErrorCode::InvalidFormat);

    const QString error = ctx.plexus->add(*alias, *address, *fingerprint, r.userId);
    answer(r, error, {{"alias", named}});
}

void PlexusHandler::handleRemove(ClientRequest& r) {
    const QString named = namedAlias(r.body);
    r.echo("alias", named);
    if (!admit(r)) return;

    const auto alias = text(r.body, "alias", kMaxAliasText);
    if (!alias) return r.fail(ErrorCode::InvalidFormat);

    answer(r, ctx.plexus->remove(*alias, r.userId), {{"alias", named}});
}

void PlexusHandler::handlePause(ClientRequest& r) {
    const QString named = namedAlias(r.body);
    r.echo("alias", named);
    if (!admit(r)) return;

    const auto alias = text(r.body, "alias", kMaxAliasText);
    const QJsonValue paused = r.body.value(QStringLiteral("paused"));
    if (!alias || !paused.isBool()) return r.fail(ErrorCode::InvalidFormat);

    r.echo("paused", paused.toBool());
    answer(r, ctx.plexus->setPaused(*alias, paused.toBool(), r.userId), {{"alias", named}, {"paused", paused.toBool()}});
}

void PlexusHandler::handleApprove(ClientRequest& r) {
    const QString named = namedAlias(r.body);
    r.echo("alias", named);
    if (!admit(r)) return;

    const auto alias = text(r.body, "alias", kMaxAliasText);
    const auto fingerprint = text(r.body, "fingerprint", kMaxFingerprintText);
    if (!alias || !fingerprint) return r.fail(ErrorCode::InvalidFormat);

    answer(r, ctx.plexus->approve(*alias, *fingerprint, r.userId), {{"alias", named}});
}

void PlexusHandler::handleBlock(ClientRequest& r) {
    QString named = r.body.value(QStringLiteral("fingerprint")).toString().left(kMaxFingerprintText);
    r.echo("fingerprint", named);
    if (!admit(r)) return;

    const auto fingerprint = text(r.body, "fingerprint", kMaxFingerprintText);
    const QJsonValue blocked = r.body.value(QStringLiteral("blocked"));
    if (!fingerprint || !blocked.isBool()) return r.fail(ErrorCode::InvalidFormat);

    // Named back as the server reads it, once it reads as one.
    QString shown;
    const QString error = ctx.plexus->setBlocked(*fingerprint, blocked.toBool(), r.userId, false, &shown);
    if (!shown.isEmpty()) named = shown;
    r.echo("fingerprint", named);
    r.echo("blocked", blocked.toBool());
    answer(r, error, {{"fingerprint", named}, {"blocked", blocked.toBool()}});
}

void PlexusHandler::handleUserBlock(ClientRequest& r) {
    if (r.body.value(QStringLiteral("fingerprint")).isString())
        r.echo("fingerprint", r.body.value(QStringLiteral("fingerprint")).toString().left(kMaxFingerprintText));
    if (!admit(r)) return;

    // The server by fingerprint or by a link's alias; the person by a name their profile here has, or by id.
    const auto fingerprint = text(r.body, "fingerprint", kMaxFingerprintText);
    const auto alias = text(r.body, "alias", kMaxAliasText);
    const auto name = text(r.body, "name", 64);
    const auto userId = text(r.body, "userId", 20);
    const QJsonValue blocked = r.body.value(QStringLiteral("blocked"));
    if ((fingerprint.has_value() == alias.has_value()) || (name.has_value() == userId.has_value()) || !blocked.isBool() || !ctx.plexusDm)
        return r.fail(ErrorCode::InvalidFormat);

    QJsonObject shown;
    const QString person = userId ? QStringLiteral("#") + *userId : *name;
    const QString error = ctx.plexusDm->setUserBlock(fingerprint ? *fingerprint : *alias, person, blocked.toBool(), r.userId, &shown);
    if (!shown.isEmpty()) {
        r.echo("fingerprint", shown.value(QStringLiteral("fingerprint")));
        r.echo("userId", shown.value(QStringLiteral("userId")));
    }
    r.echo("blocked", blocked.toBool());
    answer(r, error, {{"fingerprint", shown.value(QStringLiteral("fingerprint"))}, {"userId", shown.value(QStringLiteral("userId"))},
                      {"blocked", blocked.toBool()}});

    // Those who see the page fetch it again; a block takes the person out of every hub hosted here.
    if (error.isEmpty()) plexusLinksChanged(ctx);
    if (error.isEmpty() && blocked.toBool() && ctx.plexusHubs) hubsBlockUser(ctx, shown);
}

void PlexusHandler::handleTest(ClientRequest& r) {
    r.answersOn(r.magic == kPlexusTestEnqueue ? kPlexusTestEnqueueResponse : kPlexusTestObservedResponse);
    if (!admit(r)) return;

    if (r.magic == kPlexusTestObserved) {
        QJsonObject seen = ctx.plexus->testObserved();
        seen.insert(QStringLiteral("status"), QStringLiteral("success"));
        return r.ok(seen);
    }

    const auto alias = text(r.body, "alias", kMaxAliasText);
    const auto kind = text(r.body, "kind", services::plexus::kMaxKindLength);
    const auto body = QByteArray::fromBase64Encoding(r.body.value(QStringLiteral("body")).toString().toLatin1(),
                                                     QByteArray::AbortOnBase64DecodingErrors);
    const int ttlSeconds = r.body.value(QStringLiteral("ttlSeconds")).toInt(0);
    if (!alias || !kind || !body || ttlSeconds < 0) return r.fail(ErrorCode::InvalidFormat);

    const auto result = ctx.plexus->testEnqueue(*alias, *kind, body.decoded, static_cast<qint64>(ttlSeconds) * 1000);
    static const QString kNames[] = { QStringLiteral("OK"), text(ErrorCode::NoSuchLink), text(ErrorCode::Blocked), text(ErrorCode::QueueFull),
                                      text(ErrorCode::TooLarge), text(ErrorCode::InvalidKind), text(ErrorCode::Stopped),
                                      text(ErrorCode::ServerError) };
    if (result.status != PlexusLinks::Enqueued::Ok) return r.fail(kNames[static_cast<int>(result.status)]);
    answer(r, QString(), QJsonObject{ {"seq", static_cast<double>(result.seq)} });
}

void hubsBlockUser(ServerContext& ctx, const QJsonObject& shown) {
    if (!ctx.plexusHubs) return;
    const auto fingerprint = services::plexus::parseFingerprint(shown.value(QStringLiteral("fingerprint")).toString());
    const auto userId = services::plexusdm::userIdIn(shown.value(QStringLiteral("userId")));
    if (fingerprint && userId) ctx.plexusHubs->userBlocked(*fingerprint, *userId);
}

void plexusLinksChanged(ServerContext& ctx) {
    // Who is online and on which connections, under the lock; who may see the page, outside it.
    QHash<uint64_t, bool> sees;
    for (const auto& [channel, userId] : ctx.state.signedInSessions(model::everyone())) {
        auto it = sees.find(userId);
        if (it == sees.end())
            it = sees.insert(userId, ctx.roles.isOwner(userId) || hasServerPermission(ctx, userId, Administrator));
        if (*it) channel->layer->sendSecure(channel->socket(), MAGIC_PLEXUS_LINKS_CHANGED, 0, QJsonObject{});
    }
}

}
