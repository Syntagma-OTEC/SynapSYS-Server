#include "src/handlers/plexus/PlexusDmHandler.h"

#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/plexus/PlexusDmRules.h"
#include "src/rules/plexus/PlexusPeopleRules.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>

#include <algorithm>
#include <optional>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace synapsys::model;
using namespace synapsys::services::plexusdm;
using synapsys::services::PlexusDm;

namespace synapsys::controller {

namespace {
    /** @brief The server a frame names under @p key, as the client sent it (64 hex digits), or nothing. */
    std::optional<QByteArray> serverNamed(const QJsonObject& o, const char* key) {
        return serverIn(o.value(QLatin1String(key)));
    }

    /** @brief Echoes the server under @p key as sent, cut short and lower-cased ("" when not text). @return That text. */
    QString echoServer(ClientRequest& r, const char* key) {
        const QJsonValue v = r.body.value(QLatin1String(key));
        const QString shown = v.isString() ? v.toString().left(64).toLower() : QString();
        r.echo(key, shown);
        return shown;
    }

    /** @brief Echoes the user id under @p key when it parses, else "". */
    void echoUser(ClientRequest& r, const char* key) {
        const auto id = userIdIn(r.body.value(QLatin1String(key)));
        r.echo(key, id ? QString::number(*id) : QString());
    }

    /** @brief Only toServer for a frame that goes somewhere, only server for a fetch: anything else is malformed. */
    bool onlyKey(const QJsonObject& o, const char* wanted) {
        for (const char* key : { "toServer", "fromServer", "server" })
            if (qstrcmp(key, wanted) != 0 && o.contains(QLatin1String(key))) return false;
        return o.contains(QLatin1String(wanted));
    }

    /** @brief Refusals from here on go on MAGIC_ERROR, naming the conversation they were about, as a local request's do. */
    void refuseAsLocal(ClientRequest& r) {
        r.answersOn(MAGIC_ERROR);
        echoServer(r, "toServer");
        echoUser(r, "toUserId");
    }

    /** @brief A service refusal's extra field: the sender's own list version, when it gave one. */
    QJsonObject listVersion(const PlexusDm::Refusal& refusal) {
        return refusal.ownListVersion ? QJsonObject{ {"ownListVersion", static_cast<qint64>(*refusal.ownListVersion)} } : QJsonObject{};
    }
}

bool PlexusDmHandler::mayNameServer(const std::string& body) {
    return body.find("erver") != std::string::npos || body.find("\\u") != std::string::npos;
}

void PlexusDmHandler::refuseRemote(ClientRequest& r) {
    // As a malformed request: answered where the frame has an answer, else nothing (MAGIC_ERROR reads as a cut).
    if (r.magic == MAGIC_BLOCK_SET) r.fail(ErrorCode::InvalidFormat);
}

void PlexusDmHandler::handleRemote(ClientRequest& r) {
    switch (r.magic) {
        case MAGIC_PREKEY_BUNDLE_REQUEST:
        case MAGIC_DM_IDENTITY_REQUEST:
        case MAGIC_DEVICE_LIST_FETCH:   fetch(r); break;
        case MAGIC_KEYLOG_HEAD:         keyLogHead(r); break;
        case MAGIC_KEYLOG_CONSISTENCY:  keyLogConsistency(r); break;
        case MAGIC_DM_REQUEST:          request(r); break;
        case MAGIC_DM_REQUEST_ACCEPT:
        case MAGIC_DM_REQUEST_REJECT:   answerRequest(r); break;
        case MAGIC_DM_SESSION_END:      end(r); break;
        case MAGIC_DM_MESSAGE_SEND:     send(r, false); break;
        case MAGIC_DM_MESSAGE_EDIT:     send(r, true); break;
        case MAGIC_BLOCK_SET:           blockSet(r); break;
        default: break;
    }
}

// --- Fetches ------------------------------------------------------------------------------------------

void PlexusDmHandler::fetch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Every refusal names the server and the account asked about.
    echoServer(r, "server");
    echoUser(r, "userId");

    // The same budget a local fetch spends, under a key of its own.
    if (!ctx.services.limiters[app::Limit::Prekey].take(QStringLiteral("plx:") + QString::number(r.userId))) return r.fail(ErrorCode::RateLimited);

    const auto server = serverNamed(r.body, "server");
    const auto target = userIdIn(r.body.value(QLatin1String("userId")));
    const QJsonValue known = r.body.value(QLatin1String("knownSize"));
    const auto knownSize = known.isUndefined() ? std::optional<uint64_t>(0) : sizeIn(known);
    if (!onlyKey(r.body, "server") || !server || !target || !knownSize) return r.fail(ErrorCode::InvalidFormat);

    // The answer comes later, to this device: only a linked one asks (a list fetch is allowed to any device locally).
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    PlexusDm::Question q;
    q.userId = r.userId;
    q.deviceId = r.client.deviceId;
    q.answerMagic = r.response;
    q.want = r.magic == MAGIC_PREKEY_BUNDLE_REQUEST ? Want::Bundle : r.magic == MAGIC_DM_IDENTITY_REQUEST ? Want::Identity : Want::List;
    q.targetUserId = *target;
    q.knownSize = *knownSize;
    if (const QString error = ctx.plexusDm->ask(*route, q); !error.isEmpty())
        r.fail(error, route->alias.isEmpty() ? QJsonObject{} : QJsonObject{ {"alias", route->alias} });
}

void PlexusDmHandler::keyLogHead(ClientRequest& r) {
    if (!r.loggedIn() || !r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("keylog:") + QString::number(r.userId))) return;

    const QString shown = echoServer(r, "server");
    const auto server = serverNamed(r.body, "server");
    const auto route = server && onlyKey(r.body, "server") && ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!server || !onlyKey(r.body, "server")) return r.fail(ErrorCode::InvalidFormat);
    if (!route) return r.fail(ErrorCode::NotLinked);

    // The head this server verified of that server: signed by it, so the client checks it as it would its own server's.
    r.echo("alias", route->alias);
    const auto held = route->forked ? std::nullopt : ctx.plexusDm->heldHead(*route);
    if (!held) return r.fail(route->forked ? ErrorCode::PeerLogForked : ErrorCode::NoHead);
    r.ok({{"server", shown}, {"alias", route->alias}, {"status", "success"}, {"sth", held->toJson()}});
}

void PlexusDmHandler::keyLogConsistency(ClientRequest& r) {
    if (!r.loggedIn() || !r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("keylog:") + QString::number(r.userId))) return;

    const auto server = serverNamed(r.body, "server");
    const auto from = sizeIn(r.body.value(QLatin1String("from")));
    const auto to = sizeIn(r.body.value(QLatin1String("to")));
    echoServer(r, "server");
    if (from) r.echo("from", static_cast<qint64>(*from));
    if (to) r.echo("to", static_cast<qint64>(*to));

    if (!onlyKey(r.body, "server") || !server || !from || !to || *from == 0 || *from >= *to) return r.fail(ErrorCode::InvalidFormat);
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);
    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    r.echo("alias", route->alias);
    if (const QString error = ctx.plexusDm->askConsistency(*route, r.userId, r.client.deviceId, *from, *to); !error.isEmpty()) r.fail(error);
}

// --- Requests and their answers ------------------------------------------------------------------------

void PlexusDmHandler::request(ClientRequest& r) {
    if (!r.loggedIn()) return;
    refuseAsLocal(r);

    // Of a shape, or dropped as a malformed local request is.
    RequestItem item;
    const auto server = serverNamed(r.body, "toServer");
    const auto to = userIdIn(r.body.value(QLatin1String("toUserId")));
    if (!onlyKey(r.body, "toServer") || !server || !to || !RequestItem::readCommon(r.body, &item)) return;
    item.fromUserId = r.userId;
    item.fromName = r.client.user.username();
    item.fromDeviceId = r.client.deviceId;
    item.toUserId = *to;

    // As locally: a device session under a budget of its own, a person's request under the control budget.
    const QString key = (item.device ? QStringLiteral("devsession:") : QString()) + QString::number(item.fromUserId);
    if (!ctx.services.limiters[app::Limit::Prekey].take(key)) return;

    // A timed-out member starts no new conversations; ones already accepted go on.
    if (!item.device && !timeoutRefusal(ctx, item.fromUserId).isEmpty()) return r.fail(ErrorCode::TimedOut);

    // The first message rides in a person's request.
    if (r.body.contains(QLatin1String("first"))) {
        QString why;
        if (item.device) return;
        item.first = First::parse(r.body.value(QLatin1String("first")), true, &why);
        if (!item.first) return r.fail(why.isEmpty() ? text(ErrorCode::InvalidFormat) : why);
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    const PlexusDm::Refusal refusal = ctx.plexusDm->request(*route, item);
    if (!refusal.error.isEmpty()) r.fail(refusal.error, listVersion(refusal));
}

void PlexusDmHandler::answerRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;
    refuseAsLocal(r);

    const auto server = serverNamed(r.body, "toServer");
    const auto to = userIdIn(r.body.value(QLatin1String("toUserId")));
    const QString toDeviceId = r.body.value(QLatin1String("toDeviceId")).toString();
    if (!onlyKey(r.body, "toServer") || !server || !to || !isDeviceId(toDeviceId)) return;
    if (!ctx.services.limiters[app::Limit::Prekey].take(QString::number(r.userId))) return;

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    const QString error = r.magic == MAGIC_DM_REQUEST_ACCEPT
        ? ctx.plexusDm->accept(*route, r.userId, r.client.user.username(), r.client.deviceId, *to, toDeviceId)
        : ctx.plexusDm->reject(*route, r.userId, r.client.deviceId, *to, toDeviceId,
                               r.body.value(QLatin1String("reason")).toString() == QLatin1String("KEYS"));
    if (!error.isEmpty()) r.fail(error);
}

void PlexusDmHandler::end(ClientRequest& r) {
    if (!r.loggedIn()) return;
    refuseAsLocal(r);

    const auto server = serverNamed(r.body, "toServer");
    const auto to = userIdIn(r.body.value(QLatin1String("toUserId")));
    if (!onlyKey(r.body, "toServer") || !server || !to) return;
    if (!ctx.services.limiters[app::Limit::Prekey].take(QString::number(r.userId))) return;

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    if (const QString error = ctx.plexusDm->end(*route, r.userId, r.client.deviceId, *to); !error.isEmpty()) r.fail(error);
}

// --- Sends --------------------------------------------------------------------------------------------

void PlexusDmHandler::send(ClientRequest& r, bool edit) {
    if (!r.loggedIn()) return;

    // Every send is answered, in the order sent, naming the conversation, the send and an edit's message.
    const QString toServer = echoServer(r, "toServer");
    echoUser(r, "toUserId");
    const auto sendId = idIn(r.body.value(QLatin1String("sendId")));
    r.echo("sendId", sendId ? b64(*sendId) : QString());
    const QString messageId = r.body.value(QLatin1String("messageId")).toString();
    if (edit) r.echo("messageId", messageId.size() <= 32 ? messageId : QString());

    const auto server = serverNamed(r.body, "toServer");
    const auto to = userIdIn(r.body.value(QLatin1String("toUserId")));
    if (!onlyKey(r.body, "toServer") || !server || !to || !sendId || (edit && (messageId.isEmpty() || messageId.size() > 32)))
        return r.fail(ErrorCode::InvalidFormat);

    PlexusDm::Send s;
    if (const QString error = parseEnvelope(r.body, true, &s.envelope); !error.isEmpty()) return r.fail(error);

    // the sender's uploads for this person, pushed before the message; at most ten, each once.
    if (r.body.contains(QLatin1String("files"))) {
        const QJsonValue files = r.body.value(QLatin1String("files"));
        const QJsonArray named = files.toArray();
        if (!files.isArray() || named.isEmpty() || named.size() > kMaxFilesPerMessage) return r.fail(ErrorCode::InvalidFormat);
        for (const QJsonValue& v : named) {
            const QString id = v.toString();
            if (!v.isString() || fileIdOf(id).isEmpty() || s.files.contains(id)) return r.fail(ErrorCode::AttachmentInvalid);
            s.files << id;
        }
    }

    // As locally: the chat limiter's budget for direct messages.
    const QString key = QStringLiteral("dm:") + QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Chat].take(key))
        return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", std::max(1, ctx.services.limiters[app::Limit::Chat].secondsUntilUnlocked(key))}});

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    s.fromUserId = r.userId;
    s.fromDeviceId = r.client.deviceId;
    s.toUserId = *to;
    s.sendId = *sendId;
    s.timestampMs = timestampIn(r.body.value(QLatin1String("timestamp"))).value_or(0);
    if (edit) s.edit = messageId;

    const PlexusDm::Refusal refusal = ctx.plexusDm->send(*route, s);
    if (!refusal.error.isEmpty()) return r.fail(refusal.error, listVersion(refusal));

    // Answered at enqueue, so answers still come in the order sent; what became of it comes as PLEXUS_DM_STATUS.
    QJsonObject queued{ {"toServer", toServer}, {"toUserId", QString::number(*to)}, {"sendId", b64(*sendId)}, {"status", "success"},
                        {"queued", true}, {"alias", route->alias} };
    if (edit) queued.insert(QStringLiteral("messageId"), messageId);
    r.ok(queued);
}

// --- Blocks -----------------------------------------------------------------------------------

void PlexusDmHandler::blockSet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Every answer names the person as it was asked about.
    const auto server = serverNamed(r.body, "server");
    const auto who = userIdIn(r.body.value(QLatin1String("userId")));
    const QString shown = echoServer(r, "server");
    echoUser(r, "userId");
    if (!onlyKey(r.body, "server") || !server || !who || !r.body.value(QLatin1String("blocked")).isBool()) return r.fail(ErrorCode::InvalidFormat);

    // The local budget: each change reaches every device of the account.
    const uint64_t by = r.userId;
    const QString key = QStringLiteral("block:") + QString::number(by);
    if (!ctx.services.limiters[app::Limit::Chat].take(key))
        return r.fail(ErrorCode::RateLimited, {{"retryAfter", std::max(1, ctx.services.limiters[app::Limit::Chat].secondsUntilUnlocked(key))}});

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    const bool blocked = r.body.value(QLatin1String("blocked")).toBool();
    qint64 atMs = 0;
    const int localBlocks = static_cast<int>(ctx.services.blocks.blockedBy(by).size());
    if (const QString error = ctx.plexusDm->setMemberBlock(*route, by, *who, blocked, localBlocks, &atMs); !error.isEmpty()) return r.fail(error);

    r.ok({{"server", shown}, {"userId", QString::number(*who)}, {"status", "success"}, {"alias", route->alias}});

    // Every device of the account hides them, or shows them again, at once.
    deliverToAccounts(ctx, QSet<uint64_t>{ by }, MAGIC_BLOCKS_CHANGED,
                      {{"server", route->server}, {"alias", route->alias}, {"userId", QString::number(*who)}, {"blocked", blocked},
                       {"at", QString::number(atMs)}});
}

// --- Profiles ---------------------------------------------------------------------------------

void PlexusDmHandler::handleProfilesFetch(ClientRequest& r) {
    if (!r.loggedIn() || !r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("profiles:") + QString::number(r.userId))) return;

    const auto server = serverNamed(r.body, "server");
    const QJsonValue ids = r.body.value(QLatin1String("userIds"));
    const QString shown = echoServer(r, "server");
    QList<uint64_t> wanted;
    bool valid = server && ids.isArray() && !ids.toArray().isEmpty() && ids.toArray().size() <= kMaxProfileFetch;
    for (const QJsonValue& v : ids.toArray()) {
        const auto id = userIdIn(v);
        if (!id) valid = false;
        else if (!wanted.contains(*id)) wanted << *id;
    }
    if (!valid) return r.fail(ErrorCode::InvalidFormat);

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return r.fail(ErrorCode::NotLinked);

    // Only of people the member began or accepted a conversation with; the others are left out without a word.
    r.ok({{"server", shown}, {"status", "success"}, {"alias", route->alias}, {"profiles", ctx.plexusDm->profilesJson(r.userId, *route, wanted)}});
}

// --- The new frames -----------------------------------------------------------------------------------

void PlexusDmHandler::handlePeersFetch(ClientRequest& r) {
    if (!r.loggedIn() || !r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("peers:") + QString::number(r.userId))) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidFormat);

    const QJsonArray servers = ctx.plexusDm ? ctx.plexusDm->peersJson() : QJsonArray();
    r.ok({{"status", "success"}, {"servers", servers}});
}

void PlexusDmHandler::handleLookup(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonValue nameValue = r.body.value(QLatin1String("name"));
    const QString name = nameValue.isString() ? nameValue.toString().left(64) : QString();
    const QString shown = echoServer(r, "server");
    r.echo("name", name);
    const auto answer = [&](const QString& status, const QString& alias = QString()) {
        QJsonObject out{ {"server", shown}, {"name", name}, {"status", status} };
        if (!alias.isEmpty()) out.insert(QStringLiteral("alias"), alias);
        r.layer->sendSecure(r.socket, r.response, 1, out);
    };

    // The same budget a local bundle fetch spends, under a key of its own; the hourly one is the service's.
    if (!ctx.services.limiters[app::Limit::Prekey].take(QStringLiteral("plx:") + QString::number(r.userId)))
        return answer(QStringLiteral("rateLimited"));

    const auto server = serverNamed(r.body, "server");
    const QJsonValue known = r.body.value(QLatin1String("knownSize"));
    const auto knownSize = known.isUndefined() ? std::optional<uint64_t>(0) : sizeIn(known);
    if (!onlyKey(r.body, "server") || !server || !nameValue.isString() || !knownSize) return r.fail(ErrorCode::InvalidFormat);

    // The answer comes later, to this device.
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) return answer(QStringLiteral("notLinked"));

    // A name no server would give anyone is found nowhere: answered as not found, as the other server would.
    if (!isLookupName(name)) return answer(QStringLiteral("notFound"), route->alias);

    PlexusDm::Question q;
    q.userId = r.userId;
    q.deviceId = r.client.deviceId;
    q.answerMagic = r.response;
    q.want = Want::Bundle;
    q.byName = true;
    q.name = name;
    q.knownSize = *knownSize;
    const QString error = ctx.plexusDm->ask(*route, q);
    if (error.isEmpty()) return;

    if (error == text(ErrorCode::NotSupported)) answer(QStringLiteral("notSupported"), route->alias);
    else if (error == text(ErrorCode::PeerLogForked)) answer(QStringLiteral("logForked"), route->alias);
    else if (error == text(ErrorCode::RateLimited)) answer(QStringLiteral("rateLimited"), route->alias);
    else if (error == text(ErrorCode::NotLinked)) answer(QStringLiteral("notLinked"), route->alias);
    else answer(QStringLiteral("unreachable"), route->alias);
}

void PlexusDmHandler::handleRequestsSet(ClientRequest& r) {
    if (!r.loggedIn() || !r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("plxreq:") + QString::number(r.userId))) return;

    // Requests linked or off; banner, bio and status for everyone or nobody there. Either or both, each one of its words.
    const QJsonObject& o = r.body;
    const QString mode = o.value(QLatin1String("mode")).toString(), profile = o.value(QLatin1String("profile")).toString();
    const bool modeOk = mode == QLatin1String("linked") || mode == QLatin1String("off");
    const bool profileOk = profile == QLatin1String("everyone") || profile == QLatin1String("nobody");
    if ((!modeOk && o.contains(QLatin1String("mode"))) || (!profileOk && o.contains(QLatin1String("profile"))) || (!modeOk && !profileOk))
        return r.fail(ErrorCode::InvalidFormat);

    const uint64_t userId = r.userId;
    if ((modeOk && !ctx.userDatabase.setPlexusRequests(userId, mode == QLatin1String("linked")))
        || (profileOk && !ctx.userDatabase.setPlexusProfile(userId, profile == QLatin1String("everyone"))))
        return r.fail(ErrorCode::ServerError);

    // Who sees the banner, bio and status changed: the people there who talk with them get the profile again, hubs a new card.
    if (profileOk && ctx.plexusDm) ctx.plexusDm->profileChanged(userId);
    if (profileOk && ctx.plexusHubs) ctx.plexusHubs->cardChanged(userId);
    r.ok({{"status", "success"}, {"mode", ctx.userDatabase.plexusRequestsOn(userId) ? "linked" : "off"},
          {"profile", ctx.userDatabase.plexusProfileShared(userId) ? "everyone" : "nobody"}});
}

void PlexusDmHandler::handleTestTtl(ClientRequest& r) {
    r.answersOn(kPlexusTestDmTtlResponse);
    if (!r.loggedIn()) return;

    const uint64_t actor = r.userId;
    if (!ctx.roles.isOwner(actor) && !hasServerPermission(ctx, actor, Administrator)) return r.fail(ErrorCode::NoPermission);

    const QJsonValue ttl = r.body.value(QLatin1String("ttlSeconds"));
    const int seconds = ttl.isDouble() ? ttl.toInt(-1) : -1;
    if (seconds < 0 || seconds > 86400 || !ctx.plexusDm) return r.fail(ErrorCode::InvalidFormat);
    ctx.plexusDm->setTestTtl(static_cast<qint64>(seconds) * 1000);
    r.ok({{"status", "success"}, {"ttlSeconds", seconds}});
}

// --- Wiring -------------------------------------------------------------------------------------------

services::PlexusDm::Host plexusDmHost(ServerContext& ctx) {
    services::PlexusDm::Host host;

    host.toDevice = [&ctx](uint64_t userId, const QString& deviceId, quint32 magic, quint8 status, const QJsonObject& payload) {
        return deliverToDevice(ctx, userId, deviceId, magic, payload, status);
    };

    host.toAccounts = [&ctx](const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, userIds, magic, payload);
    };

    host.peersChanged = [&ctx] { plexusPeersChanged(ctx); };

    host.audit = [&ctx](model::AuditAction action, const QJsonObject& details) {
        recordAudit(ctx, model::kAuditConsole, action, model::AuditTarget::None, 0, details);
    };

    host.auditAs = [&ctx](uint64_t actor, model::AuditAction action, const QJsonObject& details) {
        recordAudit(ctx, actor, action, model::AuditTarget::None, 0, details);
    };

    host.online = [&ctx](uint64_t userId) {
        // Invisible counts as connected here: the sender's text reaches them live anyway, so nothing new is told.
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients)
            if (static_cast<uint64_t>(c.user.userId()) == userId) return true;
        return false;
    };

    host.connected = [&ctx](uint64_t userId, const QString& deviceId) {
        return !ctx.state.signedInSessions([&](const model::Client& c) {
            return static_cast<uint64_t>(c.user.userId()) == userId && c.deviceId == deviceId && c.deviceState == model::DeviceState::Linked;
        }).empty();
    };
    return host;
}

void plexusPeersChanged(ServerContext& ctx) {
    const QByteArray json = QJsonDocument(QJsonObject{}).toJson(QJsonDocument::Compact);
    for (const auto& t : ctx.state.signedInSessions(model::everyone()))
        t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_PLEXUS_PEERS_CHANGED, 0, json);
}

}
