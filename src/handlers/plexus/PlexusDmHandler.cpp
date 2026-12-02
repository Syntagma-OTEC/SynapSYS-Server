#include "src/handlers/plexus/PlexusDmHandler.h"

#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/plexus/PlexusDmRules.h"
#include "src/rules/plexus/PlexusPeopleRules.h"
#include "src/plexus/hubs/PlexusHubs.h"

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
    QJsonObject parse(const std::string& message) {
        return QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    }

    /** @brief The server a frame names under @p key, as the client sent it (64 hex digits), or nothing. */
    std::optional<QByteArray> serverNamed(const QJsonObject& o, const char* key) {
        return serverIn(o.value(QLatin1String(key)));
    }

    /** @brief The text a refusal names the server by: what was sent, cut short, when it does not parse. */
    QString serverText(const QJsonObject& o, const char* key) {
        const QJsonValue v = o.value(QLatin1String(key));
        return v.isString() ? v.toString().left(64).toLower() : QString();
    }

    /** @brief The user id a refusal names: what was sent when it parses, else empty. */
    QString userText(const QJsonObject& o, const char* key) {
        const auto id = userIdIn(o.value(QLatin1String(key)));
        return id ? QString::number(*id) : QString();
    }

    /** @brief Only toServer for a frame that goes somewhere, only server for a fetch: anything else is malformed. */
    bool onlyKey(const QJsonObject& o, const char* wanted) {
        for (const char* key : { "toServer", "fromServer", "server" })
            if (qstrcmp(key, wanted) != 0 && o.contains(QLatin1String(key))) return false;
        return o.contains(QLatin1String(wanted));
    }

    /** @brief A refusal on MAGIC_ERROR, naming the conversation it was about, as a local request's is. */
    void errorFrame(SecureLayer* layer, SocketType socket, const QJsonObject& request, const QString& error,
                    std::optional<quint32> ownListVersion = std::nullopt) {
        QJsonObject out{ {"error", error}, {"toServer", serverText(request, "toServer")}, {"toUserId", userText(request, "toUserId")} };
        if (ownListVersion) out.insert(QStringLiteral("ownListVersion"), static_cast<qint64>(*ownListVersion));
        layer->sendSecure(socket, MAGIC_ERROR, 1, out);
    }

    /** @brief Spends one from a budget quietly: false past it. */
    bool budget(RateLimiter& limiter, const QString& key) {
        if (!limiter.isAllowed(key)) return false;
        limiter.recordFailure(key);
        return true;
    }
}

PlexusDmHandler::PlexusDmHandler(ServerContext& context) : ctx(context) {}

bool PlexusDmHandler::takesRemote(quint32 magic) {
    switch (magic) {
        case MAGIC_PREKEY_BUNDLE_REQUEST:
        case MAGIC_DM_IDENTITY_REQUEST:
        case MAGIC_DEVICE_LIST_FETCH:
        case MAGIC_DM_REQUEST:
        case MAGIC_DM_REQUEST_ACCEPT:
        case MAGIC_DM_REQUEST_REJECT:
        case MAGIC_DM_SESSION_END:
        case MAGIC_DM_MESSAGE_SEND:
        case MAGIC_DM_MESSAGE_EDIT:
        case MAGIC_KEYLOG_HEAD:
        case MAGIC_KEYLOG_CONSISTENCY:
        case MAGIC_BLOCK_SET:
            return true;
        default:
            return false;
    }
}

bool PlexusDmHandler::localOnly(quint32 magic) {
    switch (magic) {
        case MAGIC_DM_KEY_UPLOAD:
        case MAGIC_PREKEY_UPLOAD:
        case MAGIC_DM_MAILBOX_PREF_UPDATE:
        case MAGIC_DM_MAILBOX_ACK:
            return true;
        default:
            return false;
    }
}

bool PlexusDmHandler::mayNameServer(const std::string& body) {
    return body.find("erver") != std::string::npos || body.find("\\u") != std::string::npos;
}

void PlexusDmHandler::refuseRemote(quint32 magic, SocketType clientSocket, Client&, SecureLayer* secureLayer) {
    // As a malformed request: answered where the frame has an answer, else nothing (MAGIC_ERROR reads as a cut).
    if (magic == MAGIC_BLOCK_SET) secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
}

void PlexusDmHandler::handleRemote(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client,
                                   SecureLayer* secureLayer) {
    switch (magic) {
        case MAGIC_PREKEY_BUNDLE_REQUEST:
        case MAGIC_DM_IDENTITY_REQUEST:
        case MAGIC_DEVICE_LIST_FETCH:   fetch(magic, request, clientSocket, client, secureLayer); break;
        case MAGIC_KEYLOG_HEAD:         keyLogHead(request, clientSocket, client, secureLayer); break;
        case MAGIC_KEYLOG_CONSISTENCY:  keyLogConsistency(request, clientSocket, client, secureLayer); break;
        case MAGIC_DM_REQUEST:          this->request(request, clientSocket, client, secureLayer); break;
        case MAGIC_DM_REQUEST_ACCEPT:
        case MAGIC_DM_REQUEST_REJECT:   answerRequest(magic, request, clientSocket, client, secureLayer); break;
        case MAGIC_DM_SESSION_END:      end(request, clientSocket, client, secureLayer); break;
        case MAGIC_DM_MESSAGE_SEND:     send(request, false, clientSocket, client, secureLayer); break;
        case MAGIC_DM_MESSAGE_EDIT:     send(request, true, clientSocket, client, secureLayer); break;
        case MAGIC_BLOCK_SET:           blockSet(request, clientSocket, client, secureLayer); break;
        default: break;
    }
}

// --- Fetches ------------------------------------------------------------------------------------------

void PlexusDmHandler::fetch(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const quint32 response = magic == MAGIC_PREKEY_BUNDLE_REQUEST ? MAGIC_PREKEY_BUNDLE_RESPONSE
                           : magic == MAGIC_DM_IDENTITY_REQUEST   ? MAGIC_DM_IDENTITY_RESPONSE
                                                                  : MAGIC_DEVICE_LIST_FETCH_RESPONSE;
    if (!requireLogin(ctx, clientSocket, secureLayer, response)) return;

    // Every refusal names the server and the account asked about.
    QJsonObject naming{ {"server", serverText(request, "server")}, {"userId", userText(request, "userId")} };
    const auto refuse = [&](const QString& error, const QString& alias = QString()) {
        QJsonObject out = naming;
        out.insert(QStringLiteral("error"), error);
        if (!alias.isEmpty()) out.insert(QStringLiteral("alias"), alias);
        secureLayer->sendSecure(clientSocket, response, 1, out);
    };

    // The same budget a local fetch spends, under a key of its own.
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!budget(ctx.services.prekeyLimiter, QStringLiteral("plx:") + QString::number(userId))) {
        refuse(QStringLiteral("RATE_LIMITED"));
        return;
    }

    const auto server = serverNamed(request, "server");
    const auto target = userIdIn(request.value(QLatin1String("userId")));
    const QJsonValue known = request.value(QLatin1String("knownSize"));
    const auto knownSize = known.isUndefined() ? std::optional<uint64_t>(0) : sizeIn(known);
    if (!onlyKey(request, "server") || !server || !target || !knownSize) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    // The answer comes later, to this device: only a linked one asks (a list fetch is allowed to any device locally).
    if (client.deviceState != DeviceState::Linked) {
        refuse(QStringLiteral("DEVICE_NOT_LINKED"));
        return;
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        refuse(QStringLiteral("NOT_LINKED"));
        return;
    }

    PlexusDm::Question q;
    q.userId = userId;
    q.deviceId = client.deviceId;
    q.answerMagic = response;
    q.want = magic == MAGIC_PREKEY_BUNDLE_REQUEST ? Want::Bundle : magic == MAGIC_DM_IDENTITY_REQUEST ? Want::Identity : Want::List;
    q.targetUserId = *target;
    q.knownSize = *knownSize;
    if (const QString error = ctx.plexusDm->ask(*route, q); !error.isEmpty()) refuse(error, route->alias);
}

void PlexusDmHandler::keyLogHead(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_KEYLOG_HEAD_RESPONSE)) return;
    if (!requestBudget(ctx.services.queryLimiter, QStringLiteral("keylog:") + QString::number(client.user.userId()), clientSocket,
                       secureLayer, MAGIC_KEYLOG_HEAD_RESPONSE))
        return;

    QJsonObject out{ {"server", serverText(request, "server")} };
    const auto server = serverNamed(request, "server");
    const auto route = server && onlyKey(request, "server") && ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!server || !onlyKey(request, "server")) {
        out.insert(QStringLiteral("error"), QStringLiteral("INVALID_FORMAT"));
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 1, out);
        return;
    }
    if (!route) {
        out.insert(QStringLiteral("error"), QStringLiteral("NOT_LINKED"));
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 1, out);
        return;
    }

    // The head this server verified of that server: signed by it, so the client checks it as it would its own server's.
    out.insert(QStringLiteral("alias"), route->alias);
    const auto held = route->forked ? std::nullopt : ctx.plexusDm->heldHead(*route);
    if (!held) {
        out.insert(QStringLiteral("error"), route->forked ? QStringLiteral("PEER_LOG_FORKED") : QStringLiteral("NO_HEAD"));
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 1, out);
        return;
    }
    out.insert(QStringLiteral("status"), QStringLiteral("success"));
    out.insert(QStringLiteral("sth"), held->toJson());
    secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 0, out);
}

void PlexusDmHandler::keyLogConsistency(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_KEYLOG_CONSISTENCY_RESPONSE)) return;
    if (!requestBudget(ctx.services.queryLimiter, QStringLiteral("keylog:") + QString::number(client.user.userId()), clientSocket,
                       secureLayer, MAGIC_KEYLOG_CONSISTENCY_RESPONSE))
        return;

    const auto server = serverNamed(request, "server");
    const auto from = sizeIn(request.value(QLatin1String("from")));
    const auto to = sizeIn(request.value(QLatin1String("to")));
    QJsonObject out{ {"server", serverText(request, "server")} };
    if (from) out.insert(QStringLiteral("from"), static_cast<qint64>(*from));
    if (to) out.insert(QStringLiteral("to"), static_cast<qint64>(*to));
    const auto refuse = [&](const QString& error) {
        out.insert(QStringLiteral("error"), error);
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 1, out);
    };

    if (!onlyKey(request, "server") || !server || !from || !to || *from == 0 || *from >= *to) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (client.deviceState != DeviceState::Linked) {
        refuse(QStringLiteral("DEVICE_NOT_LINKED"));
        return;
    }
    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        refuse(QStringLiteral("NOT_LINKED"));
        return;
    }

    out.insert(QStringLiteral("alias"), route->alias);
    if (const QString error = ctx.plexusDm->askConsistency(*route, static_cast<uint64_t>(client.user.userId()), client.deviceId, *from, *to);
        !error.isEmpty())
        refuse(error);
}

// --- Requests and their answers ------------------------------------------------------------------------

void PlexusDmHandler::request(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    // Of a shape, or dropped as a malformed local request is.
    RequestItem item;
    const auto server = serverNamed(request, "toServer");
    const auto to = userIdIn(request.value(QLatin1String("toUserId")));
    if (!onlyKey(request, "toServer") || !server || !to || !RequestItem::readCommon(request, &item)) return;
    item.fromUserId = static_cast<uint64_t>(client.user.userId());
    item.fromName = client.user.username();
    item.fromDeviceId = client.deviceId;
    item.toUserId = *to;

    // As locally: a device session under a budget of its own, a person's request under the control budget.
    const QString key = (item.device ? QStringLiteral("devsession:") : QString()) + QString::number(item.fromUserId);
    if (!budget(ctx.services.prekeyLimiter, key)) return;

    // A timed-out member starts no new conversations; ones already accepted go on.
    if (!item.device && !timeoutRefusal(ctx, item.fromUserId).isEmpty()) {
        errorFrame(secureLayer, clientSocket, request, QStringLiteral("TIMED_OUT"));
        return;
    }

    // The first message rides in a person's request.
    if (request.contains(QLatin1String("first"))) {
        QString why;
        if (item.device) return;
        item.first = First::parse(request.value(QLatin1String("first")), true, &why);
        if (!item.first) {
            errorFrame(secureLayer, clientSocket, request, why.isEmpty() ? QStringLiteral("INVALID_FORMAT") : why);
            return;
        }
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        errorFrame(secureLayer, clientSocket, request, QStringLiteral("NOT_LINKED"));
        return;
    }

    const PlexusDm::Refusal refusal = ctx.plexusDm->request(*route, item);
    if (!refusal.error.isEmpty()) errorFrame(secureLayer, clientSocket, request, refusal.error, refusal.ownListVersion);
}

void PlexusDmHandler::answerRequest(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client,
                                    SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    const auto server = serverNamed(request, "toServer");
    const auto to = userIdIn(request.value(QLatin1String("toUserId")));
    const QString toDeviceId = request.value(QLatin1String("toDeviceId")).toString();
    if (!onlyKey(request, "toServer") || !server || !to || !isDeviceId(toDeviceId)) return;
    if (!budget(ctx.services.prekeyLimiter, QString::number(client.user.userId()))) return;

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        errorFrame(secureLayer, clientSocket, request, QStringLiteral("NOT_LINKED"));
        return;
    }

    const uint64_t from = static_cast<uint64_t>(client.user.userId());
    const QString error = magic == MAGIC_DM_REQUEST_ACCEPT
        ? ctx.plexusDm->accept(*route, from, client.user.username(), client.deviceId, *to, toDeviceId)
        : ctx.plexusDm->reject(*route, from, client.deviceId, *to, toDeviceId,
                               request.value(QLatin1String("reason")).toString() == QLatin1String("KEYS"));
    if (!error.isEmpty()) errorFrame(secureLayer, clientSocket, request, error);
}

void PlexusDmHandler::end(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    const auto server = serverNamed(request, "toServer");
    const auto to = userIdIn(request.value(QLatin1String("toUserId")));
    if (!onlyKey(request, "toServer") || !server || !to) return;
    if (!budget(ctx.services.prekeyLimiter, QString::number(client.user.userId()))) return;

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        errorFrame(secureLayer, clientSocket, request, QStringLiteral("NOT_LINKED"));
        return;
    }

    if (const QString error = ctx.plexusDm->end(*route, static_cast<uint64_t>(client.user.userId()), client.deviceId, *to); !error.isEmpty())
        errorFrame(secureLayer, clientSocket, request, error);
}

// --- Sends --------------------------------------------------------------------------------------------

void PlexusDmHandler::send(const QJsonObject& request, bool edit, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DM_MESSAGE_SEND_RESPONSE)) return;

    // Every send is answered, in the order sent, naming the conversation, the send and an edit's message.
    QJsonObject naming{ {"toServer", serverText(request, "toServer")}, {"toUserId", userText(request, "toUserId")} };
    const auto sendId = idIn(request.value(QLatin1String("sendId")));
    naming.insert(QStringLiteral("sendId"), sendId ? b64(*sendId) : QString());
    const QString messageId = request.value(QLatin1String("messageId")).toString();
    if (edit) naming.insert(QStringLiteral("messageId"), messageId.size() <= 32 ? messageId : QString());
    const auto refuse = [&](const QString& error, QJsonObject extra = {}) {
        for (auto it = naming.constBegin(); it != naming.constEnd(); ++it) extra.insert(it.key(), it.value());
        extra.insert(QStringLiteral("error"), error);
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1, extra);
    };

    const auto server = serverNamed(request, "toServer");
    const auto to = userIdIn(request.value(QLatin1String("toUserId")));
    if (!onlyKey(request, "toServer") || !server || !to || !sendId || (edit && (messageId.isEmpty() || messageId.size() > 32))) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    PlexusDm::Send s;
    if (const QString error = parseEnvelope(request, true, &s.envelope); !error.isEmpty()) {
        refuse(error);
        return;
    }

    // the sender's uploads for this person, pushed before the message; at most ten, each once.
    if (request.contains(QLatin1String("files"))) {
        const QJsonValue files = request.value(QLatin1String("files"));
        const QJsonArray named = files.toArray();
        if (!files.isArray() || named.isEmpty() || named.size() > kMaxFilesPerMessage) {
            refuse(QStringLiteral("INVALID_FORMAT"));
            return;
        }
        for (const QJsonValue& v : named) {
            const QString id = v.toString();
            if (!v.isString() || fileIdOf(id).isEmpty() || s.files.contains(id)) {
                refuse(QStringLiteral("ATTACHMENT_INVALID"));
                return;
            }
            s.files << id;
        }
    }

    // As locally: the chat limiter's budget for direct messages.
    const QString key = QStringLiteral("dm:") + QString::number(client.user.userId());
    if (!ctx.services.chatLimiter.isAllowed(key)) {
        refuse(QStringLiteral("RATE_LIMITED"), {{"retryAfterSeconds", std::max(1, ctx.services.chatLimiter.secondsUntilUnlocked(key))}});
        return;
    }
    ctx.services.chatLimiter.recordFailure(key);

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        refuse(QStringLiteral("NOT_LINKED"));
        return;
    }

    s.fromUserId = static_cast<uint64_t>(client.user.userId());
    s.fromDeviceId = client.deviceId;
    s.toUserId = *to;
    s.sendId = *sendId;
    s.timestampMs = timestampIn(request.value(QLatin1String("timestamp"))).value_or(0);
    if (edit) s.edit = messageId;

    const PlexusDm::Refusal refusal = ctx.plexusDm->send(*route, s);
    if (!refusal.error.isEmpty()) {
        QJsonObject extra;
        if (refusal.ownListVersion) extra.insert(QStringLiteral("ownListVersion"), static_cast<qint64>(*refusal.ownListVersion));
        refuse(refusal.error, extra);
        return;
    }

    // Answered at enqueue, so answers still come in the order sent; what became of it comes as PLEXUS_DM_STATUS.
    QJsonObject queued = naming;
    queued.insert(QStringLiteral("status"), QStringLiteral("success"));
    queued.insert(QStringLiteral("queued"), true);
    queued.insert(QStringLiteral("alias"), route->alias);
    secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 0, queued);
}

// --- Blocks -----------------------------------------------------------------------------------

void PlexusDmHandler::blockSet(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_BLOCK_SET_RESPONSE)) return;

    // Every answer names the person as it was asked about.
    const auto server = serverNamed(request, "server");
    const auto who = userIdIn(request.value(QLatin1String("userId")));
    QJsonObject naming{ {"server", serverText(request, "server")}, {"userId", userText(request, "userId")} };
    const auto refuse = [&](const QString& error, QJsonObject extra = {}) {
        for (auto it = naming.constBegin(); it != naming.constEnd(); ++it) extra.insert(it.key(), it.value());
        extra.insert(QStringLiteral("error"), error);
        secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1, extra);
    };
    if (!onlyKey(request, "server") || !server || !who || !request.value(QLatin1String("blocked")).isBool()) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    // The local budget: each change reaches every device of the account.
    const uint64_t by = static_cast<uint64_t>(client.user.userId());
    const QString key = QStringLiteral("block:") + QString::number(by);
    if (!ctx.services.chatLimiter.isAllowed(key)) {
        refuse(QStringLiteral("RATE_LIMITED"), {{"retryAfter", std::max(1, ctx.services.chatLimiter.secondsUntilUnlocked(key))}});
        return;
    }
    ctx.services.chatLimiter.recordFailure(key);

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        refuse(QStringLiteral("NOT_LINKED"));
        return;
    }

    const bool blocked = request.value(QLatin1String("blocked")).toBool();
    qint64 atMs = 0;
    const int localBlocks = static_cast<int>(ctx.services.blocks.blockedBy(by).size());
    if (const QString error = ctx.plexusDm->setMemberBlock(*route, by, *who, blocked, localBlocks, &atMs); !error.isEmpty()) {
        refuse(error);
        return;
    }

    QJsonObject answer = naming;
    answer.insert(QStringLiteral("status"), QStringLiteral("success"));
    answer.insert(QStringLiteral("alias"), route->alias);
    secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 0, answer);

    // Every device of the account hides them, or shows them again, at once.
    deliverToAccounts(ctx, QSet<uint64_t>{ by }, MAGIC_BLOCKS_CHANGED,
                      {{"server", route->server}, {"alias", route->alias}, {"userId", QString::number(*who)}, {"blocked", blocked},
                       {"at", QString::number(atMs)}});
}

// --- Profiles ---------------------------------------------------------------------------------

void PlexusDmHandler::handleProfilesFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE)) return;
    if (!requestBudget(ctx.services.queryLimiter, QStringLiteral("profiles:") + QString::number(client.user.userId()), clientSocket,
                       secureLayer, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE))
        return;

    const QJsonObject request = parse(message);
    const auto server = serverNamed(request, "server");
    const QJsonValue ids = request.value(QLatin1String("userIds"));
    QJsonObject out{ {"server", serverText(request, "server")} };
    QList<uint64_t> wanted;
    bool valid = server && ids.isArray() && !ids.toArray().isEmpty() && ids.toArray().size() <= kMaxProfileFetch;
    for (const QJsonValue& v : ids.toArray()) {
        const auto id = userIdIn(v);
        if (!id) valid = false;
        else if (!wanted.contains(*id)) wanted << *id;
    }
    if (!valid) {
        out.insert(QStringLiteral("error"), QStringLiteral("INVALID_FORMAT"));
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE, 1, out);
        return;
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        out.insert(QStringLiteral("error"), QStringLiteral("NOT_LINKED"));
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE, 1, out);
        return;
    }

    // Only of people the member began or accepted a conversation with; the others are left out without a word.
    out.insert(QStringLiteral("status"), QStringLiteral("success"));
    out.insert(QStringLiteral("alias"), route->alias);
    out.insert(QStringLiteral("profiles"), ctx.plexusDm->profilesJson(static_cast<uint64_t>(client.user.userId()), *route, wanted));
    secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE, 0, out);
}

// --- The new frames -----------------------------------------------------------------------------------

void PlexusDmHandler::handlePeersFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PLEXUS_PEERS_FETCH_RESPONSE)) return;
    if (!requestBudget(ctx.services.queryLimiter, QStringLiteral("peers:") + QString::number(client.user.userId()), clientSocket,
                       secureLayer, MAGIC_PLEXUS_PEERS_FETCH_RESPONSE))
        return;

    if (!QJsonDocument::fromJson(QByteArray::fromStdString(message)).isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_PEERS_FETCH_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QJsonArray servers = ctx.plexusDm ? ctx.plexusDm->peersJson() : QJsonArray();
    secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_PEERS_FETCH_RESPONSE, 0, {{"status", "success"}, {"servers", servers}});
}

void PlexusDmHandler::handleLookup(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PLEXUS_DM_LOOKUP_RESPONSE)) return;

    const QJsonObject request = parse(message);
    const QJsonValue nameValue = request.value(QLatin1String("name"));
    const QString name = nameValue.isString() ? nameValue.toString().left(64) : QString();
    QJsonObject out{ {"server", serverText(request, "server")}, {"name", name} };
    const auto answer = [&](const QString& status, const QString& alias = QString()) {
        out.insert(QStringLiteral("status"), status);
        if (!alias.isEmpty()) out.insert(QStringLiteral("alias"), alias);
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_DM_LOOKUP_RESPONSE, 1, out);
    };

    // The same budget a local bundle fetch spends, under a key of its own; the hourly one is the service's.
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!budget(ctx.services.prekeyLimiter, QStringLiteral("plx:") + QString::number(userId))) {
        answer(QStringLiteral("rateLimited"));
        return;
    }

    const auto server = serverNamed(request, "server");
    const QJsonValue known = request.value(QLatin1String("knownSize"));
    const auto knownSize = known.isUndefined() ? std::optional<uint64_t>(0) : sizeIn(known);
    if (!onlyKey(request, "server") || !server || !nameValue.isString() || !knownSize) {
        out.insert(QStringLiteral("error"), QStringLiteral("INVALID_FORMAT"));
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_DM_LOOKUP_RESPONSE, 1, out);
        return;
    }

    // The answer comes later, to this device.
    if (client.deviceState != DeviceState::Linked) {
        out.insert(QStringLiteral("error"), QStringLiteral("DEVICE_NOT_LINKED"));
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_DM_LOOKUP_RESPONSE, 1, out);
        return;
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        answer(QStringLiteral("notLinked"));
        return;
    }

    // A name no server would give anyone is found nowhere: answered as not found, as the other server would.
    if (!isLookupName(name)) {
        answer(QStringLiteral("notFound"), route->alias);
        return;
    }

    PlexusDm::Question q;
    q.userId = userId;
    q.deviceId = client.deviceId;
    q.answerMagic = MAGIC_PLEXUS_DM_LOOKUP_RESPONSE;
    q.want = Want::Bundle;
    q.byName = true;
    q.name = name;
    q.knownSize = *knownSize;
    const QString error = ctx.plexusDm->ask(*route, q);
    if (error.isEmpty()) return;

    if (error == QLatin1String("NOT_SUPPORTED")) answer(QStringLiteral("notSupported"), route->alias);
    else if (error == QLatin1String("PEER_LOG_FORKED")) answer(QStringLiteral("logForked"), route->alias);
    else if (error == QLatin1String("RATE_LIMITED")) answer(QStringLiteral("rateLimited"), route->alias);
    else if (error == QLatin1String("NOT_LINKED")) answer(QStringLiteral("notLinked"), route->alias);
    else answer(QStringLiteral("unreachable"), route->alias);
}

void PlexusDmHandler::handleRequestsSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PLEXUS_REQUESTS_SET_RESPONSE)) return;
    if (!requestBudget(ctx.services.chatLimiter, QStringLiteral("plxreq:") + QString::number(client.user.userId()), clientSocket,
                       secureLayer, MAGIC_PLEXUS_REQUESTS_SET_RESPONSE))
        return;

    // Requests linked or off; banner, bio and status for everyone or nobody there. Either or both, each one of its words.
    const QJsonObject o = parse(message);
    const QString mode = o.value(QLatin1String("mode")).toString(), profile = o.value(QLatin1String("profile")).toString();
    const bool modeOk = mode == QLatin1String("linked") || mode == QLatin1String("off");
    const bool profileOk = profile == QLatin1String("everyone") || profile == QLatin1String("nobody");
    if ((!modeOk && o.contains(QLatin1String("mode"))) || (!profileOk && o.contains(QLatin1String("profile"))) || (!modeOk && !profileOk)) {
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_REQUESTS_SET_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if ((modeOk && !ctx.userDatabase.setPlexusRequests(userId, mode == QLatin1String("linked")))
        || (profileOk && !ctx.userDatabase.setPlexusProfile(userId, profile == QLatin1String("everyone")))) {
        secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_REQUESTS_SET_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }
    // Who sees the banner, bio and status changed: the people there who talk with them get the profile again, hubs a new card.
    if (profileOk && ctx.plexusDm) ctx.plexusDm->profileChanged(userId);
    if (profileOk && ctx.plexusHubs) ctx.plexusHubs->cardChanged(userId);
    secureLayer->sendSecure(clientSocket, MAGIC_PLEXUS_REQUESTS_SET_RESPONSE, 0,
        {{"status", "success"}, {"mode", ctx.userDatabase.plexusRequestsOn(userId) ? "linked" : "off"},
         {"profile", ctx.userDatabase.plexusProfileShared(userId) ? "everyone" : "nobody"}});
}

void PlexusDmHandler::handleTestTtl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, kPlexusTestDmTtlResponse)) return;

    const uint64_t actor = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actor) && !hasServerPermission(ctx, actor, Administrator)) {
        secureLayer->sendSecure(clientSocket, kPlexusTestDmTtlResponse, 1, {{"error", "NO_PERMISSION"}});
        return;
    }

    const QJsonValue ttl = parse(message).value(QLatin1String("ttlSeconds"));
    const int seconds = ttl.isDouble() ? ttl.toInt(-1) : -1;
    if (seconds < 0 || seconds > 86400 || !ctx.plexusDm) {
        secureLayer->sendSecure(clientSocket, kPlexusTestDmTtlResponse, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    ctx.plexusDm->setTestTtl(static_cast<qint64>(seconds) * 1000);
    secureLayer->sendSecure(clientSocket, kPlexusTestDmTtlResponse, 0, {{"status", "success"}, {"ttlSeconds", seconds}});
}

// --- Wiring -------------------------------------------------------------------------------------------

services::PlexusDm::Host plexusDmHost(ServerContext& ctx) {
    services::PlexusDm::Host host;

    host.toDevice = [&ctx](uint64_t userId, const QString& deviceId, quint32 magic, quint8 status, const QJsonObject& payload) {
        // Looked up under the lock, sent outside it, as deliverToDevice() does; with the status the frame needs.
        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& c : ctx.state.clients) {
                if (static_cast<uint64_t>(c.user.userId()) != userId || c.deviceId != deviceId || c.deviceState != model::DeviceState::Linked)
                    continue;
                const auto it = ctx.state.channels.find(c.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
            }
        }
        bool delivered = false;
        for (const auto& target : targets) delivered = target->layer->sendSecure(target->socket(), magic, status, payload) || delivered;
        return delivered;
    };

    host.toAccounts = [&ctx](const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, userIds, magic, payload);
    };

    host.peersChanged = [&ctx] { plexusPeersChanged(ctx); };

    host.audit = [&ctx](const QString& action, const QJsonObject& details) {
        recordAudit(ctx, model::kAuditConsole, action, model::AuditTarget::None, 0, details);
    };

    host.auditAs = [&ctx](uint64_t actor, const QString& action, const QJsonObject& details) {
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
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) != userId || c.deviceId != deviceId || c.deviceState != model::DeviceState::Linked)
                continue;
            const auto it = ctx.state.channels.find(c.socket);
            if (it != ctx.state.channels.end() && it->second && it->second->usable()) return true;
        }
        return false;
    };
    return host;
}

void plexusPeersChanged(ServerContext& ctx) {
    // Every connection signed in, under the lock; sent outside it.
    std::vector<std::shared_ptr<model::ClientChannel>> targets;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& c : ctx.state.clients) {
            if (!seen.insert(c.socket).second) continue;
            const auto it = ctx.state.channels.find(c.socket);
            if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
        }
    }
    const QByteArray json = QJsonDocument(QJsonObject{}).toJson(QJsonDocument::Compact);
    for (const auto& target : targets) target->layer->sendSecureJson(target->socket(), MAGIC_PLEXUS_PEERS_CHANGED, 0, json);
}

}
