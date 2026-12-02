#include "src/handlers/devices/DeviceHandler.h"

#include "src/rules/CodeRules.h"
#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/devices/DeviceLinkHandler.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/integrity/KeyLog.h"
#include "src/plexus/dm/PlexusDm.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

namespace synapsys::controller {

using model::DeviceState;

namespace {
    /** @brief A state as the client reads it. */
    QString stateName(DeviceState state) {
        switch (state) {
            case DeviceState::Linked:   return QStringLiteral("linked");
            case DeviceState::First:    return QStringLiteral("first");
            case DeviceState::Unlinked: return QStringLiteral("unlinked");
            case DeviceState::None:     break;
        }
        return QString();
    }

    /** @brief When each device was last active, for the account's own sessions only. */
    QJsonObject lastActiveOf(ServerContext& ctx, uint64_t userId) {
        QJsonObject out;
        const QHash<QString, qint64> seen = ctx.userDatabase.deviceLastSeen(userId);
        for (auto it = seen.constBegin(); it != seen.constEnd(); ++it) out.insert(it.key(), QString::number(it.value()));
        return out;
    }

    /** @brief BLOCKED_BY_YOU, BLOCKED, or empty: as for a prekey bundle. */
    QString blockRefusal(ServerContext& ctx, uint64_t from, uint64_t to) {
        switch (ctx.services.blocks.between(from, to)) {
            case services::BlockList::Between::First:  return QStringLiteral("BLOCKED_BY_YOU");
            case services::BlockList::Between::Second: return QStringLiteral("BLOCKED");
            case services::BlockList::Between::None:   break;
        }
        return {};
    }

    /** @brief Where @p list is in the key log, under a head that covers it; empty if it is not there (the client refuses it then). */
    QJsonObject listLog(ServerContext& ctx, uint64_t userId, const UserDatabase::DeviceList& list) {
        if (!ctx.keyLog) return {};
        return ctx.keyLog->deviceListProof(userId, list.version, list.devices, QByteArray::fromBase64(list.signature.toLatin1()));
    }

    /** @brief A decimal account id of at most twenty digits, or 0. */
    uint64_t accountIn(const QJsonValue& v) {
        const QString s = v.toString().trimmed();
        bool ok = false;
        const uint64_t id = s.size() <= 20 ? s.toULongLong(&ok) : 0;
        return ok ? id : 0;
    }
}

DeviceHandler::DeviceHandler(ServerContext& context)
    : ctx(context) {}

bool DeviceHandler::handleHello(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DEVICE_HELLO_RESPONSE)) return false;

    // Past the budget nothing is spent: the answer hands back the nonce still
    // held, which the hello sent again later signs.
    const QString budgetKey = QStringLiteral("hello:") + QString::number(client.user.userId());
    RateLimiter& limiter = ctx.services.queryLimiter;
    if (!limiter.isAllowed(budgetKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 1,
                                {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)},
                                 {"deviceNonce", QString::fromLatin1(client.deviceNonce.toBase64())}});
        return false;
    }
    limiter.recordFailure(budgetKey);

    // The nonce this hello signs is spent whatever comes of it, and every
    // answer hands out the next: a second hello signs that one.
    const QByteArray nonce = client.deviceNonce;
    const QString nextNonce = issueDeviceNonce(client);

    // A failure on the way is answered here, with the next nonce, which the
    // dispatcher's own refusal would not carry. Bound to nothing then: what
    // was half done is not to be trusted, and the device asks again.
    const auto fail = [&](const char* error, const char* what) {
        qWarning() << "Device hello on socket" << clientSocket << "failed:" << what;
        bindDevice(ctx, client, QString(), DeviceState::None);
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 1, {{"error", error}, {"deviceNonce", nextNonce}});
        return false;
    };
    try {
        return bindHello(message, clientSocket, client, secureLayer, nonce, nextNonce);
    } catch (const services::PoolTimeout& e) {
        return fail("SERVER_BUSY", e.what());
    } catch (const std::exception& e) {
        return fail("SERVER_ERROR", e.what());
    } catch (...) {
        return fail("SERVER_ERROR", "a non-standard exception");
    }
}

bool DeviceHandler::bindHello(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer,
                              const QByteArray& nonce, const QString& nextNonce) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QString userIdStr = QString::number(userId);

    const auto refuse = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 1, {{"error", error}, {"deviceNonce", nextNonce}});
        return false;
    };

    // An id is the hash of the device's own key, and naming it is proving
    // that key: a signature over this connection's nonce. The password alone
    // names no device, so it cannot take a device's place or its mailbox.
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    devices::Hello hello;
    if (!devices::parseHello(obj, &hello).isEmpty()) return refuse("INVALID_FORMAT");
    const QString& deviceId = hello.deviceId;

    // Named once. Only a device that is not linked yet asks again, with the
    // same id: once its list holds it, or after it started over.
    const bool again = client.deviceState != DeviceState::None;
    const bool mayAskAgain = client.deviceId == deviceId
                          && (client.deviceState == DeviceState::First || client.deviceState == DeviceState::Unlinked);
    if (again && !mayAskAgain) return refuse("INVALID_FORMAT");

    if (!devices::helloSignatureValid(hello, ctx.services.identity.publicKeyBytes(), userIdStr.toLatin1(), nonce))
        return refuse("BAD_SIGNATURE");

    // Read before the list is, as a login reads it before the password.
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        epoch = revocationEpochLocked();
    }

    // The connection is the device's now; one it had open before ends. A list
    // stored, or the device removed, while this one named itself ended the
    // sessions of the device before this connection carried it: if anything
    // was revoked meanwhile, the list is read again and the device bound as
    // that says, so a device just removed is not left linked.
    UserDatabase::DeviceList list;
    DeviceState state = DeviceState::None;
    bool settled = false;
    for (int attempt = 0; attempt < 3 && !settled; ++attempt) {
        list = ctx.userDatabase.deviceList(userId);
        state = !list.found ? DeviceState::First
              : list.devices.contains(deviceId) ? DeviceState::Linked : DeviceState::Unlinked;

        bindDevice(ctx, client, deviceId, state);

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const uint64_t now = revocationEpochLocked();
        settled = now == epoch;
        epoch = now;
    }

    // Still moving after three reads: bound to nothing, the device asks again.
    if (!settled) {
        const UserDatabase::DeviceList last = ctx.userDatabase.deviceList(userId);
        const DeviceState lastState = !last.found ? DeviceState::First
                                    : last.devices.contains(deviceId) ? DeviceState::Linked : DeviceState::Unlinked;
        if (lastState != state || last.version != list.version) {
            bindDevice(ctx, client, QString(), DeviceState::None);
            secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 1, {{"error", "SERVER_BUSY"}, {"deviceNonce", nextNonce}});
            return false;
        }
    }

    // Its chain of resume tokens is the device's: a removed device's chains go with it.
    if (state != DeviceState::Unlinked) ctx.userDatabase.bindResumeChainDevice(client.resumeChain, userId, deviceId);
    if (state == DeviceState::Linked) ctx.userDatabase.touchDevice(userId, deviceId);

    QJsonObject out{ {"status", "success"}, {"state", stateName(state)}, {"maxDevices", maxDevices()}, {"deviceNonce", nextNonce} };
    if (list.found) {
        out["listVersion"] = static_cast<qint64>(list.version);
        out["devices"] = QJsonArray::fromStringList(list.devices);
        out["signature"] = list.signature;
        if (const QJsonObject log = listLog(ctx, userId, list); !log.isEmpty()) out["log"] = log;
    }
    if (devices::helloCarriesLastActive(state)) out["lastActive"] = lastActiveOf(ctx, userId);

    // Whether the account's backup codes recover it on any device: those made before cannot.
    if (state == DeviceState::Linked) out["codeWraps"] = ctx.userDatabase.hasCodeWraps(userId);

    secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 0, out);
    return state == DeviceState::Linked;
}

bool DeviceHandler::handlePublish(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE)) return false;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QString userIdStr = QString::number(userId);
    if (!requestBudget(ctx.services.chatLimiter, QStringLiteral("devlist:") + userIdStr, clientSocket, secureLayer,
                       MAGIC_DEVICE_LIST_PUBLISH_RESPONSE)) return false;

    const auto fail = [&](const QString& error, quint32 current = 0, bool withVersion = false) {
        QJsonObject refusal{ {"error", error} };
        if (withVersion) refusal["version"] = static_cast<qint64>(current);
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE, 1, refusal);
        return false;
    };

    // A device the list does not hold publishes only with a backup code's
    // admit token; without one it is refused as the gate refused it before,
    // whatever else the request holds.
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    if (client.deviceState == DeviceState::Unlinked && !codes::admitPresent(obj)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE, 1,
                                {{"error", "DEVICE_NOT_LINKED"}, {"refused", QString::number(MAGIC_DEVICE_LIST_PUBLISH, 16)}});
        return false;
    }

    // Read whole first: a request with one bad part changes nothing. A token sent malformed is that.
    bool admitted = false;
    QByteArray admit;
    if (const QString error = codes::parseAdmit(obj, &admitted, &admit); !error.isEmpty()) return fail(error);

    devices::ListPublish publish;
    if (const QString error = devices::parseListPublish(obj, maxDevices(), &publish); !error.isEmpty()) return fail(error);

    const UserDatabase::DeviceList stored = ctx.userDatabase.deviceList(userId);
    const devices::StoredList on{ stored.found, stored.version, stored.devices };

    // Admitted: the list on file and this device, once, with room made in a full one.
    // Otherwise the rules of any publish.
    QStringList removed;
    const QString ruling = admitted
        ? codes::checkAdmittedPublish(publish, on, client.deviceState, client.deviceId, maxDevices(), &removed)
        : devices::checkListPublish(publish, on, client.deviceState, client.deviceId, &removed);
    if (!ruling.isEmpty()) return fail(ruling, stored.version, ruling == QLatin1String("STALE_VERSION"));

    // Only the account's identity key makes a list: the server adds no device to one.
    const auto identity = ctx.userDatabase.getDmIdentityKeys(userId);
    if (!identity.found
        || !devices::listSignatureValid(identity.signPublicKey, ctx.services.identity.publicKeyBytes(), userIdStr.toLatin1(),
                                        publish.version, publish.devices, publish.signature))
        return fail(QStringLiteral("BAD_SIGNATURE"));

    // The token is spent in the list's own transaction: only by a list that is stored.
    // A removed device that wrote the backup codes takes them with it, in the same transaction.
    const QByteArray admitHash = admitted ? codes::admitHashOf(admit) : QByteArray();
    bool codesCleared = false;
    switch (ctx.userDatabase.storeDeviceList(userId, stored.found ? stored.version : 0, publish.version, publish.devices,
                                             QString::fromLatin1(publish.signature.toBase64()), removed,
                                             admitted ? &admitHash : nullptr, &codesCleared)) {
        case UserDatabase::ListWrite::Stored:
            break;
        case UserDatabase::ListWrite::Stale:
            return fail(QStringLiteral("STALE_VERSION"), ctx.userDatabase.deviceList(userId).version, true);
        case UserDatabase::ListWrite::NotAdmitted:
            return fail(QStringLiteral("INVALID_ADMIT"));
        case UserDatabase::ListWrite::Failed:
            return fail(QStringLiteral("SERVER_ERROR"));
    }

    // A removed device is gone at once: its connections end, as its chains did with the list. It is
    // handed the list that left it out, signed by the account and proven in the key log, so it can tell
    // it was removed and erase.
    QJsonObject removedBy{ {"version", static_cast<qint64>(publish.version)},
                           {"devices", QJsonArray::fromStringList(publish.devices)},
                           {"signature", QString::fromLatin1(publish.signature.toBase64())} };
    if (!removed.isEmpty() && ctx.keyLog) {
        const QJsonObject log = ctx.keyLog->deviceListProof(userId, publish.version, publish.devices, publish.signature);
        if (!log.isEmpty()) removedBy["log"] = log;
    }
    disconnectDeviceSessions(ctx, userId, removed, QStringLiteral("DEVICE_REMOVED"), true, {{"list", removedBy}});

    // A device being linked that the list now holds is linked: its relay is done.
    endAccountLink(userId, &publish.devices, QStringLiteral("LINKED"));

    // The first device is linked by its own first list.
    const bool promoted = client.deviceState == DeviceState::First;
    if (promoted) {
        bindDevice(ctx, client, client.deviceId, DeviceState::Linked);
        ctx.userDatabase.touchDevice(userId, client.deviceId);
    }

    // Told only when it happened: the publisher makes new codes.
    QJsonObject answer{ {"status", "success"}, {"version", static_cast<qint64>(publish.version)} };
    if (codesCleared) answer["codesCleared"] = true;
    secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE, 0, answer);

    announceDeviceList(ctx, userId, publish.version);

    // Counts only: which devices an account runs on is nobody else's business.
    const auto auditRemoved = [&] {
        for (qsizetype i = 0; i < removed.size(); ++i)
            recordAudit(ctx, userId, model::audit::DeviceRemoved, model::AuditTarget::User, userId,
                        { {"version", static_cast<qint64>(publish.version)} });
    };

    // A device a backup code let in, and the one that made room for it: it says hello again to be linked.
    if (admitted) {
        recordAudit(ctx, userId, model::audit::DeviceRecovered, model::AuditTarget::User, userId,
                    { {"version", static_cast<qint64>(publish.version)}, {"removed", static_cast<int>(removed.size())} });
        auditRemoved();
        return false;
    }

    int added = 0;
    for (const QString& id : publish.devices)
        if (!stored.devices.contains(id)) ++added;
    recordAudit(ctx, userId, model::audit::DeviceList, model::AuditTarget::User, userId,
                { {"version", static_cast<qint64>(publish.version)}, {"added", added}, {"removed", static_cast<int>(removed.size())} });
    auditRemoved();

    return promoted;
}

void DeviceHandler::handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DEVICE_LIST_FETCH_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t target = accountIn(obj.value("userId"));

    // Every refusal names the account asked about (empty when that did not
    // parse), so the asker knows which of its fetches came to nothing.
    const QString targetStr = target != 0 ? QString::number(target) : QString();

    // Its own key: the bare account id is the prekey bundle's, and the control budget's.
    const QString budgetKey = QStringLiteral("devfetch:") + QString::number(userId);
    RateLimiter& limiter = ctx.services.prekeyLimiter;
    if (!limiter.isAllowed(budgetKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 1,
                                {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)},
                                 {"userId", targetStr}});
        return;
    }
    limiter.recordFailure(budgetKey);

    if (target == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 1, {{"error", "INVALID_USER_ID"}, {"userId", targetStr}});
        return;
    }

    // A device the list does not hold looks only at its own account's.
    if (client.deviceState == DeviceState::Unlinked && target != userId) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 1, {{"error", "DEVICE_NOT_LINKED"}, {"userId", targetStr}});
        return;
    }
    if (target != userId) {
        if (const QString refusal = blockRefusal(ctx, userId, target); !refusal.isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 1, {{"error", refusal}, {"userId", targetStr}});
            return;
        }
    }

    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(target);
    if (!list.found) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 1, {{"error", "NO_DEVICES"}, {"userId", targetStr}});
        return;
    }

    // The identity key's signature says what the list is; the server's, that it was the one on file now.
    const qint64 timestampMs = QDateTime::currentMSecsSinceEpoch();
    const QByteArray transcript = network::deviceListTranscript(targetStr.toUtf8(), list.version, devices::idBytes(list.devices),
                                                                QByteArray::fromBase64(list.signature.toLatin1()), timestampMs);

    QJsonObject out{
        {"status", "success"},
        {"userId", targetStr},
        {"version", static_cast<qint64>(list.version)},
        {"devices", QJsonArray::fromStringList(list.devices)},
        {"signature", list.signature},
        {"timestamp", QString::number(timestampMs)},
        {"serverSignature", QString::fromLatin1(ctx.services.identity.sign(transcript).toBase64())},
    };
    if (target == userId) out["lastActive"] = lastActiveOf(ctx, userId);
    if (const QJsonObject log = listLog(ctx, target, list); !log.isEmpty()) out["log"] = log;

    secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 0, out);
}

void announceDeviceList(ServerContext& ctx, uint64_t userId, quint32 version) {
    // Every session of the account, a device waiting to be linked among them;
    // and whoever it talks to, unless one of the two blocked the other.
    QSet<uint64_t> told{ userId };
    for (const uint64_t peer : ctx.userDatabase.acceptedDmPeers(userId))
        if (ctx.services.blocks.between(userId, peer) == services::BlockList::Between::None) told.insert(peer);

    deliverToAccounts(ctx, told, MAGIC_DEVICE_LIST_CHANGED,
                      { {"userId", QString::number(userId)}, {"version", static_cast<qint64>(version)} });

    // And those it talks with on linked servers, through theirs.
    if (ctx.plexusDm) ctx.plexusDm->announceDeviceList(userId, version);
}

}
