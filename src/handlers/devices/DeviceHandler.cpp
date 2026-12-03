#include "src/handlers/devices/DeviceHandler.h"

#include "src/rules/CodeRules.h"
#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/devices/DeviceLinkHandler.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/integrity/KeyLog.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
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
            case services::BlockList::Between::First:  return text(ErrorCode::BlockedByYou);
            case services::BlockList::Between::Second: return text(ErrorCode::Blocked);
            case services::BlockList::Between::None:   break;
        }
        return {};
    }

    /** @brief Where @p list is in the key log, under a head that covers it; empty if it is not there (the client refuses it then). */
    QJsonObject listLog(ServerContext& ctx, uint64_t userId, const UserDatabase::DeviceList& list) {
        if (!ctx.keyLog) return {};
        return ctx.keyLog->deviceListProof(userId, list.version, list.devices, QByteArray::fromBase64(list.signature.toLatin1()));
    }

    using synapsys::json::accountIn;
}

bool DeviceHandler::handleHello(ClientRequest& r) {
    if (!r.loggedIn()) return false;

    // Past the budget nothing is spent: the answer hands back the nonce still
    // held, which the hello sent again later signs.
    const QString budgetKey = QStringLiteral("hello:") + QString::number(r.userId);
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Query];
    if (!limiter.take(budgetKey)) {
        r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)},
                                        {"deviceNonce", QString::fromLatin1(r.client.deviceNonce.toBase64())}});
        return false;
    }

    // The nonce this hello signs is spent whatever comes of it, and every
    // answer hands out the next: a second hello signs that one.
    const QByteArray nonce = r.client.deviceNonce;
    const QString nextNonce = issueDeviceNonce(r.client);
    r.echo("deviceNonce", nextNonce);

    // A failure on the way is answered here, with the next nonce, which the
    // dispatcher's own refusal would not carry. Bound to nothing then: what
    // was half done is not to be trusted, and the device asks again.
    const auto fail = [&](ErrorCode error, const char* what) {
        qWarning() << "Device hello on socket" << r.socket << "failed:" << what;
        bindDevice(ctx, r.client, QString(), DeviceState::None);
        r.fail(error);
        return false;
    };
    try {
        return bindHello(r, nonce, nextNonce);
    } catch (const services::PoolTimeout& e) {
        return fail(ErrorCode::ServerBusy, e.what());
    } catch (const std::exception& e) {
        return fail(ErrorCode::ServerError, e.what());
    } catch (...) {
        return fail(ErrorCode::ServerError, "a non-standard exception");
    }
}

bool DeviceHandler::bindHello(ClientRequest& r, const QByteArray& nonce, const QString& nextNonce) {
    const uint64_t userId = r.userId;
    const QString userIdStr = QString::number(userId);
    Client& client = r.client;

    // An id is the hash of the device's own key, and naming it is proving
    // that key: a signature over this connection's nonce. The password alone
    // names no device, so it cannot take a device's place or its mailbox.
    devices::Hello hello;
    if (!devices::parseHello(r.body, &hello).isEmpty()) {
        r.fail(ErrorCode::InvalidFormat);
        return false;
    }
    const QString& deviceId = hello.deviceId;

    // Named once. Only a device that is not linked yet asks again, with the
    // same id: once its list holds it, or after it started over.
    const bool again = client.deviceState != DeviceState::None;
    const bool mayAskAgain = client.deviceId == deviceId
                          && (client.deviceState == DeviceState::First || client.deviceState == DeviceState::Unlinked);
    if (again && !mayAskAgain) {
        r.fail(ErrorCode::InvalidFormat);
        return false;
    }

    if (!devices::helloSignatureValid(hello, ctx.services.identity.publicKeyBytes(), userIdStr.toLatin1(), nonce)) {
        r.fail(ErrorCode::BadSignature);
        return false;
    }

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
            r.fail(ErrorCode::ServerBusy);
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

    r.ok(out);
    return state == DeviceState::Linked;
}

bool DeviceHandler::handlePublish(ClientRequest& r) {
    if (!r.loggedIn()) return false;

    const uint64_t userId = r.userId;
    const QString userIdStr = QString::number(userId);
    if (!r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("devlist:") + userIdStr)) return false;

    Client& client = r.client;

    // A device the list does not hold publishes only with a backup code's
    // admit token; without one it is refused as the gate refused it before,
    // whatever else the request holds.
    if (client.deviceState == DeviceState::Unlinked && !codes::admitPresent(r.body)) {
        r.fail(ErrorCode::DeviceNotLinked, {{"refused", QString::number(MAGIC_DEVICE_LIST_PUBLISH, 16)}});
        return false;
    }

    // Read whole first: a request with one bad part changes nothing. A token sent malformed is that.
    bool admitted = false;
    QByteArray admit;
    if (const QString error = codes::parseAdmit(r.body, &admitted, &admit); !error.isEmpty()) {
        r.fail(error);
        return false;
    }

    devices::ListPublish publish;
    if (const QString error = devices::parseListPublish(r.body, maxDevices(), &publish); !error.isEmpty()) {
        r.fail(error);
        return false;
    }

    const UserDatabase::DeviceList stored = ctx.userDatabase.deviceList(userId);
    const devices::StoredList on{ stored.found, stored.version, stored.devices };

    // Admitted: the list on file and this device, once, with room made in a full one.
    // Otherwise the rules of any publish.
    QStringList removed;
    const QString ruling = admitted
        ? codes::checkAdmittedPublish(publish, on, client.deviceState, client.deviceId, maxDevices(), &removed)
        : devices::checkListPublish(publish, on, client.deviceState, client.deviceId, &removed);
    if (!ruling.isEmpty()) {
        r.fail(ruling, ruling == text(ErrorCode::StaleVersion) ? QJsonObject{{"version", static_cast<qint64>(stored.version)}}
                                                                : QJsonObject{});
        return false;
    }

    // Only the account's identity key makes a list: the server adds no device to one.
    const auto identity = ctx.userDatabase.getDmIdentityKeys(userId);
    if (!identity.found
        || !devices::listSignatureValid(identity.signPublicKey, ctx.services.identity.publicKeyBytes(), userIdStr.toLatin1(),
                                        publish.version, publish.devices, publish.signature)) {
        r.fail(ErrorCode::BadSignature);
        return false;
    }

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
            r.fail(ErrorCode::StaleVersion, {{"version", static_cast<qint64>(ctx.userDatabase.deviceList(userId).version)}});
            return false;
        case UserDatabase::ListWrite::NotAdmitted:
            r.fail(ErrorCode::InvalidAdmit);
            return false;
        case UserDatabase::ListWrite::Failed:
            r.fail(ErrorCode::ServerError);
            return false;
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
    r.ok(answer);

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

void DeviceHandler::handleFetch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t userId = r.userId;
    const uint64_t target = accountIn(r.body.value("userId"));

    // Every refusal names the account asked about (empty when that did not
    // parse), so the asker knows which of its fetches came to nothing.
    const QString targetStr = target != 0 ? QString::number(target) : QString();
    r.echo("userId", targetStr);

    // Its own key: the bare account id is the prekey bundle's, and the control budget's.
    const QString budgetKey = QStringLiteral("devfetch:") + QString::number(userId);
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Prekey];
    if (!limiter.take(budgetKey)) return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)}});

    if (target == 0) return r.fail(ErrorCode::InvalidUserId);

    // A device the list does not hold looks only at its own account's.
    if (r.client.deviceState == DeviceState::Unlinked && target != userId) return r.fail(ErrorCode::DeviceNotLinked);
    if (target != userId) {
        if (const QString refusal = blockRefusal(ctx, userId, target); !refusal.isEmpty()) return r.fail(refusal);
    }

    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(target);
    if (!list.found) return r.fail(ErrorCode::NoDevices);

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

    r.ok(out);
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
