#include "PlexusDm.h"

#include "AttachmentDatabase.h"
#include "KeyLog.h"
#include "UserDatabase.h"
#include "../utils/dotenv.h"
#include "../model/AuditEntry.h"
#include "../network/SecureProtocol.h"
#include "../network/ServerIdentity.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>

#include <algorithm>
#include <chrono>

namespace synapsys::services {

using namespace plexusdm;

namespace {
    /** @brief How long the remembered sends whose first message was copied already go back. */
    constexpr int kRecentFirstKept = 2048;

    /** @brief Item ids and answered-for sends are forgotten once an hour, a day past the queue's time to live. */
    constexpr qint64 kPruneEveryMs = 3600 * 1000;

    /** @brief The fields a forwarded answer may not carry: the home server adds them, the other server never. */
    const char* const kReservedAnswerFields[] = { "server", "alias", "name", "status", "error", "witness", "consistency",
                                                  "witnessConsistency", "fromServer", "toServer", "mailboxId", "mailbox" };

    qint64 steadyNowMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    qint64 wallNowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    /** @brief The error of a refused enqueue, as the client is told. */
    QString enqueueError(PlexusLinks::Enqueued e) {
        switch (e) {
            case PlexusLinks::Enqueued::Ok:           return QString();
            case PlexusLinks::Enqueued::NoSuchLink:
            case PlexusLinks::Enqueued::Blocked:      return QStringLiteral("NOT_LINKED");
            case PlexusLinks::Enqueued::QueueFull:    return QStringLiteral("PEER_UNREACHABLE");
            case PlexusLinks::Enqueued::TooLarge:     return QStringLiteral("MESSAGE_TOO_LONG");
            case PlexusLinks::Enqueued::Stopped:      return QStringLiteral("SERVER_BUSY");
            case PlexusLinks::Enqueued::InvalidKind:
            case PlexusLinks::Enqueued::StorageError: return QStringLiteral("SERVER_ERROR");
        }
        return QStringLiteral("SERVER_ERROR");
    }

    /** @brief The lookup's status word for an error code. */
    QString lookupStatus(const QString& error) {
        if (error == QLatin1String("NOT_LINKED")) return QStringLiteral("notLinked");
        if (error == QLatin1String("NOT_SUPPORTED")) return QStringLiteral("notSupported");
        if (error == QLatin1String("NOT_FOUND")) return QStringLiteral("notFound");
        if (error == QLatin1String("RATE_LIMITED")) return QStringLiteral("rateLimited");
        if (error == QLatin1String("PEER_LOG_FORKED")) return QStringLiteral("logForked");
        return QStringLiteral("unreachable");
    }

    /** @brief The head an answer's proofs are under: its identity's log, or its list's. */
    std::optional<Sth> headOfAnswer(const QJsonObject& answer) {
        if (const auto sth = sthIn(answer.value(QLatin1String("log")).toObject().value(QLatin1String("sth")))) return sth;
        return sthIn(answer.value(QLatin1String("list")).toObject().value(QLatin1String("log")).toObject().value(QLatin1String("sth")));
    }

    /** @brief A consistency proof from @p from to @p to of this server's log, as an answer carries it; nothing when none fits. */
    std::optional<QList<QByteArray>> proofBetween(KeyLog* log, uint64_t from, uint64_t to) {
        if (!log || from == 0 || from > to) return std::nullopt;
        if (from == to) return QList<QByteArray>();
        return log->consistency(from, to);
    }

    QList<QByteArray> idBytes(const QStringList& devices) {
        QList<QByteArray> out;
        out.reserve(devices.size());
        for (const QString& id : devices) out.append(id.toLatin1());
        return out;
    }

    /** @brief Tells the client which mailbox row a frame came from, so it can acknowledge it. */
    QJsonObject withMailboxRow(QJsonObject payload, quint64 id, const char* table) {
        payload.insert(QStringLiteral("mailboxId"), QString::number(id));
        payload.insert(QStringLiteral("mailbox"), QString::fromLatin1(table));
        return payload;
    }
}

PlexusDm::PlexusDm(UserDatabase& database, PlexusLinks& links, KeyLog* keyLog, const network::ServerIdentity& identity,
                   RateLimiter& chatLimiter, Host host)
    : db_(database), links_(links), keyLog_(keyLog), identity_(identity), chatLimiter_(chatLimiter), host_(std::move(host)),
      store_(database),
      lookupsPerRemote_(RateLimiter::refilling(kLookupsPerRemoteAccount, 3600)),
      requestsPerRemote_(RateLimiter::refilling(kRequestsPerRemoteAccount, 3600)),
      keysPerRemote_(RateLimiter::refilling(kKeyFetchesPerRemoteAccount, 3600)),
      devicesPerRemote_(RateLimiter::refilling(kDeviceRequestsPerRemoteAccount, 3600)),
      lookupsPerLink_(RateLimiter::refilling(kLookupsPerLink, 3600)),
      requestsPerLink_(RateLimiter::refilling(kRequestsPerLink, 3600)),
      keysPerLink_(RateLimiter::refilling(kKeyFetchesPerLink, 3600)),
      lookupsOut_(RateLimiter::refilling(kLookupsPerLocalSender, 3600)),
      requestsOut_(RateLimiter::refilling(kRequestsPerLocalSender, 3600)),
      oneTimeKeysPerTarget_(RateLimiter::refilling(kOneTimeKeysPerMember, 3600)),
      requestsPerMember_(RateLimiter::refilling(kRequestsPerMemberPerLink, 3600)),
      rejectsPerRemote_(RateLimiter::refilling(kRejectsPerRemoteAccount, 3600)),
      receiptsPerLink_(RateLimiter::refilling(kReceiptsPerLink, 3600)),
      fileBytesPerRemote_(RateLimiter::refilling(static_cast<int>(kFileBytesPerRemotePerHour / kFileBudgetUnit), 3600)),
      fileBytesPerLink_(RateLimiter::refilling(static_cast<int>(kFileBytesPerLinkPerHour / kFileBudgetUnit), 3600)),
      profilesPerLink_(RateLimiter::refilling(kProfilesPerLink, 3600)),
      profilesPerRemote_(RateLimiter::refilling(kProfilesPerRemoteAccount, 3600)),
      profilesOut_(RateLimiter::refilling(kProfilesOutPerMemberLink, 3600)),
      serverProfilesPerLink_(RateLimiter::refilling(kServerProfilesPerLink, 3600)),
      forgetsPerLink_(RateLimiter::refilling(kForgetsPerLink, 3600)) {
    filesMaxBytes_ = static_cast<qint64>(std::clamp(dotenv::config.get<int>("PLEXUS_FILES_MAX_MB", kDefaultFilesMaxMb), 1, kFilesMaxMbCeiling))
                   * 1024 * 1024;
}

PlexusDm::~PlexusDm() = default;

void PlexusDm::start() {
    // The links that forked before this start stay refused.
    for (const PlexusLinks::Peer& p : links_.peers())
        if (store_.heads(p.linkId).forked()) {
            std::lock_guard<std::mutex> lock(mutex_);
            forked_.insert(p.linkId);
        }

    const auto bind = [this](Handled (PlexusDm::*handler)(const Item&)) {
        return [this, handler](const Item& item) { return stopped_.load() ? Handled::Retry : (this->*handler)(item); };
    };
    links_.registerKind(kind::Keys, bind(&PlexusDm::onKeys));
    links_.registerKind(kind::KeysAns, bind(&PlexusDm::onKeysAnswer));
    links_.registerKind(kind::Request, bind(&PlexusDm::onRequest));
    links_.registerKind(kind::Accept, bind(&PlexusDm::onAccept));
    links_.registerKind(kind::Reject, bind(&PlexusDm::onReject));
    links_.registerKind(kind::End, bind(&PlexusDm::onEnd));
    links_.registerKind(kind::Message, bind(&PlexusDm::onMessage));
    links_.registerKind(kind::Done, bind(&PlexusDm::onDone));
    links_.registerKind(kind::Refused, bind(&PlexusDm::onRefused));
    links_.registerKind(kind::DevChange, bind(&PlexusDm::onDevChange));
    links_.registerKind(kind::Head, bind(&PlexusDm::onHead));
    links_.registerKind(kind::ConsQ, bind(&PlexusDm::onConsQuestion));
    links_.registerKind(kind::Cons, bind(&PlexusDm::onConsAnswer));
    links_.registerKind(kind::File, bind(&PlexusDm::onFile));
    links_.registerKind(kind::Profile, bind(&PlexusDm::onProfile));
    links_.registerKind(kind::ServerProfile, bind(&PlexusDm::onServerProfile));
    links_.registerKind(kind::Forget, bind(&PlexusDm::onForget));

    // The people on other servers the operator blocked.
    std::vector<Store::BlockedUser> blocked;
    if (!store_.loadBlockedUsers(&blocked, kMaxOperatorBlockedUsers)) qWarning() << "plexus dm: the blocked people could not be read";
    {
        std::lock_guard<std::mutex> lock(blockedMutex_);
        for (const Store::BlockedUser& b : blocked) blockedUsers_[{ b.fingerprint, b.remoteUserId }] = b;
    }

    links_.onExpired([this](const PlexusLinks::Expired& e) { if (!stopped_.load()) onExpired(e); });
    links_.setLinkDroppingHook([this](quint64 linkId) { if (!stopped_.load()) linkDropping(linkId); });
    links_.setTickHook([this] { if (!stopped_.load()) tick(); });
    links_.setPeersListener([this] { if (!stopped_.load()) peersChanged(); });
    links_.setLinkDropHook([this](quint64 linkId, bool removed) {
        // Removed: the database dropped its rows with the link's. A new key: dropped here.
        if (!removed && !store_.dropLink(linkId)) qWarning() << "plexus dm: what was kept for link" << linkId << "could not be dropped";
        linkDropped(linkId, removed);
    });
}

void PlexusDm::stop() {
    stopped_.store(true);
}

// --- What members see ----------------------------------------------------------------------------------

std::optional<PlexusDm::Route> PlexusDm::route(const QByteArray& fingerprint) const {
    for (const PlexusLinks::Peer& p : links_.peers()) {
        if (!plexus::sameFingerprint(p.fingerprint, fingerprint)) continue;
        if (p.blocked) return std::nullopt;

        Route r;
        r.linkId = p.linkId;
        r.fingerprint = p.fingerprint;
        r.server = serverHex(p.fingerprint);
        r.alias = p.alias;
        // The key its hellos proved, and only while it is the one the fingerprint pins.
        if (p.peerKey.size() == crypto_sign_PUBLICKEYBYTES && plexus::sameFingerprint(plexus::fingerprintOf(p.peerKey), p.fingerprint))
            r.peerKey = p.peerKey;
        r.up = p.up && !r.peerKey.isEmpty();
        r.dm = p.features.contains(plexus::kFeatureDm);
        r.dm2 = r.dm && p.features.contains(plexus::kFeatureDm2);
        r.friends = r.dm && p.features.contains(plexus::kFeatureFriend);
        r.peerMaxFileMb = p.peerMaxFileMb;
        r.calls = p.calls;
        r.media = p.media;
        std::lock_guard<std::mutex> lock(mutex_);
        r.forked = forked_.contains(p.linkId) || unproven_.contains(p.linkId);
        return r;
    }
    return std::nullopt;
}

std::optional<PlexusDm::Route> PlexusDm::routeOf(const Item& item) const {
    auto r = route(item.link);
    if (!r || r->peerKey.isEmpty()) return std::nullopt;
    return r;
}

QJsonArray PlexusDm::peersJson() const {
    QJsonArray out;
    const plexuscall::Media own = links_.ownMedia();
    for (const PlexusLinks::Peer& p : links_.peers()) {
        const auto r = route(p.fingerprint);
        if (!r || r->peerKey.isEmpty()) continue;

        // 17g-3: what a member may send there, and the server as it names itself (its icon fetched like an avatar).
        // 17g-4: how a call with someone there can go: hosted there (host) or here (relay).
        const plexuscall::Ways ways = plexuscall::waysWith(own, p.media, p.calls);
        out.append(QJsonObject{ {"alias", r->alias}, {"fingerprint", r->server}, {"serverKey", b64(r->peerKey)},
                                {"up", r->up}, {"dm", r->dm}, {"friends", r->friends}, {"logForked", r->forked},
                                {"maxFileMb", r->up ? fileLimitMb(*r) : 0}, {"name", p.peerName}, {"iconHash", p.peerIconHash},
                                {"calls", QJsonObject{ {"host", ways.host}, {"relay", ways.relay} }} });
    }
    return out;
}

std::optional<std::pair<QString, QString>> PlexusDm::label(quint64 linkId) const {
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId == linkId) return std::make_pair(serverHex(p.fingerprint), p.alias);
    return std::nullopt;
}

std::optional<Sth> PlexusDm::heldHead(const Route& route) {
    return store_.heads(route.linkId).current;
}

// --- The home side: questions ------------------------------------------------------------------------

QString PlexusDm::ask(const Route& route, const Question& question) {
    if (stopped_.load()) return QStringLiteral("SERVER_BUSY");
    if (!route.dm) return QStringLiteral("NOT_SUPPORTED");
    if (route.forked) return QStringLiteral("PEER_LOG_FORKED");
    if (!route.up) return QStringLiteral("PEER_UNREACHABLE");

    // A member looks up so many people on other servers an hour; the names typed are never written anywhere.
    if (question.byName && !spend(lookupsOut_, QString::number(question.userId))) return QStringLiteral("RATE_LIMITED");

    KeysQuestion q;
    q.id = newId();
    q.fromUserId = question.userId;
    q.want = question.want;
    q.byName = question.byName;
    q.name = question.name;
    q.userId = question.targetUserId;
    q.knownSize = question.knownSize;
    const auto held = store_.heads(route.linkId).current;
    q.witnessSize = held ? held->size : 0;

    Pending p;
    p.linkId = route.linkId;
    p.server = route.server;
    p.alias = route.alias;
    p.question = question;
    p.witness = held;
    p.deadlineMs = steadyNowMs() + kPendingTimeoutMs;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_.size() >= kMaxPending || pendingPerUser_.value(question.userId) >= kMaxPendingPerUser)
            return QStringLiteral("SERVER_BUSY");
        pending_.insert(q.id, p);
        pendingPerUser_[question.userId] += 1;
    }

    const auto queued = enqueue(route, kind::Keys, q.toBody(), kKeysTtlMs);
    if (queued == PlexusLinks::Enqueued::Ok) return QString();

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_.remove(q.id) > 0 && --pendingPerUser_[question.userId] <= 0) pendingPerUser_.remove(question.userId);
    }
    const QString error = enqueueError(queued);
    return error == QLatin1String("NOT_LINKED") ? error : QStringLiteral("PEER_UNREACHABLE");
}

QString PlexusDm::askConsistency(const Route& route, uint64_t userId, const QString& deviceId, uint64_t from, uint64_t to) {
    if (stopped_.load()) return QStringLiteral("SERVER_BUSY");
    if (!route.dm) return QStringLiteral("NOT_SUPPORTED");
    if (route.forked) return QStringLiteral("PEER_LOG_FORKED");
    if (!route.up) return QStringLiteral("PEER_UNREACHABLE");

    ConsItem c;
    c.id = newId();
    c.from = from;
    c.to = to;

    Pending p;
    p.linkId = route.linkId;
    p.server = route.server;
    p.alias = route.alias;
    p.consistency = true;
    p.question.userId = userId;
    p.question.deviceId = deviceId;
    p.question.answerMagic = MAGIC_KEYLOG_CONSISTENCY_RESPONSE;
    p.from = from;
    p.to = to;
    p.deadlineMs = steadyNowMs() + kPendingTimeoutMs;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_.size() >= kMaxPending || pendingPerUser_.value(userId) >= kMaxPendingPerUser) return QStringLiteral("SERVER_BUSY");
        pending_.insert(c.id, p);
        pendingPerUser_[userId] += 1;
    }

    const auto queued = enqueue(route, kind::ConsQ, c.questionBody(), kKeysTtlMs);
    if (queued == PlexusLinks::Enqueued::Ok) return QString();

    std::lock_guard<std::mutex> lock(mutex_);
    if (pending_.remove(c.id) > 0 && --pendingPerUser_[userId] <= 0) pendingPerUser_.remove(userId);
    return QStringLiteral("PEER_UNREACHABLE");
}

void PlexusDm::answer(const Pending& pending, quint8 statusByte, const QJsonObject& payload) {
    // Named by the server asked, as the asker named it, so it knows which of its questions this answers.
    QJsonObject out = payload;
    out.insert(QStringLiteral("server"), pending.server);
    out.insert(QStringLiteral("alias"), pending.alias);
    if (host_.toDevice) host_.toDevice(pending.question.userId, pending.question.deviceId, pending.question.answerMagic, statusByte, out);
}

void PlexusDm::fail(const Pending& pending, const QString& error) {
    const Question& q = pending.question;
    QJsonObject out;
    if (q.answerMagic == MAGIC_PLEXUS_DM_LOOKUP_RESPONSE) {
        // One shape for every reason: the name asked about and a status word, nothing more.
        out = QJsonObject{ {"name", q.name}, {"status", lookupStatus(error)} };
    } else if (pending.consistency) {
        out = QJsonObject{ {"from", static_cast<qint64>(pending.from)}, {"to", static_cast<qint64>(pending.to)}, {"error", error} };
    } else {
        out = QJsonObject{ {"userId", QString::number(q.targetUserId)}, {"error", error} };
    }
    answer(pending, 1, out);
}

// --- The home side: sends ----------------------------------------------------------------------------

PlexusLinks::Enqueued PlexusDm::enqueue(const Route& route, const QString& itemKind, const QByteArray& body, qint64 ttlMs, uint64_t owner) {
    if (ttlMs <= 0) {
        const qint64 test = testTtlMs_.load();
        if (test > 0 && (itemKind == kind::Message || itemKind == kind::Request)) ttlMs = test;
    }
    if (ttlMs <= 0) ttlMs = links_.queueTtlMs();
    return links_.enqueueWithTtl(route.fingerprint, itemKind, body, ttlMs, owner).status;
}

bool PlexusDm::spend(RateLimiter& limiter, const QString& key) {
    if (!limiter.isAllowed(key)) return false;
    limiter.recordFailure(key);
    return true;
}

bool PlexusDm::firstCopiesMade(uint64_t userId, const QByteArray& sendId) {
    const QString key = QString::number(userId) + QLatin1Char(':') + b64(sendId);
    std::lock_guard<std::mutex> lock(mutex_);
    if (recentFirstSet_.contains(key)) return true;
    recentFirstSet_.insert(key);
    recentFirst_.push_back(key);
    while (recentFirst_.size() > static_cast<std::size_t>(kRecentFirstKept)) {
        recentFirstSet_.remove(recentFirst_.front());
        recentFirst_.pop_front();
    }
    return false;
}

bool PlexusDm::burstSpends(const QString& key, const QString& deviceId) {
    const qint64 now = steadyNowMs();
    std::lock_guard<std::mutex> lock(mutex_);
    return bursts_.spends(key, deviceId, now);
}

PlexusDm::Refusal PlexusDm::request(const Route& route, RequestItem item) {
    if (stopped_.load()) return { QStringLiteral("SERVER_BUSY"), {} };
    if (!route.dm) return { QStringLiteral("NOT_SUPPORTED"), {} };

    const uint64_t from = item.fromUserId;

    // 17g-3: a person the member blocked is not written to; one the operator blocked is asked silently, and nothing goes.
    if (store_.memberBlocked(from, route.linkId, item.toUserId)) return { QStringLiteral("BLOCKED_BY_YOU"), {} };
    if (operatorBlockedRoute(route, item.toUserId)) return {};

    const PairRow row = store_.pair(from, route.linkId, item.toUserId);

    // One more device of a conversation already agreed to; otherwise a person is asked, so many an hour.
    if (item.device) {
        if (!messagesAllowed(row)) return { QStringLiteral("NO_DM_SESSION"), {} };
    } else if (burstSpends(QStringLiteral("out:%1:%2:%3").arg(route.linkId).arg(from).arg(item.toUserId), item.toDeviceId)
               && !spend(requestsOut_, QString::number(from))) {
        // One request per device of the person: the budget counts a round of them once.
        return { QStringLiteral("RATE_LIMITED"), {} };
    }

    // The first message's copies for the sender's other devices: exactly those, at the own list it was made for.
    const UserDatabase::DeviceList ours = db_.deviceList(from, true);
    if (!ours.found || !ours.devices.contains(item.fromDeviceId)) return { QStringLiteral("DEVICE_NOT_LINKED"), {} };
    QStringList ourOthers = ours.reachable;
    ourOthers.removeAll(item.fromDeviceId);
    if (item.first && !ownKeysMatch(item.first->envelope, ourOthers, ours.version))
        return { QStringLiteral("DEVICES_CHANGED"), ours.version };

    // Asking someone who asked first: the two requests meet, and the conversation is accepted (their server does the same).
    if (!item.device) {
        const bool meets = requestMeetsTheirs(row) && store_.accept(from, route.linkId, item.toUserId, false);
        if (!meets && !store_.request(from, route.linkId, item.toUserId, true)) return { QStringLiteral("SERVER_ERROR"), {} };
    }

    item.id = newId();
    const auto queued = enqueue(route, kind::Request, item.toBody(), 0, from);
    if (queued != PlexusLinks::Enqueued::Ok) return { enqueueError(queued), {} };
    if (item.first) store_.recordSent(route.linkId, item.first->sendId, from, item.toUserId);


    // Each device of the person gets a request of its own, and each carries the first message: copied here once.
    if (item.first && !firstCopiesMade(from, item.first->sendId)) {
        UserDatabase::MailboxedDmMessage held;
        held.fromUserId = from;
        held.fromDeviceId = item.fromDeviceId;
        held.ciphertext = item.first->envelope.bodyCiphertext;
        held.nonce = item.first->envelope.bodyNonce;
        held.timestampMs = item.first->timestampMs;
        held.copyTo = item.toUserId;
        held.copyToLinkId = route.linkId;
        held.sendId = b64(item.first->sendId);

        for (const Key& key : item.first->envelope.keys) {
            if (!key.own) continue;
            held.ratchetKey = key.ratchetKey;
            held.previousChainLength = key.prevChain;
            held.messageNumber = key.msgNum;
            held.keyNonce = key.nonce;
            held.keyCiphertext = key.ciphertext;

            QJsonObject frame = remoteCopyFrame(route.server, route.alias, item.toUserId, item.fromDeviceId, held.timestampMs,
                                                item.first->envelope.bodyJson(), key.toJson(), held.sendId);
            quint64 rowId = 0;
            if (db_.queueDmMessageMailbox(from, key.deviceId, held, kMaxMessagesPerDevice, kMaxMessagesPerSender, &rowId)
                == UserDatabase::MailboxResult::Queued)
                frame = withMailboxRow(frame, rowId, "messages");
            if (host_.toDevice) host_.toDevice(from, key.deviceId, MAGIC_DM_MESSAGE_SENT_COPY, 0, frame);
        }
    }
    return {};
}

QString PlexusDm::accept(const Route& route, uint64_t fromUserId, const QString& fromName, const QString& fromDeviceId, uint64_t toUserId,
                         const QString& toDeviceId) {
    if (stopped_.load()) return QStringLiteral("SERVER_BUSY");
    if (!route.dm) return QStringLiteral("NOT_SUPPORTED");

    // Not to someone the member blocked (17g-3); and one the operator blocked has no request left to answer, even one
    // kept from while their server was blocked too (17g-7).
    if (store_.memberBlocked(fromUserId, route.linkId, toUserId)) return QStringLiteral("BLOCKED_BY_YOU");
    if (operatorBlockedRoute(route, toUserId)) return QStringLiteral("NO_REQUEST");

    // Only the person asked accepts, and only once: their other devices learn of it from this one.
    if (!store_.accept(fromUserId, route.linkId, toUserId, false)) {
        // Accepted already (another device of the member was first): silent. No request left (canceled, or the person
        // forgotten; protocol 62): NO_REQUEST, so the device drops it quietly.
        if (store_.acceptedMembers(route.linkId, toUserId).contains(fromUserId)) return QString();
        qWarning() << "plexus dm: an accept from" << fromUserId << "with no request to answer";
        return QStringLiteral("NO_REQUEST");
    }

    ControlItem c{ newId(), fromUserId, fromDeviceId, toUserId, toDeviceId, fromName };
    const QString error = enqueueError(enqueue(route, kind::Accept, c.toBody(kind::Accept), 0, fromUserId));
    if (error.isEmpty()) sendProfile(route, fromUserId, { toUserId }, true);
    return error;
}

QString PlexusDm::reject(const Route& route, uint64_t fromUserId, const QString& fromDeviceId, uint64_t toUserId,
                         const QString& toDeviceId, bool keys) {
    if (stopped_.load()) return QStringLiteral("SERVER_BUSY");

    // A person's no is silent: the request is dropped here and nothing goes back.
    if (!keys) {
        if (store_.drop(fromUserId, route.linkId, toUserId, true)) store_.dropProfileIfUnused(route.linkId, toUserId);
        return QString();
    }

    // "The keys it was made with are gone": told, so the requester asks again; nothing changes here.
    if (!route.dm) return QStringLiteral("NOT_SUPPORTED");
    if (!store_.pair(fromUserId, route.linkId, toUserId).exists) return QString();

    ControlItem c{ newId(), fromUserId, fromDeviceId, toUserId, toDeviceId, QString() };
    return enqueueError(enqueue(route, kind::Reject, c.toBody(kind::Reject), 0, fromUserId));
}

QString PlexusDm::end(const Route& route, uint64_t fromUserId, const QString& fromDeviceId, uint64_t toUserId) {
    if (stopped_.load()) return QStringLiteral("SERVER_BUSY");

    // Nothing to end means nothing to tell anyone.
    if (!store_.drop(fromUserId, route.linkId, toUserId)) return QString();
    store_.dropProfileIfUnused(route.linkId, toUserId);

    if (route.dm) {
        ControlItem c{ newId(), fromUserId, fromDeviceId, toUserId, QString(), QString() };
        const auto queued = enqueue(route, kind::End, c.toBody(kind::End), 0, fromUserId);
        if (queued != PlexusLinks::Enqueued::Ok)
            qWarning() << "plexus dm: an ending could not be queued:" << enqueueError(queued);
    }

    // Every other device of the sender is told whose conversation ended.
    const QJsonObject toUs{ {"toServer", route.server}, {"alias", route.alias}, {"fromUserId", QString::number(fromUserId)},
                            {"fromDeviceId", fromDeviceId}, {"toUserId", QString::number(toUserId)} };
    for (const QString& device : db_.deviceList(fromUserId).devices)
        if (device != fromDeviceId) holdOwn(fromUserId, device, fromDeviceId, QStringLiteral("END"), MAGIC_DM_SESSION_END, toUs);
    return QString();
}

PlexusDm::Refusal PlexusDm::send(const Route& route, const Send& send) {
    if (stopped_.load()) return { QStringLiteral("SERVER_BUSY"), {} };
    if (!route.dm) return { QStringLiteral("NOT_SUPPORTED"), {} };

    // Only between two people who agreed to talk, and never to someone the operator blocked (17g-7: as if their
    // conversation had ended, which it does when the block is made); not to someone the member blocked (17g-3).
    if (!messagesAllowed(store_.pair(send.fromUserId, route.linkId, send.toUserId)) || operatorBlockedRoute(route, send.toUserId))
        return { QStringLiteral("NO_DM_SESSION"), {} };
    if (store_.memberBlocked(send.fromUserId, route.linkId, send.toUserId)) return { QStringLiteral("BLOCKED_BY_YOU"), {} };
    if (!send.files.isEmpty() && !route.dm2) return { QStringLiteral("NOT_SUPPORTED"), {} };

    // The sender's own devices are checked here; the recipient's only their server knows, and checks.
    const UserDatabase::DeviceList ours = db_.deviceList(send.fromUserId, true);
    if (!ours.found || !ours.devices.contains(send.fromDeviceId)) return { QStringLiteral("DEVICE_NOT_LINKED"), {} };
    QStringList ourOthers = ours.reachable;
    ourOthers.removeAll(send.fromDeviceId);
    if (!ownKeysMatch(send.envelope, ourOthers, ours.version)) return { QStringLiteral("DEVICES_CHANGED"), ours.version };
    if (send.envelope.devicesFor(false).isEmpty()) return { QStringLiteral("NO_DEVICES"), {} };

    MessageItem m;
    m.id = newId();
    m.sendId = send.sendId;
    m.fromUserId = send.fromUserId;
    m.fromDeviceId = send.fromDeviceId;
    m.toUserId = send.toUserId;
    m.timestampMs = send.timestampMs;
    m.envelope = send.envelope;
    m.edit = send.edit;
    if (send.files.isEmpty()) {
        const auto queued = enqueue(route, kind::Message, m.toBody(), 0, send.fromUserId);
        if (queued != PlexusLinks::Enqueued::Ok) return { enqueueError(queued), {} };
    } else {
        // Each file before the message, in one batch: all of it is queued, or none of it.
        for (const QString& id : send.files) {
            const auto record = attachments_ ? attachments_->find(id) : std::nullopt;
            if (!record) return { QStringLiteral("ATTACHMENT_INVALID"), {} };
            m.files.append(FileRef{ fileIdOf(id), record->size, linkChunksFor(record->size) });
        }
        if (const QString error = pushWithFiles(route, send, m.toBody()); !error.isEmpty()) return { error, {} };
    }
    store_.recordSent(route.linkId, send.sendId, send.fromUserId, send.toUserId);

    // The sender's other devices keep the conversation too, held whatever the mailbox switch says.
    const QString sendId = b64(send.sendId);
    if (!send.edit.isEmpty()) {
        for (const Key& key : send.envelope.keys) {
            if (!key.own) continue;
            QJsonObject copy = remoteCopyFrame(route.server, route.alias, send.toUserId, send.fromDeviceId, send.timestampMs,
                                               send.envelope.bodyJson(), key.toJson(), sendId);
            copy.insert(QStringLiteral("edit"), send.edit);
            holdOwn(send.fromUserId, key.deviceId, send.fromDeviceId, QStringLiteral("COPY"), MAGIC_DM_MESSAGE_SENT_COPY, copy);
        }
        return {};
    }

    UserDatabase::MailboxedDmMessage held;
    held.fromUserId = send.fromUserId;
    held.fromDeviceId = send.fromDeviceId;
    held.ciphertext = send.envelope.bodyCiphertext;
    held.nonce = send.envelope.bodyNonce;
    held.timestampMs = send.timestampMs;
    held.copyTo = send.toUserId;
    held.copyToLinkId = route.linkId;
    held.sendId = sendId;
    for (const Key& key : send.envelope.keys) {
        if (!key.own) continue;
        held.ratchetKey = key.ratchetKey;
        held.previousChainLength = key.prevChain;
        held.messageNumber = key.msgNum;
        held.keyNonce = key.nonce;
        held.keyCiphertext = key.ciphertext;

        QJsonObject frame = remoteCopyFrame(route.server, route.alias, send.toUserId, send.fromDeviceId, send.timestampMs,
                                            send.envelope.bodyJson(), key.toJson(), sendId);
        quint64 rowId = 0;
        if (db_.queueDmMessageMailbox(send.fromUserId, key.deviceId, held, kMaxMessagesPerDevice, kMaxMessagesPerSender, &rowId)
            == UserDatabase::MailboxResult::Queued)
            frame = withMailboxRow(frame, rowId, "messages");
        if (host_.toDevice) host_.toDevice(send.fromUserId, key.deviceId, MAGIC_DM_MESSAGE_SENT_COPY, 0, frame);
    }
    return {};
}

void PlexusDm::announceDeviceList(uint64_t userId, quint32 version) {
    if (stopped_.load()) return;

    const QHash<quint64, QList<uint64_t>> partners = store_.acceptedPartners(userId);
    if (partners.isEmpty()) return;

    for (const PlexusLinks::Peer& p : links_.peers()) {
        const auto it = partners.constFind(p.linkId);
        if (it == partners.constEnd()) continue;
        const auto r = route(p.fingerprint);
        if (!r || !r->dm) continue;

        // In pieces of kMaxNamedUsers, each its own item.
        for (qsizetype at = 0; at < it->size(); at += kMaxNamedUsers) {
            DevChangeItem d;
            d.id = newId();
            d.fromUserId = userId;
            d.toUserIds = it->mid(at, kMaxNamedUsers);
            d.version = version;
            enqueue(*r, kind::DevChange, d.toBody(), kHeadTtlMs);
        }
    }
}

void PlexusDm::holdOwn(uint64_t userId, const QString& deviceId, const QString& fromDeviceId, const QString& kind, quint32 magic,
                       const QJsonObject& payload) {
    // One status per send: a newer one replaces what is held of it.
    if (kind == QLatin1String("STATUS")) store_.dropHeldStatus(userId, deviceId, payload.value(QLatin1String("sendId")).toString());

    // Held first, then sent with its row: a frame written into a dying connection is not lost.
    const quint64 rowId = db_.queueDmControl(userId, deviceId, userId, fromDeviceId, kind, payload);
    if (rowId == 0) qWarning() << "plexus dm: could not hold a" << kind << "for" << userId;
    if (host_.toDevice) host_.toDevice(userId, deviceId, magic, 0, rowId != 0 ? withMailboxRow(payload, rowId, "controls") : payload);
}

void PlexusDm::status(const Route& route, uint64_t fromUserId, uint64_t toUserId, const QByteArray& sendId, const QString& state,
                      const QString& error, std::optional<quint32> listVersion) {
    QJsonObject payload{ {"toServer", route.server}, {"alias", route.alias}, {"toUserId", QString::number(toUserId)},
                         {"sendId", b64(sendId)}, {"state", state} };
    if (!error.isEmpty()) payload.insert(QStringLiteral("error"), error);
    if (listVersion) payload.insert(QStringLiteral("listVersion"), static_cast<qint64>(*listVersion));

    // Every device of the sender keeps it until it acknowledges it, as other controls.
    for (const QString& device : db_.deviceList(fromUserId).devices)
        holdOwn(fromUserId, device, device, QStringLiteral("STATUS"), MAGIC_PLEXUS_DM_STATUS, payload);
}

void PlexusDm::receipt(const Route& route, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId) {
    enqueue(route, kind::Done, doneBody(newId(), { Receipt{ sendId, fromUserId, toUserId } }));
}

void PlexusDm::refuse(const Route& route, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId, const QString& error,
                      std::optional<quint32> listVersion) {
    RefusedItem r{ newId(), sendId, fromUserId, toUserId, error, listVersion };
    enqueue(route, kind::Refused, r.toBody());
}

// --- The recipient's side ------------------------------------------------------------------------------

QJsonObject PlexusDm::keysAnswer(Want want, uint64_t target, bool spendOneTimeKeys) {
    const QString userIdStr = QString::number(target);
    const qint64 timestampMs = wallNowMs();

    if (want == Want::Identity) {
        const auto identity = db_.getDmIdentityKeys(target);
        if (!identity.found) return {};

        const QByteArray dh = QByteArray::fromHex(identity.dhPublicKey.toLatin1());
        const QByteArray sign = QByteArray::fromBase64(identity.signPublicKey.toLatin1());
        QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"dhPublicKey", identity.dhPublicKey},
                         {"signPublicKey", identity.signPublicKey}, {"timestamp", QString::number(timestampMs)},
                         {"serverSignature", b64(identity_.sign(network::dmIdentityTranscript(userIdStr.toUtf8(), dh, sign, timestampMs)))} };
        if (keyLog_) {
            const QJsonObject log = keyLog_->identityProof(target, dh, sign);
            if (!log.isEmpty()) out.insert(QStringLiteral("log"), log);
        }
        return out;
    }

    const UserDatabase::DeviceList list = db_.deviceList(target);
    if (!list.found) return {};
    const QByteArray listSignature = QByteArray::fromBase64(list.signature.toLatin1());

    if (want == Want::List) {
        const QByteArray transcript = network::deviceListTranscript(userIdStr.toUtf8(), list.version, idBytes(list.devices),
                                                                    listSignature, timestampMs);
        QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"version", static_cast<qint64>(list.version)},
                         {"devices", QJsonArray::fromStringList(list.devices)}, {"signature", list.signature},
                         {"timestamp", QString::number(timestampMs)}, {"serverSignature", b64(identity_.sign(transcript))} };
        if (keyLog_) {
            const QJsonObject log = keyLog_->deviceListProof(target, list.version, list.devices, listSignature);
            if (!log.isEmpty()) out.insert(QStringLiteral("log"), log);
        }
        return out;
    }

    // The bundle, as the local one (DMHandler::handlePrekeyBundleRequest), one part per listed device with a signed prekey.
    const UserDatabase::DmBundles bundles = db_.fetchDmBundles(target, list.devices, spendOneTimeKeys);
    if (!bundles.found) return {};

    QList<network::DmDeviceBundle> framed;
    QJsonArray parts;
    for (const UserDatabase::DmDevicePrekeys& d : bundles.devices) {
        network::DmDeviceBundle b;
        b.deviceId = d.deviceId.toLatin1();
        b.spkPublicKey = QByteArray::fromBase64(d.spkPublicKey.toLatin1());
        b.spkSignature = QByteArray::fromBase64(d.spkSignature.toLatin1());
        b.spkKeyId = d.spkKeyId;
        if (d.hasOpk) {
            b.opkPublicKey = QByteArray::fromBase64(d.opkPublicKey.toLatin1());
            b.opkKeyId = d.opkKeyId;
        }
        framed.append(b);

        QJsonObject part{ {"deviceId", d.deviceId},
                          {"spk", QJsonObject{ {"keyId", QString::number(d.spkKeyId)}, {"publicKey", d.spkPublicKey},
                                               {"signature", d.spkSignature} }} };
        if (d.hasOpk) part.insert(QStringLiteral("opk"), QJsonObject{ {"keyId", QString::number(d.opkKeyId)}, {"publicKey", d.opkPublicKey} });
        parts.append(part);
    }

    const QByteArray dh = QByteArray::fromHex(bundles.dhPublicKey.toLatin1());
    const QByteArray sign = QByteArray::fromBase64(bundles.signPublicKey.toLatin1());
    const QByteArray transcript = network::dmBundleTranscript(userIdStr.toUtf8(), dh, sign, list.version, listSignature, framed, timestampMs);

    QJsonObject listJson{ {"version", static_cast<qint64>(list.version)}, {"devices", QJsonArray::fromStringList(list.devices)},
                          {"signature", list.signature} };
    QJsonObject identityLog;
    if (keyLog_) {
        const auto [keysLog, listLog] = keyLog_->bundleProofs(target, dh, sign, list.version, list.devices, listSignature);
        identityLog = keysLog;
        if (!listLog.isEmpty()) listJson.insert(QStringLiteral("log"), listLog);
    }

    QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"dhPublicKey", bundles.dhPublicKey},
                     {"signPublicKey", bundles.signPublicKey}, {"list", listJson}, {"bundles", parts},
                     {"timestamp", QString::number(timestampMs)}, {"serverSignature", b64(identity_.sign(transcript))} };
    if (!identityLog.isEmpty()) out.insert(QStringLiteral("log"), identityLog);
    return out;
}

PlexusDm::Handled PlexusDm::onKeys(const Item& item) {
    const auto q = KeysQuestion::parse(item.body);
    const auto r = routeOf(item);
    if (!q || !r) return Handled::Dropped;

    KeysAnswer a;
    a.id = q->id;
    a.toUserId = q->fromUserId;

    // Within the asker's and the link's budgets, or answered so; never a strike on the link.
    const QString who = QStringLiteral("%1:%2").arg(r->linkId).arg(q->fromUserId);
    const QString link = QString::number(r->linkId);
    const bool allowed = q->byName ? spend(lookupsPerRemote_, who) && spend(lookupsPerLink_, link)
                                   : spend(keysPerRemote_, who) && spend(keysPerLink_, link);
    if (!allowed) {
        a.status = KeysAnswer::Status::RateLimited;
        enqueue(*r, kind::KeysAns, a.toBody(), kKeysTtlMs);
        return Handled::Taken;
    }

    // The same reads whatever the outcome, so how long an answer takes says no more than the answer.
    uint64_t target = q->userId;
    if (q->byName) target = static_cast<uint64_t>(std::max<qint64>(0, db_.getUserForLogin(0, q->name.toStdString()).userId()));
    const bool exists = target != 0 && (q->byName || db_.userExists(target));
    const PairRow row = store_.pair(target, r->linkId, q->fromUserId);
    const bool requestsOn = db_.plexusRequestsOn(target);
    const bool blocked = blockedEitherWay(*r, target, q->fromUserId);

    QJsonObject keys;
    if (!blocked && keysAnswered(q->byName, exists, requestsOn, row)) {
        // One-time prekeys only for a pair already accepted, and within the member's own budget.
        const bool spendOpk = mayGiveOneTimeKeys(row) && spend(oneTimeKeysPerTarget_, QString::number(target));
        keys = keysAnswer(q->want, target, spendOpk);
    }

    if (keys.isEmpty()) {
        a.status = KeysAnswer::Status::NotFound;
        enqueue(*r, kind::KeysAns, a.toBody(), kKeysTtlMs);
        return Handled::Taken;
    }

    a.status = KeysAnswer::Status::Found;
    a.answer = keys;
    if (const auto head = headOfAnswer(keys)) {
        a.consistencyFrom = q->knownSize;
        a.consistency = proofBetween(keyLog_, q->knownSize, head->size);
        a.witnessFrom = q->witnessSize;
        a.witnessConsistency = proofBetween(keyLog_, q->witnessSize, head->size);
    }
    enqueue(*r, kind::KeysAns, a.toBody(), kKeysTtlMs);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onKeysAnswer(const Item& item) {
    const auto a = KeysAnswer::parse(item.body);
    const auto r = routeOf(item);
    if (!a || !r) return Handled::Dropped;

    // Only an answer to a question this server asked that link, for the member who asked it.
    Pending p;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.constFind(a->id);
        if (it == pending_.constEnd() || it->linkId != r->linkId || it->consistency || it->question.userId != a->toUserId)
            return Handled::Dropped;
        p = *it;
        pending_.remove(a->id);
        if (--pendingPerUser_[p.question.userId] <= 0) pendingPerUser_.remove(p.question.userId);
    }
    const Question& q = p.question;

    if (a->status == KeysAnswer::Status::NotFound) {
        fail(p, QStringLiteral("NOT_FOUND"));
        return Handled::Taken;
    }
    if (a->status == KeysAnswer::Status::RateLimited) {
        fail(p, QStringLiteral("RATE_LIMITED"));
        return Handled::Taken;
    }

    // The other server's answer, signed by it, as it is: the client checks it with the key this server pinned. Only
    // what names it is checked here, and nothing the home server adds may come from there.
    QJsonObject out = a->answer;
    for (const char* key : kReservedAnswerFields) out.remove(QLatin1String(key));
    const auto answered = userIdIn(out.value(QLatin1String("userId")));
    if (!answered || (!q.byName && *answered != q.targetUserId) || operatorBlockedRoute(*r, *answered)) {
        fail(p, QStringLiteral("NOT_FOUND"));
        return Handled::Taken;
    }

    // Its head: kept once it extends the one this server verified, a fork when it contradicts it. The witness shown is
    // the head as it was held when the question went, which the other server proved its answer from.
    const auto& witness = p.witness;
    const auto head = headOfAnswer(out);
    if (head && sthSigned(r->peerKey, *head)) {
        if (!heardHead(*r, *head, a->witnessConsistency, a->witnessFrom)) {
            fail(p, QStringLiteral("PEER_LOG_FORKED"));
            return Handled::Taken;
        }
    }

    if (witness) out.insert(QStringLiteral("witness"), QJsonObject{ {"sth", witness->toJson()} });
    if (head && a->consistency)
        out.insert(QStringLiteral("consistency"), QJsonObject{ {"from", static_cast<qint64>(a->consistencyFrom)},
                                                               {"to", static_cast<qint64>(head->size)},
                                                               {"proof", proofJson(*a->consistency)} });
    if (head && witness && a->witnessConsistency && a->witnessFrom == witness->size)
        out.insert(QStringLiteral("witnessConsistency"), QJsonObject{ {"from", static_cast<qint64>(witness->size)},
                                                                      {"to", static_cast<qint64>(head->size)},
                                                                      {"proof", proofJson(*a->witnessConsistency)} });

    if (q.answerMagic == MAGIC_PLEXUS_DM_LOOKUP_RESPONSE) {
        out.insert(QStringLiteral("name"), q.name);
        out.insert(QStringLiteral("status"), QStringLiteral("found"));
    } else {
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
    }
    answer(p, 0, out);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onRequest(const Item& item) {
    const auto req = RequestItem::parse(item.body);
    const auto r = routeOf(item);
    if (!req || !r) return Handled::Dropped;

    const uint64_t to = req->toUserId;
    const uint64_t from = req->fromUserId;

    // The member's gate: one there to answer, and their setting; else dropped without a word, as if nobody were there.
    // One the operator blocked is dropped too. One the member blocked is answered as an unblocked member would answer,
    // and nothing is held or pushed (17g-7: a request was the one way left to tell a block from no block).
    const bool exists = db_.userExists(to);
    const PairRow row = store_.pair(to, r->linkId, from);
    const bool byOperator = operatorBlockedRoute(*r, from);
    const bool byMember = store_.memberBlocked(to, r->linkId, from);
    if (byOperator || !requestDelivered(req->device, exists, db_.plexusRequestsOn(to), row)) return Handled::Dropped;

    // Per remote person, per member from that link, and per link; a request per device of the person counts once.
    const QString who = QStringLiteral("%1:%2").arg(r->linkId).arg(from);
    bool allowed = true;
    if (req->device) allowed = spend(devicesPerRemote_, who);
    else if (burstSpends(QStringLiteral("in:%1:%2:%3").arg(r->linkId).arg(from).arg(to), req->toDeviceId))
        allowed = spend(requestsPerRemote_, who) && spend(requestsPerMember_, QStringLiteral("%1:%2").arg(r->linkId).arg(to))
               && spend(requestsPerLink_, QString::number(r->linkId));
    if (!allowed) return Handled::Dropped;

    // To a device the member's list holds, and a first message keyed to exactly the member's devices. Without a
    // conversation yet a mismatch is dropped like the gate, so made-up devices tell nothing about who exists; with
    // one, the sender is told the list changed.
    const UserDatabase::DeviceList theirs = db_.deviceList(to, true);
    const Key* firstKey = nullptr;
    bool fits = theirs.found && theirs.devices.contains(req->toDeviceId);
    if (fits && req->first) {
        firstKey = req->first->envelope.peerKeyFor(req->toDeviceId);
        fits = firstKey && peerKeysMatch(req->first->envelope, theirs.reachable, theirs.version);
    }
    if (!fits) {
        if (!row.exists) return Handled::Dropped;
        if (req->first) refuse(*r, req->first->sendId, from, to, QStringLiteral("DEVICES_CHANGED"), theirs.version);
        return Handled::Taken;
    }

    // Blocked by the member: recorded as taken (a resend is a duplicate as it would be), its receipt as for a request held.
    if (byMember) {
        const Delivered seen = store_.markSeen(r->linkId, req->id);
        if (seen == Delivered::Failed) return Handled::Retry;
        if (req->first) receipt(*r, req->first->sendId, from, to);
        return Handled::Taken;
    }

    QJsonObject payload{ {"fromServer", r->server}, {"alias", r->alias}, {"fromUserId", QString::number(from)},
                         {"fromName", req->fromName}, {"fromDeviceId", req->fromDeviceId}, {"toDeviceId", req->toDeviceId},
                         {"device", req->device},
                         {"ephemeralPublicKey", req->ephemeralPublicKey}, {"spkKeyId", req->spkKeyId},
                         {"ephemeral", req->ephemeral}, {"replaces", req->replaces} };
    if (!req->opkKeyId.isEmpty()) payload.insert(QStringLiteral("opkKeyId"), req->opkKeyId);
    if (firstKey)
        payload.insert(QStringLiteral("first"), QJsonObject{ {"sendId", b64(req->first->sendId)},
                                                             {"timestamp", QString::number(req->first->timestampMs)},
                                                             {"body", req->first->envelope.bodyJson()}, {"key", firstKey->toJson()} });

    // Held whatever the mailbox switch says, as a local request is; a person's request recorded with it. One that meets
    // the member's own open request makes the conversation accepted, as the other server does on its side.
    std::vector<RemoteControl> controls{ RemoteControl{ to, req->toDeviceId, req->fromDeviceId, QStringLiteral("REQUEST"), payload, 0 } };
    std::vector<RemoteMessage> none;
    PairStep step;
    if (!req->device) {
        const bool cross = requestsCross(row);
        step = [&, cross](QSqlDatabase& db) {
            if (cross) {
                const Step accepted = Store::acceptIn(db, to, r->linkId, from, true);
                if (accepted != Step::Skip) return accepted;
            }
            return Store::requestIn(db, to, r->linkId, from, false) ? Step::Go : Step::Fail;
        };
    }

    switch (store_.deliver(r->linkId, req->id, from, controls, none, step)) {
        case Delivered::Duplicate:
            // Taken before (its acknowledgement lost): its receipt again, the same as then.
            if (req->first) receipt(*r, req->first->sendId, from, to);
            return Handled::Taken;
        case Delivered::Skipped:   return Handled::Dropped;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    const bool reached = pushControl(controls.front(), MAGIC_DM_REQUEST);
    if (req->first) {
        if (controls.front().rowId != 0 || reached) receipt(*r, req->first->sendId, from, to);
        else refuse(*r, req->first->sendId, from, to, QStringLiteral("MAILBOX_FULL"));
    }
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onAccept(const Item& item) {
    const auto c = ControlItem::parse(item.body, kind::Accept);
    const auto r = routeOf(item);
    if (!c || !r) return Handled::Dropped;

    // Answered to the device that asked, which must still be one of the member's; never from someone blocked (17g-3).
    if (!db_.deviceList(c->toUserId).devices.contains(c->toDeviceId)) return Handled::Dropped;
    if (blockedEitherWay(*r, c->toUserId, c->fromUserId)) return Handled::Dropped;

    const QJsonObject payload{ {"fromServer", r->server}, {"alias", r->alias}, {"fromUserId", QString::number(c->fromUserId)},
                               {"fromName", c->fromName}, {"fromDeviceId", c->fromDeviceId} };
    std::vector<RemoteControl> controls{ RemoteControl{ c->toUserId, c->toDeviceId, c->fromDeviceId, QStringLiteral("ACCEPT"), payload, 0 } };
    std::vector<RemoteMessage> none;

    // Only a request the member made: the row flips in the delivery's own transaction.
    const auto step = [&](QSqlDatabase& db) { return Store::acceptIn(db, c->toUserId, r->linkId, c->fromUserId, true); };
    switch (store_.deliver(r->linkId, c->id, c->fromUserId, controls, none, step)) {
        case Delivered::Duplicate: return Handled::Taken;
        case Delivered::Skipped:   return Handled::Dropped;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    pushControl(controls.front(), MAGIC_DM_REQUEST_ACCEPT);

    // The person who accepted now talks with the member: the member's profile goes to them (17g-3). Not with the
    // request: their server keeps profiles only for conversations its member began or accepted.
    sendProfile(*r, c->toUserId, { c->fromUserId }, true);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onReject(const Item& item) {
    const auto c = ControlItem::parse(item.body, kind::Reject);
    const auto r = routeOf(item);
    if (!c || !r) return Handled::Dropped;

    // "The keys are gone" for a pair the member began or accepted, to a device of theirs, within budget; nothing changes here.
    if (!rejectAllowed(store_.pair(c->toUserId, r->linkId, c->fromUserId))) return Handled::Dropped;
    if (!spend(rejectsPerRemote_, QStringLiteral("%1:%2").arg(r->linkId).arg(c->fromUserId))) return Handled::Dropped;
    if (!db_.deviceList(c->toUserId).devices.contains(c->toDeviceId)) return Handled::Dropped;

    const QJsonObject payload{ {"fromServer", r->server}, {"alias", r->alias}, {"fromUserId", QString::number(c->fromUserId)},
                               {"fromDeviceId", c->fromDeviceId}, {"reason", QStringLiteral("KEYS")} };
    std::vector<RemoteControl> controls{ RemoteControl{ c->toUserId, c->toDeviceId, c->fromDeviceId, QStringLiteral("REJECT"), payload, 0 } };
    std::vector<RemoteMessage> none;
    switch (store_.deliver(r->linkId, c->id, c->fromUserId, controls, none)) {
        case Delivered::Duplicate:
        case Delivered::Skipped:   return Handled::Taken;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    pushControl(controls.front(), MAGIC_DM_REQUEST_REJECT);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onEnd(const Item& item) {
    const auto c = ControlItem::parse(item.body, kind::End);
    const auto r = routeOf(item);
    if (!c || !r) return Handled::Dropped;

    // On every device of the member, held: the conversation ends everywhere.
    const QJsonObject payload{ {"fromServer", r->server}, {"alias", r->alias}, {"fromUserId", QString::number(c->fromUserId)},
                               {"fromDeviceId", c->fromDeviceId} };
    std::vector<RemoteControl> controls;
    for (const QString& device : db_.deviceList(c->toUserId).devices)
        controls.push_back(RemoteControl{ c->toUserId, device, c->fromDeviceId, QStringLiteral("END"), payload, 0 });
    std::vector<RemoteMessage> none;

    // Nothing to end means nothing to tell.
    const auto step = [&](QSqlDatabase& db) { return Store::dropIn(db, c->toUserId, r->linkId, c->fromUserId); };
    switch (store_.deliver(r->linkId, c->id, c->fromUserId, controls, none, step)) {
        case Delivered::Duplicate: return Handled::Taken;
        case Delivered::Skipped:   return Handled::Dropped;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    for (const RemoteControl& control : controls) pushControl(control, MAGIC_DM_SESSION_END);
    store_.dropProfileIfUnused(r->linkId, c->fromUserId);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onMessage(const Item& item) {
    const auto m = MessageItem::parse(item.body);
    const auto r = routeOf(item);
    if (!m || !r) return Handled::Dropped;

    const uint64_t to = m->toUserId;
    const uint64_t from = m->fromUserId;

    // As the chat limiter counts a member's direct messages, per remote account; past it, refused and not delivered.
    const QString key = QStringLiteral("plx:%1:%2:dm").arg(r->linkId).arg(from);
    if (!chatLimiter_.isAllowed(key)) {
        refuse(*r, m->sendId, from, to, QStringLiteral("RATE_LIMITED"));
        return Handled::Taken;
    }
    chatLimiter_.recordFailure(key);

    // Only between two people who agreed to talk; the same refusal whoever the id names.
    if (!db_.userExists(to) || !messagesAllowed(store_.pair(to, r->linkId, from)) || operatorBlockedRoute(*r, from)) {
        refuse(*r, m->sendId, from, to, QStringLiteral("NO_DM_SESSION"));
        return Handled::Taken;
    }

    // Exactly the member's devices that can read it, at the list it was made for.
    const UserDatabase::DeviceList theirs = db_.deviceList(to, true);
    if (!peerKeysMatch(m->envelope, theirs.reachable, theirs.found ? theirs.version : 0)) {
        refuse(*r, m->sendId, from, to, QStringLiteral("DEVICES_CHANGED"), theirs.found ? std::optional<quint32>(theirs.version) : std::nullopt);
        return Handled::Taken;
    }
    if (theirs.reachable.isEmpty()) {
        refuse(*r, m->sendId, from, to, QStringLiteral("NO_DEVICES"));
        return Handled::Taken;
    }

    // Taken before (its acknowledgement lost): its receipt again, before anything of its files is looked at (17g-3).
    if (store_.seen(r->linkId, m->id)) {
        receipt(*r, m->sendId, from, to);
        return Handled::Taken;
    }

    // The files it names: pushed before it, all there whole (17g-3).
    QStringList fresh;
    if (!m->files.isEmpty()) {
        if (const QString error = checkFiles(*r, *m, &fresh); !error.isEmpty()) {
            if (error == QLatin1String("RETRY")) return Handled::Retry;
            refuse(*r, m->sendId, from, to, error);
            return Handled::Taken;
        }
    }

    // Held for a member who keeps a mailbox, else live only.
    const bool mailboxOn = db_.getDmMailboxPreference(to);
    const QString sendId = b64(m->sendId);

    // A member who blocked the sender gets nothing; every answer above was the one an unblocked member gives, and so is
    // this one: delivered where it would have reached them, the refusal it would have had where not (17g-3).
    if (store_.memberBlocked(to, r->linkId, from)) {
        bool reachable = mailboxOn || !m->edit.isEmpty();
        for (const Key& k : m->envelope.keys)
            if (!reachable && host_.connected && host_.connected(to, k.deviceId)) reachable = true;
        if (attachments_)
            for (const QString& id : fresh) attachments_->discard(id);
        if (store_.markSeen(r->linkId, m->id) == Delivered::Failed) return Handled::Retry;
        if (reachable) receipt(*r, m->sendId, from, to);
        else refuse(*r, m->sendId, from, to, QStringLiteral("RECIPIENT_OFFLINE_NO_MAILBOX"));
        return Handled::Taken;
    }

    // Parked for the member's devices, an orphan's life until the message is held.
    if (!fresh.isEmpty()) {
        if (const QString error = parkFiles(*r, *m, fresh); !error.isEmpty()) {
            refuse(*r, m->sendId, from, to, error);
            return Handled::Taken;
        }
    }
    const auto dropFiles = [&] {
        if (attachments_)
            for (const QString& id : fresh) attachments_->remove(id);
    };
    std::vector<RemoteControl> controls;
    std::vector<RemoteMessage> messages;
    for (const Key& k : m->envelope.keys) {
        if (!m->edit.isEmpty()) {
            const QJsonObject payload{ {"fromServer", r->server}, {"alias", r->alias}, {"fromUserId", QString::number(from)},
                                       {"fromDeviceId", m->fromDeviceId}, {"messageId", m->edit},
                                       {"timestamp", QString::number(m->timestampMs)}, {"body", m->envelope.bodyJson()},
                                       {"key", k.toJson()}, {"sendId", sendId} };
            controls.push_back(RemoteControl{ to, k.deviceId, m->fromDeviceId, QStringLiteral("EDIT"), payload, 0 });
        } else {
            messages.push_back(RemoteMessage{ to, k.deviceId, m->fromDeviceId, m->envelope.bodyCiphertext, m->envelope.bodyNonce,
                                              m->timestampMs, k, sendId, 0 });
        }
    }

    std::vector<RemoteControl> heldControls = mailboxOn ? controls : std::vector<RemoteControl>{};
    std::vector<RemoteMessage> heldMessages = mailboxOn ? messages : std::vector<RemoteMessage>{};
    switch (store_.deliver(r->linkId, m->id, from, heldControls, heldMessages)) {
        case Delivered::Duplicate:
            // Taken before (its acknowledgement lost): its receipt again, the same as then.
            receipt(*r, m->sendId, from, to);
            return Handled::Taken;
        case Delivered::Skipped:
            dropFiles();
            return Handled::Dropped;
        case Delivered::Failed:
            // Kept with their orphan's day: the item comes again and finds them.
            return Handled::Retry;
        case Delivered::Done:      break;
    }

    bool reached = false;
    bool full = false;
    if (!m->edit.isEmpty()) {
        if (attachments_ && !fresh.isEmpty()) attachments_->extendParked(fresh, QDateTime::currentDateTimeUtc().addSecs(kDmFileLifetimeSecs));
        for (std::size_t i = 0; i < controls.size(); ++i) pushControl(mailboxOn ? heldControls[i] : controls[i], MAGIC_DM_MESSAGE_EDIT_RECEIVE);
        // An edit is told as taken, as a local one is: what it changes was delivered before.
        receipt(*r, m->sendId, from, to);
        return Handled::Taken;
    }

    for (std::size_t i = 0; i < messages.size(); ++i) {
        const RemoteMessage& msg = mailboxOn ? heldMessages[i] : messages[i];
        if (mailboxOn && msg.rowId == 0) full = true;
        if (pushMessage(*r, from, msg) || msg.rowId != 0) reached = true;
    }

    // Held or pushed: its files live as a DM file does. Neither: refused, and its files go with it.
    if (reached) {
        if (attachments_ && !fresh.isEmpty()) attachments_->extendParked(fresh, QDateTime::currentDateTimeUtc().addSecs(kDmFileLifetimeSecs));
        receipt(*r, m->sendId, from, to);
    } else {
        dropFiles();
        refuse(*r, m->sendId, from, to, !mailboxOn ? QStringLiteral("RECIPIENT_OFFLINE_NO_MAILBOX")
                                                   : (full ? QStringLiteral("MAILBOX_FULL") : QStringLiteral("SERVER_ERROR")));
    }
    return Handled::Taken;
}

bool PlexusDm::pushControl(const RemoteControl& c, quint32 magic) {
    if (!host_.toDevice || magic == 0) return false;
    return host_.toDevice(c.toUserId, c.toDeviceId, magic, 0, c.rowId != 0 ? withMailboxRow(c.payload, c.rowId, "controls") : c.payload);
}

bool PlexusDm::pushMessage(const Route& route, uint64_t fromUserId, const RemoteMessage& m) {
    if (!host_.toDevice) return false;
    QJsonObject frame = remoteReceiveFrame(route.server, route.alias, fromUserId, m.fromDeviceId, m.timestampMs,
                                           QJsonObject{ {"ciphertext", m.ciphertext}, {"nonce", m.nonce} }, m.key.toJson(), m.sendId);
    if (m.rowId != 0) frame = withMailboxRow(frame, m.rowId, "messages");
    return host_.toDevice(m.toUserId, m.toDeviceId, MAGIC_DM_MESSAGE_RECEIVE, 0, frame);
}

PlexusDm::Handled PlexusDm::onDone(const Item& item) {
    QByteArray id;
    const auto receipts = parseDone(item.body, &id);
    const auto r = routeOf(item);
    if (!receipts || !r) return Handled::Dropped;
    if (!spend(receiptsPerLink_, QString::number(r->linkId))) return Handled::Dropped;

    switch (store_.markSeen(r->linkId, id)) {
        case Delivered::Duplicate:
        case Delivered::Skipped:   return Handled::Taken;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    // Only for a send this server queued for that pair and has no answer for yet, in a conversation its member began or
    // accepted: anything else, made up or late, becomes no status.
    for (const Receipt& rc : *receipts) {
        if (!receiptsAllowed(store_.pair(rc.fromUserId, r->linkId, rc.toUserId)) || !store_.takeSent(r->linkId, rc.sendId, rc.fromUserId, rc.toUserId))
            continue;
        status(*r, rc.fromUserId, rc.toUserId, rc.sendId, QStringLiteral("delivered"));

        // The files it carried are no longer kept for a Retry: they go once the sender's own devices have them.
        if (attachments_) attachments_->pushAnswered(r->linkId, rc.fromUserId, b64(rc.sendId), true);
    }
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onRefused(const Item& item) {
    const auto refused = RefusedItem::parse(item.body);
    const auto r = routeOf(item);
    if (!refused || !r) return Handled::Dropped;
    if (!spend(receiptsPerLink_, QString::number(r->linkId))) return Handled::Dropped;

    switch (store_.markSeen(r->linkId, refused->id)) {
        case Delivered::Duplicate:
        case Delivered::Skipped:   return Handled::Taken;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Done:      break;
    }

    if (receiptsAllowed(store_.pair(refused->fromUserId, r->linkId, refused->toUserId))
        && store_.takeSent(r->linkId, refused->sendId, refused->fromUserId, refused->toUserId)) {
        status(*r, refused->fromUserId, refused->toUserId, refused->sendId, QStringLiteral("refused"), refused->error, refused->listVersion);
        // The files it carried stay for a Retry, no longer waiting for this send.
        if (attachments_) attachments_->pushAnswered(r->linkId, refused->fromUserId, b64(refused->sendId), false);
    }
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onDevChange(const Item& item) {
    const auto d = DevChangeItem::parse(item.body);
    const auto r = routeOf(item);
    if (!d || !r) return Handled::Dropped;

    // Only to members who talk with that person: the list the other server sent is a hint, never trusted.
    QSet<uint64_t> partners = store_.acceptedMembers(r->linkId, d->fromUserId);
    if (operatorBlockedRoute(*r, d->fromUserId)) partners.clear();
    partners.subtract(store_.membersBlocking(r->linkId, d->fromUserId));
    QSet<uint64_t> told;
    for (const uint64_t member : d->toUserIds)
        if (partners.contains(member)) told.insert(member);
    if (!told.isEmpty() && host_.toAccounts)
        host_.toAccounts(told, MAGIC_DEVICE_LIST_CHANGED, QJsonObject{ {"server", r->server}, {"alias", r->alias},
                                                                      {"userId", QString::number(d->fromUserId)},
                                                                      {"version", static_cast<qint64>(d->version)} });
    return Handled::Taken;
}

// --- Heads ----------------------------------------------------------------------------------------------

bool PlexusDm::heardHead(const Route& route, const Sth& heard, const std::optional<QList<QByteArray>>& proofFromHeld,
                         uint64_t proofFrom) {
    const Heads held = store_.heads(route.linkId);
    if (held.forked()) return false;

    switch (headStep(held.current, heard)) {
        case HeadStep::Same:
        case HeadStep::Older:
            return true;

        case HeadStep::Adopt:
            store_.saveCurrent(route.linkId, heard);
            return true;

        case HeadStep::Contradicts:
            forked(route, *held.current, heard);
            return false;

        case HeadStep::AskProof:
            break;
    }

    // Larger: kept when the proof that came with it carries the held head to it; a proof that does not is a fork.
    if (proofFromHeld && proofFrom == held.current->size) {
        if (!consistent(*held.current, heard, *proofFromHeld)) {
            forked(route, *held.current, heard);
            return false;
        }
        store_.saveCurrent(route.linkId, heard);
        return true;
    }

    // Without one: asked for, and kept once it comes.
    ConsItem c;
    c.id = newId();
    c.from = held.current->size;
    c.to = heard.size;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        HeadState& s = heads_[route.linkId];
        if (s.heard && s.heard->size >= heard.size) return true;
        s.heard = heard;
        s.questionId = c.id;
        s.askedAtMs = steadyNowMs();
        s.attempts = 1;
    }
    enqueue(route, kind::ConsQ, c.questionBody(), kHeadTtlMs);
    return true;
}

void PlexusDm::forked(const Route& route, const Sth& held, const Sth& heard) {
    bool first = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        first = !forked_.contains(route.linkId);
        forked_.insert(route.linkId);
        heads_[route.linkId].heard.reset();
    }
    store_.saveFork(route.linkId, held, heard);
    if (!first) return;

    qWarning().noquote() << "plexus: the key log of linked server" << route.alias << "contradicts itself (heads of size" << held.size
                         << "and" << heard.size << "do not fit together): key fetches from it are refused from now on";
    if (host_.audit)
        host_.audit(model::audit::PlexusPeerLogForked,
                    QJsonObject{ {"alias", route.alias}, {"fingerprint", plexus::formatFingerprint(route.fingerprint)},
                                 {"reason", QStringLiteral("contradiction")},
                                 {"heldSize", static_cast<qint64>(held.size)}, {"heardSize", static_cast<qint64>(heard.size)} });
    if (host_.peersChanged) host_.peersChanged();
}

void PlexusDm::setUnproven(const Route& route, bool unproven) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (unproven_.contains(route.linkId) == unproven) return;
        if (unproven) unproven_.insert(route.linkId);
        else unproven_.remove(route.linkId);
    }

    if (unproven) {
        qWarning().noquote() << "plexus: linked server" << route.alias << "never proved its larger key log head extends the one held:"
                             << "key fetches from it are refused until it does";
        if (host_.audit)
            host_.audit(model::audit::PlexusPeerLogForked, QJsonObject{ {"alias", route.alias}, {"reason", QStringLiteral("unproven")},
                                                                        {"fingerprint", plexus::formatFingerprint(route.fingerprint)} });
    }
    if (host_.peersChanged) host_.peersChanged();
}

PlexusDm::Handled PlexusDm::onHead(const Item& item) {
    const auto heard = parseHead(item.body);
    const auto r = routeOf(item);
    if (!heard || !r) return Handled::Dropped;

    // Signed by the key pinned for that server, or nothing.
    if (!sthSigned(r->peerKey, *heard)) return Handled::Dropped;

    heardHead(*r, *heard, std::nullopt, 0);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onConsQuestion(const Item& item) {
    const auto c = ConsItem::parse(item.body, false);
    const auto r = routeOf(item);
    if (!c || !r) return Handled::Dropped;

    // Only between heads this server signed; past its latest, refused, which the asker reads as it must.
    ConsItem answerItem = *c;
    const uint64_t latest = keyLog_ ? keyLog_->latestHead().size : 0;
    if (c->to <= latest) answerItem.proof = proofBetween(keyLog_, c->from, c->to);
    enqueue(*r, kind::Cons, answerItem.answerBody(), kHeadTtlMs);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onConsAnswer(const Item& item) {
    const auto c = ConsItem::parse(item.body, true);
    const auto r = routeOf(item);
    if (!c || !r) return Handled::Dropped;

    // A member's question: answered as the other server answered it.
    std::optional<Pending> asked;
    std::optional<Sth> heard;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.constFind(c->id);
        if (it != pending_.constEnd() && it->linkId == r->linkId && it->consistency) {
            asked = *it;
            pending_.remove(c->id);
            if (--pendingPerUser_[asked->question.userId] <= 0) pendingPerUser_.remove(asked->question.userId);
        } else {
            HeadState& s = heads_[r->linkId];
            if (s.heard && s.questionId == c->id) {
                heard = s.heard;
                s.heard.reset();
                s.questionId.clear();
            }
        }
    }

    if (asked) {
        if (c->from != asked->from || c->to != asked->to) {
            fail(*asked, QStringLiteral("SERVER_ERROR"));
        } else if (!c->proof) {
            fail(*asked, QStringLiteral("OUT_OF_RANGE"));
        } else {
            answer(*asked, 0, QJsonObject{ {"status", "success"}, {"from", static_cast<qint64>(c->from)},
                                                {"to", static_cast<qint64>(c->to)}, {"proof", proofJson(*c->proof)} });
        }
        return Handled::Taken;
    }
    if (!heard) return Handled::Dropped;

    // The proof for a head heard before: it carries the held head to it, or the two contradict each other.
    const auto held = store_.heads(r->linkId).current;
    if (!held || c->from != held->size || c->to != heard->size) return Handled::Taken;
    if (c->proof && consistent(*held, *heard, *c->proof)) {
        store_.saveCurrent(r->linkId, *heard);
        setUnproven(*r, false);
    } else {
        forked(*r, *held, *heard);
    }
    return Handled::Taken;
}

// --- Timers ---------------------------------------------------------------------------------------------

void PlexusDm::onExpired(const PlexusLinks::Expired& e) {
    const auto r = route(e.link);

    // A key or consistency question: its asker is told the other server did not answer.
    if (e.kind == kind::Keys || e.kind == kind::ConsQ) {
        const auto o = objectIn(e.body);
        const auto id = o ? idIn(o->value(QLatin1String("id"))) : std::nullopt;
        if (!id) return;
        std::optional<Pending> p;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = pending_.constFind(*id);
            if (it != pending_.constEnd()) {
                p = *it;
                pending_.remove(*id);
                if (--pendingPerUser_[p->question.userId] <= 0) pendingPerUser_.remove(p->question.userId);
            }
        }
        if (p) fail(*p, QStringLiteral("PEER_UNREACHABLE"));
        return;
    }

    if (!r) return;

    // A send: "not sent", held for its sender, and kept as one waiting for an answer: a later done (an acknowledgement
    // lost on the way) clears it.
    if (const auto send = sendOf(e.kind, e.body); send && store_.hasSent(r->linkId, std::get<2>(*send), std::get<0>(*send), std::get<1>(*send))) {
        // Its files keep waiting for it: a done that comes late (an acknowledgement lost) still lets them go.
        status(*r, std::get<0>(*send), std::get<1>(*send), std::get<2>(*send), QStringLiteral("expired"));
    }
}

std::optional<std::tuple<uint64_t, uint64_t, QByteArray>> PlexusDm::sendOf(const QString& itemKind, const QByteArray& body) {
    if (itemKind == kind::Message) {
        if (const auto m = MessageItem::parse(body)) return std::make_tuple(m->fromUserId, m->toUserId, m->sendId);
    } else if (itemKind == kind::Request) {
        if (const auto req = RequestItem::parse(body); req && req->first)
            return std::make_tuple(req->fromUserId, req->toUserId, req->first->sendId);
    }
    return std::nullopt;
}

void PlexusDm::linkDropping(quint64 linkId) {
    // Noted while they are still there: told of once the link went or took its new key, under the server they were sent to.
    const auto shown = label(linkId);
    if (!shown) return;
    auto sends = store_.sentFor(linkId, 100000);
    std::lock_guard<std::mutex> lock(mutex_);
    dropping_[linkId] = { *shown, std::move(sends) };
}

void PlexusDm::tick() {
    const qint64 now = steadyNowMs();

    // Questions past their wait: the other server did not answer in time.
    std::vector<Pending> late;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->deadlineMs > now) {
                ++it;
                continue;
            }
            late.push_back(*it);
            if (--pendingPerUser_[it->question.userId] <= 0) pendingPerUser_.remove(it->question.userId);
            it = pending_.erase(it);
        }
    }
    for (const Pending& p : late) fail(p, QStringLiteral("PEER_UNREACHABLE"));

    // Proofs asked for and not answered: asked again, three times; after that the head stays unproven (refused like a
    // fork) and is asked about every two minutes until a proof comes.
    std::vector<std::pair<quint64, ConsItem>> reask;
    std::vector<quint64> silent;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [linkId, st] : heads_) {
            if (!st.heard || now - st.askedAtMs < kConsWaitMs) continue;
            if (st.attempts >= kConsAttempts && !unproven_.contains(linkId)) silent.push_back(linkId);
            ConsItem c;
            c.id = newId();
            c.to = st.heard->size;
            st.questionId = c.id;
            st.askedAtMs = now;
            st.attempts += 1;
            reask.emplace_back(linkId, c);
        }
    }
    for (auto& [linkId, c] : reask) {
        const auto shown = label(linkId);
        if (!shown) continue;
        const auto r = route(QByteArray::fromHex(shown->first.toLatin1()));
        const auto held = store_.heads(linkId).current;
        if (!r || !held || held->size >= c.to) continue;
        c.from = held->size;
        enqueue(*r, kind::ConsQ, c.questionBody(), kHeadTtlMs);
    }
    for (const quint64 linkId : silent) {
        const auto shown = label(linkId);
        if (const auto r = shown ? route(QByteArray::fromHex(shown->first.toLatin1())) : std::nullopt) setUnproven(*r, true);
    }

    // This server's head to each linked server: when a link comes up, when the log grew (once a minute at most), and every ten minutes.
    const KeyLog::Head head = keyLog_ ? keyLog_->latestHead() : KeyLog::Head{};
    for (const PlexusLinks::Peer& p : links_.peers()) {
        const bool up = p.up && p.features.contains(plexus::kFeatureDm);
        bool send = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            HeadState& s = heads_[p.linkId];
            if (up && head.size > 0) {
                const bool due = !s.wasUp || s.sentAtMs == 0 || now - s.sentAtMs >= kHeadMaxGapMs
                              || (s.sentSize != head.size && now - s.sentAtMs >= kHeadMinGapMs);
                if (due) {
                    s.sentSize = head.size;
                    s.sentAtMs = now;
                    send = true;
                }
            }
            s.wasUp = up;
        }
        if (!send) continue;

        Sth sth{ head.size, head.root, head.timestampMs, head.signature };
        links_.enqueueWithTtl(p.fingerprint, kind::Head, headBody(newId(), sth), kHeadTtlMs);
    }

    // 17g-3: profiles that changed and waited for their link's five minutes; the server's own profile to a link that came up.
    tickPeople(now);

    // Item ids older than any queue keeps an item, once an hour.
    bool prune = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (now - lastPruneMs_ >= kPruneEveryMs) {
            lastPruneMs_ = now;
            prune = true;
        }
    }
    if (prune) {
        // Never before the queue could still hold an item: its id, and a send waiting for an answer, outlive it by a day.
        const qint64 before = wallNowMs() - links_.queueTtlMs() - kKeepPastQueueMs;
        store_.pruneSeen(before);
        store_.pruneSent(before);

        // Requests from other servers nobody answered in kPendingRemoteRequestMs (17g-7).
        store_.pruneRemoteRequests(wallNowMs() - kPendingRemoteRequestMs);
    }
}

void PlexusDm::peersChanged() {
    if (host_.peersChanged) host_.peersChanged();
}

void PlexusDm::linkDropped(quint64 linkId, bool removed) {
    std::vector<Pending> gone;
    std::optional<std::pair<std::pair<QString, QString>, std::vector<Store::Sent>>> sends;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        heads_.erase(linkId);
        forked_.remove(linkId);
        unproven_.remove(linkId);
        if (const auto it = dropping_.find(linkId); it != dropping_.end()) {
            sends = std::move(it->second);
            dropping_.erase(it);
        }
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->linkId != linkId) {
                ++it;
                continue;
            }
            gone.push_back(*it);
            if (--pendingPerUser_[it->question.userId] <= 0) pendingPerUser_.remove(it->question.userId);
            it = pending_.erase(it);
        }
    }
    for (const Pending& p : gone) fail(p, QStringLiteral("NOT_LINKED"));

    // What the server behind it pushed here is not the new one's, nor anyone's once it is gone (17g-3).
    if (attachments_) attachments_->purgeRemote(linkId);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        serverProfileSent_.erase(linkId);
        upSince_.erase(linkId);
        for (auto it = profileDue_.begin(); it != profileDue_.end();) it = it->first.first == linkId ? profileDue_.erase(it) : std::next(it);
        for (auto it = profileSentAt_.begin(); it != profileSentAt_.end();) it = it->first.first == linkId ? profileSentAt_.erase(it) : std::next(it);
    }

    // Every send that had no answer yet: refused, under the server it was sent to.
    if (!sends) return;
    Route old;
    old.server = sends->first.first;
    old.alias = sends->first.second;
    const QString error = removed ? QStringLiteral("NOT_LINKED") : QStringLiteral("KEY_CHANGED");
    for (const Store::Sent& sent : sends->second)
        status(old, sent.fromUserId, sent.toUserId, sent.sendId, QStringLiteral("refused"), error);
}

}
