#include "PlexusLinks.h"

#include "PlexusAddress.h"
#include "PlexusWire.h"
#include "UserDatabase.h"
#include "../model/AuditEntry.h"
#include "../network/SecureProtocol.h"
#include "../network/ServerIdentity.h"
#include "../utils/CoreUtils.h"
#include "../utils/dotenv.h"

#include <sodium.h>
#include <unistd.h>

#include <QDateTime>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>

#include <algorithm>

namespace synapsys::services {

using namespace plexus;

namespace {
    /** @brief Most test items and expiries kept for the test to read. */
    constexpr std::size_t kTestKept = 1000;

    /** @brief Most hello exchanges waiting for their confirm; past it the oldest is cut. */
    constexpr std::size_t kMaxPendingHellos = 64;

    /** @brief Items read from a queue in one go, and expired items taken out in one go. */
    constexpr int kPumpBatch = 16;
    constexpr int kExpiryBatch = 64;

    /** @brief How often the tick runs when nothing wakes it. */
    constexpr int kTickMs = 250;

    /** @brief The expiry sweep's interval, and under test hooks. */
    constexpr qint64 kSweepEveryMs = 60000;
    constexpr qint64 kTestSweepEveryMs = 1000;

    /** @brief The backoff under test hooks: 1 s doubling to 4 s. */
    constexpr qint64 kTestBackoffBaseMs = 1000;
    constexpr qint64 kTestBackoffCapMs = 4000;

    /** @brief How many times one item may be refused for now before it is dropped, so it cannot stop its queue. */
    constexpr int kRetriesBeforeDrop = 3;

    /** @brief How long a connection that is up may stay silent after a PING before a newer one takes over. */
    constexpr qint64 kChallengeMs = 5000;

    /** @brief Most dials at once, and the longest stop() waits for them. */
    constexpr int kMaxDials = 4;
    constexpr int kDialStopWaitMs = 3000;

    /** @brief Most kinds logged as unknown, once each. */
    constexpr int kMaxUnknownKindsLogged = 64;

    /** @brief While a call is live, queued items wait until less than this is sealed and not yet written (17g-4). */
    constexpr std::size_t kLiveLowWaterBytes = 256 * 1024;

    /** @brief The share of the live lane's budget this side keeps to when sending, so it never strikes the other. */
    constexpr double kLivePaceShare = 0.8;

    qint64 wallMs() { return QDateTime::currentMSecsSinceEpoch(); }

    double unitRandom() { return static_cast<double>(randombytes_uniform(1000000)) / 1000000.0; }

    /** @brief What a frame of @p bodyBytes costs on a link, about: the body in base64 and the rest of the JSON. */
    qint64 wireCost(qint64 bodyBytes) { return (bodyBytes + 2) / 3 * 4 + 128; }

    int clampedEnv(const char* key, int fallback, int low, int high) {
        return std::clamp(dotenv::config.get<int>(key, fallback), low, high);
    }
}

/**
 * @struct PlexusLinks::Link
 * @brief One link: its row as memory holds it, and what its connections are doing.
 */
struct PlexusLinks::Link {
    LinkRow row;

    QString runtime = QStringLiteral("connecting");  ///< When not up: connecting, unreachable or waiting.
    std::shared_ptr<Session> active;                 ///< The connection items go on, once up.
    bool dialing = false;
    qint64 nextDialMs = 0;                           ///< Steady clock.
    int failures = 0;                                ///< Failed dials since the last success.
    int peerMaxAttachmentMb = 0;

    std::shared_ptr<Session> challenger;             ///< A newer connection waiting to see whether the active one still answers.
    qint64 challengeSince = 0;                       ///< When it came, on the steady clock.

    InboundLimiter limiter;
    StrikeCounter strikes;

    quint64 retrySeq = 0;                            ///< The item its handler last said Retry to, and how often.
    int retryCount = 0;

    // The live lane (17g-4): its budgets each way, whether a call is live, and the connection its frames went on.
    TokenBucket liveInFrames{ plexuscall::kLiveFramesPerSecond * kBurstSeconds, plexuscall::kLiveFramesPerSecond, 1000 };
    TokenBucket liveInBytes{ plexuscall::kLiveBytesPerMinute, plexuscall::kLiveBytesPerMinute, 60000 };
    TokenBucket liveOutFrames{ plexuscall::kLiveFramesPerSecond * kBurstSeconds * kLivePaceShare,
                               plexuscall::kLiveFramesPerSecond * kLivePaceShare, 1000 };
    TokenBucket liveOutBytes{ plexuscall::kLiveBytesPerMinute * kLivePaceShare, plexuscall::kLiveBytesPerMinute * kLivePaceShare, 60000 };
    // The hub lane (17g-5): a budget of its own each way, apart from the calls'.
    TokenBucket hubInFrames{ kHubLiveFramesPerSecond * kBurstSeconds, kHubLiveFramesPerSecond, 1000 };
    TokenBucket hubInBytes{ static_cast<double>(kHubLiveBytesPerMinute), static_cast<double>(kHubLiveBytesPerMinute), 60000 };
    TokenBucket hubOutFrames{ kHubLiveFramesPerSecond * kBurstSeconds * kLivePaceShare, kHubLiveFramesPerSecond * kLivePaceShare, 1000 };
    TokenBucket hubOutBytes{ kHubLiveBytesPerMinute * kLivePaceShare, kHubLiveBytesPerMinute * kLivePaceShare, 60000 };
    // Hub files (17g-6b): a budget of their own each way, beside the hub lane's.
    TokenBucket fileInFrames{ kHubFileFramesPerSecond * kBurstSeconds, kHubFileFramesPerSecond, 1000 };
    TokenBucket fileInBytes{ static_cast<double>(kHubFileBytesPerMinute), static_cast<double>(kHubFileBytesPerMinute), 60000 };
    TokenBucket fileOutFrames{ kHubFileFramesPerSecond * kBurstSeconds * kLivePaceShare, kHubFileFramesPerSecond * kLivePaceShare, 1000 };
    TokenBucket fileOutBytes{ kHubFileBytesPerMinute * kLivePaceShare, kHubFileBytesPerMinute * kLivePaceShare, 60000 };
    bool callsLive = false;
    qint64 lastPingMs = 0;                           ///< Steady clock: the last PING while a call is live.
    quint64 activeGen = 0;                           ///< Moves on whenever another connection becomes the active one.
    quint64 liveGen = 0;                             ///< Tick thread: activeGen and the active connection as the live reset hook last saw them.
    const void* liveSeen = nullptr;

    // Media (17g-4): what the other server announced, and whether this server's own is to be sent.
    plexuscall::Media media;
    bool mediaDue = false;

    // 17g-7: changes of its media within a budget (one past it is held and taken when the budget refills, the latest
    // only), the churn that strikes it, and the addresses its proved connections came from or went to (the relay
    // sends only to announced addresses among them).
    TokenBucket mediaChanges{ plexuscall::kMediaChangeBurst, plexuscall::kMediaChangesPerHour, 3600 * 1000 };
    std::optional<plexuscall::Media> mediaHeld;
    qint64 mediaMinuteMs = 0;
    int mediaMinuteChanges = 0;
    QStringList seenAddresses;

    // The sender, on the active connection. Its pace is made once and kept across connections (17g-7).
    quint64 lastSentSeq = 0;
    std::deque<Inflight> inflight;
    qint64 inflightBytes = 0;
    bool jumpNext = true;
    TokenBucket paceFrames;
    TokenBucket paceBytes;
    bool paceShaped = false;

    QueueStats queue;
    bool oldestStale = false;
    quint64 generation = 0;  ///< Moved on around every deleteOwned(): items read before it are not sent.

    bool removed = false;
    bool dirty = false;      ///< The row changed in memory and is to be saved.

    std::mutex rowMutex;
    std::mutex rxMutex;
};

PlexusLinks::Config PlexusLinks::Config::fromEnv() {
    Config c;
    c.maxLinks = clampedEnv("MAX_PLEXUS_LINKS", kDefaultMaxLinks, 1, kMaxLinksCeiling);
    c.queueMaxItems = clampedEnv("PLEXUS_QUEUE_MAX_ITEMS", kDefaultQueueMaxItems, 1, kQueueMaxItemsCeiling);
    c.queueMaxBytes = static_cast<qint64>(clampedEnv("PLEXUS_QUEUE_MAX_MB", kDefaultQueueMaxMb, 1, kQueueMaxMbCeiling)) * 1024 * 1024;
    c.ttlMs = static_cast<qint64>(clampedEnv("PLEXUS_QUEUE_TTL_HOURS", kDefaultQueueTtlHours, 1, kQueueTtlHoursCeiling)) * 3600 * 1000;
    c.linkRate = clampedEnv("PLEXUS_LINK_RATE", kDefaultLinkRate, 1, kLinkRateCeiling);
    // Never below what the largest item takes, or it could never be sent.
    c.bytesPerMinute = static_cast<qint64>(clampedEnv("PLEXUS_LINK_MB_PER_MIN", kDefaultLinkMbPerMin, 8, kLinkMbPerMinCeiling)) * 1024 * 1024;
    c.testHooks = dotenv::config.get<int>("PLEXUS_TEST_HOOKS", 0) == 1;
    c.mediaAnyAddress = dotenv::config.get<int>("PLEXUS_MEDIA_ANY_ADDRESS", 0) == 1;
    c.allowPrivate = dotenv::config.get<int>("PLEXUS_ALLOW_PRIVATE", 0) == 1;
    return c;
}

PlexusLinks::PlexusLinks(UserDatabase& database, const network::ServerIdentity& identity, Config config)
    : store_(database), identity_(identity), config_(config) {
    ownKey_ = identity_.publicKeyBytes();
    ownFingerprint_ = fingerprintOf(ownKey_);

    // What the other server says of its calls (17g-4).
    registerKind(plexuscall::kMediaKind, [this](const Item& item) { return receiveMedia(item); });

    // What dial threads may reach of this object, and only while it lives.
    dials_ = std::make_shared<DialShared>();
    dials_->identity = &identity_;
    dials_->ownKey = ownKey_;
    dials_->finish = [this](quint64 linkId, DialOutcome outcome) { finishDial(linkId, std::move(outcome)); };

    // Test hooks: a kind that keeps what it receives, and every expiry, for the test to read.
    if (config_.testHooks) {
        registerKind(QStringLiteral("test/echo"), [this](const Item& item) {
            std::lock_guard<std::mutex> lock(testMutex_);
            testReceived_.push_back(QJsonObject{ {"from", formatFingerprint(item.link)}, {"seq", static_cast<double>(item.seq)},
                                                 {"kind", item.kind}, {"body", QString::fromLatin1(item.body.toBase64())} });
            while (testReceived_.size() > kTestKept) testReceived_.pop_front();
            return Handled::Taken;
        });
        onExpired([this](const Expired& e) {
            QString alias;
            if (const auto link = byFingerprint(e.link)) {
                std::lock_guard<std::mutex> lock(mutex_);
                alias = link->row.alias;
            }
            std::lock_guard<std::mutex> lock(testMutex_);
            testExpired_.push_back(QJsonObject{ {"alias", alias}, {"seq", static_cast<double>(e.seq)}, {"kind", e.kind},
                                                {"body", QString::fromLatin1(e.body.toBase64())} });
            while (testExpired_.size() > kTestKept) testExpired_.pop_front();
        });
    }
}

PlexusLinks::~PlexusLinks() {
    stop();
}

bool PlexusLinks::load(QString* why) {
    std::vector<LinkRow> rows;
    std::vector<BlockedRow> blocked;
    if (!store_.loadLinks(&rows) || !store_.loadBlocked(&blocked)) {
        *why = QStringLiteral("the Plexus tables could not be read");
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const BlockedRow& b : blocked) blocked_[b.fingerprint] = b;

    for (LinkRow& row : rows) {
        if (static_cast<int>(links_.size()) >= kMaxLinksCeiling) break;
        if (row.fingerprint.size() != crypto_generichash_BYTES || row.txEpoch.size() != kEpochBytes) continue;

        auto link = std::make_shared<Link>();
        link->row = std::move(row);
        link->limiter = InboundLimiter(config_.linkRate, config_.bytesPerMinute);
        setPace(*link, 0, 0);
        if (!store_.stats(link->row.id, &link->queue)) link->oldestStale = true;
        links_[link->row.id] = link;
    }
    return true;
}

void PlexusLinks::setAuditSink(AuditSink sink) { audit_ = std::move(sink); }

void PlexusLinks::setChangeListener(std::function<void()> listener) { changeListener_ = std::move(listener); }

void PlexusLinks::setPeersListener(std::function<void()> listener) { peersListeners_.push_back(std::move(listener)); }

void PlexusLinks::setTickHook(std::function<void()> hook) { tickHooks_.push_back(std::move(hook)); }

void PlexusLinks::setLinkDropHook(std::function<void(quint64, bool)> hook) { linkDropHooks_.push_back(std::move(hook)); }

void PlexusLinks::setLinkDroppingHook(std::function<void(quint64)> hook) { linkDroppingHooks_.push_back(std::move(hook)); }

void PlexusLinks::setLinkCutHook(std::function<void(quint64)> hook) { linkCutHooks_.push_back(std::move(hook)); }

void PlexusLinks::linkCut(quint64 linkId) {
    if (linkId == 0) return;
    for (const auto& hook : linkCutHooks_) {
        try {
            hook(linkId);
        } catch (const std::exception& e) {
            qWarning() << "plexus: a link cut hook failed:" << e.what();
        }
    }
}

void PlexusLinks::start(Adopter adopter) {
    if (running_.exchange(true) || gone_.load()) return;
    adopter_ = std::move(adopter);
    stopping_.store(false);
    tick_ = std::thread([this] { tickLoop(); });
}

void PlexusLinks::stop() {
    stopping_.store(true);
    dials_->stopping.store(true);
    if (running_.exchange(false)) {
        wake();
        if (tick_.joinable()) tick_.join();
    }

    // Dials see the flag within a quarter second, except one inside getaddrinfo(): waited for a while, then left
    // to end on its own. Once alive is false, none reaches this object or the identity again (DialShared).
    {
        std::unique_lock<std::mutex> lock(dials_->mutex);
        dials_->done.wait_for(lock, std::chrono::milliseconds(kDialStopWaitMs), [this] { return dials_->running == 0; });
        dials_->alive = false;
    }

    // Every connection cut; the reactor tears them down as it stops.
    std::vector<std::shared_ptr<Session>> cut;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, link] : links_) {
            if (link->active) cut.push_back(link->active);
            if (link->challenger) cut.push_back(link->challenger);
        }
        for (const auto& weak : pendingHellos_)
            if (auto s = weak.lock()) cut.push_back(s);
        pendingHellos_.clear();
    }
    for (const auto& s : cut) s->close();
}

void PlexusLinks::stopForGood() {
    gone_.store(true);
    stopping_.store(true);
    dials_->stopping.store(true);

    // Without waiting for anything: the shutdown that follows stops the threads (stop()).
    std::vector<std::shared_ptr<Session>> cut;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, link] : links_) {
            if (link->active) cut.push_back(link->active);
            if (link->challenger) cut.push_back(link->challenger);
        }
        for (const auto& weak : pendingHellos_)
            if (auto s = weak.lock()) cut.push_back(s);
    }
    for (const auto& s : cut) s->close();
    wake();
}

// --- The operator's actions --------------------------------------------------------------------------

QString PlexusLinks::add(const QString& aliasText, const QString& addressText, const QString& fingerprintText, uint64_t actor) {
    const QString alias = normalizedAlias(aliasText);
    if (!validAlias(alias)) return QStringLiteral("ALIAS_INVALID");

    const QString address = addressText.trimmed();
    if (!Address::parse(address)) return QStringLiteral("ADDRESS_INVALID");

    const auto fingerprint = parseFingerprint(fingerprintText);
    if (!fingerprint) return QStringLiteral("FINGERPRINT_INVALID");
    if (sameFingerprint(*fingerprint, ownFingerprint_)) return QStringLiteral("OWN_SERVER");
    if (gone_.load()) return QStringLiteral("SERVER_ERROR");

    std::lock_guard<std::mutex> op(opMutex_);

    // Checked again under the lock the add itself is made under.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (blocked_.count(*fingerprint)) return QStringLiteral("BLOCKED");
        for (const auto& [id, link] : links_) {
            if (sameFingerprint(link->row.fingerprint, *fingerprint)) return QStringLiteral("ALREADY_LINKED");
            if (link->row.alias == alias) return QStringLiteral("ALIAS_TAKEN");
        }
        if (static_cast<int>(links_.size()) >= config_.maxLinks) return QStringLiteral("TOO_MANY_LINKS");
    }

    auto link = std::make_shared<Link>();
    LinkRow& row = link->row;
    row.id = generateSnowflake();
    row.fingerprint = *fingerprint;
    row.alias = alias;
    row.address = address;
    row.state = QStringLiteral("connecting");
    row.stateSinceMs = wallMs();
    row.txEpoch = randomBytes(kEpochBytes);
    row.txNextSeq = 1;
    row.createdAtMs = row.stateSinceMs;
    link->limiter = InboundLimiter(config_.linkRate, config_.bytesPerMinute);
    setPace(*link, 0, 0);

    if (!store_.insertLink(row)) return QStringLiteral("SERVER_ERROR");

    {
        std::lock_guard<std::mutex> lock(mutex_);
        links_[row.id] = link;
        changed_ = true;
        peersChanged_ = true;
    }

    audit(actor, model::audit::PlexusLinkAdd, { {"alias", alias}, {"fingerprint", formatFingerprint(*fingerprint)} });
    wake();
    return {};
}

QString PlexusLinks::remove(const QString& aliasText, uint64_t actor) {
    // What is kept for the server behind it is looked at before it goes, outside every lock (17g-2a).
    const auto named = byAlias(normalizedAlias(aliasText));
    if (named)
        for (const auto& hook : linkDroppingHooks_) hook(named->row.id);

    quint64 droppedId = 0;
    const QString error = removeLocked(aliasText, actor, &droppedId);
    if (droppedId != 0)
        for (const auto& hook : linkDropHooks_) hook(droppedId, true);
    linkCut(droppedId);
    return error;
}

QString PlexusLinks::removeLocked(const QString& aliasText, uint64_t actor, quint64* droppedId) {
    std::lock_guard<std::mutex> op(opMutex_);

    const auto link = byAlias(normalizedAlias(aliasText));
    if (!link) return QStringLiteral("NOT_FOUND");

    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        if (!store_.deleteLink(link->row.id)) return QStringLiteral("SERVER_ERROR");
    }

    std::shared_ptr<Session> cut, cutStandby;
    QString alias;
    QByteArray fingerprint;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        link->removed = true;
        cut = std::move(link->active);
        cutStandby = std::move(link->challenger);
        alias = link->row.alias;
        fingerprint = link->row.fingerprint;
        links_.erase(link->row.id);
        changed_ = true;
        peersChanged_ = true;
    }
    if (cut) cut->close();
    if (cutStandby) cutStandby->close();

    // Its conversations, heads and mailbox rows went with its row (cascade); the caller tells 17g-2a, outside the lock.
    *droppedId = link->row.id;

    audit(actor, model::audit::PlexusLinkRemove, { {"alias", alias}, {"fingerprint", formatFingerprint(fingerprint)} });
    wake();
    return {};
}

QString PlexusLinks::setPaused(const QString& aliasText, bool paused, uint64_t actor) {
    std::lock_guard<std::mutex> op(opMutex_);

    const auto link = byAlias(normalizedAlias(aliasText));
    if (!link) return QStringLiteral("NOT_FOUND");

    std::shared_ptr<Session> cut, cutStandby;
    QString alias;
    QByteArray fingerprint;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->row.paused == paused) return {};

        link->row.paused = paused;
        if (paused) {
            cut = std::move(link->active);
            cutStandby = std::move(link->challenger);
            resetSender(*link);
        } else {
            // Resumed by hand: the strikes are forgiven and it is dialed at once.
            link->row.autoPaused = false;
            link->strikes.clear();
            link->failures = 0;
            link->nextDialMs = 0;
        }
        noteState(*link, wallMs());
        alias = link->row.alias;
        fingerprint = link->row.fingerprint;
    }
    if (cut) cut->close();
    if (cutStandby) cutStandby->close();

    if (paused) linkCut(link->row.id);

    // In effect from here, so audited whatever the write does (17g-7): a row that could not be saved stays dirty and
    // is written at the next tick.
    const bool saved = saveRow(link);
    QJsonObject details{ {"alias", alias}, {"fingerprint", formatFingerprint(fingerprint)} };
    if (!saved) details.insert(QStringLiteral("savePending"), true);
    audit(actor, paused ? model::audit::PlexusLinkPause : model::audit::PlexusLinkResume, details);
    if (!saved) qWarning().noquote() << "plexus: link" << alias << "is" << (paused ? "paused" : "resumed") << "but not saved yet; it is tried again";
    wake();
    return {};
}

QString PlexusLinks::approve(const QString& aliasText, const QString& fingerprintText, uint64_t actor) {
    // A new key makes it another server: what is kept for the old one is looked at first, outside every lock (17g-2a).
    const auto named = byAlias(normalizedAlias(aliasText));
    const auto parsed = parseFingerprint(fingerprintText);
    bool takesNewKey = false;
    if (named && parsed) {
        std::lock_guard<std::mutex> lock(mutex_);
        takesNewKey = !named->row.pendingFingerprint.isEmpty() && sameFingerprint(named->row.pendingFingerprint, *parsed)
                   && !sameFingerprint(named->row.fingerprint, *parsed);
    }
    if (takesNewKey)
        for (const auto& hook : linkDroppingHooks_) hook(named->row.id);

    quint64 droppedId = 0;
    const QString error = approveLocked(aliasText, fingerprintText, actor, &droppedId);
    if (droppedId != 0)
        for (const auto& hook : linkDropHooks_) hook(droppedId, false);
    linkCut(droppedId);
    return error;
}

QString PlexusLinks::approveLocked(const QString& aliasText, const QString& fingerprintText, uint64_t actor, quint64* droppedId) {
    std::lock_guard<std::mutex> op(opMutex_);

    const auto link = byAlias(normalizedAlias(aliasText));
    if (!link) return QStringLiteral("NOT_FOUND");

    const auto fingerprint = parseFingerprint(fingerprintText);
    if (!fingerprint) return QStringLiteral("FINGERPRINT_INVALID");

    QString alias;
    QByteArray before;
    QByteArray presented;
    bool keep = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->row.pendingFingerprint.isEmpty()) return QStringLiteral("NOT_KEY_CHANGED");

        // The pinned key again: kept, and the one presented instead forgotten.
        keep = sameFingerprint(link->row.fingerprint, *fingerprint);
        presented = link->row.pendingFingerprint;
        if (!keep && !sameFingerprint(link->row.pendingFingerprint, *fingerprint)) return QStringLiteral("FINGERPRINT_MISMATCH");
        if (sameFingerprint(*fingerprint, ownFingerprint_)) return QStringLiteral("OWN_SERVER");
        if (blocked_.count(*fingerprint)) return QStringLiteral("BLOCKED");
        for (const auto& [id, other] : links_)
            if (other != link && sameFingerprint(other->row.fingerprint, *fingerprint)) return QStringLiteral("ALREADY_LINKED");

        before = link->row.fingerprint;
        alias = link->row.alias;
    }

    // Written first: memory follows only what the database took.
    std::vector<std::shared_ptr<Session>> cut;
    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        LinkRow snapshot;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            snapshot = link->row;
        }
        snapshot.fingerprint = *fingerprint;
        snapshot.pendingFingerprint.clear();
        if (!keep) {
            // Another server: what the old one said of itself is not this one's.
            snapshot.peerKey.clear();
            snapshot.peerMaxFileMb = 0;
            snapshot.peerName.clear();
            snapshot.peerIconHash.clear();
            store_.savePeerIcon(snapshot.id, QByteArray());
        }
        if (!store_.saveLink(snapshot)) return QStringLiteral("SERVER_ERROR");

        // A new key is another server: what was queued for people on the old one is not for it.
        if (!keep && !store_.deleteKinds(snapshot.id, { QStringLiteral("dm/"), QStringLiteral("keylog/") }))
            qWarning().noquote() << "plexus: the direct messages queued for link" << snapshot.alias << "under its old key could not be dropped";

        std::lock_guard<std::mutex> lock(mutex_);
        link->row.fingerprint = *fingerprint;
        link->row.pendingFingerprint.clear();

        // A new key is another server: whatever carried the link under the old one goes, its media addresses too (the
        // relay's allowlist follows at the next tick, and this server's own media goes to the new one at its link-up).
        if (!keep) {
            link->row.peerKey.clear();
            link->row.peerMaxFileMb = 0;
            link->row.peerName.clear();
            link->row.peerIconHash.clear();
            link->media = plexuscall::Media{};
            link->mediaHeld.reset();
            link->seenAddresses.clear();
            if (link->active) cut.push_back(std::move(link->active));
            if (link->challenger) cut.push_back(std::move(link->challenger));
            resetSender(*link);
        }
        link->failures = 0;
        link->nextDialMs = 0;
        noteState(*link, wallMs());
        changed_ = true;
        peersChanged_ = true;
        if (!keep) link->oldestStale = true;
    }
    for (const auto& s : cut) s->close();

    if (!keep) {
        QueueStats stats;
        if (store_.stats(link->row.id, &stats)) {
            std::lock_guard<std::mutex> lock(mutex_);
            link->queue = stats;
            link->oldestStale = false;
        }
        *droppedId = link->row.id;
    }

    if (keep)
        audit(actor, model::audit::PlexusLinkKeyKept,
              { {"alias", alias}, {"fingerprint", formatFingerprint(*fingerprint)}, {"presented", formatFingerprint(presented)} });
    else
        audit(actor, model::audit::PlexusLinkApprove,
              { {"alias", alias}, {"from", formatFingerprint(before)}, {"fingerprint", formatFingerprint(*fingerprint)} });
    wake();
    return {};
}

QString PlexusLinks::setBlocked(const QString& target, bool blocked, uint64_t actor, bool aliasAllowed, QString* shownFingerprint) {
    std::lock_guard<std::mutex> op(opMutex_);

    // A fingerprint, or at the console a link's alias.
    std::optional<QByteArray> fingerprint = parseFingerprint(target);
    QString alias;
    if (!fingerprint && aliasAllowed) {
        if (const auto link = byAlias(normalizedAlias(target))) {
            std::lock_guard<std::mutex> lock(mutex_);
            fingerprint = link->row.fingerprint;
        }
        if (!fingerprint) return QStringLiteral("NOT_FOUND");
    }
    if (!fingerprint) return QStringLiteral("FINGERPRINT_INVALID");
    if (sameFingerprint(*fingerprint, ownFingerprint_)) return QStringLiteral("OWN_SERVER");
    if (shownFingerprint) *shownFingerprint = formatFingerprint(*fingerprint);

    std::shared_ptr<Link> linked = byFingerprint(*fingerprint);
    bool reseal = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto present = blocked_.find(*fingerprint);
        if (blocked == (present != blocked_.end())) {
            if (!blocked) return QStringLiteral("NOT_FOUND");

            // Blocked already on a row that failed its seal at start (17g-7): written and sealed again, nothing else.
            if (present->second.sealed) return {};
            reseal = true;
        }
        if (linked) alias = linked->row.alias;
    }

    if (reseal) {
        const BlockedRow row{ *fingerprint, alias, wallMs() };
        if (!store_.insertBlocked(row)) return QStringLiteral("SERVER_ERROR");
        std::lock_guard<std::mutex> lock(mutex_);
        blocked_[*fingerprint] = row;
        return {};
    }

    if (blocked) {
        const BlockedRow row{ *fingerprint, alias, wallMs() };
        if (!store_.insertBlocked(row)) return QStringLiteral("SERVER_ERROR");
    } else if (!store_.deleteBlocked(*fingerprint)) {
        return QStringLiteral("SERVER_ERROR");
    }

    std::shared_ptr<Session> cut, cutStandby;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (blocked) {
            blocked_[*fingerprint] = BlockedRow{ *fingerprint, alias, wallMs() };
        } else {
            blocked_.erase(*fingerprint);
        }

        if (linked) {
            if (blocked) {
                cut = std::move(linked->active);
                cutStandby = std::move(linked->challenger);
                resetSender(*linked);
            } else {
                linked->failures = 0;
                linked->nextDialMs = 0;
            }
            noteState(*linked, wallMs());
        }

        // Its hellos under way go too.
        if (blocked) {
            for (const auto& weak : pendingHellos_) {
                const auto s = weak.lock();
                if (s && sameFingerprint(s->peerFingerprint, *fingerprint)) s->close();
            }
        }
        changed_ = true;
    }
    if (cut) cut->close();
    if (cutStandby) cutStandby->close();
    if (blocked && linked) linkCut(linked->row.id);

    QJsonObject details{ {"fingerprint", formatFingerprint(*fingerprint)} };
    if (!alias.isEmpty()) details.insert(QStringLiteral("alias"), alias);
    audit(actor, blocked ? model::audit::PlexusServerBlock : model::audit::PlexusServerUnblock, details);
    wake();
    return {};
}

QJsonObject PlexusLinks::describe() const {
    std::lock_guard<std::mutex> lock(mutex_);

    QJsonArray links;
    for (const auto& [id, link] : links_) {
        const LinkRow& r = link->row;
        links.append(QJsonObject{
            {"alias", r.alias},
            {"address", r.address},
            {"fingerprint", formatFingerprint(r.fingerprint)},
            {"state", shownState(*link)},
            {"since", static_cast<double>(r.stateSinceMs)},
            {"lastError", r.lastError},
            {"features", QJsonArray::fromStringList(r.features)},
            {"linkVersion", r.linkVersion},
            {"queued", static_cast<double>(link->queue.count)},
            {"oldestQueuedMs", static_cast<double>(link->queue.count > 0 ? link->queue.oldestCreatedMs : 0)},
            {"paused", r.paused},
            {"autoPaused", r.autoPaused},
            {"pendingFingerprint", r.pendingFingerprint.isEmpty() ? QString() : formatFingerprint(r.pendingFingerprint)},
            {"media", plexuscall::mediaJson(r.features.contains(kFeatureCall) ? link->media : plexuscall::Media{})},
            {"mediaRefused", QJsonArray::fromStringList(r.features.contains(kFeatureCall)
                                 ? plexuscall::refusedAddresses(link->media.ips, link->seenAddresses, config_.mediaAnyAddress)
                                 : QStringList())},
        });
    }

    QJsonArray blocked;
    for (const auto& [fp, b] : blocked_)
        blocked.append(QJsonObject{ {"fingerprint", formatFingerprint(fp)}, {"alias", b.alias}, {"since", static_cast<double>(b.sinceMs)} });

    return QJsonObject{
        {"ownFingerprint", formatFingerprint(ownFingerprint_)},
        {"max", config_.maxLinks},
        {"links", links},
        {"blockedServers", blocked},
    };
}

QStringList PlexusLinks::statusLines(const QString& aliasText) const {
    const QString only = normalizedAlias(aliasText);
    const qint64 now = wallMs();

    const auto ago = [now](qint64 at) {
        const qint64 s = std::max<qint64>(0, (now - at) / 1000);
        if (s < 120) return QStringLiteral("%1s").arg(s);
        if (s < 7200) return QStringLiteral("%1m").arg(s / 60);
        if (s < 172800) return QStringLiteral("%1h").arg(s / 3600);
        return QStringLiteral("%1d").arg(s / 86400);
    };

    QStringList out;
    out << QStringLiteral("Own fingerprint: %1").arg(formatFingerprint(ownFingerprint_));

    std::lock_guard<std::mutex> lock(mutex_);
    if (only.isEmpty())
        out << QStringLiteral("%1 of %2 links").arg(links_.size()).arg(config_.maxLinks);

    for (const auto& [id, link] : links_) {
        const LinkRow& r = link->row;
        if (!only.isEmpty() && r.alias != only) continue;

        QString line = QStringLiteral("%1  %2  %3  %4 since %5 ago").arg(r.alias, r.address, shortFingerprint(r.fingerprint),
                                                                          shownState(*link), ago(r.stateSinceMs));
        line += QStringLiteral("  features: %1").arg(r.features.isEmpty() ? QStringLiteral("-") : r.features.join(QLatin1Char(',')));
        if (r.linkVersion > 0) line += QStringLiteral(" (v%1)").arg(r.linkVersion);
        line += QStringLiteral("  queued: %1").arg(link->queue.count);
        if (link->queue.count > 0 && link->queue.oldestCreatedMs > 0) line += QStringLiteral(" (oldest %1)").arg(ago(link->queue.oldestCreatedMs));
        if (!r.lastError.isEmpty()) line += QStringLiteral("  last error: %1").arg(r.lastError);
        if (r.autoPaused) line += QStringLiteral("  auto-paused (limits)");
        if (!r.pendingFingerprint.isEmpty()) line += QStringLiteral("  presented: %1").arg(formatFingerprint(r.pendingFingerprint));
        out << line;
    }

    if (!only.isEmpty() && out.size() == 1) out << QStringLiteral("No link named %1.").arg(only);

    if (only.isEmpty()) {
        for (const auto& [fp, b] : blocked_)
            out << QStringLiteral("Blocked: %1%2").arg(formatFingerprint(fp), b.alias.isEmpty() ? QString() : QStringLiteral(" (was %1)").arg(b.alias));
    }
    return out;
}

QString PlexusLinks::ownFingerprint() const { return formatFingerprint(ownFingerprint_); }

// --- The queue ---------------------------------------------------------------------------------------

PlexusLinks::EnqueueResult PlexusLinks::enqueue(const QByteArray& link, const QString& kind, const QByteArray& body) {
    return enqueueWithTtl(link, kind, body, config_.ttlMs);
}

PlexusLinks::EnqueueResult PlexusLinks::enqueueWithTtl(const QByteArray& fingerprint, const QString& kind, const QByteArray& body,
                                                       qint64 ttlMs, quint64 ownerUserId) {
    EnqueueResult result;
    if (gone_.load() || stopping_.load()) { result.status = Enqueued::Stopped; return result; }
    if (!validKind(kind)) { result.status = Enqueued::InvalidKind; return result; }
    if (body.size() > kMaxItemBodyBytes) { result.status = Enqueued::TooLarge; return result; }

    const auto link = byFingerprint(fingerprint);
    if (!link) { result.status = Enqueued::NoSuchLink; return result; }

    // One enqueue at a time per link: numbers are given in the order rows are committed.
    std::lock_guard<std::mutex> row(link->rowMutex);

    LinkRow snapshot;
    quint64 seq = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->removed) { result.status = Enqueued::NoSuchLink; return result; }
        if (blocked_.count(link->row.fingerprint)) { result.status = Enqueued::Blocked; return result; }
        if (!queueHasRoom(link->queue.count, link->queue.bytes, body.size(), config_.queueMaxItems, config_.queueMaxBytes)) {
            result.status = Enqueued::QueueFull;
            return result;
        }
        snapshot = link->row;
        seq = snapshot.txNextSeq;
        snapshot.txNextSeq = seq + 1;
    }

    const qint64 now = wallMs();
    QueueItem item;
    item.seq = seq;
    item.kind = kind;
    item.body = body;
    item.createdAtMs = now;
    item.expiresAtMs = now + std::max<qint64>(1, ttlMs);
    item.ownerUserId = ownerUserId;
    if (!store_.enqueue(snapshot, item)) return result;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        link->row.txNextSeq = seq + 1;
        if (link->queue.count == 0) link->queue.oldestCreatedMs = now;
        link->queue.count += 1;
        link->queue.bytes += body.size();
        changed_ = true;
    }

    wake();
    result.status = Enqueued::Ok;
    result.seq = seq;
    return result;
}

PlexusLinks::EnqueueResult PlexusLinks::enqueueBatch(const QByteArray& fingerprint, int count, qint64 maxBytes, qint64 ttlMs,
                                                     quint64 ownerUserId, const plexus::Store::ItemMaker& make) {
    EnqueueResult result;
    if (gone_.load() || stopping_.load()) { result.status = Enqueued::Stopped; return result; }
    if (count <= 0 || count > config_.queueMaxItems || maxBytes <= 0) { result.status = Enqueued::TooLarge; return result; }

    const auto link = byFingerprint(fingerprint);
    if (!link) { result.status = Enqueued::NoSuchLink; return result; }

    // One enqueue at a time per link: the batch takes consecutive numbers, nothing else in between.
    std::lock_guard<std::mutex> row(link->rowMutex);

    LinkRow snapshot;
    quint64 first = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->removed) { result.status = Enqueued::NoSuchLink; return result; }
        if (blocked_.count(link->row.fingerprint)) { result.status = Enqueued::Blocked; return result; }
        if (link->queue.count + count > config_.queueMaxItems || link->queue.bytes + maxBytes > config_.queueMaxBytes) {
            result.status = Enqueued::QueueFull;
            return result;
        }
        snapshot = link->row;
        first = snapshot.txNextSeq;
        snapshot.txNextSeq = first + static_cast<quint64>(count);
    }

    const qint64 now = wallMs();
    const qint64 life = ttlMs > 0 ? ttlMs : config_.ttlMs;
    qint64 bytes = 0;
    if (!store_.enqueueBatch(snapshot, first, count, now, now + std::max<qint64>(1, life), ownerUserId, maxBytes, kMaxItemBodyBytes,
                             make, &bytes))
        return result;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        link->row.txNextSeq = snapshot.txNextSeq;
        if (link->queue.count == 0) link->queue.oldestCreatedMs = now;
        link->queue.count += count;
        link->queue.bytes += bytes;
        changed_ = true;
    }

    wake();
    result.status = Enqueued::Ok;
    result.seq = first;
    return result;
}

int PlexusLinks::deleteOwned(quint64 linkId, quint64 ownerUserId, const QStringList& prefixes) {
    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return 0;
        link = it->second;
    }

    // Items read before this, and sent after it, could be ones it deletes: the sender drops what it read before.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++link->generation;
    }

    int deleted = 0;
    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        if (!store_.deleteOwned(linkId, ownerUserId, prefixes, &deleted)) return -1;
    }
    if (deleted == 0) return 0;

    afterOwnedDeleted(link);
    return deleted;
}

int PlexusLinks::deleteOwnedItem(quint64 linkId, quint64 ownerUserId, const QString& kind,
                                 const std::function<bool(const QByteArray&)>& match) {
    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return 0;
        link = it->second;
        ++link->generation;
    }

    int deleted = 0;
    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        if (!store_.deleteOwnedMatching(linkId, ownerUserId, kind, match, &deleted)) return -1;
    }
    if (deleted == 0) return 0;

    afterOwnedDeleted(link);
    return deleted;
}

void PlexusLinks::afterOwnedDeleted(const std::shared_ptr<Link>& link) {
    // Some of them may have been out on the wire: sent again from the oldest left, which goes as a jump, and the rest
    // after it as the gaps say; the other side drops what it took already.
    const quint64 linkId = link->row.id;
    QueueStats stats;
    const bool counted = store_.stats(linkId, &stats);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++link->generation;
        resetSender(*link);
        if (counted) {
            link->queue = stats;
            link->oldestStale = false;
        } else {
            link->oldestStale = true;
        }
        changed_ = true;
    }
    wake();
}

bool PlexusLinks::queuedKindBytes(quint64 linkId, const QString& kind, quint64 ownerUserId, qint64* linkBytes, qint64* ownerBytes) {
    return store_.kindBytes(linkId, kind, ownerUserId, linkBytes, ownerBytes);
}

bool PlexusLinks::setPeerProfile(quint64 linkId, const QString& name, const QByteArray& iconBase64, const QString& iconHash) {
    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end() || it->second->removed) return false;
        link = it->second;
    }

    std::lock_guard<std::mutex> row(link->rowMutex);
    LinkRow snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = link->row;
    }
    if (snapshot.peerName == name && snapshot.peerIconHash == iconHash) return true;

    // The icon first, out of the seal; then the row with its hash, sealed: a read finds both or a hash the icon fails.
    snapshot.peerName = name;
    snapshot.peerIconHash = iconHash;
    if (!store_.savePeerIcon(linkId, iconBase64) || !store_.saveLink(snapshot)) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    link->row.peerName = name;
    link->row.peerIconHash = iconHash;
    peersChanged_ = true;
    return true;
}

QByteArray PlexusLinks::peerIcon(quint64 linkId, const QString& hash) {
    QByteArray icon;
    if (!store_.peerIcon(linkId, hash, &icon)) return {};
    return icon;
}

void PlexusLinks::registerKind(const QString& kind, Handler handler) {
    std::lock_guard<std::mutex> lock(handlersMutex_);
    handlers_.insert(kind, std::move(handler));
}

void PlexusLinks::onExpired(ExpiryHook hook) {
    std::lock_guard<std::mutex> lock(handlersMutex_);
    expiryHooks_.push_back(std::move(hook));
}

bool PlexusLinks::isUp(const QByteArray& fingerprint) const {
    const auto link = byFingerprint(fingerprint);
    if (!link) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    return link->active && link->active->phase() == Session::Phase::Up;
}

std::vector<PlexusLinks::Peer> PlexusLinks::peers() const {
    std::vector<Peer> out;
    std::lock_guard<std::mutex> lock(mutex_);
    out.reserve(links_.size());
    for (const auto& [id, link] : links_) {
        const auto up = [](const std::shared_ptr<Session>& s) { return s && s->phase() == Session::Phase::Up; };
        Peer p;
        p.linkId = id;
        p.alias = link->row.alias;
        p.fingerprint = link->row.fingerprint;
        p.peerKey = link->row.peerKey;
        p.features = link->row.features;
        p.blocked = blocked_.count(link->row.fingerprint) > 0;
        p.paused = link->row.paused;
        p.keyChanged = !link->row.pendingFingerprint.isEmpty();
        p.up = !p.blocked && !p.paused && (up(link->active) || up(link->challenger));
        p.peerMaxFileMb = link->row.peerMaxFileMb;
        p.peerName = link->row.peerName;
        p.peerIconHash = link->row.peerIconHash;
        p.calls = link->row.features.contains(kFeatureCall);
        if (p.calls) p.media = link->media;
        out.push_back(std::move(p));
    }
    return out;
}

int PlexusLinks::peerMaxAttachmentMb(const QByteArray& fingerprint) const {
    const auto link = byFingerprint(fingerprint);
    if (!link) return 0;
    std::lock_guard<std::mutex> lock(mutex_);
    return link->row.peerMaxFileMb;
}

// --- Connections -------------------------------------------------------------------------------------

std::shared_ptr<Session> PlexusLinks::answerHello(const QByteArray& body, int fd, std::shared_ptr<network::SecureLayer> layer,
                                                  std::shared_ptr<network::OutboundQueue> outbound) {
    if (gone_.load() || stopping_.load() || !running_.load() || !layer) return nullptr;

    // Signed by the dialer: nothing goes back to one that does not prove the key it names.
    const auto hello = parseHello(QJsonDocument::fromJson(body).object(), true);
    if (!hello) return nullptr;

    // Never this server's own key: the handshake proved that one is this end.
    if (hello->serverKey == ownKey_) return nullptr;

    // The signature first, whoever the key is: a key that is linked costs no more and no less than one that is not.
    if (!verifySignature(hello->serverKey, hello->signature,
                         network::plexusLinkMessage(hello->serverKey, ownKey_, hello->nonce, layer->sessionBinding())))
        return nullptr;

    // A link that waits for a key to be approved still answers its pinned key: the real server may reach this
    // one while the address dialed answered with another key.
    const QByteArray fingerprint = fingerprintOf(hello->serverKey);
    const auto link = byFingerprint(fingerprint);
    if (!link) return nullptr;

    QByteArray txEpoch;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->removed || link->row.paused || blocked_.count(fingerprint)) return nullptr;
        txEpoch = link->row.txEpoch;
    }

    const auto version = agreeVersion(kLinkVersionMin, kLinkVersionMax, hello->versionMin, hello->versionMax);
    if (!version) return nullptr;

    // Signed over the dialer's nonce in this session: it cannot be replayed on another connection.
    const QByteArray nonce = randomBytes(kNonceBytes);
    const QByteArray signature = identity_.sign(network::plexusLinkMessage(ownKey_, hello->serverKey, hello->nonce, layer->sessionBinding()));
    if (signature.isEmpty()) return nullptr;

    auto session = std::make_shared<Session>(Session::Role::Answerer);
    session->linkId = link->row.id;
    session->peerKey = hello->serverKey;
    session->peerFingerprint = fingerprint;
    session->version = *version;
    session->features = commonFeatures(features(), hello->features);
    session->peerEpoch = hello->epoch;
    session->peerMaxAttachmentMb = hello->maxAttachmentMb;
    session->peerItemsPerSecond = hello->itemsPerSecond;
    session->peerMbPerMinute = hello->mbPerMinute;
    session->ownNonce = nonce;
    session->peerAddress = peerAddressOf(fd);
    session->attach(fd, std::move(layer), std::move(outbound));

    Hello answer;
    answer.serverKey = ownKey_;
    answer.nonce = nonce;
    answer.signature = signature;
    answer.versionMin = kLinkVersionMin;
    answer.versionMax = kLinkVersionMax;
    answer.features = features();
    answer.maxAttachmentMb = config_.maxAttachmentMb;
    answer.epoch = txEpoch;
    answer.itemsPerSecond = config_.linkRate;
    answer.mbPerMinute = static_cast<int>(config_.bytesPerMinute / (1024 * 1024));
    if (!session->send(MAGIC_PLEXUS_LINK_HELLO_RESPONSE, helloJson(answer))) return nullptr;

    // Kept for the hello deadline; past the cap the oldest waiting goes.
    std::shared_ptr<Session> evicted;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        pendingHellos_.erase(std::remove_if(pendingHellos_.begin(), pendingHellos_.end(),
                                            [](const std::weak_ptr<Session>& w) {
                                                const auto s = w.lock();
                                                return !s || s->phase() != Session::Phase::Hello;
                                            }),
                             pendingHellos_.end());
        if (pendingHellos_.size() >= kMaxPendingHellos) {
            evicted = pendingHellos_.front().lock();
            pendingHellos_.erase(pendingHellos_.begin());
        }
        pendingHellos_.push_back(session);
    }
    if (evicted) evicted->close();

    return session;
}

PlexusLinks::FrameResult PlexusLinks::onFrame(const std::shared_ptr<Session>& session, quint32 magic, const QByteArray& body,
                                              qint64 wireBytes) {
    if (!session || session->phase() == Session::Phase::Closed) return FrameResult::Close;
    session->lastHeardMs.store(steadyMs());

    // In the hello: the confirm, and nothing else.
    if (session->phase() == Session::Phase::Hello) {
        if (session->role() != Session::Role::Answerer || magic != MAGIC_PLEXUS_LINK_CONFIRM) return FrameResult::Close;
        return confirm(session, body);
    }

    // Which lane a live frame is on, told cheaply before it is admitted (17g-5): a frame with a "hub" key is the hub
    // lane's. It is read only once admitted, and one whose keys say otherwise is malformed.
    const bool hubLive = magic == MAGIC_PLEXUS_LINK_LIVE && body.contains("\"hub\":");
    const bool fileLive = hubLive && hubFileFrame(body);   // Hub files (17g-6b), on budgets of their own.

    // The link's connection, or the newer one standing by while the older is asked whether it still answers.
    std::shared_ptr<Link> link;
    bool admitted = false;
    bool standby = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(session->linkId);
        if (it == links_.end() || (it->second->active != session && it->second->challenger != session)) return FrameResult::Close;
        link = it->second;
        standby = link->challenger == session;

        // Items within the item budgets the hello announced; live frames within the lane's own (17g-4); acknowledgements
        // and liveness within theirs.
        const qint64 now = steadyMs();
        if (magic == MAGIC_PLEXUS_LINK_FRAME) {
            admitted = link->limiter.admitItem(wireBytes, now);
        } else if (magic == MAGIC_PLEXUS_LINK_LIVE) {
            TokenBucket& frames = fileLive ? link->fileInFrames : hubLive ? link->hubInFrames : link->liveInFrames;
            TokenBucket& bytes = fileLive ? link->fileInBytes : hubLive ? link->hubInBytes : link->liveInBytes;
            admitted = frames.has(1, now) && bytes.has(static_cast<double>(wireBytes), now);
            if (admitted) {
                frames.take(1, now);
                bytes.take(static_cast<double>(wireBytes), now);
            }
        } else {
            admitted = link->limiter.admitControl(now);
        }
    }

    // Within the link's budget, or a strike and the connection goes.
    if (!admitted) {
        strike(link, "it sent more than PLEXUS_LINK_RATE or PLEXUS_LINK_MB_PER_MIN allow");
        return FrameResult::Close;
    }

    switch (magic) {
        case MAGIC_PLEXUS_LINK_FRAME:
            return receiveItem(link, session, body);
        case MAGIC_PLEXUS_LINK_ACK:
            // What this side sends goes on the active connection only: a standby has nothing to acknowledge.
            return standby ? FrameResult::Keep : receiveAck(link, session, body);
        case MAGIC_PLEXUS_LINK_PING: {
            const auto nonce = exactBase64(QJsonDocument::fromJson(body).object().value(QStringLiteral("nonce")), 16);
            if (!nonce) return FrameResult::Close;
            session->send(MAGIC_PLEXUS_LINK_PONG, QJsonObject{ {"nonce", QString::fromLatin1(nonce->toBase64())} });
            return FrameResult::Keep;
        }
        case MAGIC_PLEXUS_LINK_PONG:
            return FrameResult::Keep;
        case MAGIC_PLEXUS_LINK_LIVE:
            // Only on a link that agreed on call/v1 (or hub/v1, for the hub lane), as an unknown frame otherwise; a standby
            // carries none yet.
            if (!session->features.contains(hubLive ? kFeatureHub : kFeatureCall)) return FrameResult::Close;
            if (standby) return FrameResult::Keep;
            {
                const QJsonDocument doc = QJsonDocument::fromJson(body);
                const QJsonObject frame = doc.isObject() ? doc.object() : QJsonObject();
                if (frame.contains(QLatin1String("hub")) != hubLive) return FrameResult::Close;
                const QString op = frame.value(QLatin1String("op")).toString();
                if (hubLive && hubFileOp(op) != fileLive) return FrameResult::Close;
                return receiveLive(link, frame, hubLive);
            }
        default:
            // A client's request, or a hello again, on a link: as a malformed frame.
            return FrameResult::Close;
    }
}

PlexusLinks::FrameResult PlexusLinks::confirm(const std::shared_ptr<Session>& session, const QByteArray& body) {
    const auto signature = exactBase64(QJsonDocument::fromJson(body).object().value(QStringLiteral("signature")), crypto_sign_BYTES);
    if (!signature) return FrameResult::Close;

    // The dialer's proof: its key, over this side's nonce, in this session.
    const QByteArray message = network::plexusLinkMessage(session->peerKey, ownKey_, session->ownNonce, session->binding());
    if (!verifySignature(session->peerKey, *signature, message)) return FrameResult::Close;

    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(session->linkId);
        if (it == links_.end() || !sameFingerprint(it->second->row.fingerprint, session->peerFingerprint)) return FrameResult::Close;
        link = it->second;
    }

    return promote(link, session) == Promotion::Refused ? FrameResult::Close : FrameResult::Up;
}

PlexusLinks::Promotion PlexusLinks::promote(const std::shared_ptr<Link>& link, const std::shared_ptr<Session>& session) {
    // Nothing is taken from the link while its connection changes.
    std::lock_guard<std::mutex> rx(link->rxMutex);

    const bool keepMine = keepDialedByMe(ownFingerprint_, session->peerFingerprint);
    const auto refused = [&](const Link& l) {
        return l.removed || l.row.paused || blocked_.count(l.row.fingerprint) || gone_.load();
    };

    // Two up at once: the newer of two dialed the same way, else the one the lower fingerprint dialed. One that
    // loses to a connection up already stands by: that one may be half-open, which only a PING tells.
    const auto loses = [&](const Link& l) {
        if (!l.active || l.active == session || l.active->phase() != Session::Phase::Up) return false;
        if (session->peerEpoch != l.row.rxEpoch) return false;   // The other side started its link anew: the old one is gone.
        return !(session->role() == l.active->role() || (session->role() == Session::Role::Dialer) == keepMine);
    };

    std::shared_ptr<Session> displaced;
    std::shared_ptr<Session> asked;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (refused(*link)) return Promotion::Refused;

        // The connection proved the pinned key: where it came from or went to is the server's (17g-7, the relay's
        // allowlist), whichever connection then carries the link.
        plexuscall::noteSeenAddress(link->seenAddresses, session->peerAddress);

        if (loses(*link)) {
            displaced = std::move(link->challenger);
            link->challenger = session;
            link->challengeSince = steadyMs();
            session->setPhase(Session::Phase::Up);
            asked = link->active;
        }
    }
    if (asked) {
        if (displaced && displaced != session) displaced->close();
        asked->send(MAGIC_PLEXUS_LINK_PING, QJsonObject{ {"nonce", QString::fromLatin1(randomBytes(16).toBase64())} });
        wake();
        return Promotion::Standby;
    }

    // What the hello said, written before the connection carries anything: a new epoch numbers from 1 again.
    if (!adoptFacts(link, session)) return Promotion::Refused;

    std::shared_ptr<Session> old;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (refused(*link) || loses(*link)) return Promotion::Refused;

        old = link->active;
        link->active = session;
        ++link->activeGen;
        link->mediaDue = true;
        if (link->challenger == session) link->challenger.reset();
        session->setPhase(Session::Phase::Up);
        resetSender(*link);
        setPace(*link, session->peerItemsPerSecond, session->peerMbPerMinute);
        link->peerMaxAttachmentMb = session->peerMaxAttachmentMb;
        // Kept with the row (17g-3): what a member may send it is known while it is down too.
        if (link->row.peerMaxFileMb != session->peerMaxAttachmentMb) {
            link->row.peerMaxFileMb = session->peerMaxAttachmentMb;
            link->dirty = true;
            peersChanged_ = true;
        }
        link->failures = 0;
        link->runtime = QStringLiteral("up");
        if (!link->row.lastError.isEmpty()) {
            link->row.lastError.clear();
            link->dirty = true;
        }
        noteState(*link, wallMs());
        changed_ = true;
    }
    if (old && old != session) old->close();

    wake();
    return Promotion::Active;
}

bool PlexusLinks::adoptFacts(const std::shared_ptr<Link>& link, const std::shared_ptr<Session>& session) {
    std::lock_guard<std::mutex> row(link->rowMutex);

    LinkRow snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = link->row;
    }
    const bool newEpoch = snapshot.rxEpoch != session->peerEpoch;
    if (newEpoch) {
        snapshot.rxEpoch = session->peerEpoch;
        snapshot.rxLastSeq = 0;
    }
    const bool differs = newEpoch || snapshot.peerKey != session->peerKey || snapshot.linkVersion != session->version
                      || snapshot.features != session->features;
    if (!differs) return true;

    snapshot.peerKey = session->peerKey;
    snapshot.linkVersion = session->version;
    snapshot.features = session->features;
    if (!store_.saveLink(snapshot)) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    if (link->row.peerKey != snapshot.peerKey || link->row.features != snapshot.features) peersChanged_ = true;
    link->row.rxEpoch = snapshot.rxEpoch;
    link->row.rxLastSeq = snapshot.rxLastSeq;
    link->row.peerKey = snapshot.peerKey;
    link->row.linkVersion = snapshot.linkVersion;
    link->row.features = snapshot.features;
    return true;
}

void PlexusLinks::switchTo(const std::shared_ptr<Link>& link, const std::shared_ptr<Session>& session) {
    std::lock_guard<std::mutex> rx(link->rxMutex);
    if (!adoptFacts(link, session)) {
        session->close();
        return;
    }

    std::shared_ptr<Session> old;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->challenger != session || link->removed) return;

        // Shown as up before and after: nothing for the page to fetch again.
        old = std::move(link->active);
        link->active = session;
        ++link->activeGen;
        link->mediaDue = true;
        link->challenger.reset();
        resetSender(*link);
        setPace(*link, session->peerItemsPerSecond, session->peerMbPerMinute);
        link->peerMaxAttachmentMb = session->peerMaxAttachmentMb;
        if (link->row.peerMaxFileMb != session->peerMaxAttachmentMb) {
            link->row.peerMaxFileMb = session->peerMaxAttachmentMb;
            link->dirty = true;
            peersChanged_ = true;
        }
        noteState(*link, wallMs());
    }
    if (old) old->close();
    wake();
}

void PlexusLinks::setPace(Link& link, int peerItemsPerSecond, int peerMbPerMinute) const {
    const double items = paceOf(config_.linkRate, peerItemsPerSecond);
    const double bytes = paceOf(static_cast<double>(config_.bytesPerMinute), static_cast<double>(peerMbPerMinute) * 1024 * 1024);
    const double burstBytes = std::max<double>(bytes, wireCost(kMaxItemBodyBytes));

    // Made once per link, full; a later connection only changes the rate and keeps what is left (17g-7). The other
    // side's limiter lives as long as the link too, so what this side sends in bursts never runs past its room, however
    // often the connection comes back.
    if (!link.paceShaped) {
        link.paceFrames = TokenBucket(items * kBurstSeconds, items, 1000);
        link.paceBytes = TokenBucket(burstBytes, bytes, 60000);
        link.paceShaped = true;
        return;
    }
    const qint64 now = steadyMs();
    link.paceFrames.reshape(items * kBurstSeconds, items, 1000, now);
    link.paceBytes.reshape(burstBytes, bytes, 60000, now);
}

PlexusLinks::FrameResult PlexusLinks::receiveItem(const std::shared_ptr<Link>& link, const std::shared_ptr<Session>& session,
                                                  const QByteArray& body) {
    const QJsonObject o = QJsonDocument::fromJson(body).object();
    const auto seq = wholeNumber(o.value(QStringLiteral("seq")), 1, (qint64(1) << 53));
    const QString kind = o.value(QStringLiteral("kind")).toString();
    const QJsonValue jumpValue = o.value(QStringLiteral("jump"));
    if (!seq || !validKind(kind) || !o.value(QStringLiteral("body")).isString() || !(jumpValue.isUndefined() || jumpValue.isBool()))
        return FrameResult::Close;

    const QString text = o.value(QStringLiteral("body")).toString();
    if (text.size() > (kMaxItemBodyBytes / 3 + 2) * 4) return FrameResult::Close;
    const auto decoded = QByteArray::fromBase64Encoding(text.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded || decoded.decoded.size() > kMaxItemBodyBytes) return FrameResult::Close;

    std::lock_guard<std::mutex> rx(link->rxMutex);

    quint64 last = 0;
    QByteArray from;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->active != session && link->challenger != session) return FrameResult::Close;
        last = link->row.rxLastSeq;
        from = link->row.fingerprint;
    }

    // Acknowledged up to what was sent on this connection and no further: past it, the sender would take an
    // acknowledgement of items it has not resent yet, and the resend after a lost acknowledgement would never end.
    const auto acknowledge = [&](quint64 upTo) {
        if (!session->ackDue || upTo > session->ackUpTo) session->ackUpTo = upTo;
        session->ackDue = true;
    };

    switch (decideReceive(last, static_cast<quint64>(*seq), jumpValue.toBool(false))) {
        case Receive::Duplicate:
            acknowledge(static_cast<quint64>(*seq));
            return FrameResult::Keep;

        case Receive::Gap:
            qWarning().noquote() << "plexus: an item out of order on a link; it is cut and will be resent";
            return FrameResult::Close;

        case Receive::Take:
            break;
    }

    // The handler first; the number is recorded only once it took the item.
    Handler handler;
    {
        std::lock_guard<std::mutex> lock(handlersMutex_);
        handler = handlers_.value(kind);
        if (!handler && !unknownKindsLogged_.contains(kind) && unknownKindsLogged_.size() < kMaxUnknownKindsLogged) {
            unknownKindsLogged_.insert(kind);
            qWarning().noquote() << "plexus: items of kind" << kind << "are not known here; they are acknowledged and dropped";
        }
    }
    Handled handled = Handled::Dropped;
    if (handler) {
        try {
            handled = handler(Item{ from, static_cast<quint64>(*seq), kind, decoded.decoded });
        } catch (const std::exception& e) {
            qWarning() << "plexus: the handler of" << kind << "failed:" << e.what();
            handled = Handled::Retry;
        }
    }

    // Not now: not acknowledged, and it comes again after the cut; refused a third time, it is dropped, so one
    // item cannot stop its queue for good.
    if (handled == Handled::Retry) {
        bool giveUp = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (link->retrySeq == static_cast<quint64>(*seq)) {
                ++link->retryCount;
            } else {
                link->retrySeq = static_cast<quint64>(*seq);
                link->retryCount = 1;
            }
            giveUp = link->retryCount >= kRetriesBeforeDrop;
        }
        if (!giveUp) return FrameResult::Close;
        qWarning().noquote() << "plexus: an item of kind" << kind << "was refused" << kRetriesBeforeDrop
                             << "times by its handler and is dropped (seq" << *seq << ")";
    } else if (handled == Handled::Dropped && handler) {
        std::lock_guard<std::mutex> lock(handlersMutex_);
        const QString key = QStringLiteral("dropped:") + kind;
        if (!unknownKindsLogged_.contains(key) && unknownKindsLogged_.size() < kMaxUnknownKindsLogged) {
            unknownKindsLogged_.insert(key);
            qWarning().noquote() << "plexus: an item of kind" << kind << "was dropped by its handler; later ones are not logged";
        }
    }

    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        LinkRow snapshot;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            snapshot = link->row;
        }
        snapshot.rxLastSeq = static_cast<quint64>(*seq);
        if (!store_.saveLink(snapshot)) return FrameResult::Close;

        std::lock_guard<std::mutex> lock(mutex_);
        link->row.rxLastSeq = snapshot.rxLastSeq;
        link->retrySeq = 0;
        link->retryCount = 0;
    }

    acknowledge(static_cast<quint64>(*seq));
    return FrameResult::Keep;
}

PlexusLinks::FrameResult PlexusLinks::receiveAck(const std::shared_ptr<Link>& link, const std::shared_ptr<Session>& session,
                                                 const QByteArray& body) {
    auto upTo = wholeNumber(QJsonDocument::fromJson(body).object().value(QStringLiteral("upTo")), 0, (qint64(1) << 53));
    if (!upTo) return FrameResult::Close;

    quint64 id = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->active != session) return FrameResult::Keep;

        // Never past what was sent on this connection: taken as up to that. An old one again is nothing new.
        upTo = std::min<qint64>(*upTo, static_cast<qint64>(link->lastSentSeq));
        if (link->inflight.empty() || static_cast<quint64>(*upTo) < link->inflight.front().seq) return FrameResult::Keep;
        id = link->row.id;
    }

    {
        std::lock_guard<std::mutex> row(link->rowMutex);
        store_.deleteUpTo(id, static_cast<quint64>(*upTo));
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        while (!link->inflight.empty() && link->inflight.front().seq <= static_cast<quint64>(*upTo)) {
            const Inflight& f = link->inflight.front();
            link->inflightBytes -= f.bytes;
            link->queue.count = std::max<qint64>(0, link->queue.count - 1);
            link->queue.bytes = std::max<qint64>(0, link->queue.bytes - f.bytes);
            link->inflight.pop_front();
        }
        if (link->queue.count == 0) {
            link->queue.oldestCreatedMs = 0;
            link->queue.bytes = 0;
        } else if (!link->inflight.empty()) {
            link->queue.oldestCreatedMs = link->inflight.front().createdAtMs;
        } else {
            link->oldestStale = true;
        }
        changed_ = true;
    }

    wake();
    return FrameResult::Keep;
}

PlexusLinks::FrameResult PlexusLinks::receiveLive(const std::shared_ptr<Link>& link, const QJsonObject& frame, bool hub) {
    // An object; anything else (read as empty), or an op, a call or a hub nobody here knows, is the handler's to drop.
    const LiveHandler& handler = hub ? hubLiveHandler_ : liveHandler_;
    if (frame.isEmpty() || !handler) return FrameResult::Keep;

    quint64 id = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->removed) return FrameResult::Close;
        id = link->row.id;
    }

    try {
        handler(id, frame);
    } catch (const std::exception& e) {
        qWarning() << "plexus: the live frame handler failed:" << e.what();
    }
    return FrameResult::Keep;
}

bool PlexusLinks::sendHubLive(quint64 linkId, const QJsonObject& frame) {
    if (gone_.load() || stopping_.load()) return false;
    const QByteArray json = QJsonDocument(frame).toJson(QJsonDocument::Compact);

    std::shared_ptr<Session> session;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return false;
        Link& link = *it->second;
        if (link.removed || link.row.paused || blocked_.count(link.row.fingerprint)) return false;
        if (!link.active || link.active->phase() != Session::Phase::Up || !link.active->attached()
            || !link.active->features.contains(kFeatureHub))
            return false;

        // Within this side's share of the hub lane's budget (or of the files' own), so the other never strikes it.
        const qint64 now = steadyMs();
        const double cost = static_cast<double>(json.size()) + 64;
        const bool file = hubFileFrame(json);
        TokenBucket& frames = file ? link.fileOutFrames : link.hubOutFrames;
        TokenBucket& bytes = file ? link.fileOutBytes : link.hubOutBytes;
        if (!frames.has(1, now) || !bytes.has(cost, now)) return false;
        frames.take(1, now);
        bytes.take(cost, now);
        session = link.active;
    }
    return session->sendJson(MAGIC_PLEXUS_LINK_LIVE, json);
}

void PlexusLinks::strikeLink(quint64 linkId, const char* why) {
    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end() || it->second->removed) return;
        link = it->second;
    }
    strike(link, why);
}

bool PlexusLinks::sendLive(quint64 linkId, const QJsonObject& frame) {
    if (gone_.load() || stopping_.load()) return false;
    const QByteArray json = QJsonDocument(frame).toJson(QJsonDocument::Compact);

    std::shared_ptr<Session> session;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return false;
        Link& link = *it->second;
        if (link.removed || link.row.paused || blocked_.count(link.row.fingerprint)) return false;
        if (!link.active || link.active->phase() != Session::Phase::Up || !link.active->attached()
            || !link.active->features.contains(kFeatureCall))
            return false;

        // Within this side's share of the lane's budget, so the other never strikes it.
        const qint64 now = steadyMs();
        const double cost = static_cast<double>(json.size()) + 64;
        if (!link.liveOutFrames.has(1, now) || !link.liveOutBytes.has(cost, now)) return false;
        link.liveOutFrames.take(1, now);
        link.liveOutBytes.take(cost, now);
        session = link.active;
    }
    return session->sendJson(MAGIC_PLEXUS_LINK_LIVE, json);
}

void PlexusLinks::setCallsLive(quint64 linkId, bool live) {
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return;
        changed = it->second->callsLive != live;
        it->second->callsLive = live;
    }
    if (changed) wake();
}

void PlexusLinks::setOwnMedia(const plexuscall::Media& media) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (ownMedia_ == media) return;
        ownMedia_ = media;

        // Told to every link at its next tick; what the members see of the links changes with it.
        for (auto& [id, link] : links_) link->mediaDue = true;
        peersChanged_ = true;
    }
    wake();
}

plexuscall::Media PlexusLinks::ownMedia() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ownMedia_;
}

QStringList PlexusLinks::mediaAllowlist() const {
    QStringList out;
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, link] : links_) {
        if (link->removed || link->row.paused || blocked_.count(link->row.fingerprint)) continue;
        if (!link->row.features.contains(kFeatureCall) || !link->media.host) continue;

        // Only what the server behind the link is seen at, unless the operator takes any address it announces (17g-7).
        for (const QString& ip : plexuscall::tiedAddresses(link->media.ips, link->seenAddresses, config_.mediaAnyAddress))
            if (!out.contains(ip)) out << ip;
    }
    out.sort();
    return out;
}

PlexusLinks::Handled PlexusLinks::receiveMedia(const Item& item) {
    const auto media = plexuscall::parseMedia(QJsonDocument::fromJson(item.body).object());
    if (!media) return Handled::Dropped;

    const auto link = byFingerprint(item.link);
    if (!link) return Handled::Dropped;

    QString alias;
    QByteArray fingerprint;
    QStringList refused;
    bool taken = false;
    bool churn = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // Only on a link that agreed on calls (17g-7): elsewhere it is a kind nobody asked for.
        if (!link->row.features.contains(kFeatureCall)) return Handled::Dropped;
        if (link->removed) return Handled::Taken;

        // Back to what is taken already: a change held meanwhile is forgotten.
        if (link->media == *media) {
            link->mediaHeld.reset();
            return Handled::Taken;
        }
        if (link->mediaHeld && *link->mediaHeld == *media) return Handled::Taken;

        // Churn: more changes in a minute than an honest server makes is a strike, once that minute.
        const qint64 now = steadyMs();
        if (now - link->mediaMinuteMs >= 60000) {
            link->mediaMinuteMs = now;
            link->mediaMinuteChanges = 0;
        }
        churn = ++link->mediaMinuteChanges == plexuscall::kMediaChurnPerMinute + 1;

        // Within the budget it is taken now; past it the latest change waits for the budget (takeHeldMedia()).
        if (link->mediaChanges.take(1, now)) {
            link->media = *media;
            link->mediaHeld.reset();
            alias = link->row.alias;
            fingerprint = link->row.fingerprint;
            refused = plexuscall::refusedAddresses(media->ips, link->seenAddresses, config_.mediaAnyAddress);
            changed_ = true;
            peersChanged_ = true;
            taken = true;
        } else {
            link->mediaHeld = *media;
        }
    }

    if (churn) strike(link, "its media changed more often than kMediaChurnPerMinute allows");
    if (!taken) return Handled::Taken;

    auditMedia(alias, fingerprint, *media, refused);
    wake();
    return Handled::Taken;
}

void PlexusLinks::takeHeldMedia() {
    struct Taken {
        QString alias;
        QByteArray fingerprint;
        plexuscall::Media media;
        QStringList refused;
    };
    std::vector<Taken> taken;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const qint64 now = steadyMs();
        for (auto& [id, link] : links_) {
            if (!link->mediaHeld || link->removed || !link->mediaChanges.take(1, now)) continue;
            link->media = *link->mediaHeld;
            link->mediaHeld.reset();
            taken.push_back(Taken{ link->row.alias, link->row.fingerprint, link->media,
                                   plexuscall::refusedAddresses(link->media.ips, link->seenAddresses, config_.mediaAnyAddress) });
            changed_ = true;
            peersChanged_ = true;
        }
    }
    for (const Taken& t : taken) auditMedia(t.alias, t.fingerprint, t.media, t.refused);
}

void PlexusLinks::auditMedia(const QString& alias, const QByteArray& fingerprint, const plexuscall::Media& media, const QStringList& refused) {
    // A server's media addresses are its operator's to see (17g-7), never a person's: written as announced, with those
    // the relay does not take because no connection of the link came from or went to them.
    audit(model::kAuditConsole, model::audit::PlexusMediaChanged,
          { {"alias", alias}, {"fingerprint", formatFingerprint(fingerprint)}, {"host", media.host}, {"relay", media.relay},
            {"ips", QJsonArray::fromStringList(media.ips)}, {"refused", QJsonArray::fromStringList(refused)} });
}

void PlexusLinks::afterFrames(const std::shared_ptr<Session>& session) {
    if (!session || !session->ackDue) return;
    session->ackDue = false;
    session->send(MAGIC_PLEXUS_LINK_ACK, QJsonObject{ {"upTo", static_cast<double>(session->ackUpTo)} });
}

void PlexusLinks::sessionAdopted(const std::shared_ptr<Session>&) {
    wake();
}

void PlexusLinks::sessionClosed(const std::shared_ptr<Session>& session) {
    if (!session) return;
    session->setPhase(Session::Phase::Closed);

    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(session->linkId);
        if (it != links_.end() && it->second->challenger == session) it->second->challenger.reset();
        if (it != links_.end() && it->second->active == session) {
            Link& link = *it->second;
            link.active.reset();
            resetSender(link);
            link.runtime = QStringLiteral("connecting");

            // Dialed again soon, not at once: a peer that cuts every connection is not dialed in a loop.
            link.nextDialMs = steadyMs() + backoffMs(1, unitRandom(), backoffBaseMs(), backoffCapMs());
            noteState(link, wallMs());
            changed_ = true;
        }
    }
    wake();
}

void PlexusLinks::strike(const std::shared_ptr<Link>& link, const char* why) {
    std::shared_ptr<Session> cut, cutStandby;
    bool paused = false;
    QString alias;
    QByteArray fingerprint;
    int count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        alias = link->row.alias;
        fingerprint = link->row.fingerprint;
        paused = link->strikes.strike(steadyMs());
        count = link->strikes.count();
        if (paused && !link->row.paused) {
            link->row.paused = true;
            link->row.autoPaused = true;
            cut = std::move(link->active);
            cutStandby = std::move(link->challenger);
            resetSender(*link);
            noteState(*link, wallMs());
            link->dirty = true;
            changed_ = true;
        } else {
            paused = false;
        }
    }

    if (!paused) {
        qWarning().noquote() << "plexus: link" << alias << "struck (" << count << "of" << kStrikesToPause << "):" << why;
        return;
    }

    if (cut) cut->close();
    if (cutStandby) cutStandby->close();
    linkCut(link->row.id);
    qWarning().noquote() << "plexus: link" << alias << "paused automatically after" << kStrikesToPause
                         << "strikes in ten minutes:" << why << "- resume it by hand";
    audit(model::kAuditConsole, model::audit::PlexusLinkAutoPause,
          { {"alias", alias}, {"fingerprint", formatFingerprint(fingerprint)}, {"strikes", kStrikesToPause} });
    wake();
}

// --- Dialing -----------------------------------------------------------------------------------------

void PlexusLinks::runDial(DialTarget target) {
    // A thread of its own, detached: it holds the shared state, never this object (DialShared).
    std::shared_ptr<DialShared> shared = dials_;
    std::thread([shared, target] {
        DialOutcome outcome;
        try {
            outcome = dial(target, *shared);
        } catch (const std::exception& e) {
            outcome.kind = DialOutcome::Kind::Unreachable;
            outcome.error = QString::fromLocal8Bit(e.what()).left(200);
        }
        shared->complete(target.linkId, std::move(outcome));
    }).detach();
}

void PlexusLinks::finishDial(quint64 linkId, DialOutcome outcome) {
    std::shared_ptr<Link> link;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(linkId);
        if (it != links_.end()) link = it->second;
    }

    // Gone meanwhile: nothing to do but let go of a connection made for it.
    if (!link || outcome.kind == DialOutcome::Kind::Stopped) {
        if (outcome.fd >= 0) ::close(outcome.fd);
        if (link) {
            std::lock_guard<std::mutex> lock(mutex_);
            link->dialing = false;
        }
        return;
    }

    if (outcome.kind == DialOutcome::Kind::Up) {
        auto session = std::make_shared<Session>(Session::Role::Dialer);
        session->linkId = linkId;
        session->peerKey = outcome.peerKey;
        session->peerFingerprint = fingerprintOf(outcome.peerKey);
        session->version = outcome.version;
        session->features = outcome.features;
        session->peerEpoch = outcome.peerEpoch;
        session->peerMaxAttachmentMb = outcome.peerMaxAttachmentMb;
        session->peerItemsPerSecond = outcome.peerItemsPerSecond;
        session->peerMbPerMinute = outcome.peerMbPerMinute;
        session->peerAddress = peerAddressOf(outcome.fd);

        // Active or standing by, the reactor takes it; refused, it is closed here.
        const Promotion promotion = promote(link, session);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            link->dialing = false;
        }
        if (promotion == Promotion::Refused) {
            ::close(outcome.fd);
            return;
        }

        // The reactor owns it from here; until it has it, nothing is sent on it.
        if (!adopter_ || !adopter_(outcome.fd, outcome.layer, session, outcome.leftover)) {
            ::close(outcome.fd);
            sessionClosed(session);
        }
        return;
    }

    QString alias;
    QByteArray pinned;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        link->dialing = false;
        alias = link->row.alias;
        pinned = link->row.fingerprint;

        if (outcome.kind == DialOutcome::Kind::KeyChanged) {
            // Cut off until the operator approves: nothing is dialed meanwhile.
            link->row.pendingFingerprint = outcome.presentedFingerprint;
            link->dirty = true;
        } else {
            link->failures += 1;
            link->nextDialMs = steadyMs() + backoffMs(link->failures, unitRandom(), backoffBaseMs(), backoffCapMs());
            link->runtime = outcome.kind == DialOutcome::Kind::Waiting ? QStringLiteral("waiting") : QStringLiteral("unreachable");

            const QString error = outcome.kind == DialOutcome::Kind::Waiting ? QString() : outcome.error;
            if (error != link->row.lastError) {
                link->row.lastError = error;
                link->dirty = true;
                changed_ = true;
            }
        }
        noteState(*link, wallMs());
    }

    if (outcome.kind == DialOutcome::Kind::KeyChanged) {
        qWarning().noquote() << "plexus: link" << alias << "presented another key:" << formatFingerprint(outcome.presentedFingerprint)
                             << "instead of" << formatFingerprint(pinned)
                             << "- cut off until approved (/plexus approve" << alias << "<fingerprint>)";
        audit(model::kAuditConsole, model::audit::PlexusLinkKeyChanged,
              { {"alias", alias}, {"fingerprint", formatFingerprint(pinned)}, {"presented", formatFingerprint(outcome.presentedFingerprint)} });
    }
    wake();
}

// --- The tick ----------------------------------------------------------------------------------------

void PlexusLinks::tickLoop() {
    while (running_.load()) {
        try {
            tickOnce();
        } catch (const std::exception& e) {
            qWarning() << "plexus: the tick failed:" << e.what();
        }

        std::unique_lock<std::mutex> lock(wakeMutex_);
        wakeCv_.wait_for(lock, std::chrono::milliseconds(kTickMs), [this] { return wakeRequested_ || !running_.load(); });
        wakeRequested_ = false;
    }
}

void PlexusLinks::wake() {
    {
        std::lock_guard<std::mutex> lock(wakeMutex_);
        wakeRequested_ = true;
    }
    wakeCv_.notify_one();
}

void PlexusLinks::tickOnce() {
    const qint64 now = steadyMs();
    const qint64 wall = wallMs();

    std::vector<std::shared_ptr<Link>> toPump;
    std::vector<DialTarget> toDial;
    std::vector<std::shared_ptr<Session>> toClose;
    std::vector<std::shared_ptr<Session>> toPing;
    std::vector<std::pair<std::shared_ptr<Link>, std::shared_ptr<Session>>> toSwitch;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // Hello exchanges past their deadline.
        for (auto it = pendingHellos_.begin(); it != pendingHellos_.end();) {
            const auto s = it->lock();
            if (!s || s->phase() != Session::Phase::Hello) {
                it = pendingHellos_.erase(it);
                continue;
            }
            if (now - s->startedMs() > kHelloTimeoutMs) {
                toClose.push_back(s);
                it = pendingHellos_.erase(it);
                continue;
            }
            ++it;
        }

        for (auto& [id, link] : links_) {
            noteState(*link, wall);

            // A standby: the connection up answered the PING (it goes), or stayed silent for kChallengeMs or
            // ended (the standby takes over).
            if (link->challenger) {
                const bool activeUp = link->active && link->active->phase() == Session::Phase::Up;
                if (activeUp && link->active->lastHeardMs.load() > link->challengeSince) {
                    toClose.push_back(std::move(link->challenger));
                } else if (!activeUp || now - link->challengeSince >= kChallengeMs) {
                    toSwitch.emplace_back(link, link->challenger);
                }
            }

            if (link->active) {
                const auto& s = link->active;
                if (s->phase() != Session::Phase::Up || !s->attached()) continue;

                // Sooner while a call is live (17g-4): asked when either side was quiet for a while, at most that often.
                const bool live = link->callsLive;
                if (now - s->lastHeardMs.load() > (live ? kLiveDeadAfterMs : kDeadAfterMs)) {
                    toClose.push_back(s);
                    continue;
                }
                if (live) {
                    const bool quiet = now - s->lastSentMs.load() >= kLivePingIdleMs || now - s->lastHeardMs.load() >= kLivePingIdleMs;
                    if (quiet && now - link->lastPingMs >= kLivePingIdleMs) {
                        link->lastPingMs = now;
                        toPing.push_back(s);
                    }
                } else if (now - s->lastSentMs.load() >= kPingIdleMs) {
                    toPing.push_back(s);
                }
                toPump.push_back(link);
                continue;
            }

            if (link->dialing || link->challenger || link->removed || link->row.paused || !link->row.pendingFingerprint.isEmpty()
                || blocked_.count(link->row.fingerprint) || stopping_.load() || gone_.load())
                continue;
            if (now < link->nextDialMs) continue;

            link->dialing = true;
            toDial.push_back(DialTarget{ link->row.id, link->row.address, link->row.fingerprint, link->row.txEpoch, config_.maxAttachmentMb,
                                         config_.linkRate, static_cast<int>(config_.bytesPerMinute / (1024 * 1024)), features(),
                                         config_.allowPrivate });
        }
    }

    for (const auto& s : toClose) s->close();
    for (const auto& s : toPing) s->send(MAGIC_PLEXUS_LINK_PING, QJsonObject{ {"nonce", QString::fromLatin1(randomBytes(16).toBase64())} });
    for (const auto& [link, standby] : toSwitch) switchTo(link, standby);

    // At most kMaxDials at once; the rest are taken up at a later tick. (The dial lock is never taken under mutex_.)
    for (const DialTarget& t : toDial) {
        bool room = false;
        {
            std::lock_guard<std::mutex> lock(dials_->mutex);
            room = dials_->alive && dials_->running < kMaxDials;
            if (room) ++dials_->running;
        }
        if (room) {
            runDial(t);
            continue;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = links_.find(t.linkId);
        if (it != links_.end()) it->second->dialing = false;
    }

    for (const auto& link : toPump) pump(link);

    // 17g-7: media changes that waited for their budget.
    takeHeldMedia();

    // 17g-4: this server's media to the links due it, and the links whose live frames' connection is gone.
    std::vector<std::pair<QByteArray, QByteArray>> mediaOut;
    std::vector<quint64> liveResets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const QByteArray body = QJsonDocument(plexuscall::mediaJson(ownMedia_)).toJson(QJsonDocument::Compact);
        for (auto& [id, link] : links_) {
            const bool up = link->active && link->active->phase() == Session::Phase::Up;
            if (link->mediaDue && up && link->active->features.contains(kFeatureCall)) mediaOut.emplace_back(link->row.fingerprint, body);

            const void* seen = link->active.get();
            if (link->activeGen != link->liveGen || seen != link->liveSeen) {
                liveResets.push_back(id);
                link->liveGen = link->activeGen;
                link->liveSeen = seen;
            }
        }
    }
    for (const auto& [fingerprint, body] : mediaOut) {
        if (enqueue(fingerprint, plexuscall::kMediaKind, body).status != Enqueued::Ok) continue;
        if (const auto link = byFingerprint(fingerprint)) {
            std::lock_guard<std::mutex> lock(mutex_);
            link->mediaDue = false;
        }
    }
    if (liveResetHook_ && !gone_.load()) {
        for (const quint64 id : liveResets) {
            try {
                liveResetHook_(id);
            } catch (const std::exception& e) {
                qWarning() << "plexus: the live reset hook failed:" << e.what();
            }
        }
    }

    if (now - lastSweepMs_ >= sweepEveryMs() || sweepDue_.exchange(false)) {
        lastSweepMs_ = now;
        sweepExpired(wall);
    }

    saveDirty();

    bool tell = false;
    bool tellPeers = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        tell = changed_;
        changed_ = false;
        tellPeers = peersChanged_;
        peersChanged_ = false;
    }
    if (tell && changeListener_) changeListener_();
    if (tellPeers)
        for (const auto& listener : peersListeners_) listener();

    // The relay's allowlist, once at the first tick and whenever it changed (17g-4).
    if (mediaListener_ && !gone_.load()) {
        const QStringList allowlist = mediaAllowlist();
        if (!lastAllowlist_ || *lastAllowlist_ != allowlist) {
            lastAllowlist_ = allowlist;
            try {
                mediaListener_(allowlist);
            } catch (const std::exception& e) {
                qWarning() << "plexus: the media listener failed:" << e.what();
            }
        }
    }

    // 17g-2's own timers (heads, answers waited for), outside every lock, as the listeners are.
    for (const auto& hook : tickHooks_) {
        if (gone_.load()) break;
        try {
            hook();
        } catch (const std::exception& e) {
            qWarning() << "plexus: a tick hook failed:" << e.what();
        }
    }
}

void PlexusLinks::pump(const std::shared_ptr<Link>& link) {
    std::shared_ptr<Session> session;
    quint64 after = 0;
    int room = 0;
    quint64 id = 0;
    quint64 generation = 0;
    qint64 bytesOut = 0;
    bool live = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        session = link->active;
        if (!session || link->queue.count <= static_cast<qint64>(link->inflight.size())) return;
        live = link->callsLive;

        after = link->lastSentSeq;
        room = std::min<int>(kPumpBatch, kWindowFrames - static_cast<int>(link->inflight.size()));
        room = std::min<int>(room, static_cast<int>(link->paceFrames.available(steadyMs())));
        id = link->row.id;
        generation = link->generation;
        bytesOut = link->inflightBytes;
    }
    if (room <= 0) return;

    // While a call is live, what was sealed before goes out first: a live frame then never waits behind more than one item.
    if (live && session->pendingBytes() > kLiveLowWaterBytes) return;

    // The sizes first: only what fits the window is read, so a queue of large items (file chunks) costs one body per
    // wake, never sixteen.
    std::vector<std::pair<quint64, qint64>> sizes;
    if (!store_.readQueueSizes(id, after, room, &sizes) || sizes.empty()) return;
    int fits = 0;
    qint64 window = bytesOut;
    for (const auto& [seq, bytes] : sizes) {
        if (window > 0 && window + wireCost(bytes) > kWindowBytes) break;
        window += wireCost(bytes);
        ++fits;
    }
    if (fits == 0) return;

    std::vector<QueueItem> items;
    std::vector<quint64> broken;
    if (!store_.readQueue(id, after, fits, &items, &broken)) return;

    // A row that fails its seal can never be sent: dropped (logged once by the store), as the expiry sweep drops one,
    // so it does not stop every item behind it until it expires (17g-7). The next tick reads past it, the next item
    // going as a jump.
    if (!broken.empty()) {
        bool dropped = false;
        {
            std::lock_guard<std::mutex> row(link->rowMutex);
            dropped = store_.dropBroken(id, broken);
        }
        QueueStats stats;
        const bool counted = dropped && store_.stats(id, &stats);
        if (dropped) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (counted) link->queue = stats;
            else link->oldestStale = true;
            changed_ = true;
        }
        if (items.empty()) {
            if (dropped) wake();
            return;
        }
    }

    const qint64 wall = wallMs();
    for (QueueItem& item : items) {
        if (live && session->pendingBytes() > kLiveLowWaterBytes) return;
        const qint64 cost = wireCost(item.body.size());
        QJsonObject frame;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (link->active != session || link->generation != generation) return;

            // Expired: left for the sweep, due at once, which takes it out and tells the hook; sending goes on after it.
            if (isExpired(item.expiresAtMs, wall)) {
                sweepDue_.store(true);
                return;
            }

            // The window, then the pace; a larger item goes when nothing else is out.
            if (static_cast<int>(link->inflight.size()) >= kWindowFrames) return;
            if (link->inflightBytes > 0 && link->inflightBytes + cost > kWindowBytes) return;
            if (!link->paceBytes.has(static_cast<double>(cost), steadyMs()) || !link->paceFrames.has(1, steadyMs())) return;
            link->paceBytes.take(static_cast<double>(cost), steadyMs());
            link->paceFrames.take(1, steadyMs());

            const bool jump = sendsAsJump(link->jumpNext, link->lastSentSeq, item.seq);
            frame = QJsonObject{ {"seq", static_cast<double>(item.seq)}, {"kind", item.kind},
                                 {"body", QString::fromLatin1(item.body.toBase64())} };
            if (jump) frame.insert(QStringLiteral("jump"), true);

            link->inflight.push_back(Inflight{ item.seq, static_cast<qint64>(item.body.size()), item.createdAtMs });
            link->inflightBytes += static_cast<qint64>(item.body.size());
            link->lastSentSeq = item.seq;
            link->jumpNext = false;
        }

        // Sent only from this thread, so in order.
        if (!session->send(MAGIC_PLEXUS_LINK_FRAME, frame)) return;
    }
}

void PlexusLinks::sweepExpired(qint64 nowWall) {
    std::vector<std::shared_ptr<Link>> all;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, link] : links_) all.push_back(link);
    }

    std::vector<ExpiryHook> hooks;
    {
        std::lock_guard<std::mutex> lock(handlersMutex_);
        hooks = expiryHooks_;
    }

    for (const auto& link : all) {
        quint64 after = 0;
        quint64 id = 0;
        QByteArray fingerprint;
        bool stale = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (link->removed) continue;
            // What is out on the connection now may still be taken: not expired under it.
            after = sweepFloor(link->active != nullptr, link->lastSentSeq);
            id = link->row.id;
            fingerprint = link->row.fingerprint;
        }

        for (int batch = 0; batch < 8; ++batch) {
            std::vector<QueueItem> expired;
            int removed = 0;
            {
                std::lock_guard<std::mutex> row(link->rowMutex);
                if (!store_.takeExpired(id, nowWall, after, kExpiryBatch, &expired, &removed)) break;
            }
            if (removed == 0) break;

            qint64 bytes = 0;
            for (const QueueItem& item : expired) bytes += item.body.size();
            {
                std::lock_guard<std::mutex> lock(mutex_);
                link->queue.count = std::max<qint64>(0, link->queue.count - removed);
                link->queue.bytes = std::max<qint64>(0, link->queue.bytes - bytes);
                link->oldestStale = true;
                changed_ = true;
            }
            stale = true;

            for (const QueueItem& item : expired) {
                const Expired e{ fingerprint, item.seq, item.kind, item.body, item.createdAtMs };
                for (const ExpiryHook& hook : hooks) {
                    try {
                        hook(e);
                    } catch (const std::exception& ex) {
                        qWarning() << "plexus: an expiry hook failed:" << ex.what();
                    }
                }
            }
            if (removed < kExpiryBatch) break;
        }

        // The oldest item's time, read again when what the counts held no longer says it.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stale = stale || link->oldestStale;
        }
        if (stale) {
            qint64 count = 0, oldest = 0;
            if (store_.head(id, &count, &oldest)) {
                std::lock_guard<std::mutex> lock(mutex_);
                link->queue.count = count;
                link->queue.oldestCreatedMs = oldest;
                if (count == 0) link->queue.bytes = 0;
                link->oldestStale = false;
            }
        }
    }
}

void PlexusLinks::saveDirty() {
    std::vector<std::shared_ptr<Link>> dirty;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, link] : links_)
            if (link->dirty) dirty.push_back(link);
    }
    for (const auto& link : dirty) saveRow(link);
}

bool PlexusLinks::saveRow(const std::shared_ptr<Link>& link) {
    std::lock_guard<std::mutex> row(link->rowMutex);

    LinkRow snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (link->removed) return true;
        snapshot = link->row;
        link->dirty = false;
    }

    if (store_.saveLink(snapshot)) return true;

    std::lock_guard<std::mutex> lock(mutex_);
    link->dirty = true;
    return false;
}

// --- Helpers -----------------------------------------------------------------------------------------

QString PlexusLinks::shownState(const Link& link) const {
    if (blocked_.count(link.row.fingerprint)) return QStringLiteral("blocked");
    if (link.row.paused) return QStringLiteral("paused");

    // Up on a connection that proved the pinned key, even while a dial met another key (pendingFingerprint then
    // stays set for the operator to settle); a standby taking over is up too.
    const auto up = [](const std::shared_ptr<Session>& s) { return s && s->phase() == Session::Phase::Up; };
    if (up(link.active) || up(link.challenger)) return QStringLiteral("up");

    if (!link.row.pendingFingerprint.isEmpty()) return QStringLiteral("keyChanged");
    return link.runtime;
}

void PlexusLinks::noteState(Link& link, qint64 nowWall) {
    const QString state = shownState(link);
    if (state == link.row.state) return;

    link.row.state = state;
    link.row.stateSinceMs = nowWall;
    link.dirty = true;
    changed_ = true;
    peersChanged_ = true;
}

void PlexusLinks::resetSender(Link& link) {
    link.lastSentSeq = 0;
    link.inflight.clear();
    link.inflightBytes = 0;
    link.jumpNext = true;
}

std::shared_ptr<PlexusLinks::Link> PlexusLinks::byAlias(const QString& alias) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, link] : links_)
        if (link->row.alias == alias) return link;
    return nullptr;
}

std::shared_ptr<PlexusLinks::Link> PlexusLinks::byFingerprint(const QByteArray& fingerprint) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, link] : links_)
        if (sameFingerprint(link->row.fingerprint, fingerprint)) return link;
    return nullptr;
}

void PlexusLinks::audit(uint64_t actor, const QString& action, const QJsonObject& details) {
    if (audit_) audit_(actor, action, details);
}

qint64 PlexusLinks::backoffBaseMs() const { return config_.testHooks ? kTestBackoffBaseMs : kBackoffBaseMs; }
qint64 PlexusLinks::backoffCapMs() const { return config_.testHooks ? kTestBackoffCapMs : kBackoffCapMs; }
qint64 PlexusLinks::sweepEveryMs() const { return config_.testHooks ? kTestSweepEveryMs : kSweepEveryMs; }

// --- Test hooks --------------------------------------------------------------------------------------

PlexusLinks::EnqueueResult PlexusLinks::testEnqueue(const QString& alias, const QString& kind, const QByteArray& body, qint64 ttlMs) {
    EnqueueResult result;
    result.status = Enqueued::Stopped;
    if (!config_.testHooks) return result;

    if (!kind.startsWith(QLatin1String("test/"))) {
        result.status = Enqueued::InvalidKind;
        return result;
    }

    QByteArray fingerprint;
    if (const auto link = byAlias(normalizedAlias(alias))) {
        std::lock_guard<std::mutex> lock(mutex_);
        fingerprint = link->row.fingerprint;
    }
    if (fingerprint.isEmpty()) {
        result.status = Enqueued::NoSuchLink;
        return result;
    }

    return enqueueWithTtl(fingerprint, kind, body, ttlMs > 0 ? ttlMs : config_.ttlMs);
}

QJsonObject PlexusLinks::testObserved() const {
    if (!config_.testHooks) return {};

    std::lock_guard<std::mutex> lock(testMutex_);
    QJsonArray received, expired;
    for (const QJsonObject& o : testReceived_) received.append(o);
    for (const QJsonObject& o : testExpired_) expired.append(o);
    return QJsonObject{ {"received", received}, {"expired", expired} };
}

}
