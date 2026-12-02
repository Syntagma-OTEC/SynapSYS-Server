#include "src/plexus/hubs/PlexusHubs.h"

#include "src/plexus/calls/PlexusHubCalls.h"

#include "src/services/ServerProfile.h"
#include "src/store/sql/UserDatabase.h"
#include "src/utils/UploadedPicture.h"
#include "src/model/AuditEntry.h"
#include "src/model/User.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/ServerIdentity.h"
#include "src/utils/dotenv.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>

#include <algorithm>
#include <chrono>

namespace synapsys::services {

using namespace plexushub;

namespace {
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
            case PlexusLinks::Enqueued::TooLarge:     return QStringLiteral("TOO_LONG");
            case PlexusLinks::Enqueued::Stopped:
            case PlexusLinks::Enqueued::InvalidKind:
            case PlexusLinks::Enqueued::StorageError: return QStringLiteral("SERVER_ERROR");
        }
        return QStringLiteral("SERVER_ERROR");
    }

    int clampedEnv(const char* name, int fallback, int ceiling, QStringList* warnings) {
        const int value = dotenv::config.get<int>(name, fallback);
        if (value < 1 || value > ceiling) {
            if (warnings) warnings->append(QStringLiteral("%1=%2 is out of range (1..%3); %4 is used").arg(QLatin1String(name)).arg(value)
                                               .arg(ceiling).arg(std::clamp(value, 1, ceiling)));
            return std::clamp(value, 1, ceiling);
        }
        return value;
    }
}

PlexusHubs::Config PlexusHubs::Config::fromEnv(QStringList* warnings) {
    Config c;
    c.maxHosted = clampedEnv("MAX_HUBS_PER_SERVER", kDefaultMaxHosted, kMaxHostedCeiling, warnings);
    c.maxMembers = clampedEnv("MAX_HUB_MEMBERS", kDefaultMaxMembers, kMaxMembersCeiling, warnings);
    // The host is one of them: at least two, or a hub could take nobody in.
    c.maxServers = std::max(2, clampedEnv("MAX_HUB_SERVERS", kDefaultMaxServers, kMaxServersCeiling, warnings));
    c.maxHubFilesMb = clampedEnv("MAX_HUB_FILES_MB", kDefaultMaxHubFilesMb, kMaxHubFilesMbCeiling, warnings);
    return c;
}

PlexusHubs::PlexusHubs(UserDatabase& database, PlexusLinks& links, const network::ServerIdentity& identity, Config config, Host host)
    : db_(database), links_(links), identity_(identity), config_(config), host_(std::move(host)), localStore_(database),
      search_([this](const QString& hub, int limit, const std::function<void(const HubSearch::Doc&)>& visit) {
          return hostStore_.eachPostForIndex(hub, limit, [&](const Post& p) { visit(searchDoc(p)); });
      }),
      opsPerMember_(RateLimiter::refilling(kOpsPerMember, kOpWindowSeconds)),
      opsPerServer_(RateLimiter::refilling(kOpsPerServer, kOpWindowSeconds)),
      joinsPerServer_(RateLimiter::refilling(kJoinsPerServerPerMinute, 60)),
      readsPerMember_(RateLimiter::refilling(kReadsPerMember, kOpWindowSeconds)),
      avatarsPerMember_(RateLimiter::refilling(kAvatarsPerMember, kOpWindowSeconds)),
      filePiecesPerMember_(RateLimiter::refilling(kFilePiecesPerMember, kOpWindowSeconds)),
      searchesPerMember_(RateLimiter::refilling(kSearchesPerMember, kOpWindowSeconds)),
      searchesPerServer_(RateLimiter::refilling(kSearchesPerServer, kOpWindowSeconds)),
      parkBytesPerMember_(RateLimiter::refilling(static_cast<int>(kParkBytesPerMemberPerHour / plexusdm::kFileBudgetUnit), 3600)),
      parkBytesPerLink_(RateLimiter::refilling(static_cast<int>(kParkBytesPerLinkPerHour / plexusdm::kFileBudgetUnit), 3600)),
      newKeyRefusals_(RateLimiter::refilling(kNewKeyRefusalsPerMember, kNewKeyRefusalWindowSeconds)),
      moveStarts_(RateLimiter::refilling(move::kStartsPerHub, 600)),
      moveProbes_(RateLimiter::refilling(move::kStartsPerHub, 600)),
      movePages_(RateLimiter::refilling(move::kPagesPerWindow, kOpWindowSeconds)),
      movePieces_(RateLimiter::refilling(move::kPiecesPerWindow, kOpWindowSeconds)) {
    ownKey_ = identity_.publicKeyBytes();
    ownFp_ = fpOf(ownKey_);
}

PlexusHubs::~PlexusHubs() = default;

void PlexusHubs::start() {
    const auto bind = [this](Handled (PlexusHubs::*handler)(const Item&)) {
        return [this, handler](const Item& item) { return stopped_.load() ? Handled::Retry : (this->*handler)(item); };
    };
    links_.registerKind(kind::Invite, bind(&PlexusHubs::onInvite));
    links_.registerKind(kind::Answer, bind(&PlexusHubs::onAnswer));
    links_.registerKind(kind::Withdraw, bind(&PlexusHubs::onWithdraw));
    links_.registerKind(kind::Removed, bind(&PlexusHubs::onRemoved));
    links_.registerKind(kind::Info, bind(&PlexusHubs::onInfo));
    links_.registerKind(kind::Join, bind(&PlexusHubs::onJoin));
    links_.registerKind(kind::Joined, bind(&PlexusHubs::onJoined));
    links_.registerKind(kind::Leave, bind(&PlexusHubs::onLeave));
    links_.registerKind(kind::Op, bind(&PlexusHubs::onOp));
    links_.registerKind(kind::OpState, bind(&PlexusHubs::onOpState));
    links_.registerKind(kind::Out, bind(&PlexusHubs::onOut));
    links_.registerKind(kind::File, bind(&PlexusHubs::onFile));
    startMoves();   // Protocol 68: the move's kinds, the moves under way and the pointers.

    links_.setHubLiveHandler([this](quint64 linkId, const QJsonObject& frame) { if (!stopped_.load()) onLive(linkId, frame); });
    links_.onExpired([this](const PlexusLinks::Expired& e) { if (!stopped_.load()) onExpired(e); });
    links_.setTickHook([this] { if (!stopped_.load()) tick(); });
    links_.setPeersListener([this] { if (!stopped_.load()) peersChanged(); });
    links_.setLinkDroppingHook([this](quint64 linkId) { if (!stopped_.load()) linkDropping(linkId); });
    links_.setLinkDropHook([this](quint64 linkId, bool removed) { if (!stopped_.load()) linkDropped(linkId, removed); });
    links_.setLinkCutHook([this](quint64 linkId) { if (!stopped_.load()) linkCut(linkId); });

    // This server's own key changed since it last ran: its hosted hubs go under its new fingerprint, its members' cards
    // under its new key.
    if (hostStore_.ready()) {
        std::lock_guard<std::mutex> lock(opMutex_);
        QSet<QString> oldOwn;
        std::vector<QString> hubs;
        for (const Hub& h : hostStore_.hubs()) {
            hubs.push_back(h.id);
            for (const ServerRow& r : hostStore_.servers(h.id))
                if (r.state == QLatin1String("host") && r.fp != ownFp_) oldOwn.insert(r.fp);
        }
        for (const QString& old : oldOwn) {
            hostStore_.renameServer(old, ownFp_);
            if (attachments_) attachments_->renameHubFp(old, ownFp_);
        }
        if (!oldOwn.isEmpty())
            for (const QString& hub : hubs) reissueHosted(hub);
    }
    checkCardKeys();

    // What is up now; a link down at start counts as down since then.
    const qint64 now = wallNowMs();
    std::lock_guard<std::mutex> lock(mutex_);
    for (const Route& r : routes()) {
        wasUp_[r.linkId] = r.up;
        if (!r.up) downSince_[r.linkId] = now;
    }
}

void PlexusHubs::stop() {
    stopped_.store(true);
    search_.dropAll();
    search_.stop();
}

// --- Routes ---------------------------------------------------------------------------------------------

std::vector<PlexusHubs::Route> PlexusHubs::routes() const {
    std::vector<Route> out;
    for (const PlexusLinks::Peer& p : links_.peers()) {
        Route r;
        r.linkId = p.linkId;
        r.fp = QString::fromLatin1(p.fingerprint.toHex());
        r.alias = p.alias;
        // The key its hellos proved, and only while it is the one the fingerprint pins.
        if (p.peerKey.size() == crypto_sign_PUBLICKEYBYTES && fpOf(p.peerKey) == r.fp) r.key = p.peerKey;
        r.name = p.peerName;
        r.iconHash = p.peerIconHash;
        r.peerMaxFileMb = p.peerMaxFileMb;
        r.blocked = p.blocked;
        r.hub = p.features.contains(plexus::kFeatureHub);
        r.cards2 = r.hub && p.features.contains(plexus::kFeatureProfile);
        r.up = p.up && !r.key.isEmpty();
        out.push_back(std::move(r));
    }
    return out;
}

std::optional<PlexusHubs::Route> PlexusHubs::routeByFp(const QString& fp) const {
    if (!isFp(fp)) return std::nullopt;
    for (Route& r : routes())
        if (r.fp == fp && !r.blocked) return r;
    return std::nullopt;
}

std::optional<PlexusHubs::Route> PlexusHubs::routeById(quint64 linkId) const {
    for (Route& r : routes())
        if (r.linkId == linkId && !r.blocked) return r;
    return std::nullopt;
}

std::optional<PlexusHubs::Route> PlexusHubs::routeByAlias(const QString& alias) const {
    const QString wanted = plexus::normalizedAlias(alias);
    for (Route& r : routes())
        if (r.alias == wanted && !r.blocked) return r;
    return std::nullopt;
}

QString PlexusHubs::ownName() const {
    const auto profile = serverProfile_ ? serverProfile_->current() : nullptr;
    return profile && !profile->name.isEmpty() ? profile->name : QStringLiteral("this server");
}

QString PlexusHubs::enqueue(const Route& route, const QString& kind, const QByteArray& body, uint64_t owner, qint64 ttlMs) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const qint64 life = ttlMs > 0 ? ttlMs : links_.queueTtlMs();
    const auto result = links_.enqueueWithTtl(QByteArray::fromHex(route.fp.toLatin1()), kind, body, life, owner);
    const QString error = enqueueError(result.status);
    if (error.isEmpty() && (kind == kind::Leave || kind == kind::Withdraw)) noteSentAway(route.linkId, kind, body);
    return error;
}

void PlexusHubs::noteSentAway(quint64 linkId, const QString& kind, const QByteArray& body) {
    const auto o = objectIn(body);
    if (!o) return;
    const qint64 now = steadyNowMs();
    std::lock_guard<std::mutex> lock(mutex_);
    // As long as a queued item may wait, and a bounded number: older ones go first.
    const qint64 oldest = now - links_.queueTtlMs() - 3600 * 1000;
    while (!sentAway_.empty() && (sentAway_.front().atMs < oldest || static_cast<int>(sentAway_.size()) >= kMaxSentAway)) sentAway_.pop_front();
    sentAway_.push_back(SentAway{ linkId, o->value(QLatin1String("hub")).toString(), kind, body, now });
}

std::vector<std::pair<QString, QByteArray>> PlexusHubs::takeSentAway(quint64 linkId, const QString& hub) {
    std::vector<std::pair<QString, QByteArray>> out;
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = sentAway_.begin(); it != sentAway_.end();) {
        if (it->linkId == linkId && it->hub == hub) {
            out.emplace_back(it->kind, it->body);
            it = sentAway_.erase(it);
        } else {
            ++it;
        }
    }
    return out;
}

bool PlexusHubs::spend(RateLimiter& limiter, const QString& key) {
    if (!limiter.isAllowed(key)) return false;
    limiter.recordFailure(key);
    return true;
}

void PlexusHubs::audit(uint64_t actor, const QString& action, const QJsonObject& details) {
    if (host_.audit) host_.audit(actor, action, details);
}

void PlexusHubs::hubsChanged() {
    if (host_.hubsChanged) host_.hubsChanged();
}

void PlexusHubs::adminChanged() {
    if (host_.adminChanged) host_.adminChanged();
}

// --- Members ----------------------------------------------------------------------------------------------

QJsonArray PlexusHubs::listFor(uint64_t userId) {
    QJsonArray out;

    // Hosted here: every member sees them.
    for (const Hub& hub : hostStore_.hubs()) {
        int servers = 0;
        bool mayJoin = true;
        for (const ServerRow& r : hostStore_.servers(hub.id)) {
            if (r.state != QLatin1String("invited")) ++servers;
            if (r.state == QLatin1String("host")) mayJoin = r.mayJoin;
        }
        const auto member = hostStore_.member(hub.id, ownFp_, userId);
        const bool joined = member && !member->left;
        const std::vector<Channel> channels = hostStore_.channels(hub.id);
        QJsonObject entry{ {"hub", hub.id}, {"hostFp", QString()}, {"hostAlias", ownName()}, {"name", hub.name},
                           {"description", hub.description}, {"servers", servers}, {"members", std::max(0, hostStore_.memberCount(hub.id))},
                           {"channelCount", static_cast<int>(channels.size())}, {"joined", joined}, {"joining", false},
                           {"mayJoin", mayJoin}, {"up", true}, {"since", 0}, {"maxFileMb", fileCapMb(QString())} };
        // A move under way (protocol 68): where to, how far.
        if (QJsonObject moving = movingJson(hub.id, 0); !moving.isEmpty()) {
            const auto to = routeByFp(moving.value(QLatin1String("to")).toString());
            moving.insert(QStringLiteral("alias"), to ? to->alias : QString());
            entry.insert(QStringLiteral("moving"), moving);
        }
        if (joined) {
            QJsonArray shown;
            for (const Channel& c : channels) shown.append(c.json());
            entry.insert(QStringLiteral("channels"), shown);
        }
        out.append(entry);
    }

    // Hosted elsewhere and taken part in.
    std::map<quint64, Route> byId;
    for (Route& r : routes())
        if (!r.blocked) byId[r.linkId] = r;
    std::map<quint64, qint64> down;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        down = downSince_;
    }
    for (const Taken& t : localStore_.taken()) {
        if (t.state != QLatin1String("member")) continue;
        const auto it = byId.find(t.linkId);
        if (it == byId.end()) continue;
        const Route& r = it->second;
        const auto lm = localStore_.member(t.linkId, t.hub, userId);
        const bool joined = lm && lm->state == QLatin1String("joined");
        const bool up = r.up && r.hub;
        const auto since = down.find(t.linkId);
        QJsonObject entry{ {"hub", t.hub}, {"hostFp", r.fp}, {"hostAlias", r.alias}, {"name", t.name}, {"description", t.description},
                           {"servers", t.servers}, {"members", t.members}, {"channelCount", static_cast<int>(t.channels.size())},
                           {"joined", joined},
                           {"joining", lm && lm->state == QLatin1String("joining")}, {"mayJoin", t.mayJoin}, {"up", up},
                           {"since", !up && since != down.end() ? static_cast<double>(since->second) : 0.0},
                           {"maxFileMb", attachments_ ? plexusdm::remoteFileLimitMb(links_.ownMaxAttachmentMb(), r.peerMaxFileMb,
                                                                                    links_.queueMaxBytes()) : 0} };
        if (joined) entry.insert(QStringLiteral("channels"), t.channels);
        if (QJsonObject moving = movingJson(t.hub, t.linkId); !moving.isEmpty()) {
            const QString to = moving.value(QLatin1String("to")).toString();
            const auto toRoute = routeByFp(to);
            // A target this server has no link to: named as it names itself, and this server's members leave at the switch.
            const QString name = moving.take(QLatin1String("name")).toString();
            moving.insert(QStringLiteral("alias"), to == ownFp_ ? ownName() : (toRoute ? toRoute->alias : name));
            moving.insert(QStringLiteral("leaving"), to != ownFp_ && (!toRoute || !toRoute->hub));
            entry.insert(QStringLiteral("moving"), moving);
        }
        out.append(entry);
    }
    return out;
}

std::optional<Card> PlexusHubs::cardFor(uint64_t userId, const QString& hub, const QByteArray& hostKey, bool about, Pictures* pictures) {
    const model::User user = db_.getUser(userId);
    if (user.userId() == 0 || !user.isActive()) return std::nullopt;

    // The account's identity signing key, the one its devices sign their list with: no keys, no card.
    const auto keys = db_.getDmIdentityKeys(userId);
    const QByteArray signPub = QByteArray::fromBase64(keys.signPublicKey.toLatin1());
    if (!keys.found || signPub.size() != crypto_sign_PUBLICKEYBYTES) return std::nullopt;

    // The pictures rebuilt as the host will rebuild them, so the hashes the card is signed over are the ones the host serves.
    const auto rebuilt = [](const QString& picture, const controller::picture::Limits& limits) {
        return picture.size() > plexusdm::kMaxPictureBase64 ? QString() : controller::picture::rebuilt(picture, limits);
    };
    about = about && db_.plexusProfileShared(userId);
    *pictures = { rebuilt(user.profilePicture(), controller::picture::avatar()),
                  about ? rebuilt(db_.bannerOf(user), controller::picture::banner()) : QString() };

    Card card;
    card.fp = ownFp_;
    card.userId = userId;
    card.username = user.username();
    card.displayName = plexusdm::cleanRemoteDisplayName(user.displayName());
    card.avatarHash = model::User::avatarHashOf(pictures->avatar);
    if (about) {
        card.bannerHash = model::User::avatarHashOf(pictures->banner);
        card.bio = model::User::cleanBio(user.bio()).left(model::User::kBioMaxLength);
        card.customStatus = model::User::cleanStatus(user.customStatus()).left(model::User::kStatusMaxLength);
    }
    card.signPub = signPub;
    card.issuedAt = wallNowMs();
    card.cardSig = identity_.sign(card.message(hostKey, hub, ownKey_));
    if (card.cardSig.size() != crypto_sign_BYTES) return std::nullopt;
    return card;
}

QString PlexusHubs::join(uint64_t userId, const QString& hostFp, const QString& hub, QString* status) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    if (!isId(hub)) return QStringLiteral("INVALID_FORMAT");

    // A hub hosted here: the member joins at once.
    if (hostFp.isEmpty()) {
        std::unique_lock<std::mutex> lock(opMutex_);
        if (!hostStore_.hub(hub)) return QStringLiteral("NOT_FOUND");
        if (movingOut(hub)) return QStringLiteral("MOVING");
        const auto hostRow = hostStore_.server(hub, ownFp_);
        if (hostRow && !hostRow->mayJoin) return QStringLiteral("JOINS_STOPPED");
        const auto banned = hostStore_.banned(hub, ownFp_, userId);
        if (!banned) return QStringLiteral("SERVER_ERROR");
        if (*banned) return QStringLiteral("BANNED");

        const auto existing = hostStore_.member(hub, ownFp_, userId);
        if (existing && !existing->left) {
            // Joined already; a card naming an older signing key is replaced, so the member's acts verify again.
            const auto keys = db_.getDmIdentityKeys(userId);
            if (keys.found && QByteArray::fromBase64(keys.signPublicKey.toLatin1()) != existing->card.signPub) reissueHosted(hub, userId);
            *status = QStringLiteral("joined");
            return QString();
        }
        const int members = hostStore_.memberCount(hub);
        if (members < 0) return QStringLiteral("SERVER_ERROR");
        if (members >= config_.maxMembers) return QStringLiteral("HUB_FULL");

        Pictures pictures;
        const auto card = cardFor(userId, hub, ownKey_, true, &pictures);
        if (!card) return QStringLiteral("NOT_ALLOWED");
        Member m{ hub, *card, wallNowMs(), false };
        if (!hostStore_.putMember(m, pictures)) return QStringLiteral("SERVER_ERROR");
        lock.unlock();
        memberJoined(hub, *card);
        infoChanged(hub);
        *status = QStringLiteral("joined");
        if (host_.toAccounts) host_.toAccounts({ userId }, MAGIC_HUB_CHANGED, QJsonObject{});
        return QString();
    }

    // Hosted elsewhere: queued to the host, which answers with hub/joined.
    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");
    if (!route->hub) return QStringLiteral("NOT_SUPPORTED");
    const auto taken = localStore_.taken(route->linkId, hub);
    if (!taken || taken->state != QLatin1String("member")) return QStringLiteral("NOT_FOUND");
    if (!taken->mayJoin) return QStringLiteral("JOINS_STOPPED");
    if (movingAt(route->linkId, hub)) return QStringLiteral("MOVING");

    if (route->key.isEmpty()) return QStringLiteral("HOST_OFFLINE");

    if (const auto lm = localStore_.member(route->linkId, hub, userId)) {
        // Joined (or joining) already: the card is sent again when it names another key than the member's own now.
        const auto keys = db_.getDmIdentityKeys(userId);
        if (keys.found && QByteArray::fromBase64(keys.signPublicKey.toLatin1()) != lm->signPub) {
            const QString error = reissue(*route, *lm);
            if (!error.isEmpty()) return error;
            *status = QStringLiteral("queued");
            return QString();
        }
        *status = lm->state == QLatin1String("joined") ? QStringLiteral("joined") : QStringLiteral("queued");
        return QString();
    }

    Pictures pictures;
    const auto card = cardFor(userId, hub, route->key, route->cards2, &pictures);
    if (!card) return QStringLiteral("NOT_ALLOWED");
    const QString error = enqueue(*route, kind::Join, JoinItem{ hub, *card, pictures }.body(), userId);
    if (!error.isEmpty()) return error;
    LocalMember m{ route->linkId, hub, userId, QStringLiteral("joining"), wallNowMs(), card->signPub };
    if (!localStore_.putMember(m)) return QStringLiteral("SERVER_ERROR");

    // The card keys of the hub, for a later change of either server's key.
    if (taken->cardKeys != cardKeysFor(*route)) {
        Taken t = *taken;
        t.cardKeys = cardKeysFor(*route);
        localStore_.putTaken(t);
    }

    *status = QStringLiteral("queued");
    return QString();
}

QString PlexusHubs::leave(uint64_t userId, const QString& hostFp, const QString& hub) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    if (!isId(hub)) return QStringLiteral("INVALID_FORMAT");

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return QStringLiteral("NOT_MEMBER");
        if (movingOut(hub)) return QStringLiteral("MOVING");
        memberGone(hub, ownFp_, userId, false, false, false);
        if (host_.toAccounts) host_.toAccounts({ userId }, MAGIC_HUB_CHANGED, QJsonObject{});
        return QString();
    }

    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");
    if (!localStore_.member(route->linkId, hub, userId)) return QStringLiteral("NOT_MEMBER");
    if (movingAt(route->linkId, hub)) return QStringLiteral("MOVING");

    // The host is told first: a leave that cannot be queued leaves the member where they are.
    const QString error = enqueue(*route, kind::Leave, LeaveItem{ hub, userId }.body());
    if (!error.isEmpty()) return error;
    if (!localStore_.dropMember(route->linkId, hub, userId)) return QStringLiteral("SERVER_ERROR");

    // What the member still had waiting for this hub goes with them; other hubs' items stay. So does a call they are in there.
    dropWaiting(route->linkId, userId, hub);
    if (PlexusHubCalls* calls = calls_.load()) calls->homeGone(route->linkId, hub, userId, QStringLiteral("left"));
    if (host_.toAccounts) host_.toAccounts({ userId }, MAGIC_HUB_CHANGED, QJsonObject{});
    return QString();
}

bool PlexusHubs::joinedHere(const QString& hub, const QString& fp, uint64_t userId) {
    // A hub a move is copying in is nobody's here yet (protocol 68).
    if (stagedHere(hub)) return false;
    const auto m = hostStore_.member(hub, fp, userId);
    return m && !m->left;
}

void PlexusHubs::history(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, qint64 before, int limit,
                         Reply reply, const QString& thread) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"channel", channel} };
    if (!thread.isEmpty()) naming.insert(QStringLiteral("thread"), thread);
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        QString error;
        QJsonObject page = historyAnswer(hub, ownFp_, userId, channel, before, limit, &error, thread);
        if (!error.isEmpty()) return fail(error);
        hideBlocked(page, "posts");
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("history");
    p.hub = hub;
    p.channel = channel;
    p.thread = thread;
    p.reply = std::move(reply);
    QJsonObject frame{ {"hub", hub}, {"op", "history"}, {"userId", QString::number(userId)}, {"channel", channel}, {"limit", limit} };
    if (before > 0) frame.insert(QStringLiteral("before"), static_cast<double>(before));
    if (!thread.isEmpty()) frame.insert(QStringLiteral("thread"), thread);
    ask(*route, std::move(p), frame);
}

void PlexusHubs::members(uint64_t userId, const QString& hostFp, const QString& hub, int offset, int limit, Reply reply, bool operatorView) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"offset", offset} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        // The host's operator reads the members of a hub hosted here without joining it (E10).
        if (!operatorView && !joinedHere(hub, ownFp_, userId))
            return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        QString error;
        QJsonObject page = membersAnswer(hub, offset, limit, &error);
        if (!error.isEmpty()) return fail(error);
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("members");
    p.hub = hub;
    p.offset = offset;
    p.reply = std::move(reply);
    ask(*route, std::move(p),
        QJsonObject{ {"hub", hub}, {"op", "members"}, {"userId", QString::number(userId)}, {"offset", offset}, {"limit", limit} });
}

void PlexusHubs::avatar(uint64_t userId, const QString& hostFp, const QString& hub, const QString& fp, uint64_t memberId,
                        const QString& hash, Reply reply) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"fp", fp}, {"userId", QString::number(memberId)}, {"hash", hash} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(QStringLiteral("NOT_MEMBER"));
        const auto data = hostStore_.avatar(hub, fp, memberId, hash);
        if (!data) return fail(QStringLiteral("NOT_FOUND"));
        naming.insert(QStringLiteral("data"), QString::fromLatin1(*data));
        naming.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, naming);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("avatar");
    p.hub = hub;
    p.fp = fp;
    p.memberId = memberId;
    p.hash = hash;
    p.reply = std::move(reply);
    ask(*route, std::move(p),
        QJsonObject{ {"hub", hub}, {"op", "avatar"}, {"userId", QString::number(userId)}, {"fp", fp},
                     {"memberId", QString::number(memberId)}, {"hash", hash} });
}

void PlexusHubs::pins(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, int offset, Reply reply) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"channel", channel} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        QString error;
        QJsonObject page = pinsAnswer(hub, ownFp_, userId, channel, offset, &error);
        if (!error.isEmpty()) return fail(error);
        hideBlocked(page, "posts");
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("pins");
    p.hub = hub;
    p.channel = channel;
    p.reply = std::move(reply);
    ask(*route, std::move(p),
        QJsonObject{ {"hub", hub}, {"op", "pins"}, {"userId", QString::number(userId)}, {"channel", channel}, {"offset", offset} });
}

void PlexusHubs::threads(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, qint64 before, int limit,
                         Reply reply) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"channel", channel} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        QString error;
        QJsonObject page = threadsAnswer(hub, ownFp_, userId, channel, before, limit, &error);
        if (!error.isEmpty()) return fail(error);
        hideBlocked(page, "roots");
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("threads");
    p.hub = hub;
    p.channel = channel;
    p.reply = std::move(reply);
    QJsonObject frame{ {"hub", hub}, {"op", "threads"}, {"userId", QString::number(userId)}, {"channel", channel}, {"limit", limit} };
    if (before > 0) frame.insert(QStringLiteral("before"), static_cast<double>(before));
    ask(*route, std::move(p), frame);
}

void PlexusHubs::roles(uint64_t userId, const QString& hostFp, const QString& hub, Reply reply, bool operatorView, int bansOffset) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));

    if (hostFp.isEmpty()) {
        QString error;
        QJsonObject page = rolesAnswer(hub, ownFp_, userId, operatorView, bansOffset, &error);
        if (!error.isEmpty()) return fail(error);
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("roles");
    p.hub = hub;
    p.reply = std::move(reply);
    QJsonObject frame{ {"hub", hub}, {"op", "roles"}, {"userId", QString::number(userId)} };
    if (bansOffset > 0) frame.insert(QStringLiteral("bansOffset"), bansOffset);   // Protocol 69; a host before it sends the first page.
    ask(*route, std::move(p), frame);
}

PlexusHubs::OpOutcome PlexusHubs::op(uint64_t userId, const QString& hostFp, const QString& hub, const Act& act) {
    OpOutcome out;
    if (stopped_.load()) {
        out.error = QStringLiteral("SERVER_ERROR");
        return out;
    }
    if (!isId(hub)) {
        out.error = QStringLiteral("INVALID_FORMAT");
        return out;
    }
    if (!actTimeOk(act.time, wallNowMs()) || (act.onHub() && act.channel != hub)) {
        out.error = QStringLiteral("INVALID_FORMAT");
        return out;
    }

    // Hosted here: applied at once, and told to everyone in the hub.
    if (hostFp.isEmpty()) {
        if (!hostStore_.hub(hub)) {
            out.error = QStringLiteral("NOT_FOUND");
            return out;
        }
        // A move starts by asking its target first (ownerMove(), which HubHandler calls for it).
        if (act.op == QLatin1String("move")) {
            out.error = QStringLiteral("INVALID_FORMAT");
            return out;
        }
        const Applied a = apply(hub, ownFp_, userId, ownKey_, act);
        if (!a.error.isEmpty()) {
            out.error = a.error;
            return out;
        }
        // The owner calls a move off (protocol 68).
        if (a.moveCancel) {
            out.error = cancelOut(hub, QStringLiteral("cancelled"), true, userId, QStringLiteral("owner"));
            if (out.error.isEmpty()) out.status = QStringLiteral("stored");
            return out;
        }
        publish(hub, a, ownFp_, userId);
        out.status = QStringLiteral("stored");
        out.seq = a.seq;
        return out;
    }

    // Hosted elsewhere: checked here as far as this server can, then queued for the host.
    const auto route = routeByFp(hostFp);
    if (!route) {
        out.error = QStringLiteral("NOT_LINKED");
        return out;
    }
    if (!route->hub) {
        out.error = QStringLiteral("NOT_SUPPORTED");
        return out;
    }
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) {
        out.error = QStringLiteral("NOT_MEMBER");
        return out;
    }
    if (route->key.isEmpty()) {
        out.error = QStringLiteral("HOST_OFFLINE");
        return out;
    }
    // The hub is moving (protocol 68): its host takes no write but the owner's move acts.
    if (!moveOp(act.op) && movingAt(route->linkId, hub)) {
        out.error = QStringLiteral("MOVING");
        return out;
    }

    // The member's own signature, under the key their card names, before anything is queued: a forged act never
    // leaves this server, and one under a key the host has no card for is never struck there.
    const auto keys = db_.getDmIdentityKeys(userId);
    const QByteArray signPub = QByteArray::fromBase64(keys.signPublicKey.toLatin1());
    if (!keys.found || signPub != lm->signPub || !act.signedBy(signPub, route->key, hub, ownKey_, userId)) {
        out.error = QStringLiteral("BAD_SIGNATURE");
        return out;
    }

    // A post or reply with files (protocol 66): each one of the member's uploads here for this hub, found by the id the host
    // will keep it under, its hash the act's; queued right before the act, all or nothing, and the copy here goes.
    if (act.takesFiles() && act.op != QLatin1String("edit") && !act.files.empty()) {
        if (!attachments_) {
            out.error = QStringLiteral("SERVER_ERROR");
            return out;
        }
        const QVector<AttachmentRecord> uploads = attachments_->hubUploadsOf(userId, hub, route->linkId);
        const QByteArray ownRaw = QByteArray::fromHex(ownFp_.toLatin1());
        const qint64 limit = fileBlobLimit(plexusdm::remoteFileLimitMb(links_.ownMaxAttachmentMb(), route->peerMaxFileMb, links_.queueMaxBytes()));
        std::vector<AttachmentRecord> named;
        for (const FileRef& f : act.files) {
            const AttachmentRecord* found = nullptr;
            for (const AttachmentRecord& u : uploads)
                if (plexusdm::parkedFileId(ownRaw, plexusdm::fileIdOf(u.id)) == f.id) found = &u;
            if (!found || found->chunkCount != plexusdm::localChunksFor(found->size) || found->size <= 0) {
                out.error = QStringLiteral("NOT_FOUND");
                return out;
            }
            if (found->hash != f.hash) {
                out.error = QStringLiteral("INVALID_FORMAT");
                return out;
            }
            if (found->size > limit) {
                out.error = QStringLiteral("FILE_TOO_LARGE");
                return out;
            }
            named.push_back(*found);
        }
        const QString error = pushWithFiles(*route, userId, named, OpItem{ hub, userId, act, signPub }.body());
        if (!error.isEmpty()) {
            out.error = error;
            return out;
        }
        for (const AttachmentRecord& r : named) attachments_->remove(r.id);
        out.status = QStringLiteral("queued");
        return out;
    }

    const QString error = enqueue(*route, kind::Op, OpItem{ hub, userId, act, signPub }.body(), userId, testTtlMs_.load());
    if (!error.isEmpty()) {
        out.error = error;
        return out;
    }
    out.status = QStringLiteral("queued");
    return out;
}

QString PlexusHubs::pushWithFiles(const Route& route, uint64_t userId, const std::vector<AttachmentRecord>& files, const QByteArray& opBody) {
    // Two pushes queued at once at most: each holds one link chunk in memory, and a connection of the pool for its batch.
    if (pushing_.fetch_add(1) >= kMaxConcurrentFilePushes) {
        pushing_.fetch_sub(1);
        return QStringLiteral("RATE_LIMITED");
    }
    struct Release {
        std::atomic<int>& counter;
        ~Release() { counter.fetch_sub(1); }
    } release{ pushing_ };

    // Files queued for a link: half its queue at most, and twice the largest file per member, so a host that is down keeps
    // room for everything else.
    qint64 total = 0;
    int items = 1;
    for (const AttachmentRecord& r : files) {
        total += r.size;
        items += plexusdm::linkChunksFor(r.size);
    }
    const qint64 limit = fileBlobLimit(plexusdm::remoteFileLimitMb(links_.ownMaxAttachmentMb(), route.peerMaxFileMb, links_.queueMaxBytes()));
    qint64 linkBytes = 0, ownerBytes = 0;
    if (!links_.queuedKindBytes(route.linkId, kind::File, userId, &linkBytes, &ownerBytes)) return QStringLiteral("SERVER_ERROR");
    if (linkBytes + total > links_.queueMaxBytes() / 2 || ownerBytes + total > 2 * limit) return QStringLiteral("PEER_UNREACHABLE");

    // One chunk of the link at a time, read from the store as it is written into the queue.
    std::size_t file = 0;
    int chunk = 0;
    bool unreadable = false;
    const auto make = [&](int index, QString* itemKind, QByteArray* body) -> bool {
        if (index == items - 1) {
            *itemKind = kind::Op;
            *body = opBody;
            return true;
        }
        if (file >= files.size()) return false;

        const AttachmentRecord& f = files[file];
        const int linkChunks = plexusdm::linkChunksFor(f.size);
        QByteArray data;
        data.reserve(static_cast<int>(plexusdm::linkChunkSize(f.size, chunk)));
        for (int local = chunk * plexusdm::kLocalPerLinkChunk; local < std::min(f.chunkCount, (chunk + 1) * plexusdm::kLocalPerLinkChunk); ++local) {
            const QByteArray piece = attachments_->chunk(f.id, local);
            if (piece.isEmpty()) {
                unreadable = true;
                return false;
            }
            data.append(piece);
        }
        if (data.size() != plexusdm::linkChunkSize(f.size, chunk)) {
            unreadable = true;
            return false;
        }

        FileChunk c;
        c.hub = f.hub;
        c.fileId = f.id;
        c.userId = userId;
        c.index = chunk;
        c.count = linkChunks;
        c.size = f.size;
        c.data = std::move(data);
        *itemKind = kind::File;
        *body = c.body();
        if (++chunk >= linkChunks) {
            chunk = 0;
            ++file;
        }
        return true;
    };

    const qint64 maxBytes = total + static_cast<qint64>(items) * (plexusdm::kMaxFileHeaderBytes + 6) + opBody.size();
    const auto queued = links_.enqueueBatch(QByteArray::fromHex(route.fp.toLatin1()), items, maxBytes, testTtlMs_.load(), userId, make);
    if (queued.status == PlexusLinks::Enqueued::Ok) return QString();
    if (unreadable) return QStringLiteral("NOT_FOUND");
    switch (queued.status) {
        case PlexusLinks::Enqueued::QueueFull:
        case PlexusLinks::Enqueued::TooLarge:   return QStringLiteral("PEER_UNREACHABLE");
        case PlexusLinks::Enqueued::NoSuchLink:
        case PlexusLinks::Enqueued::Blocked:    return QStringLiteral("NOT_LINKED");
        default:                                return QStringLiteral("SERVER_ERROR");
    }
}

QString PlexusHubs::unsend(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId) {
    if (!isId(hub) || !isId(opId)) return QStringLiteral("INVALID_FORMAT");
    if (hostFp.isEmpty()) return QStringLiteral("NOT_FOUND");   // Acts on hubs hosted here never wait.
    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");

    QStringList files;
    const int n = links_.deleteOwnedItem(route->linkId, userId, kind::Op, [&](const QByteArray& body) {
        QString itemHub, itemOp;
        uint64_t itemUser = 0;
        const bool match = OpItem::header(body, &itemHub, &itemUser, &itemOp) && itemHub == hub && itemOp == opId && itemUser == userId;
        if (match)
            if (const auto item = OpItem::parse(body))
                if (item->act.op != QLatin1String("edit"))
                    for (const FileRef& f : item->act.files) files << f.id;
        return match;
    });
    if (n < 0) return QStringLiteral("SERVER_ERROR");
    if (n == 0) return QStringLiteral("NOT_FOUND");

    // Its files go with it: those still waiting in the queue (the ones on the wire already are parked on the host, and
    // wait out their day there).
    if (!files.isEmpty()) {
        const QByteArray ownRaw = QByteArray::fromHex(ownFp_.toLatin1());
        links_.deleteOwnedItem(route->linkId, userId, kind::File, [&](const QByteArray& body) {
            QString itemHub, fileId;
            uint64_t itemUser = 0;
            return FileChunk::header(body, &itemHub, &fileId, &itemUser) && itemHub == hub && itemUser == userId
                && files.contains(plexusdm::parkedFileId(ownRaw, plexusdm::fileIdOf(fileId)));
        });
    }
    return QString();
}

// --- Files and search (protocol 66) -----------------------------------------------------------------------

int PlexusHubs::fileCapMb(const QString& hostFp) const {
    if (!attachments_) return 0;
    if (hostFp.isEmpty()) return links_.ownMaxAttachmentMb();
    const auto route = routeByFp(hostFp);
    if (!route || !route->hub) return 0;
    return plexusdm::remoteFileLimitMb(links_.ownMaxAttachmentMb(), route->peerMaxFileMb, links_.queueMaxBytes());
}

PlexusHubs::UploadCheck PlexusHubs::uploadAllowed(uint64_t userId, const QString& hostFp, const QString& hub, qint64 size) {
    UploadCheck out;
    const auto fail = [&](const char* error) {
        out.error = QString::fromLatin1(error);
        return out;
    };
    if (stopped_.load() || !attachments_ || !hostStore_.ready()) return fail("SERVER_ERROR");
    if (!isId(hub) || size <= 0) return fail("INVALID_FORMAT");
    if (movedTo(hostFp, hub)) return fail("MOVED");

    // A hub hosted here: a member who joined and is not banned, within the file cap and what the hub may hold.
    if (hostFp.isEmpty()) {
        if (!hostStore_.hub(hub)) return fail("NOT_FOUND");
        if (movingOut(hub)) return fail("MOVING");
        const auto banned = hostStore_.banned(hub, ownFp_, userId);
        if (!banned) return fail("SERVER_ERROR");
        if (*banned) return fail("BANNED");
        if (!joinedHere(hub, ownFp_, userId)) return fail("NOT_MEMBER");
        if (size > fileBlobLimit(links_.ownMaxAttachmentMb())) return fail("FILE_TOO_LARGE");

        // Counted with what other uploads under way here will add, and kept for this one until it ends (uploadEnded()).
        const qint64 held = hubFileBytes(hub, false);
        if (held < 0) return fail("SERVER_ERROR");
        std::lock_guard<std::mutex> lock(mutex_);
        const qint64 reserved = reserved_.count(hub) ? reserved_[hub] : 0;
        if (held + reserved + size > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024) return fail("HUB_STORAGE_FULL");
        reserved_[hub] = reserved + size;
        return out;
    }

    // Hosted elsewhere: a member of this server who joined, within the lower of both servers' caps and the link's.
    const auto route = routeByFp(hostFp);
    if (!route) return fail("NOT_LINKED");
    if (!route->hub) return fail("NOT_SUPPORTED");
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail("NOT_MEMBER");
    if (route->key.isEmpty()) return fail("HOST_OFFLINE");
    if (movingAt(route->linkId, hub)) return fail("MOVING");
    const int cap = plexusdm::remoteFileLimitMb(links_.ownMaxAttachmentMb(), route->peerMaxFileMb, links_.queueMaxBytes());
    if (cap <= 0) return fail("HOST_OFFLINE");
    if (size > fileBlobLimit(cap)) return fail("FILE_TOO_LARGE");
    out.linkId = route->linkId;
    return out;
}

void PlexusHubs::uploadEnded(const QString& hub, qint64 size) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = reserved_.find(hub);
    if (it == reserved_.end()) return;
    it->second -= size;
    if (it->second <= 0) reserved_.erase(it);
}

qint64 PlexusHubs::hubFileBytes(const QString& hub, bool withReserved) {
    if (!attachments_) return -1;
    const qint64 records = attachments_->hubRecordBytes(hub);
    if (records < 0) return -1;

    // The parked chunks of files not whole yet: a counter kept as they come and go, recounted when not known.
    qint64 loose = -1, reserved = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = looseBytes_.find(hub); it != looseBytes_.end()) loose = it->second;
        if (const auto it = reserved_.find(hub); withReserved && it != reserved_.end()) reserved = it->second;
    }
    if (loose < 0) {
        loose = attachments_->hubLooseBytes(hub);
        if (loose < 0) return -1;
        std::lock_guard<std::mutex> lock(mutex_);
        looseBytes_[hub] = loose;
    }
    return records + loose + reserved;
}

void PlexusHubs::looseChanged(const QString& hub, qint64 delta) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = looseBytes_.find(hub);
    if (it == looseBytes_.end()) return;   // Not counted yet: the next use counts from the store.
    it->second = std::max<qint64>(0, it->second + delta);
}

void PlexusHubs::forgetLoose(const QString& hub) {
    std::lock_guard<std::mutex> lock(mutex_);
    looseBytes_.erase(hub);
}

void PlexusHubs::fetchFile(uint64_t userId, const QString& hostFp, const QString& hub, const QString& fileId, int index, Reply reply) {
    QJsonObject naming{ {"attachmentId", fileId}, {"index", index}, {"hostFp", hostFp}, {"hub", hub} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load() || !attachments_) return fail(QStringLiteral("SERVER_ERROR"));
    if (!isId(hub) || !isId(fileId) || index < 0) return fail(QStringLiteral("INVALID_FORMAT"));
    if (const auto to = movedTo(hostFp, hub)) {
        naming.insert(QStringLiteral("newHostFp"), *to);
        return fail(QStringLiteral("MOVED"));
    }

    // Hosted here: from the store at once, whole chunks as any file.
    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        const auto record = readableFile(hub, ownFp_, userId, fileId);
        if (!record || index >= record->chunkCount) return fail(QStringLiteral("NOT_FOUND"));
        const QByteArray data = fileChunk(fileId, index);
        if (data.isEmpty()) return fail(QStringLiteral("NOT_FOUND"));
        naming.insert(QStringLiteral("chunkCount"), record->chunkCount);
        naming.insert(QStringLiteral("size"), static_cast<double>(record->size));
        naming.insert(QStringLiteral("data"), QString::fromLatin1(data.toBase64()));
        naming.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, naming);
        return;
    }

    // Hosted elsewhere: asked of the host piece by piece over the link; nothing of it is kept here past the answer.
    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("file");
    p.hub = hub;
    p.fileId = fileId;
    p.index = index;
    p.reply = std::move(reply);
    ask(*route, std::move(p), QJsonObject{ {"hub", hub}, {"op", "file"}, {"userId", QString::number(userId)}, {"fileId", fileId},
                                           {"index", index}, {"part", 0} });
}

void PlexusHubs::search(uint64_t userId, const QString& hostFp, const QString& hub, const SearchQuery& query, Reply reply) {
    QJsonObject naming{ {"hostFp", hostFp}, {"hub", hub}, {"offset", query.offset} };
    const auto fail = [&](const QString& error) {
        naming.insert(QStringLiteral("error"), error);
        reply(1, naming);
    };
    if (stopped_.load()) return fail(QStringLiteral("SERVER_ERROR"));
    if (!isId(hub)) return fail(QStringLiteral("INVALID_FORMAT"));

    if (hostFp.isEmpty()) {
        if (!joinedHere(hub, ownFp_, userId)) return fail(hostStore_.hub(hub) ? QStringLiteral("NOT_MEMBER") : QStringLiteral("NOT_FOUND"));
        if (!spend(searchesPerMember_, ownFp_ + QLatin1Char(':') + QString::number(userId)) || !spend(searchesPerServer_, ownFp_))
            return fail(QStringLiteral("RATE_LIMITED"));
        QString error;
        QJsonObject page = searchAnswer(hub, ownFp_, userId, query, &error);
        if (!error.isEmpty()) {
            if (page.contains(QLatin1String("retryAfterSeconds"))) naming.insert(QStringLiteral("retryAfterSeconds"), page.value(QLatin1String("retryAfterSeconds")));
            return fail(error);
        }
        hideBlocked(page, "posts");
        for (auto it = naming.begin(); it != naming.end(); ++it) page.insert(it.key(), it.value());
        page.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, page);
        return;
    }

    const auto route = routeByFp(hostFp);
    if (!route) return fail(QStringLiteral("NOT_LINKED"));
    if (!route->hub) return fail(QStringLiteral("NOT_SUPPORTED"));
    const auto lm = localStore_.member(route->linkId, hub, userId);
    if (!lm || lm->state != QLatin1String("joined")) return fail(QStringLiteral("NOT_MEMBER"));
    if (!route->up) return fail(QStringLiteral("HOST_OFFLINE"));

    Pending p;
    p.linkId = route->linkId;
    p.userId = userId;
    p.op = QStringLiteral("search");
    p.hub = hub;
    p.offset = query.offset;
    p.reply = std::move(reply);
    QJsonObject frame = query.json();
    frame.insert(QStringLiteral("hub"), hub);
    frame.insert(QStringLiteral("op"), QStringLiteral("search"));
    frame.insert(QStringLiteral("userId"), QString::number(userId));
    ask(*route, std::move(p), frame);
}

void PlexusHubs::ask(const Route& route, Pending pending, QJsonObject frame) {
    Reply reply = pending.reply;
    QJsonObject naming{ {"hostFp", route.fp}, {"hub", pending.hub} };
    if (pending.op == QLatin1String("history") || pending.op == QLatin1String("pins") || pending.op == QLatin1String("threads"))
        naming.insert(QStringLiteral("channel"), pending.channel);
    if (!pending.thread.isEmpty()) naming.insert(QStringLiteral("thread"), pending.thread);
    if (pending.op == QLatin1String("members") || pending.op == QLatin1String("search")) naming.insert(QStringLiteral("offset"), pending.offset);
    if (pending.op == QLatin1String("avatar")) {
        naming.insert(QStringLiteral("fp"), pending.fp);
        naming.insert(QStringLiteral("userId"), QString::number(pending.memberId));
        naming.insert(QStringLiteral("hash"), pending.hash);
    }
    const bool fileOp = pending.op == QLatin1String("file");
    if (fileOp) {
        naming.insert(QStringLiteral("attachmentId"), pending.fileId);
        naming.insert(QStringLiteral("index"), pending.index);
    }

    // Within the member's and the server's share of requests waiting at once (file chunks have shares of their own).
    const QString req = newId();
    bool full = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        full = (!fileOp && pendingPerUser_.value(pending.userId) >= kMaxPendingPerMember) || static_cast<int>(pending_.size()) >= kMaxPendingTotal;

        // Chunks of files: four files and twelve chunks a member at once, thirty-two chunks a link.
        if (!full && fileOp) {
            int chunks = 0, onLink = 0;
            QSet<QString> files;
            for (const auto& [id, p] : pending_) {
                if (p.op != QLatin1String("file")) continue;
                if (p.userId == pending.userId) {
                    ++chunks;
                    files.insert(p.fileId);
                }
                if (p.linkId == pending.linkId) ++onLink;
            }
            full = chunks >= kMaxFileChunksPerMember || onLink >= kMaxFileChunksPerLink
                || (files.size() >= kMaxFileFetchesPerMember && !files.contains(pending.fileId));
        }

        // Pictures are the large answers: two at a time per member, eight per link.
        if (!full && pending.op == QLatin1String("avatar")) {
            int mine = 0, onLink = 0;
            for (const auto& [id, p] : pending_) {
                if (p.op != QLatin1String("avatar")) continue;
                if (p.userId == pending.userId) ++mine;
                if (p.linkId == pending.linkId) ++onLink;
            }
            full = mine >= kMaxAvatarFetchesPerMember || onLink >= kMaxAvatarFetchesPerLink;
        }
        if (!full) {
            pending.deadlineMs = steadyNowMs() + kLiveTimeoutMs;
            if (!fileOp) pendingPerUser_[pending.userId] += 1;
            pending_[req] = std::move(pending);
        }
    }
    if (full) {
        naming.insert(QStringLiteral("error"), QStringLiteral("RATE_LIMITED"));
        if (fileOp) naming.insert(QStringLiteral("retryAfterSeconds"), 1);
        reply(1, naming);
        return;
    }

    frame.insert(QStringLiteral("req"), req);
    if (links_.sendHubLive(route.linkId, frame)) return;

    // Not sent (the link went, or the lane's budget is spent): the host is as good as offline.
    bool mine = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.find(req);
        if (it != pending_.end()) {
            if (it->second.op != QLatin1String("file") && --pendingPerUser_[it->second.userId] <= 0) pendingPerUser_.remove(it->second.userId);
            pending_.erase(it);
            mine = true;
        }
    }
    if (mine) {
        // A file's request not sent while the link is up: the files' budget towards the host is spent for now.
        if (fileOp && route.up) {
            naming.insert(QStringLiteral("error"), QStringLiteral("RATE_LIMITED"));
            naming.insert(QStringLiteral("retryAfterSeconds"), 1);
        } else {
            naming.insert(QStringLiteral("error"), QStringLiteral("HOST_OFFLINE"));
        }
        reply(1, naming);
    }
}

// --- The operator -------------------------------------------------------------------------------------------

QJsonObject PlexusHubs::adminPage() {
    QJsonObject page{ {"maxHosted", config_.maxHosted}, {"maxMembers", config_.maxMembers}, {"maxServers", config_.maxServers} };

    std::map<quint64, Route> byId;
    std::map<QString, Route> byFp;
    for (Route& r : routes()) {
        byId[r.linkId] = r;
        byFp[r.fp] = r;
    }

    // Hosted elsewhere: invites and the hubs taken part in.
    QJsonArray invites, taking;
    for (const Taken& t : localStore_.taken()) {
        const auto it = byId.find(t.linkId);
        if (it == byId.end()) continue;
        const Route& r = it->second;
        if (t.state == QLatin1String("invited")) {
            invites.append(QJsonObject{ {"hostFp", r.fp}, {"hostAlias", r.alias}, {"hub", t.hub}, {"name", t.name}, {"servers", t.servers},
                                        {"invitedAt", static_cast<double>(t.invitedAt)} });
            continue;
        }
        int local = 0;
        for (const LocalMember& m : localStore_.members(t.linkId, t.hub))
            if (m.state == QLatin1String("joined")) ++local;
        taking.append(QJsonObject{ {"hostFp", r.fp}, {"hostAlias", r.alias}, {"hub", t.hub}, {"name", t.name}, {"servers", t.servers},
                                   {"localMembers", local}, {"mayJoin", t.mayJoin}, {"up", r.up && r.hub} });
    }

    // Hosted here, with their servers.
    QJsonArray hosted;
    for (const Hub& hub : hostStore_.hubs()) {
        const QHash<QString, int> perServer = hostStore_.membersPerServer(hub.id);
        QJsonArray servers;
        int members = 0;
        for (const ServerRow& r : hostStore_.servers(hub.id)) {
            const auto route = byFp.find(r.fp);
            const QString alias = r.fp == ownFp_ ? ownName() : (route != byFp.end() ? route->second.alias : r.fp.left(16));
            servers.append(QJsonObject{ {"fp", r.fp}, {"alias", alias}, {"state", r.state}, {"members", perServer.value(r.fp)},
                                        {"since", static_cast<double>(r.since)} });
            members += perServer.value(r.fp);
        }
        QJsonArray channels;
        for (const Channel& c : hostStore_.channels(hub.id)) channels.append(c.json());
        // For a move's estimate (protocol 68): posts and replies, and the files' bytes.
        const qint64 bytes = attachments_ ? std::max<qint64>(0, attachments_->hubRecordBytes(hub.id)) : 0;
        hosted.append(QJsonObject{ {"hub", hub.id}, {"name", hub.name}, {"description", hub.description}, {"members", members},
                                   {"channels", channels}, {"servers", servers},
                                   {"posts", static_cast<double>(std::max<qint64>(0, hostStore_.postCount(hub.id)))},
                                   {"bytes", static_cast<double>(bytes)} });
    }

    // Moves (protocol 68): of hubs hosted here (outgoing), and of hubs coming here (incoming).
    QJsonArray outgoing, incoming;
    std::vector<MoveRow> rows;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const auto& [hub, m] : moves_) rows.push_back(m.row);
    }
    for (const MoveRow& row : rows) {
        const auto route = byFp.find(row.peer);
        const QString alias = route != byFp.end() ? route->second.alias : row.peer.left(16);
        const QString state = row.state == QLatin1String("switched") ? QStringLiteral("switching") : row.state;
        if (row.role == QLatin1String("old")) {
            outgoing.append(QJsonObject{ {"hub", row.hub}, {"name", row.name}, {"to", row.peer}, {"alias", alias}, {"state", state},
                                         {"done", static_cast<double>(row.done)}, {"total", static_cast<double>(row.total)}, {"by", row.by},
                                         {"unlinked", QJsonArray::fromStringList(row.unlinked)} });
        } else {
            incoming.append(QJsonObject{ {"hostFp", row.peer}, {"hostAlias", alias}, {"hub", row.hub}, {"name", row.name},
                                         {"members", row.members}, {"posts", row.posts}, {"bytes", static_cast<double>(row.bytes)},
                                         {"servers", static_cast<int>(row.servers.size()) + 2}, {"unlinked", QJsonArray::fromStringList(row.unlinked)},
                                         {"state", state}, {"done", static_cast<double>(row.done)}, {"total", static_cast<double>(row.total)} });
        }
    }

    page.insert(QStringLiteral("invites"), invites);
    page.insert(QStringLiteral("taking"), taking);
    page.insert(QStringLiteral("hosted"), hosted);
    page.insert(QStringLiteral("moves"), QJsonObject{ {"outgoing", outgoing}, {"incoming", incoming} });
    return page;
}

QString PlexusHubs::create(uint64_t actor, uint64_t creator, const QString& nameText, const QString& descriptionText, QString* hubId) {
    if (stopped_.load() || !hostStore_.ready()) return QStringLiteral("SERVER_ERROR");
    const QString name = cleanText(nameText, kMaxNameChars);
    const QString description = cleanText(descriptionText, kMaxDescriptionChars, true);
    if (nameText.size() > kMaxNameChars * 4 || descriptionText.size() > kMaxDescriptionChars * 4) return QStringLiteral("TOO_LONG");
    if (name.isEmpty() || (description.isEmpty() && !descriptionText.trimmed().isEmpty())) return QStringLiteral("INVALID_FORMAT");

    std::lock_guard<std::mutex> lock(opMutex_);
    if (static_cast<int>(hostStore_.hubs().size()) >= config_.maxHosted) return QStringLiteral("HUBS_FULL");

    const qint64 now = wallNowMs();
    Hub hub{ newId(), name, description, creator, now, QString(), QJsonArray(), false };
    Channel lobby;
    lobby.id = newId();
    lobby.name = kLobby;
    if (!hostStore_.createHub(hub, ServerRow{ hub.id, ownFp_, QStringLiteral("host"), now, true }, lobby)) {
        hostStore_.deleteHub(hub.id);
        return QStringLiteral("SERVER_ERROR");
    }

    *hubId = hub.id;
    audit(actor, model::audit::PlexusHubNew, { {"hub", hub.id}, {"name", name} });
    adminChanged();
    hubsChanged();
    return QString();
}

QString PlexusHubs::invite(uint64_t actor, const QString& hubId, const QString& alias) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return QStringLiteral("NOT_FOUND");
    if (movingOut(hubId)) return QStringLiteral("MOVING");
    const auto route = routeByAlias(alias);
    if (!route) return QStringLiteral("NOT_LINKED");
    if (!route->hub) return QStringLiteral("NOT_SUPPORTED");

    std::lock_guard<std::mutex> lock(opMutex_);
    const auto rows = hostStore_.servers(hubId);
    int counted = 0;
    for (const ServerRow& r : rows) {
        if (r.fp == route->fp) return QStringLiteral("NOT_ALLOWED");
        if (r.state != QLatin1String("invited")) ++counted;
    }
    // Invited ones count too: each may accept.
    if (static_cast<int>(rows.size()) >= config_.maxServers) return QStringLiteral("SERVERS_FULL");

    if (!hostStore_.putServer(ServerRow{ hubId, route->fp, QStringLiteral("invited"), wallNowMs(), true })) return QStringLiteral("SERVER_ERROR");
    const QString error = enqueue(*route, kind::Invite, InviteItem{ hubId, hub->name, hub->description, counted }.body());
    if (!error.isEmpty()) {
        hostStore_.removeServer(hubId, route->fp);
        return error;
    }

    audit(actor, model::audit::PlexusHubInvite, { {"hub", hubId}, {"name", hub->name}, {"alias", route->alias} });
    adminChanged();
    return QString();
}

QString PlexusHubs::answer(uint64_t actor, const QString& hostFp, const QString& hub, bool accept) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");
    auto taken = localStore_.taken(route->linkId, hub);
    if (!taken || taken->state != QLatin1String("invited")) return QStringLiteral("NOT_FOUND");

    const QString error = enqueue(*route, kind::Answer, AnswerItem{ hub, accept }.body());
    if (!error.isEmpty()) return error;
    if (accept) {
        taken->state = QStringLiteral("member");
        if (!localStore_.putTaken(*taken)) return QStringLiteral("SERVER_ERROR");
    } else if (!localStore_.dropTaken(route->linkId, hub)) {
        return QStringLiteral("SERVER_ERROR");
    }

    audit(actor, model::audit::PlexusHubAnswer, { {"hub", hub}, {"name", taken->name}, {"host", route->alias}, {"accept", accept} });
    adminChanged();
    if (accept) hubsChanged();
    return QString();
}

QString PlexusHubs::withdraw(uint64_t actor, const QString& hostFp, const QString& hub) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");
    const auto taken = localStore_.taken(route->linkId, hub);
    if (!taken || taken->state != QLatin1String("member")) return QStringLiteral("NOT_FOUND");

    const QString error = enqueue(*route, kind::Withdraw, WithdrawItem{ hub }.body());
    if (!error.isEmpty()) return error;
    takenGone(route->linkId, hub);
    audit(actor, model::audit::PlexusHubWithdraw, { {"hub", hub}, {"name", taken->name}, {"host", route->alias} });
    return QString();
}

QString PlexusHubs::removeServer(uint64_t actor, const QString& hubId, const QString& fp) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return QStringLiteral("NOT_FOUND");
    const auto row = hostStore_.server(hubId, fp);
    if (!row || row->state == QLatin1String("host")) return QStringLiteral("NOT_FOUND");
    if (movingOut(hubId)) return QStringLiteral("MOVING");

    serverGone(hubId, fp, true);
    const auto route = routeByFp(fp);
    audit(actor, model::audit::PlexusHubRemoveServer,
          { {"hub", hubId}, {"name", hub->name}, {"fingerprint", fp}, {"alias", route ? route->alias : QString()} });
    return QString();
}

QString PlexusHubs::close(uint64_t actor, const QString& hubId) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return QStringLiteral("NOT_FOUND");
    if (movingOut(hubId)) return QStringLiteral("MOVING");
    // A move only asked for goes with the hub.
    cancelOut(hubId, QStringLiteral("cancelled"), true, actor, QStringLiteral("close"));

    {
        std::lock_guard<std::mutex> lock(opMutex_);
        // Every server is told first; then nothing of the hub is left here.
        for (const ServerRow& r : hostStore_.servers(hubId)) {
            if (r.state == QLatin1String("host")) continue;
            if (const auto route = routeByFp(r.fp)) enqueue(*route, kind::Removed, RemovedItem{ hubId, QStringLiteral("closed") }.body());
        }
        if (!hostStore_.deleteHub(hubId)) return QStringLiteral("SERVER_ERROR");
        if (attachments_) attachments_->removeHubFilesIn(hubId);
        forgetLoose(hubId);
        search_.drop(hubId);
        {
            std::lock_guard<std::mutex> memory(mutex_);
            infoDue_.erase(hubId);
            infoSentAt_.erase(hubId);
        }
    }

    // Its calls end (protocol 67), outside the act lock: they tell their people.
    if (PlexusHubCalls* calls = calls_.load()) calls->hubGone(hubId);

    audit(actor, model::audit::PlexusHubClose, { {"hub", hubId}, {"name", hub->name} });
    adminChanged();
    hubsChanged();
    return QString();
}

QString PlexusHubs::setMayJoin(uint64_t actor, const QString& hostFp, const QString& hub, bool on) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    QString name;
    if (hostFp.isEmpty()) {
        const auto h = hostStore_.hub(hub);
        auto row = hostStore_.server(hub, ownFp_);
        if (!h || !row) return QStringLiteral("NOT_FOUND");
        if (movingOut(hub)) return QStringLiteral("MOVING");
        row->mayJoin = on;
        if (!hostStore_.putServer(*row)) return QStringLiteral("SERVER_ERROR");
        name = h->name;
    } else {
        const auto route = routeByFp(hostFp);
        if (!route) return QStringLiteral("NOT_LINKED");
        auto taken = localStore_.taken(route->linkId, hub);
        if (!taken || taken->state != QLatin1String("member")) return QStringLiteral("NOT_FOUND");
        taken->mayJoin = on;
        if (!localStore_.putTaken(*taken)) return QStringLiteral("SERVER_ERROR");
        name = taken->name;
    }

    audit(actor, model::audit::PlexusHubMayJoin, { {"hub", hub}, {"name", name}, {"on", on} });
    adminChanged();
    hubsChanged();
    return QString();
}

QString PlexusHubs::channelOp(uint64_t actor, const QString& hubId, const QString& op, const QString& channelId, const QString& nameText,
                              const QString& typeText, int position, QString* channelOut, int maxStreams) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return QStringLiteral("NOT_FOUND");
    if (movingOut(hubId)) return QStringLiteral("MOVING");

    Channel touched;
    bool callEnds = false;
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        const QString error = channelChange(hubId, op, channelId, nameText, typeText, position, &touched, &callEnds, maxStreams);
        if (!error.isEmpty()) return error;
    }

    // A channel's call follows it (protocol 67): gone with it or a change of its type, its streams' cap as set.
    if (PlexusHubCalls* calls = calls_.load()) {
        if (callEnds) calls->channelGone(hubId, touched.id);
        else if (op == QLatin1String("settings")) calls->channelSettings(hubId, touched.id, touched.maxStreams);
    }

    *channelOut = touched.id;
    QJsonObject details{ {"hub", hubId}, {"name", hub->name}, {"op", op}, {"channel", touched.id}, {"channelName", touched.name} };
    if (op == QLatin1String("settings")) details.insert(QStringLiteral("maxStreams"), touched.maxStreams);
    audit(actor, model::audit::PlexusHubChannel, details);
    // Members fetch the list again (protocol 65); servers get the new channels with hub/info.
    publishHubEvent(hubId, QJsonObject{ {"kind", "channels"} });
    infoChanged(hubId);
    adminChanged();
    return QString();
}

QString PlexusHubs::channelChange(const QString& hubId, const QString& op, const QString& channelId, const QString& nameText,
                                  const QString& typeText, int position, Channel* touchedOut, bool* callEnds, int maxStreams) {
    std::vector<Channel> channels = hostStore_.channels(hubId);
    const auto find = [&](const QString& id) -> std::optional<Channel> {
        for (const Channel& c : channels)
            if (c.id == id) return c;
        return std::nullopt;
    };
    const QString name = cleanText(nameText, kMaxChannelNameChars);
    if (nameText.size() > kMaxChannelNameChars && (op == QLatin1String("add") || op == QLatin1String("rename"))) return QStringLiteral("TOO_LONG");

    Channel touched;
    if (op == QLatin1String("add")) {
        const QString type = typeText.isEmpty() ? QStringLiteral("text") : typeText;
        if (name.isEmpty() || !validChannelType(type)) return QStringLiteral("INVALID_FORMAT");
        if (static_cast<int>(channels.size()) >= kMaxChannels) return QStringLiteral("NOT_ALLOWED");
        int last = -1;
        for (const Channel& c : channels) last = std::max(last, c.position);
        touched.id = newId();
        touched.name = name;
        touched.type = type;
        touched.position = position >= 0 ? std::min(position, 10000) : last + 1;
        if (!hostStore_.putChannel(hubId, touched)) return QStringLiteral("SERVER_ERROR");
    } else if (op == QLatin1String("rename") || op == QLatin1String("move")) {
        const auto c = find(channelId);
        if (!c) return QStringLiteral("NOT_FOUND");
        touched = *c;
        if (op == QLatin1String("rename")) {
            if (name.isEmpty()) return QStringLiteral("INVALID_FORMAT");
            touched.name = name;
            if (!typeText.isEmpty()) {
                if (!validChannelType(typeText)) return QStringLiteral("INVALID_FORMAT");
                // A call channel that changes its type loses its call: the rules of the other kind are not the call's.
                if (typeText != c->type && holdsCall(c->type) && callEnds) *callEnds = true;
                touched.type = typeText;
            }
        } else {
            if (position < 0 || position > 10000) return QStringLiteral("INVALID_FORMAT");
            touched.position = position;
        }
        if (!hostStore_.putChannel(hubId, touched)) return QStringLiteral("SERVER_ERROR");
    } else if (op == QLatin1String("remove")) {
        const auto c = find(channelId);
        if (!c) return QStringLiteral("NOT_FOUND");
        if (channels.size() <= 1) return QStringLiteral("NOT_ALLOWED");   // A hub keeps at least one channel.
        touched = *c;

        if (!hostStore_.removeChannel(hubId, channelId)) return QStringLiteral("SERVER_ERROR");
        // Its posts' files go with them (protocol 66), its call too (protocol 67).
        if (attachments_) attachments_->removeHubFilesOfChannel(hubId, channelId);
        search_.drop(hubId);
        if (holdsCall(c->type) && callEnds) *callEnds = true;
    } else if (op == QLatin1String("settings")) {
        // A streaming channel's streams at once (protocol 67): the host's operator's setting, never a member's act.
        const auto c = find(channelId);
        if (!c) return QStringLiteral("NOT_FOUND");
        if (c->type != QLatin1String("streaming") || maxStreams < 1 || maxStreams > kMaxStreamsCeiling) return QStringLiteral("INVALID_FORMAT");
        touched = *c;
        touched.maxStreams = maxStreams;
        if (!hostStore_.putChannel(hubId, touched)) return QStringLiteral("SERVER_ERROR");
    } else {
        return QStringLiteral("INVALID_FORMAT");
    }
    *touchedOut = touched;
    return QString();
}

QString PlexusHubs::adminRole(uint64_t actor, const QString& hubId, const QString& fp, uint64_t userId, const QString& op, const QString& role,
                              bool removePosts) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    const bool known = op == QLatin1String("role") || op == QLatin1String("kick") || op == QLatin1String("ban") || op == QLatin1String("unban");
    if (!isFp(fp) || userId == 0 || !known || (op == QLatin1String("role") && !validRole(role))) return QStringLiteral("INVALID_FORMAT");

    // The host's operator has the final say over any member, the owner's rank aside (E2); signed by nobody, audited.
    Applied applied;
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        const auto hub = hostStore_.hub(hubId);
        if (!hub) return QStringLiteral("NOT_FOUND");
        if (movingOut(hubId)) return QStringLiteral("MOVING");
        if (op != QLatin1String("unban")) {
            const auto row = hostStore_.server(hubId, fp);
            if (!row || row->state == QLatin1String("invited")) return QStringLiteral("NOT_FOUND");
        }
        memberChange(*hub, op, fp, userId, role, removePosts, QString(), 0, actor, &applied);
    }
    if (!applied.error.isEmpty()) return applied.error;
    publish(hubId, applied, ownFp_, 0);
    return QString();
}

QStringList PlexusHubs::roleLines(const QString& hubId) {
    QStringList out;
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return { QStringLiteral("No such hub hosted here.") };
    out << QStringLiteral("hub %1 \"%2\":").arg(hub->id, hub->name);
    if (ownerAlive(*hub)) out << QStringLiteral("  owner: %1").arg(nameOf(hubId, ownerFpOf(*hub), hub->creator));
    else out << QStringLiteral("  owner: none (the creator's account is gone)");
    for (const RoleRow& r : hostStore_.roles(hubId)) out << QStringLiteral("  %1: %2").arg(r.role, nameOf(hubId, r.fp, r.userId));
    const int bans = hostStore_.banCount(hubId);
    for (const BanRow& b : hostStore_.bans(hubId, 50))
        out << QStringLiteral("  banned: %1 (since %2)").arg(nameOf(hubId, b.fp, b.userId),
                                                             QDateTime::fromMSecsSinceEpoch(b.at).toString(Qt::ISODate));
    if (bans > 50) out << QStringLiteral("  ... and %1 more banned").arg(bans - 50);
    return out;
}

std::optional<std::pair<QString, uint64_t>> PlexusHubs::memberFor(const QString& hub, const QString& server, const QString& person) {
    const QString fp = server.compare(QLatin1String("here"), Qt::CaseInsensitive) == 0 ? ownFp_ : serverFp(server);
    if (fp.isEmpty()) return std::nullopt;
    bool digits = !person.isEmpty();
    for (const QChar c : person)
        if (!c.isDigit()) digits = false;
    if (digits) {
        const auto id = synapsys::json::userIdIn(QJsonValue(person));
        if (!id) return std::nullopt;
        return std::make_pair(fp, *id);
    }
    const auto m = hostStore_.memberNamed(hub, fp, person);
    if (!m) return std::nullopt;
    return std::make_pair(fp, m->card.userId);
}

void PlexusHubs::userBlocked(const QByteArray& fingerprint, uint64_t userId) {
    if (stopped_.load() || !hostStore_.ready()) return;
    const QString fp = QString::fromLatin1(fingerprint.toHex());
    if (!isFp(fp) || fp == ownFp_) return;

    // Out of every hub hosted here, as a ban does (E5); joins and acts are refused BANNED while the block stands.
    for (const QString& hub : hostStore_.hubsOfMember(fp, userId)) {
        Applied applied;
        {
            std::lock_guard<std::mutex> lock(opMutex_);
            if (!joinedHere(hub, fp, userId)) continue;
            if (!takeOut(hub, fp, userId, QStringLiteral("banned"), &applied)) {
                qWarning() << "plexus hub: a blocked person could not be taken out of a hub; their acts are refused all the same";
                continue;
            }
        }
        publish(hub, applied, ownFp_, 0);
    }
}

std::optional<std::pair<QString, QString>> PlexusHubs::resolve(const QString& text) {
    const QString wanted = text.trimmed();
    std::vector<std::pair<QString, QString>> found;
    for (const Hub& h : hostStore_.hubs())
        if (h.id == wanted || h.name.compare(wanted, Qt::CaseInsensitive) == 0) found.emplace_back(QString(), h.id);

    std::map<quint64, Route> byId;
    for (Route& r : routes()) byId[r.linkId] = r;
    for (const Taken& t : localStore_.taken()) {
        const auto it = byId.find(t.linkId);
        if (it == byId.end()) continue;
        if (t.hub == wanted || t.name.compare(wanted, Qt::CaseInsensitive) == 0) found.emplace_back(it->second.fp, t.hub);
    }
    if (found.size() != 1) return std::nullopt;
    return found.front();
}

QString PlexusHubs::serverFp(const QString& text) const {
    if (const auto r = routeByAlias(text)) return r->fp;
    QString hex;
    for (const QChar c : text)
        if (c != QLatin1Char(':') && !c.isSpace()) hex.append(c.toLower());
    return isFp(hex) ? hex : QString();
}

QStringList PlexusHubs::statusLines(const QString& only) {
    QStringList out;
    std::map<QString, Route> byFp;
    std::map<quint64, Route> byId;
    for (Route& r : routes()) {
        byFp[r.fp] = r;
        byId[r.linkId] = r;
    }

    for (const Hub& h : hostStore_.hubs()) {
        if (!only.isEmpty() && h.id != only) continue;
        const auto rows = hostStore_.servers(h.id);
        const QHash<QString, int> perServer = hostStore_.membersPerServer(h.id);
        out << QStringLiteral("hub %1 \"%2\" (hosted here): %3 server(s), %4 member(s), %5 channel(s)")
                   .arg(h.id, h.name).arg(rows.size()).arg(std::max(0, hostStore_.memberCount(h.id))).arg(hostStore_.channels(h.id).size());
        for (const ServerRow& r : rows) {
            const auto route = byFp.find(r.fp);
            const QString alias = r.fp == ownFp_ ? QStringLiteral("this server") : (route != byFp.end() ? route->second.alias : r.fp.left(16));
            out << QStringLiteral("  %1: %2, %3 member(s)").arg(alias, r.state).arg(perServer.value(r.fp));
        }
    }
    for (const Taken& t : localStore_.taken()) {
        if (!only.isEmpty() && t.hub != only) continue;
        const auto route = byId.find(t.linkId);
        const QString alias = route != byId.end() ? route->second.alias : QStringLiteral("?");
        int local = 0;
        for (const LocalMember& m : localStore_.members(t.linkId, t.hub))
            if (m.state == QLatin1String("joined")) ++local;
        out << QStringLiteral("hub %1 \"%2\" on %3: %4, %5 server(s), %6 member(s), %7 of this server's, members %8")
                   .arg(t.hub, t.name, alias, t.state).arg(t.servers).arg(t.members).arg(local)
                   .arg(t.mayJoin ? QStringLiteral("may join") : QStringLiteral("may not join"));
    }
    if (out.isEmpty()) out << (only.isEmpty() ? QStringLiteral("No hubs.") : QStringLiteral("No such hub."));
    return out;
}

// --- Accounts -----------------------------------------------------------------------------------------------

PlexusHubs::LeavePlan PlexusHubs::leavePlan(uint64_t userId) {
    LeavePlan plan;
    plan.userId = userId;
    for (const LocalMember& m : localStore_.membershipsOf(userId)) plan.remote.emplace_back(m.linkId, m.hub);
    for (const Taken& t : localStore_.taken())
        if (t.state == QLatin1String("member")) plan.taken.emplace_back(t.linkId, t.hub);

    // Hubs it left too: their posts are its still.
    for (const QString& hub : hostStore_.hubsOfMember(ownFp_, userId))
        if (!stagedHere(hub) && std::find(plan.hosted.begin(), plan.hosted.end(), hub) == plan.hosted.end()) plan.hosted.push_back(hub);
    return plan;
}

void PlexusHubs::leaveAll(const LeavePlan& plan, const QString& reason, bool removePosts, bool removeReactions) {
    if (plan.userId == 0 || stopped_.load()) return;

    // Hosted elsewhere: what waited for the host goes, and the host is told why; a deletion goes to every hub taken part
    // in, so one the member left before has its posts dealt with too.
    const bool deleted = reason == QLatin1String("deleted");
    std::vector<std::pair<quint64, QString>> told = plan.remote;
    if (deleted)
        for (const auto& t : plan.taken)
            if (std::find(told.begin(), told.end(), t) == told.end()) told.push_back(t);

    QSet<quint64> links;
    for (const auto& [linkId, hub] : told) {
        localStore_.dropMember(linkId, hub, plan.userId);
        // A call they are in there ends here at once.
        if (PlexusHubCalls* calls = calls_.load())
            calls->homeGone(linkId, hub, plan.userId, reason == QLatin1String("banned") ? QStringLiteral("banned") : QStringLiteral("left"));
        const auto route = routeById(linkId);
        if (!route) continue;
        if (!links.contains(linkId)) {
            links_.deleteOwned(linkId, plan.userId, { QStringLiteral("hub/") });
            links.insert(linkId);
        }
        LeaveItem item;
        item.hub = hub;
        item.userId = plan.userId;
        item.reason = reason;
        item.removePosts = removePosts;
        item.removeReactions = removeReactions;
        const QString error = enqueue(*route, kind::Leave, item.body());
        if (!error.isEmpty()) qWarning() << "plexus hub: a leave could not be queued:" << error;
    }

    // Hosted here: as the host does with any member whose server says so; a deleted account's bans go everywhere, joined or not.
    // A move under way is called off first (protocol 68, M3): the account's going changes what the copy holds.
    for (const QString& hub : plan.hosted) {
        if (movingOut(hub)) cancelOut(hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("account"));
        memberGone(hub, ownFp_, plan.userId, removePosts, removeReactions, deleted);
    }
    if (deleted && hostStore_.ready() && !hostStore_.deleteBansOf(ownFp_, plan.userId))
        qWarning() << "plexus hub: a deleted account's hub bans could not be dropped";
}


// --- Cards and keys -----------------------------------------------------------------------------------------

QString PlexusHubs::cardKeysFor(const Route& route) const {
    return QString::fromLatin1(payloadHash(ownKey_ + route.key).toHex());
}

QString PlexusHubs::reissue(const Route& route, const LocalMember& member) {
    if (route.key.isEmpty()) return QStringLiteral("HOST_OFFLINE");
    Pictures pictures;
    const auto card = cardFor(member.userId, member.hub, route.key, route.cards2, &pictures);
    if (!card) return QStringLiteral("NOT_ALLOWED");
    dropWaitingFor(route.linkId, member.userId, kind::Join, member.hub);
    const QString error = enqueue(route, kind::Join, JoinItem{ member.hub, *card, pictures }.body(), member.userId);
    if (!error.isEmpty()) return error;
    LocalMember updated = member;
    updated.signPub = card->signPub;
    return localStore_.putMember(updated) ? QString() : QStringLiteral("SERVER_ERROR");
}

void PlexusHubs::reissueHosted(const QString& hub, uint64_t onlyUserId) {
    std::vector<uint64_t> who;
    if (onlyUserId != 0) who.push_back(onlyUserId);
    else who = hostStore_.memberIdsOf(hub, ownFp_);
    for (const uint64_t userId : who) {
        auto m = hostStore_.member(hub, ownFp_, userId);
        if (!m || m->left) continue;
        Pictures pictures;
        const auto card = cardFor(userId, hub, ownKey_, true, &pictures);
        if (!card) continue;
        m->card = *card;
        if (!hostStore_.putMember(*m, pictures)) qWarning() << "plexus hub: a member's card could not be replaced";
        else memberJoined(hub, *card);
    }
}

void PlexusHubs::cardChanged(uint64_t userId) {
    if (stopped_.load() || userId == 0) return;

    // Hosted here: the card is replaced at once.
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        for (const QString& hub : hostStore_.hubsOfMember(ownFp_, userId))
            if (joinedHere(hub, ownFp_, userId) && !movingOut(hub)) reissueHosted(hub, userId);
    }

    // Hosted elsewhere: a fresh card to each host, ahead of any act signed with the new key.
    for (const LocalMember& m : localStore_.membershipsOf(userId))
        if (const auto route = routeById(m.linkId); route && route->hub)
            if (const QString error = reissue(*route, m); !error.isEmpty()) qWarning() << "plexus hub: a member's new card could not be queued:" << error;
}

void PlexusHubs::checkCardKeys() {
    std::map<quint64, Route> byId;
    for (Route& r : routes())
        if (!r.blocked && r.hub && !r.key.isEmpty()) byId[r.linkId] = r;

    for (Taken t : localStore_.taken()) {
        if (t.state != QLatin1String("member")) continue;
        const auto it = byId.find(t.linkId);
        if (it == byId.end()) continue;
        const QString want = cardKeysFor(it->second);
        if (t.cardKeys == want) continue;

        // Issued under another key of this server or of the host: every member's card goes again.
        if (!t.cardKeys.isEmpty())
            for (const LocalMember& m : localStore_.members(t.linkId, t.hub))
                if (const QString error = reissue(it->second, m); !error.isEmpty()) qWarning() << "plexus hub: a card could not be issued again:" << error;
        t.cardKeys = want;
        localStore_.putTaken(t);
    }
}

void PlexusHubs::enqueueInfo(const Route& route, const QString& hub, const QByteArray& body) {
    // One waiting hub/info per hub and server: the newest replaces what an offline server has not taken yet.
    dropWaitingFor(route.linkId, 0, kind::Info, hub);
    enqueue(route, kind::Info, body);
}

void PlexusHubs::dropWaiting(quint64 linkId, uint64_t userId, const QString& hub) {
    for (const QString& k : { kind::Op, kind::Join }) dropWaitingFor(linkId, userId, k, hub);

    // The files of acts that waited (binary items: their header names the hub).
    links_.deleteOwnedItem(linkId, userId, kind::File, [&](const QByteArray& waiting) {
        QString itemHub, fileId;
        uint64_t itemUser = 0;
        return FileChunk::header(waiting, &itemHub, &fileId, &itemUser) && itemHub == hub;
    });
}

void PlexusHubs::dropWaitingFor(quint64 linkId, uint64_t userId, const QString& k, const QString& hub) {
    links_.deleteOwnedItem(linkId, userId, k, [&](const QByteArray& waiting) {
        const auto o = objectIn(waiting);
        return o && o->value(QLatin1String("hub")).toString() == hub;
    });
}

}
