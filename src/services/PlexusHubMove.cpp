#include "PlexusHubs.h"

#include "PlexusHubCalls.h"

#include "ServerProfile.h"
#include "UserDatabase.h"
#include "../controller/handlers/UploadedPicture.h"
#include "../model/AuditEntry.h"
#include "../model/User.h"
#include "../network/SecureProtocol.h"
#include "../network/ServerIdentity.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>

#include <algorithm>
#include <chrono>

namespace synapsys::services {

using namespace plexushub;
namespace hm = plexushub::move;

namespace {
    qint64 steadyNowMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    qint64 wallNowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    int jsonSize(const QJsonValue& v) {
        return static_cast<int>((v.isObject() ? QJsonDocument(v.toObject()) : QJsonDocument(v.toArray())).toJson(QJsonDocument::Compact).size());
    }

    QString hexOf(const QByteArray& raw) { return QString::fromLatin1(raw.toHex()); }

    /** @brief What a page may hold beside its items: the frame's own fields. */
    constexpr int kPageOverhead = 512;

    /** @brief The pieces of a file's chunk: as the protocol 66 file op cuts them. */
    int piecesOf(qint64 size, int index) {
        const qint64 chunkBytes = std::min<qint64>(plexusdm::kLocalChunkBytes, size - static_cast<qint64>(index) * plexusdm::kLocalChunkBytes);
        return chunkBytes <= 0 ? 0 : static_cast<int>((chunkBytes + kFilePieceBytes - 1) / kFilePieceBytes);
    }
}

// --- State ------------------------------------------------------------------------------------------------------

void PlexusHubs::startMoves() {
    const auto bind = [this](Handled (PlexusHubs::*handler)(const Item&)) {
        return [this, handler](const Item& item) { return stopped_.load() ? Handled::Retry : (this->*handler)(item); };
    };
    links_.registerKind(hm::kind::Ask, bind(&PlexusHubs::onMoveAsk));
    links_.registerKind(hm::kind::Answer, bind(&PlexusHubs::onMoveAnswer));
    links_.registerKind(hm::kind::Ready, bind(&PlexusHubs::onMoveReady));
    links_.registerKind(hm::kind::Moved, bind(&PlexusHubs::onMoved));
    links_.registerKind(hm::kind::Cancel, bind(&PlexusHubs::onMoveCancel));
    if (!hostStore_.ready()) return;

    // Where moved hubs went (30 days).
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const Pointer& p : hostStore_.pointers()) pointers_[p.oldFp + QLatin1Char(':') + p.hub] = p;
    }

    // Moves under way when this server stopped: a target copying starts its copy over (what it staged goes), one that asked for
    // the switch waits for it; an old host that switched part way finishes the switch.
    std::vector<MoveRow> switched;
    for (const MoveRow& row : hostStore_.moves()) {
        MoveState state;
        if (row.role == QLatin1String("old") && row.state == QLatin1String("switched")) switched.push_back(row);
        state.row = row;
        state.progressMs = steadyNowMs();
        if (row.role == QLatin1String("target") && row.state == QLatin1String("copying")) {
            if (const auto h = hostStore_.hub(row.hub, nullptr, true); h && h->staged) hostStore_.deleteHub(row.hub, true);
            if (attachments_) attachments_->removeHubFilesIn(row.hub);
            const auto route = routeByFp(row.peer);
            std::lock_guard<std::mutex> lock(pullMutex_);
            Pull pull;
            pull.linkId = route ? route->linkId : 0;
            pull.hostFp = row.peer;
            pulls_[row.hub] = std::move(pull);
        }
        std::lock_guard<std::mutex> lock(moveMutex_);
        moves_[row.hub] = std::move(state);
    }
    for (const MoveRow& row : switched) finishSwitch(row);
}

bool PlexusHubs::movingOut(const QString& hub) const {
    std::lock_guard<std::mutex> lock(moveMutex_);
    const auto it = moves_.find(hub);
    return it != moves_.end() && it->second.row.role == QLatin1String("old") && it->second.row.state != QLatin1String("asked");
}

bool PlexusHubs::stagedHere(const QString& hub) const {
    std::lock_guard<std::mutex> lock(moveMutex_);
    const auto it = moves_.find(hub);
    return it != moves_.end() && it->second.row.role == QLatin1String("target") && it->second.row.state != QLatin1String("asked");
}

bool PlexusHubs::movingAt(quint64 linkId, const QString& hub) const {
    const auto route = routeById(linkId);
    std::lock_guard<std::mutex> lock(moveMutex_);
    const auto moving = takenMoving_.find({ linkId, hub });
    if (moving != takenMoving_.end() && moving->second.value(QLatin1String("state")).toString() != QLatin1String("asked")) return true;
    // The hub comes here from that very host (a move from another server never freezes this one's hub).
    const auto it = moves_.find(hub);
    return it != moves_.end() && it->second.row.role == QLatin1String("target") && it->second.row.state != QLatin1String("asked") && route
        && it->second.row.peer == route->fp;
}

std::optional<QString> PlexusHubs::movedTo(const QString& hostFp, const QString& hub) const {
    if (!isId(hub)) return std::nullopt;
    const QString oldFp = hostFp.isEmpty() ? ownFp_ : hostFp;
    std::lock_guard<std::mutex> lock(moveMutex_);
    const auto it = pointers_.find(oldFp + QLatin1Char(':') + hub);
    if (it == pointers_.end()) return std::nullopt;
    return it->second.newFp == ownFp_ ? QString() : it->second.newFp;
}

void PlexusHubs::keepPointer(const QString& oldFp, const QString& hub, const QString& newFp) {
    const Pointer p{ oldFp, hub, newFp, wallNowMs() };
    if (!hostStore_.putPointer(p)) qWarning() << "plexus hub: a moved hub's pointer could not be kept";
    // The hub lives at newFp again: a pointer away from there is no longer true.
    hostStore_.deletePointer(newFp, hub);
    std::lock_guard<std::mutex> lock(moveMutex_);
    pointers_[oldFp + QLatin1Char(':') + hub] = p;
    pointers_.erase(newFp + QLatin1Char(':') + hub);
}

void PlexusHubs::setTestMove(qint64 stallMs, bool holdPull) {
    stallMs_.store(stallMs > 0 ? stallMs : hm::kStallMs);
    const bool released = holdPull_.exchange(holdPull) && !holdPull;
    if (!released) return;
    std::vector<QString> hubs;
    {
        std::lock_guard<std::mutex> lock(pullMutex_);
        for (const auto& [hub, pull] : pulls_) hubs.push_back(hub);
    }
    for (const QString& hub : hubs) pump(hub);
}

QJsonObject PlexusHubs::movingJson(const QString& hub, quint64 linkId) const {
    const auto route = linkId != 0 ? routeById(linkId) : std::nullopt;
    std::lock_guard<std::mutex> lock(moveMutex_);
    const auto it = moves_.find(hub);
    if (it != moves_.end()) {
        const MoveRow& row = it->second.row;
        // This server's own move (it hosts the hub, or the hub comes here from the host of that link).
        if ((linkId == 0 && row.role == QLatin1String("old"))
            || (linkId != 0 && row.role == QLatin1String("target") && route && row.peer == route->fp)) {
            const QString state = row.state == QLatin1String("switched") ? QStringLiteral("switching") : row.state;
            const QString to = row.role == QLatin1String("old") ? row.peer : ownFp_;
            return QJsonObject{ {"to", to}, {"state", state}, {"done", static_cast<double>(row.done)}, {"total", static_cast<double>(row.total)} };
        }
    }
    if (linkId == 0) return {};
    const auto moving = takenMoving_.find({ linkId, hub });
    return moving != takenMoving_.end() ? moving->second : QJsonObject();
}

std::optional<hm::Counts> PlexusHubs::moveCounts(const QString& hub, qint64* bytes) {
    const auto c = hostStore_.counts(hub);
    if (!c) return std::nullopt;
    hm::Counts out;
    out.channels = c->channels;
    out.servers = c->servers;
    out.cards = c->cards;
    out.members = c->members;
    out.roles = c->roles;
    out.bans = c->bans;
    out.posts = c->posts;
    out.replies = c->replies;
    out.pins = c->pins;
    out.reactions = c->reactions;
    out.avatars = c->avatars;
    *bytes = 0;

    // The files on posts, page by page: those go; uploads no post holds yet stay behind.
    if (attachments_) {
        QString after;
        for (;;) {
            bool ok = false;
            const QVector<AttachmentRecord> page = attachments_->hubBoundFiles(hub, after, 500, &ok);
            if (!ok) return std::nullopt;
            if (page.isEmpty()) break;
            for (const AttachmentRecord& r : page) {
                ++out.files;
                out.chunks += r.chunkCount;
                *bytes += r.size;
                after = r.id;
            }
            if (page.size() < 500) break;
        }
    }
    return out;
}

// --- Starting a move (the old host) -------------------------------------------------------------------------------

void PlexusHubs::adminMove(uint64_t actor, const QString& hub, const QString& target, MoveDone done) {
    if (stopped_.load()) return done(QStringLiteral("SERVER_ERROR"), {});
    if (!isId(hub) || !isFp(target)) return done(QStringLiteral("INVALID_FORMAT"), {});
    startMove(hub, target, QStringLiteral("operator"), QString(), 0, actor, std::move(done));
}

void PlexusHubs::ownerMove(uint64_t userId, const QString& hub, const Act& act, MoveDone done) {
    if (stopped_.load()) return done(QStringLiteral("SERVER_ERROR"), {});
    if (!isId(hub) || act.op != QLatin1String("move") || act.channel != hub || !actTimeOk(act.time, wallNowMs()))
        return done(QStringLiteral("INVALID_FORMAT"), {});
    if (!hostStore_.hub(hub)) return done(QStringLiteral("NOT_FOUND"), {});

    // Checked as any act of a member on the hub: joined, signed, the owner's alone (apply() leaves the start to us).
    const Applied a = apply(hub, ownFp_, userId, ownKey_, act);
    if (!a.error.isEmpty()) return done(a.error, {});
    startMove(hub, act.targetFp, QStringLiteral("owner"), ownFp_, userId, userId, std::move(done));
}

void PlexusHubs::startMove(const QString& hubId, const QString& target, const QString& by, const QString& byFp, uint64_t byUserId,
                           uint64_t auditActor, MoveDone done) {
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return done(QStringLiteral("NOT_FOUND"), {});
    if (target == ownFp_) return done(QStringLiteral("INVALID_FORMAT"), {});

    // One move per hub and per link at a time (M9); a chain at its bound moves no more.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (moves_.count(hubId)) return done(QStringLiteral("MOVE_PENDING"), {});
        for (const auto& [h, m] : moves_)
            if (m.row.peer == target) return done(QStringLiteral("MOVE_PENDING"), {});
        for (const auto& [req, p] : probes_)
            if (p.hub == hubId || p.target == target) return done(QStringLiteral("MOVE_PENDING"), {});
    }
    if (hub->hosts.size() + 1 >= hm::kMaxChain) return done(QStringLiteral("NOT_ALLOWED"), {});

    // The target: linked, with hub/v1, up; for the owner, one of the hub's servers (M1).
    const auto route = routeByFp(target);
    if (!route) return done(QStringLiteral("NOT_LINKED"), {});
    if (!route->hub) return done(QStringLiteral("NOT_SUPPORTED"), {});
    if (!route->up) return done(QStringLiteral("PEER_UNREACHABLE"), {});
    QStringList servers;
    bool member = false;
    for (const ServerRow& r : hostStore_.servers(hubId)) {
        if (r.state == QLatin1String("host")) continue;
        if (r.fp == target) member = r.state == QLatin1String("member");
        else servers << r.fp;
    }
    if (by == QLatin1String("owner") && !member) return done(QStringLiteral("NOT_ALLOWED"), {});
    if (!spend(moveStarts_, hubId)) return done(QStringLiteral("RATE_LIMITED"), {});

    // Asked first: which of the hub's servers the target has links to, and whether it can take the hub at all.
    const QString req = newId();
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        Probe p;
        p.linkId = route->linkId;
        p.hub = hubId;
        p.target = target;
        p.servers = servers;
        p.by = by;
        p.byFp = byFp;
        p.byUserId = byUserId;
        p.auditActor = auditActor;
        p.deadlineMs = steadyNowMs() + kLiveTimeoutMs;
        p.done = done;
        probes_[req] = std::move(p);
    }
    if (links_.sendHubLive(route->linkId, QJsonObject{ {"hub", hubId}, {"op", "moveProbe"}, {"req", req},
                                                       {"servers", QJsonArray::fromStringList(servers)} }))
        return;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (!probes_.erase(req)) return;
    }
    done(QStringLiteral("PEER_UNREACHABLE"), {});
}

void PlexusHubs::answerProbe(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    const auto servers = hm::fpsIn(frame.value(QLatin1String("servers")));
    if (!isId(hub) || !isId(req)) return;
    QJsonObject answer{ {"hub", hub}, {"op", "moveProbeAnswer"}, {"req", req} };
    const auto send = [&](const QString& error, const QString& reason = QString()) {
        if (!error.isEmpty()) answer.insert(QStringLiteral("error"), error);
        if (!reason.isEmpty()) answer.insert(QStringLiteral("reason"), reason);
        links_.sendHubLive(route.linkId, answer);
    };
    if (!servers) return send(QStringLiteral("INVALID_FORMAT"));

    // Within the asking link's budget (17g-7): as many as an owner may start moves, so the answers do not map this server's
    // links and hub ids for anyone who asks.
    if (!spend(moveProbes_, route.fp)) {
        answer.insert(QStringLiteral("retryAfterSeconds"), 60);
        return send(QStringLiteral("RATE_LIMITED"));
    }

    // One move per link and per hub; a hub of that id here already would collide.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const auto& [h, m] : moves_)
            if (h == hub || m.row.peer == route.fp) return send(QStringLiteral("MOVE_PENDING"));
    }
    if (hostStore_.hub(hub, nullptr, true)) return send(QStringLiteral("MOVE_FAILED"), QStringLiteral("collision"));
    for (const Taken& t : localStore_.taken())
        if (t.hub == hub && t.linkId != route.linkId) return send(QStringLiteral("MOVE_FAILED"), QStringLiteral("collision"));

    // The hub's servers this server has a link with hub/v1 to: they follow the hub; the others leave it at the switch.
    QStringList linked;
    for (const QString& fp : *servers)
        if (const auto r = routeByFp(fp); r && r->hub) linked << fp;
    answer.insert(QStringLiteral("linked"), QJsonArray::fromStringList(linked));
    send(QString());
}

void PlexusHubs::takeProbe(const Route& route, const QJsonObject& frame) {
    const QString req = frame.value(QLatin1String("req")).toString();
    Probe p;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = probes_.find(req);
        if (it == probes_.end() || it->second.linkId != route.linkId || it->second.hub != frame.value(QLatin1String("hub")).toString()) return;
        p = std::move(it->second);
        probes_.erase(it);
    }
    if (frame.contains(QLatin1String("error"))) return p.done(knownError(frame.value(QLatin1String("error")).toString()), {});
    const auto linked = hm::fpsIn(frame.value(QLatin1String("linked")));
    if (!linked) return p.done(QStringLiteral("SERVER_ERROR"), {});
    QStringList unlinked;
    for (const QString& fp : p.servers)
        if (!linked->contains(fp)) unlinked << fp;

    // The hub as it is now: its estimate for the target's operator. Nothing is frozen before the target accepts.
    const auto hub = hostStore_.hub(p.hub);
    if (!hub) return p.done(QStringLiteral("NOT_FOUND"), {});
    qint64 bytes = 0;
    const auto counts = moveCounts(p.hub, &bytes);
    const qint64 posts = hostStore_.postCount(p.hub);
    const int members = hostStore_.memberCount(p.hub);
    if (!counts || posts < 0 || members < 0) return p.done(QStringLiteral("SERVER_ERROR"), {});

    MoveRow row;
    row.hub = p.hub;
    row.role = QStringLiteral("old");
    row.peer = p.target;
    row.state = QStringLiteral("asked");
    row.by = p.by;
    row.byFp = p.byFp;
    row.byUserId = p.byUserId;
    row.name = hub->name;
    row.description = hub->description;
    row.members = members;
    row.posts = static_cast<int>(std::min<qint64>(posts, std::numeric_limits<int>::max()));
    row.bytes = bytes;
    row.servers = p.servers;
    row.unlinked = unlinked;
    row.counts = counts->json();
    row.total = counts->total();
    row.startedAt = wallNowMs();
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (moves_.count(p.hub)) return p.done(QStringLiteral("MOVE_PENDING"), {});
        for (const auto& [h, m] : moves_)
            if (m.row.peer == p.target) return p.done(QStringLiteral("MOVE_PENDING"), {});
        MoveState state;
        state.row = row;
        state.progressMs = steadyNowMs();
        moves_[p.hub] = state;
    }
    const auto drop = [&](const QString& error) {
        hostStore_.deleteMove(p.hub);
        {
            std::lock_guard<std::mutex> lock(moveMutex_);
            moves_.erase(p.hub);
        }
        p.done(error, {});
    };
    if (!hostStore_.putMove(row)) return drop(QStringLiteral("SERVER_ERROR"));

    hm::AskItem ask;
    ask.hub = p.hub;
    ask.name = hub->name;
    ask.description = hub->description;
    ask.members = members;
    ask.posts = posts;
    ask.bytes = bytes;
    ask.servers = p.servers;
    ask.counts = *counts;
    ask.by = p.by;
    if (const QString error = enqueue(route, hm::kind::Ask, ask.body()); !error.isEmpty()) return drop(error);

    // Who asked, by server and account when the owner is on another server (17g-7).
    QJsonObject started{ {"hub", p.hub}, {"name", hub->name}, {"target", route.alias}, {"fingerprint", p.target}, {"by", p.by},
                         {"unlinked", QJsonArray::fromStringList(unlinked)} };
    if (!p.byFp.isEmpty() && p.byFp != ownFp_) {
        started.insert(QStringLiteral("byFp"), p.byFp);
        started.insert(QStringLiteral("byUserId"), QString::number(p.byUserId));
    }
    audit(p.auditActor, model::audit::PlexusHubMoveStart, started);
    infoChanged(p.hub);
    adminChanged();
    hubsChanged();
    p.done(QString(), unlinked);
}

// --- Cancelling and failing -------------------------------------------------------------------------------------

std::vector<std::pair<QString, QString>> PlexusHubs::movesTouching(const QString& fp) {
    std::vector<MoveRow> rows;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const auto& [hub, m] : moves_) rows.push_back(m.row);
    }
    std::vector<std::pair<QString, QString>> out;
    for (const MoveRow& row : rows) {
        bool touches = row.peer == fp;
        if (!touches && row.role == QLatin1String("old"))
            if (const auto s = hostStore_.server(row.hub, fp); s && s->state != QLatin1String("host")) touches = true;
        if (touches) out.emplace_back(row.hub, row.role);
    }
    return out;
}

QString PlexusHubs::adminMoveCancel(uint64_t actor, const QString& hub) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    if (!isId(hub)) return QStringLiteral("INVALID_FORMAT");
    return cancelOut(hub, QStringLiteral("cancelled"), true, actor, QStringLiteral("operator"));
}

QString PlexusHubs::cancelOut(const QString& hub, const QString& reason, bool tellPeer, uint64_t auditActor, const QString& cause,
                              const QString& byFp, uint64_t byUserId) {
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("old")) return QStringLiteral("NOT_FOUND");
        // Switching or switched: the hub is the target's now; nothing is called off any more.
        if (it->second.row.state == QLatin1String("switching") || it->second.row.state == QLatin1String("switched")) return QStringLiteral("NOT_ALLOWED");
        row = it->second.row;
        moves_.erase(it);
    }
    hostStore_.deleteMove(hub);
    if (tellPeer)
        if (const auto route = routeByFp(row.peer)) enqueue(*route, hm::kind::Cancel, hm::CancelItem{ hub, reason }.body());

    // Why, and by whom when the owner of another server called it off (17g-7).
    QJsonObject details{ {"hub", hub}, {"name", row.name}, {"reason", reason}, {"fingerprint", row.peer}, {"role", "old"} };
    if (!cause.isEmpty()) details.insert(QStringLiteral("cause"), cause);
    if (!byFp.isEmpty()) {
        details.insert(QStringLiteral("byFp"), byFp);
        details.insert(QStringLiteral("byUserId"), QString::number(byUserId));
    }
    audit(auditActor ? auditActor : model::kAuditConsole, model::audit::PlexusHubMoveFailed, details);
    infoChanged(hub);
    adminChanged();
    hubsChanged();
    return QString();
}

void PlexusHubs::failIn(const QString& hub, const QString& reason, bool tellPeer) {
    MoveRow row;
    {
        std::lock_guard<std::mutex> pulls(pullMutex_);
        pulls_.erase(hub);
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("target")) return;
        row = it->second.row;
        moves_.erase(it);
    }
    hostStore_.deleteMove(hub);
    takeHeld(hub, false);

    // Nothing of what was copied stays: the hub opens again where it was. A move only asked for copied nothing, and a hub of
    // that id hosted here (a collision) is not the move's: neither is touched.
    if (row.state != QLatin1String("asked")) {
        if (const auto h = hostStore_.hub(hub, nullptr, true); h && h->staged) {
            if (!hostStore_.deleteHub(hub, true)) qWarning() << "plexus hub: a failed move's copy could not be deleted";
            if (attachments_) attachments_->removeHubFilesIn(hub);
        } else if (attachments_ && !h) {
            attachments_->removeHubFilesIn(hub);
        }
    }
    if (tellPeer)
        if (const auto route = routeByFp(row.peer)) enqueue(*route, hm::kind::Cancel, hm::CancelItem{ hub, reason }.body());

    audit(model::kAuditConsole, model::audit::PlexusHubMoveFailed,
          { {"hub", hub}, {"name", row.name}, {"reason", reason}, {"fingerprint", row.peer}, {"role", "target"} });
    adminChanged();
    hubsChanged();
}

// --- Items --------------------------------------------------------------------------------------------------------

PlexusHubs::Handled PlexusHubs::onMoveAsk(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    if (!route) return Handled::Dropped;
    const auto a = hm::AskItem::parse(item.body);
    if (!a) {
        links_.strikeLink(route->linkId, "it sent a hub move that does not read");
        return Handled::Dropped;
    }
    const auto refuse = [&](const QString& reason) {
        return enqueue(*route, hm::kind::Cancel, hm::CancelItem{ a->hub, reason }.body()).isEmpty() ? Handled::Taken : Handled::Retry;
    };

    // One move per link and per hub; the same ask again (a lost acknowledgement) changes nothing.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const auto& [h, m] : moves_) {
            if (h == a->hub && m.row.role == QLatin1String("target") && m.row.peer == route->fp && m.row.state == QLatin1String("asked"))
                return Handled::Taken;
            if (h == a->hub || m.row.peer == route->fp) return refuse(QStringLiteral("refused"));
        }
    }
    if (hostStore_.hub(a->hub, nullptr, true)) return refuse(QStringLiteral("collision"));
    // A hub of that id this server takes part in under another host is not the asker's to move here.
    for (const Taken& t : localStore_.taken())
        if (t.hub == a->hub && t.linkId != route->linkId) return refuse(QStringLiteral("collision"));

    MoveRow row;
    row.hub = a->hub;
    row.role = QStringLiteral("target");
    row.peer = route->fp;
    row.state = QStringLiteral("asked");
    row.by = a->by;
    row.name = a->name;
    row.description = a->description;
    row.members = a->members;
    row.posts = static_cast<int>(std::min<qint64>(a->posts, std::numeric_limits<int>::max()));
    row.bytes = a->bytes;
    row.servers = a->servers;
    for (const QString& fp : a->servers)
        if (const auto r = routeByFp(fp); !r || !r->hub) row.unlinked << fp;
    row.counts = a->counts.json();
    row.total = a->counts.total();
    row.startedAt = wallNowMs();
    if (!hostStore_.putMove(row)) return Handled::Retry;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        MoveState state;
        state.row = row;
        state.progressMs = steadyNowMs();
        moves_[a->hub] = state;
    }
    adminChanged();
    hubsChanged();
    return Handled::Taken;
}

QString PlexusHubs::answerMove(uint64_t actor, const QString& hostFp, const QString& hub, bool accept) {
    if (stopped_.load()) return QStringLiteral("SERVER_ERROR");
    if (!isFp(hostFp) || !isId(hub)) return QStringLiteral("INVALID_FORMAT");
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("target") || it->second.row.peer != hostFp) return QStringLiteral("NOT_FOUND");
        row = it->second.row;
    }
    const auto route = routeByFp(hostFp);
    if (!route) return QStringLiteral("NOT_LINKED");

    if (!accept) {
        // Declined while asked; called off while copying; after the switch was asked for, the old host decides.
        if (row.state == QLatin1String("switching")) return QStringLiteral("NOT_ALLOWED");
        if (row.state == QLatin1String("asked")) {
            if (const QString error = enqueue(*route, hm::kind::Answer, hm::AnswerItem{ hub, false, {} }.body()); !error.isEmpty()) return error;
            {
                std::lock_guard<std::mutex> lock(moveMutex_);
                moves_.erase(hub);
            }
            hostStore_.deleteMove(hub);
            audit(actor, model::audit::PlexusHubMoveAnswer, { {"hub", hub}, {"name", row.name}, {"host", route->alias}, {"accept", false} });
            adminChanged();
            hubsChanged();
            return QString();
        }
        audit(actor, model::audit::PlexusHubMoveAnswer, { {"hub", hub}, {"name", row.name}, {"host", route->alias}, {"accept", false} });
        failIn(hub, QStringLiteral("cancelled"), true);
        return QString();
    }

    if (row.state != QLatin1String("asked")) return QStringLiteral("NOT_ALLOWED");

    // The limits here, against the old host's estimate (M9); checked again against the copy before the switch.
    int incoming = 0;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (const auto& [h, m] : moves_)
            if (m.row.role == QLatin1String("target") && m.row.state != QLatin1String("asked")) ++incoming;
    }
    bool ok = false;
    const int hosted = static_cast<int>(hostStore_.hubs(&ok).size());
    if (!ok) return QStringLiteral("SERVER_ERROR");
    const int servers = static_cast<int>(row.servers.size() - row.unlinked.size()) + 2;
    if (hosted + incoming >= config_.maxHosted || row.members > config_.maxMembers || servers > config_.maxServers
        || row.bytes > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024)
        return QStringLiteral("TOO_LARGE");
    if (hostStore_.hub(hub, nullptr, true)) {
        failIn(hub, QStringLiteral("collision"), true);
        return QStringLiteral("MOVE_FAILED");
    }

    if (const QString error = enqueue(*route, hm::kind::Answer, hm::AnswerItem{ hub, true, row.unlinked }.body()); !error.isEmpty()) return error;
    row.state = QStringLiteral("copying");
    row.done = 0;
    if (!hostStore_.putMove(row)) return QStringLiteral("SERVER_ERROR");
    // Only the move still asked for (17g-7): one the old host called off meanwhile is not made again here.
    bool gone = false;
    {
        std::lock_guard<std::mutex> pulls(pullMutex_);
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        gone = it == moves_.end() || it->second.row.role != QLatin1String("target") || it->second.row.peer != hostFp
            || it->second.row.state != QLatin1String("asked");
        if (!gone) {
            Pull pull;
            pull.linkId = route->linkId;
            pull.hostFp = hostFp;
            pulls_[hub] = std::move(pull);
            it->second.row = row;
            it->second.progressMs = steadyNowMs();
        }
    }
    if (gone) {
        hostStore_.deleteMove(hub);
        return QStringLiteral("NOT_FOUND");
    }
    audit(actor, model::audit::PlexusHubMoveAnswer, { {"hub", hub}, {"name", row.name}, {"host", route->alias}, {"accept", true} });
    adminChanged();
    hubsChanged();

    // The first page is asked for at once; the old host says to wait until it has frozen the hub.
    pump(hub);
    return QString();
}

PlexusHubs::Handled PlexusHubs::onMoveAnswer(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    const auto a = hm::AnswerItem::parse(item.body);
    if (!route || !a) return Handled::Dropped;
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(a->hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("old") || it->second.row.peer != route->fp
            || it->second.row.state != QLatin1String("asked"))
            return Handled::Dropped;
        row = it->second.row;
    }
    if (!a->accept) {
        cancelOut(a->hub, QStringLiteral("refused"), false, 0, QStringLiteral("target"));
        return Handled::Taken;
    }

    // Accepted: read-only from now on (M3), the counts the copy is held to frozen with it, under the act lock so no act gets
    // in between; the calls end (M10).
    {
        std::lock_guard<std::mutex> acts(opMutex_);
        {
            std::lock_guard<std::mutex> lock(moveMutex_);
            const auto it = moves_.find(a->hub);
            if (it == moves_.end()) return Handled::Dropped;
            it->second.row.state = QStringLiteral("copying");
            it->second.progressMs = steadyNowMs();
        }
        qint64 bytes = 0;
        const auto counts = moveCounts(a->hub, &bytes);
        if (!counts) {
            std::lock_guard<std::mutex> lock(moveMutex_);
            if (const auto it = moves_.find(a->hub); it != moves_.end()) it->second.row.state = QStringLiteral("asked");
            return Handled::Retry;
        }
        row.state = QStringLiteral("copying");
        row.counts = counts->json();
        row.total = counts->total();
        row.bytes = bytes;
        row.done = 0;
        row.unlinked = a->unlinked;
        if (!hostStore_.putMove(row)) {
            std::lock_guard<std::mutex> lock(moveMutex_);
            if (const auto it = moves_.find(a->hub); it != moves_.end()) it->second.row.state = QStringLiteral("asked");
            return Handled::Retry;
        }
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (const auto it = moves_.find(a->hub); it != moves_.end()) it->second.row = row;
    }
    // Moderators' mutes stay (17g-7): a move called off opens the hub again as it was; they go at the switch.
    if (PlexusHubCalls* calls = calls_.load()) calls->hubGone(a->hub, QStringLiteral("moved"), true);

    audit(model::kAuditConsole, model::audit::PlexusHubMoveAnswer,
          { {"hub", a->hub}, {"name", row.name}, {"target", route->alias}, {"accept", true} });
    infoChanged(a->hub);
    adminChanged();
    hubsChanged();
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onMoveCancel(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    const auto c = hm::CancelItem::parse(item.body);
    if (!route || !c) return Handled::Dropped;
    QString role;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(c->hub);
        if (it == moves_.end() || it->second.row.peer != route->fp) return Handled::Dropped;
        role = it->second.row.role;
    }
    if (role == QLatin1String("old")) cancelOut(c->hub, c->reason, false, 0, QStringLiteral("target"));
    else failIn(c->hub, c->reason, false);
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onMoveReady(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    const auto r = hm::ReadyItem::parse(item.body);
    if (!route || !r) return Handled::Dropped;
    // Switching from here on (17g-7): taken under the lock, so no cancel (an operator's, the owner's, a server leaving, an
    // account going, an unlink) gets in between and finds a hub this switch then hands away; nor a stall.
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(r->hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("old") || it->second.row.peer != route->fp
            || it->second.row.state != QLatin1String("copying"))
            return Handled::Dropped;
        it->second.row.state = QStringLiteral("switching");
        it->second.progressMs = steadyNowMs();
        row = it->second.row;
    }
    // Not switching after all: copying again, as it was (a cancel may come now).
    const auto back = [&] {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (const auto it = moves_.find(r->hub); it != moves_.end() && it->second.row.state == QLatin1String("switching")) {
            it->second.row.state = QStringLiteral("copying");
            it->second.progressMs = steadyNowMs();
        }
    };

    // Every count as frozen, or the copy is not this hub (M5).
    const auto frozen = hm::Counts::parse(row.counts);
    if (!frozen || *frozen != r->counts) {
        back();
        cancelOut(r->hub, QStringLiteral("invalid"), true, 0, QStringLiteral("counts"));
        return Handled::Taken;
    }
    const auto hub = hostStore_.hub(r->hub);
    if (!hub || route->key.isEmpty()) {
        back();
        return Handled::Retry;
    }

    // Signed: this host hands the hub to the target's key; the chain gains the link.
    std::vector<hm::HostLink> chain;
    if (const auto before = hm::chainIn(hub->hosts)) chain = *before;
    hm::HostLink link;
    link.fp = ownFp_;
    link.key = ownKey_;
    link.next = route->fp;
    link.time = wallNowMs();
    link.sig = identity_.sign(hm::movedMessage(ownKey_, r->hub, route->key, link.time));
    if (link.sig.size() != crypto_sign_BYTES) {
        back();
        return Handled::Retry;
    }
    chain.push_back(link);

    // The servers that stay: those linked with the target, and this server for its own members.
    hm::MovedItem moved;
    moved.hub = r->hub;
    moved.newFp = route->fp;
    moved.newKey = route->key;
    moved.time = link.time;
    moved.sig = link.sig;
    moved.hosts = chain;
    moved.servers << ownFp_;
    for (const ServerRow& s : hostStore_.servers(r->hub))
        if (s.state != QLatin1String("host") && !row.unlinked.contains(s.fp) && !moved.servers.contains(s.fp)) moved.servers << s.fp;

    // Kept before anything is sent, so a restart part way sends it again and finishes. The tick tries a switch again only
    // once its own wait is up from now (no second finishSwitch beside this one).
    row.state = QStringLiteral("switched");
    row.moved = moved.body();
    if (!hostStore_.putMove(row)) {
        back();
        return Handled::Retry;
    }
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (const auto it = moves_.find(r->hub); it != moves_.end()) {
            it->second.row = row;
            it->second.progressMs = steadyNowMs();
        }
    }
    finishSwitch(row);
    return Handled::Taken;
}

void PlexusHubs::finishSwitch(MoveRow row) {
    const auto moved = hm::MovedItem::parse(row.moved);
    if (!moved) {
        qWarning() << "plexus hub: a switched move's record does not read; the hub stays here";
        hostStore_.deleteMove(row.hub);
        std::lock_guard<std::mutex> lock(moveMutex_);
        moves_.erase(row.hub);
        return;
    }
    const QByteArray body = moved->body();
    const auto target = routeByFp(moved->newFp);

    // The target first: until it has the switch queued nothing else happens, and the hub stays here, read-only (tried again on
    // the tick). Then every server that stays; those without a link to the target leave the hub (hub/removed moved).
    if (!target || !enqueue(*target, hm::kind::Moved, body).isEmpty()) {
        qWarning() << "plexus hub: a moved hub's switch could not be queued for its new host; tried again";
        std::lock_guard<std::mutex> lock(moveMutex_);
        auto& state = moves_[row.hub];
        state.row = row;
        return;
    }
    const auto hub = hostStore_.hub(row.hub);
    QStringList told{ moved->newFp, ownFp_ };
    if (hub) {
        for (const ServerRow& s : hostStore_.servers(row.hub)) {
            if (s.state == QLatin1String("host") || told.contains(s.fp)) continue;
            told << s.fp;
            const auto route = routeByFp(s.fp);
            if (!route) continue;
            if (moved->servers.contains(s.fp)) enqueue(*route, hm::kind::Moved, body);
            else enqueue(*route, kind::Removed, RemovedItem{ row.hub, QStringLiteral("moved") }.body());
        }
    } else {
        for (const QString& fp : moved->servers)
            if (!told.contains(fp))
                if (const auto route = routeByFp(fp)) enqueue(*route, hm::kind::Moved, body);
    }

    // This server takes part from now on, for its own members who joined (M6): their cards stay as they were signed.
    QSet<uint64_t> own;
    if (hub && target) {
        bool mayJoin = true;
        if (const auto hostRow = hostStore_.server(row.hub, ownFp_)) mayJoin = hostRow->mayJoin;
        Taken t;
        t.linkId = target->linkId;
        t.hub = row.hub;
        t.state = QStringLiteral("member");
        t.name = hub->name;
        t.description = hub->description;
        t.servers = static_cast<int>(moved->servers.size()) + 1;
        t.members = std::max(0, hostStore_.memberCount(row.hub));
        for (const Channel& c : hostStore_.channels(row.hub)) t.channels.append(c.json());
        t.mayJoin = mayJoin;
        t.invitedAt = wallNowMs();
        t.cardKeys = cardKeysFor(*target);
        if (localStore_.putTaken(t)) {
            for (const uint64_t userId : hostStore_.memberIdsOf(row.hub, ownFp_)) {
                const auto m = hostStore_.member(row.hub, ownFp_, userId);
                if (!m) continue;
                LocalMember lm{ target->linkId, row.hub, userId, QStringLiteral("joined"), m->joinedAt, m->card.signPub };
                if (localStore_.putMember(lm)) own.insert(userId);
            }
        } else {
            qWarning() << "plexus hub: this server's members could not follow a moved hub";
        }
    }

    // Nothing of the hub stays here but the pointer (M5).
    keepPointer(ownFp_, row.hub, moved->newFp);
    if (hub) {
        std::lock_guard<std::mutex> acts(opMutex_);
        if (!hostStore_.deleteHub(row.hub, true)) qWarning() << "plexus hub: a moved hub's content could not be deleted";
        if (attachments_) attachments_->removeHubFilesIn(row.hub);
        forgetLoose(row.hub);
        search_.drop(row.hub);
        std::lock_guard<std::mutex> memory(mutex_);
        infoDue_.erase(row.hub);
        infoSentAt_.erase(row.hub);
    }
    if (PlexusHubCalls* calls = calls_.load()) calls->hubGone(row.hub, QStringLiteral("moved"));
    hostStore_.deleteMove(row.hub);
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        moves_.erase(row.hub);
    }

    audit(model::kAuditConsole, model::audit::PlexusHubMoveDone,
          { {"hub", row.hub}, {"name", row.name}, {"to", target ? target->alias : QString()}, {"fingerprint", moved->newFp}, {"role", "old"} });
    if (host_.toAccounts && !own.isEmpty())
        host_.toAccounts(own, MAGIC_HUB_MOVED, QJsonObject{ {"oldHostFp", QString()}, {"hub", row.hub}, {"newHostFp", moved->newFp},
                                                            {"newHostAlias", target ? target->alias : QString()} });
    adminChanged();
    hubsChanged();
}

PlexusHubs::Handled PlexusHubs::onMoved(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    if (!route) return Handled::Dropped;
    const auto m = hm::MovedItem::parse(item.body);
    if (!m) {
        links_.strikeLink(route->linkId, "it sent a hub move that does not read");
        return Handled::Dropped;
    }
    if (route->key.isEmpty()) return Handled::Retry;
    return m->newFp == ownFp_ ? openMoved(*route, *m) : followMoved(*route, *m);
}

PlexusHubs::Handled PlexusHubs::openMoved(const Route& oldHost, const hm::MovedItem& m) {
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(m.hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("target") || it->second.row.peer != oldHost.fp
            || it->second.row.state != QLatin1String("switching"))
            return Handled::Dropped;
        row = it->second.row;
    }

    // Signed by the old host for this server's key, and a chain that leads here.
    if (m.newKey != ownKey_ || !m.signedBy(oldHost.key) || !hm::chainValid(m.hosts, m.hub, ownKey_)) {
        links_.strikeLink(oldHost.linkId, "it sent a hub move that fails its signature");
        return Handled::Dropped;
    }

    // This server's own members who had joined, before their rows as a taking-part server go.
    QSet<uint64_t> own;
    bool mayJoin = true;
    if (const auto t = localStore_.taken(oldHost.linkId, m.hub)) mayJoin = t->mayJoin;
    for (const LocalMember& lm : localStore_.members(oldHost.linkId, m.hub))
        if (lm.state == QLatin1String("joined")) own.insert(lm.userId);

    {
        std::lock_guard<std::mutex> acts(opMutex_);
        if (!hostStore_.openStaged(m.hub, hm::chainJson(m.hosts))) return Handled::Retry;
        // The creator back on its own server owns it as a local account again.
        if (const auto hub = hostStore_.hub(m.hub); hub && hub->creatorFp == ownFp_) hostStore_.setCreator(m.hub, QString(), hub->creator);

        // The servers: this one hosts, the old host takes part; one that does not stay, or that this server has no link to, goes.
        for (ServerRow s : hostStore_.servers(m.hub)) {
            if (s.fp == ownFp_) {
                s.state = QStringLiteral("host");
                s.mayJoin = mayJoin;
                hostStore_.putServer(s);
            } else if (s.fp == oldHost.fp) {
                s.state = QStringLiteral("member");
                s.mayJoin = true;
                s.since = wallNowMs();
                hostStore_.putServer(s);
            } else if (const auto r = routeByFp(s.fp); !m.servers.contains(s.fp) || !r || !r->hub) {
                hostStore_.removeServer(m.hub, s.fp);
                hostStore_.deleteRolesOf(m.hub, s.fp);
            }
        }
        // A host row for this server, if it never had one (a target that did not take part).
        if (!hostStore_.server(m.hub, ownFp_)) hostStore_.putServer(ServerRow{ m.hub, ownFp_, QStringLiteral("host"), wallNowMs(), true });
    }
    localStore_.dropTaken(oldHost.linkId, m.hub);
    // This server's own members' sessions in the hub's calls at the old host end (17g-7): one whose end was lost keeps no relay.
    if (PlexusHubCalls* calls = calls_.load()) calls->homeGone(oldHost.linkId, m.hub, 0, QStringLiteral("moved"));
    keepPointer(oldHost.fp, m.hub, ownFp_);
    hostStore_.deleteMove(m.hub);
    {
        std::lock_guard<std::mutex> pulls(pullMutex_);
        pulls_.erase(m.hub);
        std::lock_guard<std::mutex> lock(moveMutex_);
        moves_.erase(m.hub);
    }

    audit(model::kAuditConsole, model::audit::PlexusHubMoveDone,
          { {"hub", m.hub}, {"name", row.name}, {"from", oldHost.alias}, {"fingerprint", oldHost.fp}, {"role", "target"} });
    // Leaves and withdraws that came while it was staged (17g-7, 6d.1), now that it is a hub of this server's.
    takeHeld(m.hub, true);
    sendInfo(m.hub);
    if (host_.toAccounts && !own.isEmpty())
        host_.toAccounts(own, MAGIC_HUB_MOVED, QJsonObject{ {"oldHostFp", oldHost.fp}, {"hub", m.hub}, {"newHostFp", QString()},
                                                            {"newHostAlias", ownName()} });
    adminChanged();
    hubsChanged();
    return Handled::Taken;
}

void PlexusHubs::opMoved(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId, const QString& newHostFp) {
    if (!host_.toAccounts) return;
    host_.toAccounts({ userId }, MAGIC_HUB_OP_STATE, QJsonObject{ {"hostFp", hostFp}, {"hub", hub}, {"opId", opId}, {"state", "refused"},
                                                                  {"error", "MOVED"}, {"newHostFp", newHostFp} });
}

PlexusHubs::Handled PlexusHubs::followMoved(const Route& oldHost, const hm::MovedItem& m) {
    const auto taken = localStore_.taken(oldHost.linkId, m.hub);
    // Leaves and withdraws this server queued for the old host: one delivered there after its switch was dropped, so each
    // goes to the new host too (17g-7, 6d.1); the new host takes one it has seen already as nothing new.
    const std::vector<std::pair<QString, QByteArray>> sentAway = takeSentAway(oldHost.linkId, m.hub);
    if (!taken) {
        // Withdrawn from the hub meanwhile: the new host learns it too, if this server has a link there.
        const auto next = routeByFp(m.newFp);
        if (next && next->hub && !sentAway.empty() && m.signedBy(oldHost.key))
            for (const auto& [k, body] : sentAway)
                if (k == kind::Withdraw) enqueue(*next, kind::Withdraw, body);
        return Handled::Dropped;
    }
    if (!m.signedBy(oldHost.key)) {
        links_.strikeLink(oldHost.linkId, "it sent a hub move that fails its signature");
        return Handled::Dropped;
    }
    const auto next = routeByFp(m.newFp);
    // A hub of that id taken part in under the new host already (any state) is the new host's own (17g-7): the moving one is
    // never merged into it, so this server leaves the moving one as if it had no link there.
    const bool collides = next && localStore_.taken(next->linkId, m.hub).has_value();
    if (collides) qWarning() << "plexus hub: a hub moving to a host this server takes part in a hub of the same id at was left";
    const bool follows = next && next->hub && !collides;
    const std::vector<LocalMember> members = localStore_.members(oldHost.linkId, m.hub);

    // What waited for the old host for this hub: acts answered MOVED (their authors sign them again for the new host), joins
    // and files dropped (a joining member's card goes to the new host below), leaves sent on to the new host (M7).
    for (const LocalMember& lm : members) {
        QStringList opIds;
        links_.deleteOwnedItem(oldHost.linkId, lm.userId, kind::Op, [&](const QByteArray& waiting) {
            QString itemHub, opId;
            uint64_t itemUser = 0;
            const bool match = OpItem::header(waiting, &itemHub, &itemUser, &opId) && itemHub == m.hub;
            if (match) opIds << opId;
            return match;
        });
        dropWaiting(oldHost.linkId, lm.userId, m.hub);
        for (const QString& opId : opIds) opMoved(lm.userId, oldHost.fp, m.hub, opId, follows ? m.newFp : QString());
    }
    std::vector<QByteArray> leaves;
    links_.deleteOwnedItem(oldHost.linkId, 0, kind::Leave, [&](const QByteArray& waiting) {
        const auto l = LeaveItem::parse(waiting);
        const bool match = l && l->hub == m.hub;
        if (match) leaves.push_back(waiting);
        return match;
    });

    QSet<uint64_t> joined;
    for (const LocalMember& lm : members)
        if (lm.state == QLatin1String("joined")) joined.insert(lm.userId);
    if (PlexusHubCalls* calls = calls_.load()) calls->homeGone(oldHost.linkId, m.hub, 0, QStringLiteral("moved"));

    // Recorded at this end too (17g-7): which host moved the hub where, and whether this server went along.
    audit(model::kAuditConsole, model::audit::PlexusHubMoveDone,
          { {"hub", m.hub}, {"name", taken->name}, {"from", oldHost.alias}, {"fingerprint", oldHost.fp}, {"to", m.newFp},
            {"role", "member"}, {"outcome", follows ? "followed" : "left"} });

    if (!follows) {
        // No link to the new host: this server leaves the hub; its members are told why.
        takenGone(oldHost.linkId, m.hub);
        if (host_.toAccounts && !joined.isEmpty())
            host_.toAccounts(joined, MAGIC_HUB_OUT, QJsonObject{ {"hostFp", oldHost.fp}, {"hub", m.hub}, {"reason", "moved"} });
        return Handled::Taken;
    }

    // Re-keyed to the new host: the hub, every member (cards as they were signed: the card keys now name the new host's).
    Taken t = *taken;
    t.linkId = next->linkId;
    t.cardKeys = cardKeysFor(*next);
    if (!localStore_.putTaken(t)) return Handled::Retry;
    for (LocalMember lm : members) {
        lm.linkId = next->linkId;
        if (!localStore_.putMember(lm)) continue;
        if (lm.state == QLatin1String("joining")) {
            const QString error = reissue(*next, lm);
            if (!error.isEmpty()) qWarning() << "plexus hub: a joining member's card could not go to the hub's new host:" << error;
        }
    }
    localStore_.dropTaken(oldHost.linkId, m.hub);
    QSet<QByteArray> sent;
    for (const QByteArray& leave : leaves) {
        enqueue(*next, kind::Leave, leave);
        sent.insert(leave);
    }
    // Never the leave of one who joined again since (their membership here is the newer word).
    QSet<uint64_t> here;
    for (const LocalMember& lm : members) here.insert(lm.userId);
    for (const auto& [k, body] : sentAway) {
        const auto l = LeaveItem::parse(body);
        if (k == kind::Leave && l && !here.contains(l->userId) && !sent.contains(body)) enqueue(*next, kind::Leave, body);
    }
    keepPointer(oldHost.fp, m.hub, m.newFp);
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        takenMoving_.erase({ oldHost.linkId, m.hub });
    }

    if (host_.toAccounts && !joined.isEmpty())
        host_.toAccounts(joined, MAGIC_HUB_MOVED, QJsonObject{ {"oldHostFp", oldHost.fp}, {"hub", m.hub}, {"newHostFp", m.newFp},
                                                               {"newHostAlias", next->alias} });
    adminChanged();
    hubsChanged();
    return Handled::Taken;
}

// --- The copy: the old host's answers -----------------------------------------------------------------------------

void PlexusHubs::answerExport(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    const QString section = frame.value(QLatin1String("section")).toString();
    const QString cursor = frame.value(QLatin1String("cursor")).toString();
    if (!isId(hub) || !isId(req)) return;
    QJsonObject answer{ {"hub", hub}, {"op", "moveExportAnswer"}, {"req", req}, {"section", section} };
    const auto fail = [&](const QString& error, int retry = 0) {
        answer.insert(QStringLiteral("error"), error);
        if (retry > 0) answer.insert(QStringLiteral("retryAfterSeconds"), retry);
        links_.sendHubLive(route.linkId, answer);
    };
    if (!hm::sections().contains(section) || !hm::validCursor(cursor)) return fail(QStringLiteral("INVALID_FORMAT"));

    // Only the move's target, only while copying (asked: not frozen yet, ask again shortly).
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("old") || it->second.row.peer != route.fp) return fail(QStringLiteral("NOT_FOUND"));
        row = it->second.row;
    }
    if (row.state == QLatin1String("asked")) return fail(QStringLiteral("RATE_LIMITED"), 1);
    if (row.state != QLatin1String("copying")) return fail(QStringLiteral("NOT_FOUND"));
    if (!spend(movePages_, route.fp)) return fail(QStringLiteral("RATE_LIMITED"), 1);

    QString next, error;
    const QJsonArray items = exportPage(hub, row, section, cursor, &next, &error);
    if (!error.isEmpty()) return fail(error);
    answer.insert(QStringLiteral("items"), items);
    answer.insert(QStringLiteral("next"), next);

    // Progress: a page asked again is not counted twice.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (const auto it = moves_.find(hub); it != moves_.end()) {
            it->second.progressMs = steadyNowMs();
            const QString key = section + QLatin1Char('|') + cursor;
            // Bounded: a page or chunk the copy can have (its items and chunks, a page per section beside), never more.
            if (!it->second.served.contains(key) && it->second.served.size() < it->second.row.total + 64) {
                it->second.served.insert(key);
                it->second.row.done = std::min(it->second.row.total, it->second.row.done + (section == QLatin1String("meta") || section == QLatin1String("files")
                                                                                                ? 0 : items.size()));
            }
        }
    }
    if (!links_.sendHubLive(route.linkId, answer)) {
        answer.remove(QStringLiteral("items"));
        answer.remove(QStringLiteral("next"));
        fail(QStringLiteral("RATE_LIMITED"), 1);
    }
}

QJsonArray PlexusHubs::exportPage(const QString& hub, const MoveRow& row, const QString& section, const QString& cursor, QString* next,
                                  QString* error) {
    QJsonArray items;
    next->clear();
    const int cap = kMaxLiveAnswerBytes - kPageOverhead;

    if (section == QLatin1String("meta")) {
        const auto h = hostStore_.hub(hub);
        const auto counts = hm::Counts::parse(row.counts);
        if (!h || !counts) {
            *error = QStringLiteral("SERVER_ERROR");
            return {};
        }
        hm::Meta meta;
        meta.hub = hub;
        meta.name = h->name;
        meta.description = h->description;
        meta.creatorFp = h->creatorFp.isEmpty() ? ownFp_ : h->creatorFp;
        meta.creator = ownerAlive(*h) ? h->creator : 0;
        meta.createdAt = h->createdAt;
        if (const auto chain = hm::chainIn(h->hosts)) meta.hosts = *chain;
        meta.counts = *counts;
        meta.bytes = row.bytes;
        items.append(meta.json());
        return items;
    }
    if (section == QLatin1String("channels")) {
        for (const Channel& c : hostStore_.channels(hub)) items.append(c.json());
        return items;
    }
    if (section == QLatin1String("servers")) {
        for (const ServerRow& r : hostStore_.servers(hub)) items.append(hm::serverJson(r));
        return items;
    }
    if (section == QLatin1String("roles")) {
        for (const RoleRow& r : hostStore_.roles(hub)) items.append(hm::roleJson(r));
        return items;
    }

    // A picture in pieces: "<its id>|<the next piece>", the next picture after "<id>|0".
    if (section == QLatin1String("avatars")) {
        QString from = cursor.section(QLatin1Char('|'), 0, 0);
        int part = cursor.section(QLatin1Char('|'), 1, 1).toInt();
        int size = 2;
        while (items.size() < hm::kPageItems) {
            bool ok = false;
            const auto a = hostStore_.avatarFrom(hub, from, part > 0, &ok);
            if (!ok) {
                *error = QStringLiteral("SERVER_ERROR");
                return {};
            }
            if (!a || (part > 0 && a->id != from)) {
                // That picture went meanwhile (it cannot, frozen) or none is left.
                if (part > 0 && a) {
                    from = a->id;
                    part = 0;
                    continue;
                }
                next->clear();
                return items;
            }
            const QString data = QString::fromLatin1(a->data);
            const int parts = std::max(1, static_cast<int>((data.size() + hm::kAvatarPieceChars - 1) / hm::kAvatarPieceChars));
            hm::AvatarPiece piece{ a->fp, a->userId, a->hash, part, parts, data.mid(static_cast<qsizetype>(part) * hm::kAvatarPieceChars,
                                                                                      hm::kAvatarPieceChars) };
            const QJsonObject json = piece.json();
            const int more = jsonSize(json) + 1;
            if (!items.isEmpty() && size + more > cap) return items;
            items.append(json);
            size += more;
            if (part + 1 < parts) {
                from = a->id;
                ++part;
                *next = from + QStringLiteral("|") + QString::number(part);
            } else {
                from = a->id;
                part = 0;
                *next = from + QStringLiteral("|0");
            }
        }
        return items;
    }

    // Files on posts: their records, by id.
    if (section == QLatin1String("files")) {
        if (!attachments_) return items;
        bool ok = false;
        const QVector<AttachmentRecord> page = attachments_->hubBoundFiles(hub, cursor, 200, &ok);
        if (!ok) {
            *error = QStringLiteral("SERVER_ERROR");
            return {};
        }
        for (const AttachmentRecord& r : page) {
            hm::FileItem f{ r.id, r.hash, r.size, r.chunkCount, r.hubFp, r.hubUser, r.hubPost, r.hubChannel };
            items.append(f.json());
            *next = r.id;
        }
        if (page.size() < 200) next->clear();
        return items;
    }

    // Cards go with their home server's key: the target may have no link to a server, which then leaves at the switch,
    // and its members' posts must still verify there (cards kept from before 17g-6d carry none of their own).
    std::map<QString, QByteArray> keys;
    if (section == QLatin1String("cards") || section == QLatin1String("members")) {
        for (const Route& r : routes())
            if (!r.key.isEmpty()) keys[r.fp] = r.key;
        keys[ownFp_] = ownKey_;
    }
    const auto withKey = [&keys](Card c) {
        // A key its fingerprint does not name (kept from before the server's key change) never goes out (17g-7).
        if (!c.serverKey.isEmpty() && fpOf(c.serverKey) != c.fp) c.serverKey.clear();
        if (const auto it = keys.find(c.fp); c.serverKey.isEmpty() && it != keys.end()) c.serverKey = it->second;
        return c;
    };

    // Documents in their id order, as many as fit: a page too large is read again with fewer.
    int limit = section == QLatin1String("posts") ? 50 : 200;
    for (;;) {
        items = QJsonArray();
        QString last;
        bool ok = false;
        if (section == QLatin1String("cards")) {
            std::vector<Card> cards;
            ok = hostStore_.cardsPage(hub, cursor, limit, &cards, &last);
            for (const Card& c : cards) items.append(withKey(c).json());
        } else if (section == QLatin1String("members")) {
            std::vector<Member> members;
            ok = hostStore_.membersPage(hub, cursor, limit, &members, &last);
            for (Member m : members) {
                m.card = withKey(m.card);
                items.append(hm::memberJson(m));
            }
        } else if (section == QLatin1String("bans")) {
            std::vector<BanRow> bans;
            ok = hostStore_.bansPage(hub, cursor, limit, &bans, &last);
            for (const BanRow& b : bans) items.append(hm::banJson(b));
        } else if (section == QLatin1String("posts")) {
            std::vector<Post> posts;
            ok = hostStore_.postsPage(hub, cursor, limit, &posts, &last);
            for (const Post& p : posts) items.append(hm::postJson(p));
        } else if (section == QLatin1String("reactions")) {
            std::vector<std::pair<QString, Reaction>> reactions;
            ok = hostStore_.reactionsPage(hub, cursor, limit, &reactions, &last);
            for (const auto& [postId, r] : reactions) items.append(hm::reactionJson(postId, r));
        }
        if (!ok) {
            *error = QStringLiteral("SERVER_ERROR");
            return {};
        }
        if (jsonSize(items) <= cap || limit == 1) {
            // Fewer than asked for: that was the last of the section.
            *next = last.isEmpty() ? QString() : last;
            if (last.isEmpty()) return items;
            return items;
        }
        limit = std::max(1, limit / 2);
    }
}

void PlexusHubs::answerMoveFile(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    if (!isId(hub) || !isId(req)) return;
    QJsonObject answer{ {"hub", hub}, {"op", "fileAnswer"}, {"req", req} };
    const auto fail = [&](const QString& error, int retry = 0) {
        answer.insert(QStringLiteral("error"), error);
        if (retry > 0) answer.insert(QStringLiteral("retryAfterSeconds"), retry);
        links_.sendHubLive(route.linkId, answer);
    };

    // Only the move's target, only this hub's files on posts, only while copying.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end() || it->second.row.role != QLatin1String("old") || it->second.row.peer != route.fp
            || it->second.row.state != QLatin1String("copying"))
            return fail(QStringLiteral("NOT_FOUND"));
    }
    const QString fileId = frame.value(QLatin1String("fileId")).toString();
    const auto index = countIn(frame.value(QLatin1String("index")), 1 << 20);
    const auto part = countIn(frame.value(QLatin1String("part")), 64);
    if (!isId(fileId) || !index || !part) return fail(QStringLiteral("INVALID_FORMAT"));
    if (!spend(movePieces_, route.fp)) return fail(QStringLiteral("RATE_LIMITED"), 1);
    const auto record = attachments_ ? attachments_->find(fileId) : std::nullopt;
    if (!record || record->hub != hub || record->toLinkId != 0 || record->hubPost.isEmpty() || *index >= record->chunkCount)
        return fail(QStringLiteral("NOT_FOUND"));
    const QByteArray chunk = fileChunk(fileId, *index);
    const int parts = static_cast<int>((chunk.size() + kFilePieceBytes - 1) / kFilePieceBytes);
    if (chunk.isEmpty()) return fail(QStringLiteral("NOT_FOUND"));
    if (*part >= parts) return fail(QStringLiteral("INVALID_FORMAT"));
    answer.insert(QStringLiteral("data"), QString::fromLatin1(chunk.mid(static_cast<qsizetype>(*part) * kFilePieceBytes, kFilePieceBytes).toBase64()));
    answer.insert(QStringLiteral("part"), *part);
    answer.insert(QStringLiteral("parts"), parts);
    answer.insert(QStringLiteral("chunkCount"), record->chunkCount);
    answer.insert(QStringLiteral("size"), static_cast<double>(record->size));

    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (const auto it = moves_.find(hub); it != moves_.end()) {
            it->second.progressMs = steadyNowMs();
            const QString key = fileId + QLatin1Char(':') + QString::number(*index);
            if (*part == parts - 1 && !it->second.served.contains(key) && it->second.served.size() < it->second.row.total + 64) {
                it->second.served.insert(key);
                it->second.row.done = std::min(it->second.row.total, it->second.row.done + 1);
            }
        }
    }
    if (!links_.sendHubLive(route.linkId, answer)) {
        for (const char* key : { "data", "part", "parts", "chunkCount", "size" }) answer.remove(QLatin1String(key));
        fail(QStringLiteral("RATE_LIMITED"), 1);
    }
}

// --- The copy: the target's pull ----------------------------------------------------------------------------------

void PlexusHubs::pump(const QString& hub) {
    if (stopped_.load() || holdPull_.load()) return;
    std::vector<QJsonObject> frames;
    quint64 linkId = 0;
    {
        std::lock_guard<std::mutex> lock(pullMutex_);
        const auto it = pulls_.find(hub);
        if (it == pulls_.end() || it->second.done) return;
        Pull& p = it->second;
        const qint64 now = steadyNowMs();
        if (!p.req.isEmpty() && now - p.sentMs < kLiveTimeoutMs) return;
        if (p.retryAtMs > now) return;
        if (p.section.isEmpty() || (p.section == QLatin1String("files") && p.filesListed && p.files.empty() && !p.fileActive)) return;
        if (p.linkId == 0) {
            const auto route = routeByFp(p.hostFp);
            if (!route) return;
            p.linkId = route->linkId;
        }
        linkId = p.linkId;
        p.req = newId();
        p.sentMs = now;

        // A file's chunk: every piece not here yet, under one req.
        if (p.section == QLatin1String("files") && !p.fileActive && !p.files.empty()) {
            p.file = p.files.front();
            p.files.pop_front();
            p.fileActive = true;
            p.chunk = 0;
            p.parts = 0;
            p.pieces.clear();
            p.gotPieces = 0;
        }
        if (p.fileActive) {
            const int parts = piecesOf(p.file.size, p.chunk);
            if (p.parts == 0) {
                p.parts = parts;
                p.pieces.assign(static_cast<std::size_t>(parts), QByteArray());
                p.gotPieces = 0;
            }
            for (int part = 0; part < p.parts; ++part)
                if (p.pieces[static_cast<std::size_t>(part)].isEmpty())
                    frames.push_back(QJsonObject{ {"hub", hub}, {"op", "file"}, {"req", p.req}, {"userId", QString()}, {"fileId", p.file.id},
                                                  {"index", p.chunk}, {"part", part}, {"move", true} });
        } else {
            frames.push_back(QJsonObject{ {"hub", hub}, {"op", "moveExport"}, {"req", p.req}, {"section", p.section}, {"cursor", p.cursor} });
        }
    }
    for (const QJsonObject& f : frames)
        if (!links_.sendHubLive(linkId, f)) {
            // The lane's budget is spent (or the link is down): asked again shortly.
            std::lock_guard<std::mutex> lock(pullMutex_);
            if (const auto it = pulls_.find(hub); it != pulls_.end()) {
                it->second.req.clear();
                it->second.retryAtMs = steadyNowMs() + 1000;
            }
            return;
        }
}

void PlexusHubs::takeExport(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    QString failure;
    bool ready = false;
    {
        std::lock_guard<std::mutex> lock(pullMutex_);
        const auto it = pulls_.find(hub);
        if (it == pulls_.end() || it->second.linkId != route.linkId || it->second.req != req || it->second.fileActive) return;
        Pull& p = it->second;
        p.req.clear();
        const bool progressed = !frame.contains(QLatin1String("error"));

        if (frame.contains(QLatin1String("error"))) {
            const QString error = frame.value(QLatin1String("error")).toString();
            if (error == QLatin1String("RATE_LIMITED")) {
                const auto retry = countIn(frame.value(QLatin1String("retryAfterSeconds")), 60);
                p.retryAtMs = steadyNowMs() + 1000 * std::max(1, retry.value_or(1));
            } else {
                failure = QStringLiteral("invalid");
            }
        } else {
            const QJsonValue items = frame.value(QLatin1String("items"));
            const QString next = frame.value(QLatin1String("next")).toString();
            if (frame.value(QLatin1String("section")).toString() != p.section || !items.isArray() || items.toArray().size() > hm::kPageItems
                || !hm::validCursor(next) || (!next.isEmpty() && next == p.cursor))
                failure = QStringLiteral("invalid");
            else
                failure = stagePage(hub, p, p.section, items.toArray());
            if (failure.isEmpty()) {
                // A page in: on to the next one, the next section when this one is done. The files' pages list files, each
                // fetched before the next page is asked for; the section is done with the last of the last page.
                p.cursor = next;
                if (p.section == QLatin1String("files")) {
                    if (next.isEmpty()) p.filesListed = true;
                    if (p.filesListed && p.files.empty()) p.section.clear();
                } else if (next.isEmpty()) {
                    p.section = hm::nextSection(p.section);
                }
                if (p.section.isEmpty()) {
                    failure = pullDone(hub, p);
                    ready = failure.isEmpty();
                }
            }
        }
        // Only a page or piece taken is progress (17g-7): an old host that answers RATE_LIMITED for ever stalls the move.
        if (failure.isEmpty() && progressed) {
            std::lock_guard<std::mutex> memory(moveMutex_);
            if (const auto m = moves_.find(hub); m != moves_.end()) {
                m->second.progressMs = steadyNowMs();
                m->second.row.done = p.got.total();
            }
        }
    }
    if (!failure.isEmpty()) return failIn(hub, failure, true);
    if (ready) {
        adminChanged();
        hubsChanged();
        return;
    }
    pump(hub);
}

QString PlexusHubs::stagePage(const QString& hub, Pull& p, const QString& section, const QJsonArray& items) {
    const QString exporter = p.hostFp;
    const auto over = [](qint64 got, qint64 want) { return got > want; };

    if (section == QLatin1String("meta")) {
        if (items.size() != 1) return QStringLiteral("invalid");
        const auto meta = hm::Meta::parse(items.first());
        if (!meta || meta->hub != hub) return QStringLiteral("invalid");

        // Its former hosts lead to the old host; the frozen counts within this server's limits (M9).
        const auto route = routeByFp(exporter);
        if (!route || !hm::chainValid(meta->hosts, hub, route->key)) return QStringLiteral("invalid");
        int incoming = 0;
        {
            std::lock_guard<std::mutex> lock(moveMutex_);
            for (const auto& [h, m] : moves_)
                if (h != hub && m.row.role == QLatin1String("target") && m.row.state != QLatin1String("asked")) ++incoming;
        }
        bool ok = false;
        const int hosted = static_cast<int>(hostStore_.hubs(&ok).size());
        if (!ok) return QStringLiteral("invalid");
        if (hosted + incoming >= config_.maxHosted || meta->counts.servers > config_.maxServers
            || meta->bytes > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024)
            return QStringLiteral("limits");

        // Not far beyond what this server's operator accepted (17g-7): the hub/moveask estimate, plus what may have come since.
        MoveRow asked;
        {
            std::lock_guard<std::mutex> lock(moveMutex_);
            if (const auto it = moves_.find(hub); it != moves_.end()) asked = it->second.row;
        }
        const auto estimate = hm::Counts::parse(asked.counts);
        if (!estimate || !hm::withinEstimate(meta->counts, *estimate, wallNowMs() - asked.startedAt)) return QStringLiteral("limits");
        if (hostStore_.hub(hub, nullptr, true)) return QStringLiteral("collision");

        Hub h;
        h.id = hub;
        h.name = meta->name;
        h.description = meta->description;
        h.creator = meta->creator;
        h.createdAt = meta->createdAt;
        h.creatorFp = meta->creatorFp;
        h.hosts = hm::chainJson(meta->hosts);
        if (!hostStore_.createStaged(h)) return QStringLiteral("invalid");
        p.want = meta->counts;
        p.wantBytes = meta->bytes;
        p.listedBytes = 0;
        p.got = hm::Counts();
        p.haveMeta = true;
        p.creatorFp = meta->creatorFp;
        p.creator = meta->creator;
        return QString();
    }
    if (!p.haveMeta) return QStringLiteral("invalid");

    // A card of this server's own member is this server's own signature (17g-7): it must verify under this server's key for
    // the host it names (the exporter, or a former host in the staged chain), so an old host cannot hand one of its making in.
    // One that does not is left out (a card signed for a key the host had before is counted, never kept), never the move.
    std::optional<std::vector<hm::HostLink>> chain;
    const auto ownCardHolds = [&](const Card& c) {
        if (c.fp != ownFp_) return true;
        QByteArray hostKey;
        if (c.host == exporter) {
            if (const auto route = routeByFp(exporter)) hostKey = route->key;
        } else {
            if (!chain)
                if (const auto staged = hostStore_.hub(hub, nullptr, true)) chain = hm::chainIn(staged->hosts);
            if (chain)
                for (const hm::HostLink& l : *chain)
                    if (l.fp == c.host) hostKey = l.key;
        }
        return !hostKey.isEmpty() && c.signedBy(hostKey, hub, ownKey_);
    };

    for (const QJsonValue& v : items) {
        if (section == QLatin1String("channels")) {
            const auto c = Channel::parse(v);
            if (!c || p.channels.contains(c->id) || over(++p.got.channels, p.want.channels)) return QStringLiteral("invalid");
            // Channel ids are one namespace for every hub here: one another hub holds is a collision, never written over.
            const auto elsewhere = hostStore_.channelHeldElsewhere(c->id, hub);
            if (!elsewhere) return QStringLiteral("invalid");
            if (*elsewhere) return QStringLiteral("collision");
            if (!hostStore_.importChannel(hub, *c)) return QStringLiteral("invalid");
            p.channels.insert(c->id);
        } else if (section == QLatin1String("servers")) {
            const auto r = hm::serverIn(v, hub);
            // One host row, the exporter's own (it becomes a taking-part server at the switch); no other server hosts the hub.
            if (!r || (r->state == QLatin1String("host")) != (r->fp == exporter)) return QStringLiteral("invalid");
            if (over(++p.got.servers, p.want.servers) || !hostStore_.putServer(*r)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("cards")) {
            const auto c = hm::cardIn(v, exporter);
            if (!c || over(++p.got.cards, p.want.cards)) return QStringLiteral("invalid");
            if (ownCardHolds(*c) && !hostStore_.importCard(hub, *c)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("members")) {
            auto m = hm::memberIn(v, hub, exporter);
            if (!m || over(++p.got.members, p.want.members)) return QStringLiteral("invalid");
            // This server's own member is joined only when this server says so: joined at the old host under that card's key,
            // the card its own. Otherwise the member comes in as left (they may join again here).
            if (m->card.fp == ownFp_ && !m->left) {
                const auto lm = localStore_.member(p.linkId, hub, m->card.userId);
                if (!ownCardHolds(m->card) || !lm || lm->state != QLatin1String("joined") || (!lm->signPub.isEmpty() && lm->signPub != m->card.signPub))
                    m->left = true;
            }
            if (!hostStore_.importMember(*m)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("roles")) {
            const auto r = hm::roleIn(v, hub);
            if (!r || over(++p.got.roles, p.want.roles) || !hostStore_.putRole(*r)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("bans")) {
            const auto b = hm::banIn(v, hub);
            if (!b || over(++p.got.bans, p.want.bans) || !hostStore_.putBan(*b)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("posts")) {
            const auto post = hm::postIn(v, hub, exporter);
            if (!post || !p.channels.contains(post->channel)) return QStringLiteral("invalid");
            if (post->thread.isEmpty() ? over(++p.got.posts, p.want.posts) : over(++p.got.replies, p.want.replies)) return QStringLiteral("invalid");
            if (post->pinned && over(++p.got.pins, p.want.pins)) return QStringLiteral("invalid");
            if (!hostStore_.importPost(*post)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("reactions")) {
            const auto r = hm::reactionIn(v);
            if (!r || over(++p.got.reactions, p.want.reactions)) return QStringLiteral("invalid");
            const auto post = hostStore_.post(hub, r->first);
            if (!post || post->gone() || !hostStore_.putReaction(*post, r->second)) return QStringLiteral("invalid");
        } else if (section == QLatin1String("avatars")) {
            const auto a = hm::AvatarPiece::parse(v);
            if (!a) return QStringLiteral("invalid");
            if (a->part == 0) {
                if (p.avatarParts != 0) return QStringLiteral("invalid");
                p.avatarFp = a->fp;
                p.avatarUser = a->userId;
                p.avatarHash = a->hash;
                p.avatarParts = a->parts;
                p.avatarNext = 0;
                p.avatarData.clear();
            }
            if (a->fp != p.avatarFp || a->userId != p.avatarUser || a->hash != p.avatarHash || a->parts != p.avatarParts || a->part != p.avatarNext
                || p.avatarData.size() + a->data.size() > plexusdm::kMaxPictureBase64)
                return QStringLiteral("invalid");
            p.avatarData += a->data;
            if (++p.avatarNext < p.avatarParts) continue;

            // Whole: kept only when it rebuilds to the hash the member's card signs (else the member shows none).
            if (over(++p.got.avatars, p.want.avatars)) return QStringLiteral("invalid");
            QString picture = p.avatarData;
            bool animated = false;
            const auto m = hostStore_.member(hub, p.avatarFp, p.avatarUser);
            if (m && m->card.avatarHash == p.avatarHash
                && controller::picture::normalize(picture, controller::picture::avatar(), &animated) == controller::picture::Result::Ok
                && model::User::avatarHashOf(picture) == p.avatarHash)
                hostStore_.importAvatar(hub, p.avatarFp, p.avatarUser, p.avatarHash, picture.toLatin1());
            p.avatarParts = 0;
            p.avatarData.clear();
        } else if (section == QLatin1String("files")) {
            // A file of a post copied here, under its own id, which nothing here holds yet.
            const auto f = hm::FileItem::parse(v, static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024);
            if (!f || !attachments_) return QStringLiteral("invalid");
            const auto post = hostStore_.post(hub, f->post);
            if (!post || post->channel != f->channel || post->gone()) return QStringLiteral("invalid");
            const FileRef ref{ f->id, f->hash, 0 };
            if (std::find(post->files.begin(), post->files.end(), ref) == post->files.end()) return QStringLiteral("invalid");
            if (attachments_->find(f->id) || attachments_->hubChunkSize(f->id) != 0) return QStringLiteral("collision");
            if (static_cast<qint64>(p.got.files + p.files.size()) >= p.want.files) return QStringLiteral("invalid");
            // The files' bytes never beyond what meta announced (checked against this server's cap there), before any is stored.
            p.listedBytes += f->size;
            if (p.listedBytes > p.wantBytes) return QStringLiteral("invalid");
            p.files.push_back(*f);
        } else {
            return QStringLiteral("invalid");
        }
    }
    return QString();
}

bool PlexusHubs::takeMoveFile(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    QString failure;
    bool ready = false;
    bool advance = false;
    {
        std::lock_guard<std::mutex> lock(pullMutex_);
        const auto it = pulls_.find(hub);
        if (it == pulls_.end() || it->second.linkId != route.linkId || it->second.req != req || !it->second.fileActive) return false;
        Pull& p = it->second;
        bool progressed = false;

        if (frame.contains(QLatin1String("error"))) {
            p.req.clear();
            if (frame.value(QLatin1String("error")).toString() == QLatin1String("RATE_LIMITED")) {
                const auto retry = countIn(frame.value(QLatin1String("retryAfterSeconds")), 60);
                p.retryAtMs = steadyNowMs() + 1000 * std::max(1, retry.value_or(1));
            } else {
                failure = QStringLiteral("invalid");
            }
        } else {
            // One piece, exactly its share of the chunk as the file's size makes it.
            const auto part = countIn(frame.value(QLatin1String("part")), 63);
            const auto parts = countIn(frame.value(QLatin1String("parts")), 64);
            const auto chunkCount = countIn(frame.value(QLatin1String("chunkCount")), 1 << 20);
            const auto size = timeIn(frame.value(QLatin1String("size")));
            const QJsonValue data = frame.value(QLatin1String("data"));
            const qint64 chunkBytes = std::min<qint64>(plexusdm::kLocalChunkBytes, p.file.size - static_cast<qint64>(p.chunk) * plexusdm::kLocalChunkBytes);
            if (!part || !parts || *parts != p.parts || !chunkCount || *chunkCount != p.file.chunks || !size || *size != p.file.size
                || *part >= p.parts || !data.isString() || data.toString().size() > 4 * ((kFilePieceBytes + 2) / 3)) {
                failure = QStringLiteral("invalid");
            } else if (p.pieces[static_cast<std::size_t>(*part)].isEmpty()) {
                const QByteArray bytes = QByteArray::fromBase64(data.toString().toLatin1());
                const qint64 expected = std::min<qint64>(kFilePieceBytes, chunkBytes - static_cast<qint64>(*part) * kFilePieceBytes);
                if (bytes.size() != expected) {
                    failure = QStringLiteral("invalid");
                } else {
                    p.pieces[static_cast<std::size_t>(*part)] = bytes;
                    progressed = true;
                    if (++p.gotPieces >= p.parts) {
                        p.req.clear();
                        failure = storeChunk(hub, p);
                        advance = failure.isEmpty();
                        if (advance && !p.fileActive && p.files.empty() && p.filesListed) {
                            // The last file of the last page: the section, and the copy, are done.
                            p.section.clear();
                            failure = pullDone(hub, p);
                            ready = failure.isEmpty();
                        }
                    }
                }
            }
        }
        // Only a page or piece taken is progress (17g-7): an old host that answers RATE_LIMITED for ever stalls the move.
        if (failure.isEmpty() && progressed) {
            std::lock_guard<std::mutex> memory(moveMutex_);
            if (const auto m = moves_.find(hub); m != moves_.end()) {
                m->second.progressMs = steadyNowMs();
                m->second.row.done = p.got.total();
            }
        }
    }
    if (!failure.isEmpty()) {
        failIn(hub, failure, true);
        return true;
    }
    if (ready) {
        adminChanged();
        hubsChanged();
        return true;
    }
    if (advance || frame.contains(QLatin1String("error"))) pump(hub);
    return true;
}

QString PlexusHubs::storeChunk(const QString& hub, Pull& p) {
    QByteArray chunk;
    for (const QByteArray& piece : p.pieces) chunk += piece;
    const QDateTime orphanedAt = QDateTime::currentDateTimeUtc().addSecs(kMovedChunkLifetimeSecs);
    if (!attachments_->putHubChunk(p.file.id, p.chunk, chunk, orphanedAt, hub, p.file.size)) return QStringLiteral("invalid");
    ++p.got.chunks;
    if (p.got.chunks > p.want.chunks) return QStringLiteral("invalid");
    p.parts = 0;
    p.pieces.clear();
    p.gotPieces = 0;
    if (++p.chunk < p.file.chunks) return QString();

    // Whole: exactly its bytes, its hash the one the post signs; then its record, bound to its post as on the old host.
    p.fileActive = false;
    const qint64 bytes = attachments_->storedBytes(p.file.id);
    if (attachments_->storedChunkCount(p.file.id) != p.file.chunks || bytes != p.file.size) return QStringLiteral("invalid");
    if (attachments_->hashOf(p.file.id, p.file.chunks) != p.file.hash) return QStringLiteral("invalid");
    AttachmentRecord record;
    record.id = p.file.id;
    record.owner = 0;
    record.hub = hub;
    record.hubFp = p.file.fp;
    record.hubUser = p.file.userId;
    record.hash = p.file.hash;
    record.size = p.file.size;
    record.chunkCount = p.file.chunks;
    record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(kMovedChunkLifetimeSecs);
    if (!attachments_->finish(record) || !attachments_->bindHubFiles({ p.file.id }, hub, p.file.post, p.file.channel)) return QStringLiteral("invalid");
    if (++p.got.files > p.want.files) return QStringLiteral("invalid");
    return QString();
}

QString PlexusHubs::pullDone(const QString& hub, Pull& p) {
    // Every count exactly as frozen (M4), and this server's limits once more against what came (M9).
    if (p.got != p.want) return QStringLiteral("invalid");
    const auto counts = hostStore_.counts(hub);
    if (!counts) return QStringLiteral("invalid");
    int joined = 0;
    for (const ServerRow& r : hostStore_.servers(hub))
        joined += static_cast<int>(hostStore_.memberIdsOf(hub, r.fp).size());
    const qint64 bytes = attachments_ ? attachments_->hubRecordBytes(hub) : 0;
    if (joined > config_.maxMembers || counts->servers > config_.maxServers || bytes > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024)
        return QStringLiteral("limits");

    const auto route = routeByFp(p.hostFp);
    if (!route || !enqueue(*route, hm::kind::Ready, hm::ReadyItem{ hub, p.got }.body()).isEmpty()) return QStringLiteral("invalid");
    p.done = true;
    MoveRow row;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        const auto it = moves_.find(hub);
        if (it == moves_.end()) return QStringLiteral("cancelled");
        it->second.row.state = QStringLiteral("switching");
        it->second.row.done = p.got.total();
        row = it->second.row;
    }
    hostStore_.putMove(row);
    return QString();
}

// --- Timers ----------------------------------------------------------------------------------------------------

void PlexusHubs::moveTick() {
    const qint64 now = steadyNowMs();

    // Starts whose target never answered.
    std::vector<Probe> late;
    std::vector<std::pair<QString, QString>> stalled;   // (hub, role)
    std::vector<MoveRow> switched;
    bool progress = false;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        for (auto it = probes_.begin(); it != probes_.end();) {
            if (it->second.deadlineMs > now) {
                ++it;
                continue;
            }
            late.push_back(std::move(it->second));
            it = probes_.erase(it);
        }

        // Copies with no page or chunk for the stall window fail at both ends (M4); a target that asked for the switch waits
        // for the old host, which decides. A switch whose queueing failed is tried again.
        for (auto& [hub, m] : moves_) {
            if (m.row.state == QLatin1String("switched") && now - m.progressMs >= 5000) {
                m.progressMs = now;
                switched.push_back(m.row);
            }
            if (m.row.state != QLatin1String("copying")) continue;
            if (now - m.progressMs >= stallMs_.load()) stalled.emplace_back(hub, m.row.role);
            if (m.row.done != m.reportedDone) {
                m.reportedDone = m.row.done;
                progress = true;
            }
        }
    }
    for (Probe& p : late) p.done(QStringLiteral("PEER_UNREACHABLE"), {});
    for (const MoveRow& row : switched) finishSwitch(row);
    for (const auto& [hub, role] : stalled) {
        if (role == QLatin1String("old")) cancelOut(hub, QStringLiteral("stalled"), true, 0, QStringLiteral("stall"));
        else failIn(hub, QStringLiteral("stalled"), true);
    }
    if (progress) adminChanged();

    // Pulls whose request went unanswered, or that were told to wait.
    std::vector<QString> due;
    {
        std::lock_guard<std::mutex> lock(pullMutex_);
        for (auto& [hub, p] : pulls_) {
            if (p.done) continue;
            if (!p.req.isEmpty() && now - p.sentMs >= kLiveTimeoutMs) p.req.clear();
            if (p.req.isEmpty() && p.retryAtMs <= now) due.push_back(hub);
        }
    }
    for (const QString& hub : due) pump(hub);

    // Pointers past their 30 days, once an hour.
    bool sweep = false;
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (now - lastPointerSweepMs_ >= 3600 * 1000) {
            lastPointerSweepMs_ = now;
            sweep = true;
        }
    }
    if (!sweep || !hostStore_.ready()) return;
    const qint64 before = wallNowMs() - hm::kPointerLifeMs;
    hostStore_.sweepPointers(before);
    std::lock_guard<std::mutex> lock(moveMutex_);
    for (auto it = pointers_.begin(); it != pointers_.end();) {
        if (it->second.at < before) it = pointers_.erase(it);
        else ++it;
    }
}

// --- Pages: former hosts ------------------------------------------------------------------------------------------

void PlexusHubs::addHosts(const QString& hub, QJsonObject& page) {
    // Only a page that shows a signature made for a former host carries the chain (a cheap scan: words are escaped in JSON).
    const QByteArray json = QJsonDocument(page).toJson(QJsonDocument::Compact);
    if (!json.contains("\"host\":\"")) return;
    const auto h = hostStore_.hub(hub);
    if (!h || h->hosts.isEmpty()) return;
    page.insert(QStringLiteral("hosts"), h->hosts);
}

}
