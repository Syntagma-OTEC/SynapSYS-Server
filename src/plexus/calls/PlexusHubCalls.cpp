#include "src/plexus/calls/PlexusHubCalls.h"

#include "src/voice/LiveKit.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/ServerIdentity.h"
#include "src/utils/dotenv.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonArray>

#include <algorithm>
#include <set>

namespace synapsys::services {

using namespace plexushubcall;
using plexushub::Channel;
using plexushub::Rank;
using plexus::steadyMs;

namespace {
    int clampedEnv(const char* name, int fallback, int floor, int ceiling, QStringList* warnings) {
        const int value = dotenv::config.get<int>(name, fallback);
        if (value < floor || value > ceiling) {
            if (warnings) warnings->append(QStringLiteral("%1=%2 is out of range (%3..%4); %5 is used").arg(QLatin1String(name)).arg(value)
                                               .arg(floor).arg(ceiling).arg(std::clamp(value, floor, ceiling)));
            return std::clamp(value, floor, ceiling);
        }
        return value;
    }

    QString b64(const QByteArray& bytes) { return QString::fromLatin1(bytes.toBase64()); }

    /** @return A member as the budgets name them. */
    QString whoKey(const QString& fp, uint64_t userId) { return fp + QLatin1Char(':') + QString::number(userId); }

    /** @return A request's naming fields: the hub (and the channel) it is about. */
    QJsonObject naming(const QString& hostFp, const QString& hub, const QString& channel) {
        QJsonObject o{ {"hostFp", hostFp}, {"hub", hub} };
        if (!channel.isEmpty()) o.insert(QStringLiteral("channel"), channel);
        return o;
    }

    /** @brief Answers @p reply: @p fields over the naming fields with status success, or the error. */
    void respond(const PlexusHubCalls::Reply& reply, QJsonObject named, const QString& error, const QJsonObject& fields = {}) {
        if (!reply) return;
        if (!error.isEmpty()) {
            named.insert(QStringLiteral("error"), error);
            for (auto it = fields.begin(); it != fields.end(); ++it) named.insert(it.key(), it.value());
            reply(1, named);
            return;
        }
        for (auto it = fields.begin(); it != fields.end(); ++it) named.insert(it.key(), it.value());
        named.insert(QStringLiteral("status"), QStringLiteral("success"));
        reply(0, named);
    }

    /** @return A sealed key from another server: base64 of exactly what sealKey() makes of a call key; nothing otherwise. */
    std::optional<QString> sealedIn(const QJsonValue& v) {
        if (!v.isString() || v.toString().size() > 256) return std::nullopt;
        const auto bytes = QByteArray::fromBase64Encoding(v.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!bytes || bytes.decoded.size() != kKeyBytes + static_cast<int>(crypto_box_SEALBYTES)) return std::nullopt;
        return v.toString();
    }

    /** @brief Drops from @p members everyone @p hidden says this server's members must not see (E5). */
    QJsonArray visible(const QJsonArray& members, const std::function<bool(const QString&, uint64_t)>& hidden) {
        QJsonArray out;
        for (const QJsonValue& v : members) {
            const QJsonObject o = v.toObject();
            const auto userId = synapsys::json::userIdIn(o.value(QLatin1String("userId")));
            if (userId && !hidden(o.value(QLatin1String("fp")).toString(), *userId)) out.append(o);
        }
        return out;
    }
}

// --- Settings and life -------------------------------------------------------------------------------------------

PlexusHubCalls::Config PlexusHubCalls::Config::fromEnv(QStringList* warnings) {
    Config c;
    // At least two: a call of one is nobody's call.
    c.maxMembers = clampedEnv("MAX_HUB_CALL_MEMBERS", kDefaultMaxCallMembers, 2, kMaxCallMembersCeiling, warnings);
    c.sessionsPerLink = clampedEnv("PLEXUS_HUB_CALL_SESSIONS_PER_LINK", kDefaultSessionsPerLink, 1, kSessionsPerLinkCeiling, warnings);
    c.maxHours = std::clamp(dotenv::config.get<int>("PLEXUS_CALL_MAX_HOURS", plexuscall::kDefaultCallMaxHours), 1, plexuscall::kCallMaxHoursCeiling);
    c.testHooks = dotenv::config.get<int>("PLEXUS_TEST_HOOKS", 0) == 1;
    return c;
}

PlexusHubCalls::PlexusHubCalls(PlexusHubs& hubs, PlexusLinks& links, PlexusCalls& calls, const LiveKit& liveKit, Config config, Host host)
    : hubs_(hubs), links_(links), calls_(calls), liveKit_(liveKit), config_(config), host_(std::move(host)),
      ticketsPerMember_(RateLimiter::refilling(kTicketsPerMember, kTicketWindowSeconds)),
      setsPerMember_(RateLimiter::refilling(kSetsPerMember, kOpWindowSeconds)),
      moderatesPerMember_(RateLimiter::refilling(kModeratesPerMember, kOpWindowSeconds)),
      readsPerMember_(RateLimiter::refilling(kReadsPerMember, kOpWindowSeconds)),
      opsPerServer_(RateLimiter::refilling(kOpsPerServer, kOpWindowSeconds)) {}

PlexusHubCalls::~PlexusHubCalls() {
    stop();
}

bool PlexusHubCalls::hosts() const { return liveKit_.enabled(); }

void PlexusHubCalls::start() {
    if (running_.exchange(true)) return;
    hubs_.setCalls(this);
    links_.setLinkCutHook([this](quint64 linkId) { if (!stopped_.load()) onLinkCut(linkId); });
    thread_ = std::thread([this] { loop(); });
}

void PlexusHubCalls::stop() {
    stopped_.store(true);
    if (!running_.exchange(false)) return;
    hubs_.setCalls(nullptr);

    jobsCv_.notify_all();
    if (thread_.joinable()) thread_.join();

    // Every session's tunnel and relay closed; LiveKit's own list is swept at the next start.
    std::vector<std::pair<quint64, QString>> sessions, homes;
    std::vector<Pending> waiting;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, call] : hosted_)
            for (const Person& p : call.people)
                if (p.linkId) sessions.emplace_back(p.linkId, p.callId);
        for (const auto& [key, h] : homes_) homes.push_back(key);
        for (const auto& [req, p] : pending_) waiting.push_back(p);
        hosted_.clear();
        homes_.clear();
        pending_.clear();
    }
    for (const auto& [linkId, callId] : sessions) calls_.closeHubSlot(linkId, callId);
    for (const auto& [linkId, callId] : homes) calls_.closeHubHome(linkId, callId);
    for (const Pending& p : waiting) respond(p.reply, naming(p.hostFp, p.hub, p.channel), QStringLiteral("SERVER_BUSY"));
}

bool PlexusHubCalls::spend(RateLimiter& limiter, const QString& key) {
    if (!limiter.isAllowed(key)) return false;
    limiter.recordFailure(key);
    return true;
}

// --- Members' requests -------------------------------------------------------------------------------------------

void PlexusHubCalls::ticket(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel,
                            bool voice, Reply reply) {
    const QJsonObject named = naming(hostFp, hub, channel);
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        const Who who{ hubs_.ownFp(), userId, 0, deviceId, QString(), QByteArray() };
        const Outcome o = hostTicket(who, hub, channel, voice);
        return respond(reply, named, o.error, o.fields);
    }

    const auto route = hubs_.routeByFp(hostFp);
    if (!route) return respond(reply, named, QStringLiteral("NOT_LINKED"));
    if (!route->hub) return respond(reply, named, QStringLiteral("NOT_SUPPORTED"));
    homeTicket(userId, deviceId, *route, hub, channel, voice, std::move(reply));
}

void PlexusHubCalls::joined(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel,
                            const QString& callId, Reply reply) {
    QJsonObject named = naming(hostFp, hub, channel);
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        if (!spend(readsPerMember_, whoKey(hubs_.ownFp(), userId))) return respond(reply, named, QStringLiteral("RATE_LIMITED"));
        const Who who{ hubs_.ownFp(), userId, 0, deviceId, QString(), QByteArray() };
        hostJoined(who, hub, channel, callId, [reply, named](const Outcome& o) { respond(reply, named, o.error, o.fields); });
        return;
    }
    forward(QStringLiteral("callJoined"), userId, deviceId, hostFp, hub, channel, QJsonObject{ {"callId", callId} }, std::move(reply), callId);
}

void PlexusHubCalls::leave(uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub, const QString& channel,
                           Reply reply) {
    const QJsonObject named = naming(hostFp, hub, channel);
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        const Who who{ hubs_.ownFp(), userId, 0, deviceId, QString(), QByteArray() };
        const Outcome o = hostLeave(who, hub, channel);
        return respond(reply, named, o.error, o.fields);
    }

    // Hosted elsewhere: the member's sessions there end here at once (another device of theirs is told), and the host is told
    // without waiting, so leaving works with the host away too.
    const auto route = hubs_.routeByFp(hostFp);
    if (!route) return respond(reply, named, QStringLiteral("NOT_LINKED"));
    std::vector<Home> ending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = homes_.begin(); it != homes_.end();) {
            const Home& h = it->second;
            if (h.linkId == route->linkId && h.member == userId && h.hub == hub && h.channel == channel) {
                ending.push_back(h);
                it = homes_.erase(it);
            } else {
                ++it;
            }
        }
    }
    endHomes(ending, QStringLiteral("left"), deviceId);

    if (route->up && route->hub)
        links_.sendHubLive(route->linkId, QJsonObject{ {"hub", hub}, {"op", "callLeave"}, {"req", plexushub::newId()},
                                                       {"userId", QString::number(userId)}, {"channel", channel} });
    respond(reply, named, QString());
}

void PlexusHubCalls::set(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, const SetRequest& request,
                         Reply reply) {
    const QJsonObject named = naming(hostFp, hub, channel);
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        const Who who{ hubs_.ownFp(), userId, 0, QString(), QString(), QByteArray() };
        const Outcome o = hostSet(who, hub, channel, request);
        return respond(reply, named, o.error, o.fields);
    }
    forward(QStringLiteral("callSet"), userId, QString(), hostFp, hub, channel, request.json(), std::move(reply));
}

void PlexusHubCalls::moderate(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, const QString& targetFp,
                              uint64_t targetUserId, const QString& action, Reply reply) {
    QJsonObject named = naming(hostFp, hub, channel);
    named.insert(QStringLiteral("target"), QJsonObject{ {"fp", targetFp}, {"userId", QString::number(targetUserId)} });
    named.insert(QStringLiteral("action"), action);
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        const Who who{ hubs_.ownFp(), userId, 0, QString(), QString(), QByteArray() };
        const Outcome o = hostModerate(who, hub, channel, targetFp, targetUserId, action);
        return respond(reply, named, o.error, o.fields);
    }
    forward(QStringLiteral("callModerate"), userId, QString(), hostFp, hub, channel,
            QJsonObject{ {"target", named.value(QLatin1String("target"))}, {"action", action} },
            [reply, named](quint8 status, const QJsonObject& payload) {
                QJsonObject out = payload;
                out.insert(QStringLiteral("target"), named.value(QLatin1String("target")));
                out.insert(QStringLiteral("action"), named.value(QLatin1String("action")));
                reply(status, out);
            });
}

void PlexusHubCalls::list(uint64_t userId, const QString& hostFp, const QString& hub, Reply reply) {
    const QJsonObject named = naming(hostFp, hub, QString());
    if (stopped_.load()) return respond(reply, named, QStringLiteral("SERVER_BUSY"));

    if (hostFp.isEmpty()) {
        if (!spend(readsPerMember_, whoKey(hubs_.ownFp(), userId))) return respond(reply, named, QStringLiteral("RATE_LIMITED"));
        const Who who{ hubs_.ownFp(), userId, 0, QString(), QString(), QByteArray() };
        const Outcome o = hostList(who, hub);
        return respond(reply, named, o.error, o.fields);
    }
    forward(QStringLiteral("callList"), userId, QString(), hostFp, hub, QString(), {}, std::move(reply));
}

// --- The host: checks and requests -------------------------------------------------------------------------------

QString PlexusHubCalls::admit(const Who& who, const QString& hub, const QString& channel, Channel* channelOut) {
    plexushub::HostStore& store = hubs_.hostStore_;
    if (!plexushub::isId(hub) || !store.hub(hub)) return QStringLiteral("NOT_FOUND");

    // A member of a server that takes part, joined, not banned and not blocked by this server's operator.
    if (who.linkId) {
        const auto row = store.server(hub, who.fp);
        if (!row || row->state != QLatin1String("member")) return QStringLiteral("NOT_FOUND");
    }
    const auto banned = store.banned(hub, who.fp, who.userId);
    if (!banned) return QStringLiteral("SERVER_ERROR");
    if (*banned || hubs_.hidden(who.fp, who.userId)) return QStringLiteral("BANNED");
    if (!hubs_.joinedHere(hub, who.fp, who.userId)) return QStringLiteral("NOT_MEMBER");

    // A channel that holds a call.
    if (!channel.isEmpty()) {
        const auto c = plexushub::isId(channel) ? store.channel(hub, channel) : std::nullopt;
        if (!c || !plexushub::holdsCall(c->type)) return QStringLiteral("CHANNEL_NOT_FOUND");
        if (channelOut) *channelOut = *c;
    }
    return QString();
}

PlexusHubCalls::Outcome PlexusHubCalls::hostTicket(const Who& who, const QString& hub, const QString& channelId, bool voice) {
    Outcome out;
    const auto fail = [&out](const QString& error) {
        out.error = error;
        return out;
    };

    // A hub being moved takes no new tickets (protocol 68, M10): its calls ended at the move's acceptance.
    if (hubs_.movingOut(hub)) return fail(QStringLiteral("MOVING"));
    if (!hosts()) return fail(QStringLiteral("NOT_SUPPORTED"));
    Channel channel;
    if (const QString error = admit(who, hub, channelId, &channel); !error.isEmpty()) return fail(error);
    if (!spend(ticketsPerMember_, whoKey(who.fp, who.userId))) return fail(QStringLiteral("RATE_LIMITED"));

    // The key is sealed to their card's: a card that names none cannot take part.
    const auto member = hubs_.hostStore_.member(hub, who.fp, who.userId);
    if (!member || member->card.signPub.size() != crypto_sign_PUBLICKEYBYTES) return fail(QStringLiteral("NOT_MEMBER"));

    // As LiveKit knows them: their device here, or their store key and the session's slot.
    QString identity;
    if (who.linkId) {
        const QString tag = plexuscall::serverTag(who.serverKey);
        if (tag.isEmpty() || !plexuscall::isHex32(who.slot)) return fail(QStringLiteral("INVALID_FORMAT"));
        identity = plexuscall::remoteIdentity(tag, who.userId, who.slot);
    } else {
        if (who.deviceId.isEmpty()) return fail(QStringLiteral("DEVICE_NOT_LINKED"));
        identity = LiveKit::identityForDevice(who.userId, who.deviceId);
    }

    Person person;
    person.state.fp = who.fp;
    person.state.userId = who.userId;
    person.state.voice = channel.type == QLatin1String("voice") || voice;
    person.linkId = who.linkId;
    person.deviceId = who.deviceId;
    person.slot = who.slot;
    person.identity = identity;
    person.signPub = member->card.signPub;
    {
        // A hub moderator's mute holds for the member, whichever session or channel of the hub, until unmuted.
        std::lock_guard<std::mutex> lock(mutex_);
        person.state.serverMuted = serverMuted_.count(muteKey(hub, who.fp, who.userId)) > 0;
    }
    person.granted = sourcesFor(channel.type, person.state);
    person.ticketMs = steadyMs();
    person.startedMs = person.ticketMs;
    const QString room = roomFor(hub, channelId);

    // The session's id; a remote one's tunnel opens first, as it holds the id on its link.
    for (int attempt = 0; attempt < 4 && person.callId.isEmpty(); ++attempt) {
        const QString candidate = plexushub::newId();
        if (!who.linkId || calls_.openHubSlot(who.linkId, candidate, room, identity, person.granted)) person.callId = candidate;
    }
    if (person.callId.isEmpty()) return fail(QStringLiteral("SERVER_BUSY"));

    std::vector<Removed> removed;
    QString refusal;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // The caps, without the member's own session wherever it is: it makes way for this one.
        int inCall = 0, onLink = 0, remote = 0;
        for (const auto& [key, call] : hosted_) {
            for (const Person& p : call.people) {
                if (p.is(who.fp, who.userId)) continue;
                if (key == CallKey{ hub, channelId }) ++inCall;
                if (p.linkId) ++remote;
                if (p.linkId && p.linkId == who.linkId) ++onLink;
            }
        }
        if (inCall >= config_.maxMembers) refusal = QStringLiteral("CALL_FULL");
        else if (who.linkId && (onLink >= config_.sessionsPerLink || remote >= kMaxSessionsPerServer)) refusal = QStringLiteral("CALLS_FULL");
        // Asked again here: a move accepted since the check above ends the hub's calls (hubGone, under this lock), and
        // one let in after that would run for the whole copy.
        if (refusal.isEmpty() && hubs_.movingOut(hub)) refusal = QStringLiteral("MOVING");

        if (refusal.isEmpty()) {
            // One hub call of this host at a time, on one device: a session before this one leaves. The same device back in the
            // same room is neither told (it asked) nor taken out at LiveKit (that would be its new connection, the same identity).
            for (auto& [key, call] : hosted_)
                for (std::size_t i = call.people.size(); i-- > 0;) {
                    const Person& old = call.people[i];
                    if (!old.is(who.fp, who.userId)) continue;
                    const bool sameDevice = !who.linkId && !old.linkId && old.deviceId == who.deviceId;
                    const bool sameRoom = key == CallKey{ hub, channelId };
                    Removed r = takeOut(call, i, QStringLiteral("left"), !sameDevice);
                    r.atLiveKit = !(sameDevice && sameRoom);
                    removed.push_back(std::move(r));
                }

            // A call of another type under this channel (its change not seen yet): its people go, a call of this type begins.
            auto it = hosted_.find(CallKey{ hub, channelId });
            if (it != hosted_.end() && it->second.type != channel.type) {
                for (std::size_t i = it->second.people.size(); i-- > 0;)
                    removed.push_back(takeOut(it->second, i, QStringLiteral("channel"), true));
                hosted_.erase(it);
                it = hosted_.end();
            }
            if (it == hosted_.end()) {
                Call call;
                call.hub = hub;
                call.channel = channelId;
                call.type = channel.type;
                call.room = room;
                call.key = freshKey();
                it = hosted_.emplace(CallKey{ hub, channelId }, std::move(call)).first;
            }
            it->second.maxStreams = channel.maxStreams;
            it->second.people.push_back(person);
        }
    }
    if (!refusal.isEmpty()) {
        if (who.linkId) calls_.closeHubSlot(who.linkId, person.callId);
        return fail(refusal);
    }
    finish(std::move(removed));

    // Their ticket: the session's id, and for a member here LiveKit's address and a token for what they may send now.
    out.fields.insert(QStringLiteral("callId"), person.callId);
    if (!who.linkId) {
        const qint64 seconds = QDateTime::currentSecsSinceEpoch();
        out.fields.insert(QStringLiteral("url"), liveKit_.clientUrl());
        out.fields.insert(QStringLiteral("token"), liveKit_.joinToken(room, identity, person.granted, true, seconds));
        out.fields.insert(QStringLiteral("expiresAt"), (seconds + LiveKit::kTicketSeconds) * 1000);
        out.fields.insert(QStringLiteral("identity"), identity);
        const QStringList pins = liveKit_.tlsPins();
        if (!pins.isEmpty()) out.fields.insert(QStringLiteral("tlsPins"), QJsonArray::fromStringList(pins));
    }
    return out;
}

void PlexusHubCalls::hostJoined(const Who& who, const QString& hub, const QString& channel, const QString& callId,
                                std::function<void(Outcome)> done) {
    const auto fail = [&done](const QString& error) {
        Outcome o;
        o.error = error;
        done(o);
    };
    if (!plexuscall::isHex32(callId)) return fail(QStringLiteral("INVALID_FORMAT"));
    if (const QString error = admit(who, hub, channel, nullptr); !error.isEmpty()) return fail(error);

    // Their session, from where it was given.
    const CallKey key{ hub, channel };
    QString room, identity;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(key);
        if (it != hosted_.end()) {
            for (const Person& p : it->second.people)
                if (p.is(who.fp, who.userId) && p.callId == callId && p.linkId == who.linkId && (who.linkId || p.deviceId == who.deviceId)) {
                    room = it->second.room;
                    identity = p.identity;
                }
        }
    }
    if (identity.isEmpty()) return fail(QStringLiteral("NO_TICKET"));

    // LiveKit must have them before the key goes: asked on the service's thread, which may wait for it.
    post([this, key, room, identity, callId, done] {
        Outcome o;
        const auto present = liveKit_.participants(room);
        if (!present) {
            o.error = QStringLiteral("VOICE_UNAVAILABLE");
            done(o);
            return;
        }
        if (!present->contains(identity)) {
            o.error = QStringLiteral("NOT_IN_CALL");
            done(o);
            return;
        }

        bool first = false;
        quint8 sources = 0;
        int answeredIndex = -1;
        QString callRoom;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = hosted_.find(key);
            Person* p = nullptr;
            if (it != hosted_.end())
                for (Person& each : it->second.people)
                    if (each.callId == callId) p = &each;
            if (!p) {
                o.error = QStringLiteral("NO_TICKET");
            } else {
                const QByteArray sealed = sealKey(p->signPub, it->second.key);
                if (sealed.isEmpty()) {
                    o.error = QStringLiteral("SERVER_ERROR");
                } else {
                    first = !p->joined;
                    p->joined = true;
                    p->seenMs = steadyMs();
                    sources = sourcesFor(it->second.type, p->state);
                    p->granted = sources;
                    if (p->confirmed != static_cast<int>(sources)) callRoom = it->second.room;
                    answeredIndex = it->second.keyIndex;
                    o.fields = QJsonObject{ {"sealedKey", b64(sealed)}, {"keyIndex", answeredIndex},
                                            {"keySig", b64(keySig(key, callId, answeredIndex, sealed))}, {"members", membersOf(it->second)} };
                }
            }
        }

        // Whatever their token said (minted before a mute, say), LiveKit is told now what they may send, before the key goes.
        if (!callRoom.isEmpty()) applyGrant(key, callId, callRoom, identity, sources);
        done(o);

        // A new key made while the answer was on its way: sent again after it, so the newest is the last they get.
        if (o.error.isEmpty()) {
            bool moved = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const auto it = hosted_.find(key);
                moved = it != hosted_.end() && it->second.keyIndex != answeredIndex;
            }
            if (moved) sendKeys(key, { callId });
        }
        if (first) sendUpdate(key);
    });
}

PlexusHubCalls::Outcome PlexusHubCalls::hostLeave(const Who& who, const QString& hub, const QString& channel) {
    Outcome out;
    if (!plexushub::isId(hub) || !plexushub::isId(channel)) {
        out.error = QStringLiteral("INVALID_FORMAT");
        return out;
    }

    // Leaving needs no right: whoever holds a session of this call, from wherever it was given.
    std::vector<Removed> removed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(CallKey{ hub, channel });
        if (it != hosted_.end()) {
            for (std::size_t i = it->second.people.size(); i-- > 0;) {
                const Person& p = it->second.people[i];
                if (!p.is(who.fp, who.userId) || p.linkId != who.linkId) continue;
                // Another device of a member here is told; a home server ends its own sessions itself.
                const bool tell = !who.linkId && p.deviceId != who.deviceId;
                removed.push_back(takeOut(it->second, i, QStringLiteral("left"), tell));
            }
            if (it->second.people.empty()) hosted_.erase(it);
        }
    }
    if (removed.empty()) {
        out.error = QStringLiteral("NOT_IN_CALL");
        return out;
    }
    finish(std::move(removed));
    return out;
}

PlexusHubCalls::Outcome PlexusHubCalls::hostSet(const Who& who, const QString& hub, const QString& channel, const SetRequest& request) {
    Outcome out;
    const auto fail = [&out](const QString& error) {
        out.error = error;
        return out;
    };
    if (const QString error = admit(who, hub, channel, nullptr); !error.isEmpty()) return fail(error);
    if (!spend(setsPerMember_, whoKey(who.fp, who.userId))) return fail(QStringLiteral("RATE_LIMITED"));

    const CallKey key{ hub, channel };
    std::optional<std::pair<Person, quint8>> regrant;
    QString room;
    bool announce = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(key);
        Person* p = nullptr;
        if (it != hosted_.end())
            for (Person& each : it->second.people)
                if (each.is(who.fp, who.userId) && each.linkId == who.linkId) p = &each;
        if (!p) return fail(QStringLiteral("NOT_IN_CALL"));
        Call& call = it->second;
        const bool voiceChannel = call.type == QLatin1String("voice");

        // Everything checked before anything changes.
        plexushubcall::Participant next = p->state;
        if (request.muted) next.muted = *request.muted;
        if (request.deafened) next.deafened = *request.deafened;
        if (request.voice) {
            if (voiceChannel && !*request.voice) return fail(QStringLiteral("NOT_ALLOWED"));
            next.voice = *request.voice;
        }
        if (request.watching) next.watching = *request.watching;
        if (request.screen) next.screen = *request.screen;
        if (request.camera) next.camera = *request.camera;

        // A screen or camera asked for (protocol 51 in a voice channel, protocol 28 in a streaming one): granted by the host.
        const bool asks = (next.screen && !p->state.screen) || (next.camera && !p->state.camera);
        if (asks) {
            if (!p->joined) return fail(QStringLiteral("NOT_IN_CALL"));
            if (p->state.serverMuted) return fail(QStringLiteral("NOT_ALLOWED"));
            if (voiceChannel) {
                if (next.camera) return fail(QStringLiteral("NOT_ALLOWED"));
                for (const Person& other : call.people)
                    if (!other.is(who.fp, who.userId) && other.state.screen) return fail(QStringLiteral("ROOM_SHARE_TAKEN"));
            } else if (!p->state.live()) {
                int live = 0;
                for (const Person& other : call.people)
                    if (!other.is(who.fp, who.userId) && other.state.live()) ++live;
                if (live >= call.maxStreams) return fail(QStringLiteral("STREAMS_FULL"));
            }
        }

        // A stream's title and its start, while there is one.
        if (next.live() && !p->state.live()) next.liveSince = QDateTime::currentMSecsSinceEpoch();
        if (!next.live()) {
            next.liveSince = 0;
            next.title.clear();
        } else if (request.title) {
            next.title = *request.title;
        }
        p->state = next;

        const quint8 sources = sourcesFor(call.type, p->state);
        if (sources != p->granted) {
            p->granted = sources;
            regrant = std::make_pair(*p, sources);
        }
        room = call.room;
        announce = p->joined;
    }
    if (regrant) grant(key, room, regrant->first, regrant->second);
    if (announce) sendUpdate(key);
    return out;
}

PlexusHubCalls::Outcome PlexusHubCalls::hostModerate(const Who& actor, const QString& hub, const QString& channel, const QString& targetFp,
                                                     uint64_t targetUserId, const QString& action) {
    Outcome out;
    const auto fail = [&out](const QString& error) {
        out.error = error;
        return out;
    };
    if (!validAction(action) || !plexushub::isFp(targetFp) || targetUserId == 0) return fail(QStringLiteral("INVALID_FORMAT"));
    if (const QString error = admit(actor, hub, channel, nullptr); !error.isEmpty()) return fail(error);
    if (!spend(moderatesPerMember_, whoKey(actor.fp, actor.userId))) return fail(QStringLiteral("RATE_LIMITED"));

    // Hub moderators and up, on someone of a lower rank (6a's rule).
    const auto h = hubs_.hostStore_.hub(hub);
    if (!h) return fail(QStringLiteral("NOT_FOUND"));
    if (!mayModerate(hubs_.rankIn(*h, actor.fp, actor.userId), hubs_.rankIn(*h, targetFp, targetUserId))) return fail(QStringLiteral("NOT_ALLOWED"));

    std::vector<Removed> removed;
    std::optional<std::tuple<CallKey, QString, Person, quint8>> regrant;
    std::optional<CallKey> announce;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // A mute is the member's in the hub, not the session's: kept until unmuted, applied to every session they take.
        const QString muted = muteKey(hub, targetFp, targetUserId);
        bool held = false;
        if (action == QLatin1String("mute")) serverMuted_.insert(muted);
        if (action == QLatin1String("unmute")) held = serverMuted_.erase(muted) > 0;

        // Their session: in this channel's call (an unmute anywhere in the hub, or none while a mute is held).
        Call* call = nullptr;
        std::size_t index = 0;
        for (auto& [key, c] : hosted_) {
            if (key.first != hub || (key.second != channel && action != QLatin1String("unmute"))) continue;
            for (std::size_t i = 0; i < c.people.size(); ++i)
                if (c.people[i].is(targetFp, targetUserId)) {
                    call = &c;
                    index = i;
                }
        }
        if (!call) {
            if (action == QLatin1String("mute")) serverMuted_.erase(muted);
            if (!held) return fail(QStringLiteral("NOT_IN_CALL"));
        } else if (action == QLatin1String("disconnect")) {
            removed.push_back(takeOut(*call, index, QStringLiteral("disconnected"), true));
            if (call->people.empty()) hosted_.erase(CallKey{ call->hub, call->channel });
        } else {
            // A moderator's mute takes the microphone and any stream; unmute gives the microphone back.
            Person& p = call->people[index];
            if (action == QLatin1String("mute")) {
                p.state.serverMuted = true;
                p.state.screen = p.state.camera = false;
            } else if (action == QLatin1String("unmute")) {
                p.state.serverMuted = false;
            } else {
                p.state.screen = p.state.camera = false;
            }
            if (!p.state.live()) {
                p.state.liveSince = 0;
                p.state.title.clear();
            }
            const quint8 sources = sourcesFor(call->type, p.state);
            const CallKey key{ call->hub, call->channel };
            if (sources != p.granted || p.confirmed != static_cast<int>(sources)) {
                p.granted = sources;
                regrant = std::make_tuple(key, call->room, p, sources);
            }
            if (p.joined) announce = key;
        }
    }
    if (regrant) grant(std::get<0>(*regrant), std::get<1>(*regrant), std::get<2>(*regrant), std::get<3>(*regrant));
    finish(std::move(removed));
    if (announce) sendUpdate(*announce);

    // Audited on the host, under the account when the moderator is one of its own, else the server, with who did it.
    if (host_.audit)
        host_.audit(actor.linkId ? model::kAuditConsole : actor.userId, model::audit::PlexusHubCallModerate,
                    { {"hub", hub}, {"name", h->name}, {"channel", channel}, {"action", action},
                      {"target", hubs_.nameOf(hub, targetFp, targetUserId)}, {"by", hubs_.nameOf(hub, actor.fp, actor.userId)} });
    return out;
}

PlexusHubCalls::Outcome PlexusHubCalls::hostList(const Who& who, const QString& hub) {
    Outcome out;
    if (const QString error = admit(who, hub, QString(), nullptr); !error.isEmpty()) {
        out.error = error;
        return out;
    }

    QJsonArray calls;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, call] : hosted_) {
            if (key.first != hub) continue;
            const QJsonArray members = membersOf(call);
            if (!members.isEmpty()) calls.append(QJsonObject{ {"channel", key.second}, {"members", members} });
        }
    }
    out.fields.insert(QStringLiteral("calls"), calls);
    return out;
}

void PlexusHubCalls::answerLive(const PlexusHubs::Route& route, const QJsonObject& frame) {
    const QString op = frame.value(QLatin1String("op")).toString();
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    const auto userId = synapsys::json::userIdIn(frame.value(QLatin1String("userId")));
    if (!plexushub::isId(hub) || !plexushub::isId(req)) return;

    QJsonObject answer{ {"hub", hub}, {"op", op + QStringLiteral("Answer")}, {"req", req} };
    const auto send = [this, route, answer](const QString& error, const QJsonObject& fields = {}) {
        QJsonObject out = answer;
        if (!error.isEmpty()) out.insert(QStringLiteral("error"), error);
        else
            for (auto it = fields.begin(); it != fields.end(); ++it) out.insert(it.key(), it.value());
        links_.sendHubLive(route.linkId, out);
    };
    if (!userId) return send(QStringLiteral("INVALID_FORMAT"));

    // Within the member server's budget for all of it.
    if (!spend(opsPerServer_, route.fp)) return send(QStringLiteral("RATE_LIMITED"));

    const QString channel = frame.value(QLatin1String("channel")).toString();
    Who who{ route.fp, *userId, route.linkId, QString(), QString(), route.key };
    const bool needsChannel = op != QLatin1String("callList");
    if (needsChannel && !plexushub::isId(channel)) return send(QStringLiteral("INVALID_FORMAT"));

    if (op == QLatin1String("callTicket")) {
        const QJsonValue voice = frame.value(QLatin1String("voice"));
        const auto slot = plexuscall::hex32In(frame.value(QLatin1String("slot")));
        if (!slot || (!voice.isUndefined() && !voice.isBool())) return send(QStringLiteral("INVALID_FORMAT"));

        // This server hosts calls, and that server relays its member's media: else there is no way in.
        if (!hosts() || !peerRelays(route.linkId)) return send(QStringLiteral("NOT_SUPPORTED"));
        who.slot = *slot;
        const Outcome o = hostTicket(who, hub, channel, voice.toBool(true));
        return send(o.error, o.fields);
    }
    if (op == QLatin1String("callJoined")) {
        const auto callId = plexuscall::hex32In(frame.value(QLatin1String("callId")));
        if (!callId) return send(QStringLiteral("INVALID_FORMAT"));
        if (!spend(readsPerMember_, whoKey(route.fp, *userId))) return send(QStringLiteral("RATE_LIMITED"));
        hostJoined(who, hub, channel, *callId, [send](const Outcome& o) { send(o.error, o.fields); });
        return;
    }
    if (op == QLatin1String("callLeave")) {
        const Outcome o = hostLeave(who, hub, channel);
        return send(o.error, o.fields);
    }
    if (op == QLatin1String("callSet")) {
        QString why;
        const auto request = SetRequest::parse(frame, &why);
        if (!request) return send(why);
        const Outcome o = hostSet(who, hub, channel, *request);
        return send(o.error, o.fields);
    }
    if (op == QLatin1String("callModerate")) {
        const QJsonObject target = frame.value(QLatin1String("target")).toObject();
        const auto targetId = synapsys::json::userIdIn(target.value(QLatin1String("userId")));
        if (!targetId) return send(QStringLiteral("INVALID_FORMAT"));
        const Outcome o = hostModerate(who, hub, channel, target.value(QLatin1String("fp")).toString(), *targetId,
                                       frame.value(QLatin1String("action")).toString());
        return send(o.error, o.fields);
    }
    if (op == QLatin1String("callList")) {
        if (!spend(readsPerMember_, whoKey(route.fp, *userId))) return send(QStringLiteral("RATE_LIMITED"));
        const Outcome o = hostList(who, hub);
        return send(o.error, o.fields);
    }
    send(QStringLiteral("INVALID_FORMAT"));
}

// --- The host: people in and out ---------------------------------------------------------------------------------

PlexusHubCalls::Removed PlexusHubCalls::takeOut(Call& call, std::size_t i, const QString& reason, bool tell) {
    Removed r;
    r.call = CallKey{ call.hub, call.channel };
    r.room = call.room;
    r.person = call.people[i];
    r.reason = reason;
    r.tell = tell;
    call.people.erase(call.people.begin() + static_cast<std::ptrdiff_t>(i));
    return r;
}

void PlexusHubCalls::removeWhere(const std::function<bool(const Call&, const Person&)>& matches, const QString& reason, bool tell) {
    std::vector<Removed> removed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = hosted_.begin(); it != hosted_.end();) {
            for (std::size_t i = it->second.people.size(); i-- > 0;)
                if (matches(it->second, it->second.people[i])) removed.push_back(takeOut(it->second, i, reason, tell));
            if (it->second.people.empty()) it = hosted_.erase(it);
            else ++it;
        }
    }
    finish(std::move(removed));
}

void PlexusHubCalls::finish(std::vector<Removed> removed) {
    if (removed.empty()) return;

    std::set<CallKey> changed;
    for (const Removed& r : removed) {
        // The session's tunnel closed (another server's member), LiveKit told, the person told when they did not ask.
        if (r.person.linkId) calls_.closeHubSlot(r.person.linkId, r.person.callId);
        if (r.atLiveKit) {
            const QString room = r.room;
            const QString identity = r.person.identity;
            post([this, room, identity] { liveKit_.remove(room, identity); });
        }
        if (r.tell) sendEnded(r.call.first, r.call.second, r.person, r.reason);
        if (r.person.joined) changed.insert(r.call);
    }

    // Whoever stays gets a new key the one who left never held; everyone sees who is in it now.
    for (const CallKey& key : changed) {
        rotateKey(key);
        sendUpdate(key);
    }
}

void PlexusHubCalls::rotateKey(const CallKey& key) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(key);
        if (it == hosted_.end()) return;
        it->second.key = freshKey();
        it->second.keyIndex = (it->second.keyIndex + 1) % kKeyRingSize;
    }
    sendKeys(key);
}

void PlexusHubCalls::sendKeys(const CallKey& key, const QSet<QString>& only) {
    std::vector<std::pair<Person, QByteArray>> sealed;
    int keyIndex = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(key);
        if (it == hosted_.end()) return;
        keyIndex = it->second.keyIndex;
        for (const Person& p : it->second.people) {
            if (!p.joined || (!only.isEmpty() && !only.contains(p.callId))) continue;
            const QByteArray s = sealKey(p.signPub, it->second.key);
            if (!s.isEmpty()) sealed.emplace_back(p, s);
        }
    }

    // Each one's own sealing, signed by this server for that session: to their device here, or in one frame per member server,
    // each naming its session.
    std::map<quint64, QJsonArray> byLink;
    for (const auto& [p, s] : sealed) {
        const QString sig = b64(keySig(key, p.callId, keyIndex, s));
        if (p.linkId) {
            byLink[p.linkId].append(QJsonObject{ {"userId", QString::number(p.state.userId)}, {"callId", p.callId}, {"sealedKey", b64(s)},
                                                 {"keySig", sig} });
        } else if (host_.toDevice) {
            host_.toDevice(p.state.userId, p.deviceId, MAGIC_HUB_CALL_KEY, 0,
                           { {"hostFp", QString()}, {"hub", key.first}, {"channel", key.second}, {"callId", p.callId}, {"sealedKey", b64(s)},
                             {"keyIndex", keyIndex}, {"keySig", sig} });
        }
    }
    for (const auto& [linkId, keys] : byLink)
        links_.sendHubLive(linkId, QJsonObject{ {"hub", key.first}, {"op", "callKey"}, {"channel", key.second}, {"keyIndex", keyIndex}, {"keys", keys} });
}

void PlexusHubCalls::sendUpdate(const CallKey& key) {
    QJsonArray members;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hosted_.find(key);
        if (it != hosted_.end()) members = membersOf(it->second);
    }
    const QString& hub = key.first;
    plexushub::HostStore& store = hubs_.hostStore_;

    // The hub's joined members here, and every member server up for its own.
    if (host_.toAccounts) {
        QSet<uint64_t> joined;
        for (const uint64_t u : store.memberIdsOf(hub, hubs_.ownFp())) joined.insert(u);
        if (!joined.isEmpty())
            host_.toAccounts(joined, MAGIC_HUB_CALL_UPDATE, { {"hostFp", QString()}, {"hub", hub}, {"channel", key.second}, {"members", members} });
    }
    const QJsonObject live{ {"hub", hub}, {"op", "callUpdate"}, {"channel", key.second}, {"members", members} };
    for (const plexushub::ServerRow& r : store.servers(hub)) {
        if (r.state != QLatin1String("member")) continue;
        const auto route = hubs_.routeByFp(r.fp);
        if (route && route->up && route->hub) links_.sendHubLive(route->linkId, live);
    }
}

void PlexusHubCalls::sendEnded(const QString& hub, const QString& channel, const Person& person, const QString& reason) {
    if (person.linkId) {
        links_.sendHubLive(person.linkId, QJsonObject{ {"hub", hub}, {"op", "callEnded"}, {"channel", channel}, {"reason", reason},
                                                       {"ended", QJsonArray{ QJsonObject{ {"userId", QString::number(person.state.userId)},
                                                                                         {"callId", person.callId} } }} });
        return;
    }
    if (host_.toDevice)
        host_.toDevice(person.state.userId, person.deviceId, MAGIC_HUB_CALL_ENDED, 0,
                       { {"hostFp", QString()}, {"hub", hub}, {"channel", channel}, {"callId", person.callId}, {"reason", reason} });
}

QByteArray PlexusHubCalls::keySig(const CallKey& key, const QString& callId, int keyIndex, const QByteArray& sealed) const {
    return hubs_.identity_.sign(keyMessage(hubs_.ownKey_, key.first, key.second, callId, keyIndex, sealed));
}

void PlexusHubCalls::grant(const CallKey& key, const QString& room, const Person& person, quint8 sources) {
    // The next tokens (another server's member mints one per connection), and LiveKit now, by the identity it knows them by.
    if (person.linkId) calls_.setHubSlotSources(person.linkId, person.callId, sources);
    const QString identity = person.identity;
    const QString callId = person.callId;
    post([this, key, callId, room, identity, sources] { applyGrant(key, callId, room, identity, sources); });
}

void PlexusHubCalls::applyGrant(const CallKey& key, const QString& callId, const QString& room, const QString& identity, quint8 sources) {
    // Not there yet, or no answer: nothing is confirmed, so the join applies it, and the sweep tries again while they are there.
    if (liveKit_.updatePermissions(room, identity, sources, true) != LiveKit::Change::Applied) return;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = hosted_.find(key);
    if (it == hosted_.end()) return;
    for (Person& p : it->second.people)
        if (p.callId == callId && p.granted == sources) p.confirmed = sources;
}

QJsonArray PlexusHubCalls::membersOf(const Call& call) const {
    // Watching a screen means something only while one is shared.
    bool shared = false;
    for (const Person& p : call.people) shared = shared || (p.joined && p.state.screen);

    QJsonArray out;
    for (const Person& p : call.people) {
        if (!p.joined) continue;
        plexushubcall::Participant shown = p.state;
        if (!shared || call.type != QLatin1String("voice")) shown.watching = false;
        out.append(shown.json());
    }
    return out;
}

void PlexusHubCalls::memberOut(const QString& hub, const QString& fp, uint64_t userId, const QString& reason) {
    if (stopped_.load()) return;
    if (reason == QLatin1String("banned")) {
        // A ban ends a mute with the membership; an unbanned member comes back unmuted.
        std::lock_guard<std::mutex> lock(mutex_);
        serverMuted_.erase(muteKey(hub, fp, userId));
    }
    removeWhere([&](const Call& c, const Person& p) { return c.hub == hub && p.is(fp, userId); }, reason, true);
}

void PlexusHubCalls::serverOut(const QString& hub, const QString& fp) {
    if (stopped_.load()) return;
    removeWhere([&](const Call& c, const Person& p) { return c.hub == hub && p.state.fp == fp; }, QStringLiteral("left"), true);
}

void PlexusHubCalls::channelGone(const QString& hub, const QString& channel) {
    if (stopped_.load()) return;
    removeWhere([&](const Call& c, const Person&) { return c.hub == hub && c.channel == channel; }, QStringLiteral("channel"), true);
}

void PlexusHubCalls::channelSettings(const QString& hub, const QString& channel, int maxStreams) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = hosted_.find(CallKey{ hub, channel });
    if (it != hosted_.end()) it->second.maxStreams = std::clamp(maxStreams, 1, plexushub::kMaxStreamsCeiling);
}

void PlexusHubCalls::hubGone(const QString& hub, const QString& reason, bool keepMutes) {
    if (stopped_.load()) return;
    if (!keepMutes) {
        std::lock_guard<std::mutex> lock(mutex_);
        const QString prefix = hub + QLatin1Char(':');
        for (auto it = serverMuted_.lower_bound(prefix); it != serverMuted_.end() && it->startsWith(prefix);) it = serverMuted_.erase(it);
    }
    removeWhere([&](const Call& c, const Person&) { return c.hub == hub; }, reason, true);
}

void PlexusHubCalls::cardChanged(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& signPub) {
    if (stopped_.load() || signPub.size() != crypto_sign_PUBLICKEYBYTES) return;

    // The key the call's key is sealed to from now on; a new call key, so the one sealed to the old key opens nothing new.
    std::vector<CallKey> rotate;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [key, call] : hosted_) {
            if (key.first != hub) continue;
            for (Person& p : call.people) {
                if (!p.is(fp, userId) || p.signPub == signPub) continue;
                p.signPub = signPub;
                if (p.joined) rotate.push_back(key);
            }
        }
    }
    // On the service's thread: this may run under the hubs' act lock, and sending waits for nothing there.
    for (const CallKey& key : rotate) post([this, key] { rotateKey(key); });
}

// --- Home: a member's sessions of hub calls hosted elsewhere -----------------------------------------------------

bool PlexusHubCalls::hostOffersCalls(quint64 linkId) const {
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId == linkId) return !p.blocked && p.calls && p.media.host;
    return false;
}

bool PlexusHubCalls::peerRelays(quint64 linkId) const {
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId == linkId) return !p.blocked && p.calls && p.media.relay;
    return false;
}

void PlexusHubCalls::homeTicket(uint64_t userId, const QString& deviceId, const PlexusHubs::Route& route, const QString& hub,
                                const QString& channel, bool voice, Reply reply) {
    const QJsonObject named = naming(route.fp, hub, channel);

    // A hub this server takes part in, its member joined; the host up, hosting calls, and a relay here for the media.
    const auto taken = hubs_.localStore_.taken(route.linkId, hub);
    if (!taken || taken->state != QLatin1String("member")) return respond(reply, named, QStringLiteral("NOT_FOUND"));
    const auto member = hubs_.localStore_.member(route.linkId, hub, userId);
    if (!member || member->state != QLatin1String("joined")) return respond(reply, named, QStringLiteral("NOT_MEMBER"));
    if (!hostOffersCalls(route.linkId) || !calls_.relays()) return respond(reply, named, QStringLiteral("NOT_SUPPORTED"));
    if (!route.up) return respond(reply, named, QStringLiteral("HOST_OFFLINE"));
    if (!spend(ticketsPerMember_, whoKey(hubs_.ownFp(), userId))) return respond(reply, named, QStringLiteral("RATE_LIMITED"));

    // Each answer mints a relay credential that lives for hours: spent first from the member's one budget of them, the
    // same as for calls with one person (PlexusCalls::spendRelayTicket()).
    if (!calls_.spendRelayTicket(userId)) return respond(reply, named, QStringLiteral("RATE_LIMITED"));

    // Within the caps, counting what waits for the host; the member's own session makes way when the answer comes.
    Pending p;
    p.linkId = route.linkId;
    p.op = QStringLiteral("callTicket");
    p.userId = userId;
    p.deviceId = deviceId;
    p.hostFp = route.fp;
    p.hub = hub;
    p.channel = channel;
    p.slot = plexuscall::randomHex32();
    p.deadlineMs = steadyMs() + plexushub::kLiveTimeoutMs;
    p.reply = reply;
    const QString req = plexushub::newId();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        int onLink = 0, total = 0, ofMember = 0;
        for (const auto& [key, h] : homes_) {
            if (h.member == userId) continue;
            ++total;
            if (h.linkId == route.linkId) ++onLink;
        }
        for (const auto& [id, w] : pending_) {
            if (w.userId == userId) ++ofMember;
            if (w.op != QLatin1String("callTicket") || w.userId == userId) continue;
            ++total;
            if (w.linkId == route.linkId) ++onLink;
        }
        if (onLink >= config_.sessionsPerLink || total >= kMaxSessionsPerServer) return respond(reply, named, QStringLiteral("CALLS_FULL"));
        if (ofMember >= kMaxPendingPerMember || static_cast<int>(pending_.size()) >= kMaxPendingTotal)
            return respond(reply, named, QStringLiteral("RATE_LIMITED"));
        pending_[req] = p;
    }

    const QJsonObject frame{ {"hub", hub}, {"op", "callTicket"}, {"req", req}, {"userId", QString::number(userId)}, {"channel", channel},
                             {"voice", voice}, {"slot", p.slot} };
    if (!links_.sendHubLive(route.linkId, frame)) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.erase(req);
        }
        respond(reply, named, QStringLiteral("HOST_OFFLINE"));
    }
}

void PlexusHubCalls::forward(const QString& op, uint64_t userId, const QString& deviceId, const QString& hostFp, const QString& hub,
                             const QString& channel, QJsonObject fields, Reply reply, const QString& callId) {
    const QJsonObject named = naming(hostFp, hub, channel);
    const auto route = hubs_.routeByFp(hostFp);
    if (!route) return respond(reply, named, QStringLiteral("NOT_LINKED"));
    if (!route->hub) return respond(reply, named, QStringLiteral("NOT_SUPPORTED"));
    const auto member = hubs_.localStore_.member(route->linkId, hub, userId);
    if (!member || member->state != QLatin1String("joined")) return respond(reply, named, QStringLiteral("NOT_MEMBER"));
    if (!route->up) return respond(reply, named, QStringLiteral("HOST_OFFLINE"));

    // Within the member's budgets here too, so a device cannot spend the link's.
    RateLimiter& budget = op == QLatin1String("callSet") ? setsPerMember_ : op == QLatin1String("callModerate") ? moderatesPerMember_ : readsPerMember_;
    if (!spend(budget, whoKey(hubs_.ownFp(), userId))) return respond(reply, named, QStringLiteral("RATE_LIMITED"));

    Pending p;
    p.linkId = route->linkId;
    p.op = op;
    p.userId = userId;
    p.deviceId = deviceId;
    p.hostFp = hostFp;
    p.hub = hub;
    p.channel = channel;
    p.callId = callId;
    p.deadlineMs = steadyMs() + plexushub::kLiveTimeoutMs;
    p.reply = reply;
    const QString req = plexushub::newId();
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // A join is this device's session's, and no other's.
        if (op == QLatin1String("callJoined")) {
            const auto it = homes_.find(std::make_pair(route->linkId, callId));
            if (it == homes_.end() || it->second.member != userId || it->second.deviceId != deviceId || it->second.hub != hub
                || it->second.channel != channel)
                return respond(reply, named, QStringLiteral("NO_TICKET"));
        }
        int ofMember = 0;
        for (const auto& [id, w] : pending_) ofMember += w.userId == userId ? 1 : 0;
        if (ofMember >= kMaxPendingPerMember || static_cast<int>(pending_.size()) >= kMaxPendingTotal)
            return respond(reply, named, QStringLiteral("RATE_LIMITED"));
        pending_[req] = p;
    }

    fields.insert(QStringLiteral("hub"), hub);
    fields.insert(QStringLiteral("op"), op);
    fields.insert(QStringLiteral("req"), req);
    fields.insert(QStringLiteral("userId"), QString::number(userId));
    if (!channel.isEmpty()) fields.insert(QStringLiteral("channel"), channel);
    if (!links_.sendHubLive(route->linkId, fields)) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.erase(req);
        }
        respond(reply, named, QStringLiteral("HOST_OFFLINE"));
    }
}

void PlexusHubCalls::takeAnswer(const PlexusHubs::Route& route, const QJsonObject& frame) {
    const QString req = frame.value(QLatin1String("req")).toString();
    const QString op = frame.value(QLatin1String("op")).toString();
    if (!plexushub::isId(req)) return;

    // Only the answer to a request of this server's, on the link it went over, of the kind it asked.
    Pending p;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.find(req);
        if (it == pending_.end() || it->second.linkId != route.linkId || op != it->second.op + QStringLiteral("Answer")) return;
        p = it->second;
        pending_.erase(it);
    }
    const QJsonObject named = naming(p.hostFp, p.hub, p.channel);
    if (frame.contains(QLatin1String("error"))) return respond(p.reply, named, passedError(frame.value(QLatin1String("error")).toString()));
    const auto hidden = [this](const QString& fp, uint64_t userId) { return hubs_.hidden(fp, userId); };

    if (p.op == QLatin1String("callTicket")) {
        const auto callId = plexuscall::hex32In(frame.value(QLatin1String("callId")));
        if (!callId) return respond(p.reply, named, QStringLiteral("CALL_UNAVAILABLE"));

        // One hub call per member: a session before this one ends (its device told), then this device's tunnel and relay open.
        std::vector<Home> before;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto it = homes_.begin(); it != homes_.end();) {
                if (it->second.member == p.userId) {
                    before.push_back(it->second);
                    it = homes_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        endHomes(before, QStringLiteral("left"), p.deviceId);

        QJsonObject relay;
        qint64 expiresAtMs = 0;
        if (!calls_.openHubHome(route.linkId, p.userId, p.deviceId, *callId, route.fp, &relay, &expiresAtMs))
            return respond(p.reply, named, QStringLiteral("CALL_UNAVAILABLE"));
        Home h;
        h.linkId = route.linkId;
        h.hostFp = route.fp;
        h.hub = p.hub;
        h.channel = p.channel;
        h.member = p.userId;
        h.deviceId = p.deviceId;
        h.callId = *callId;
        h.expiresAtMs = expiresAtMs;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            homes_[std::make_pair(route.linkId, *callId)] = h;
        }

        // The identity the host knows the device by: the store key its client names this server's people by, and the slot.
        const QString identity = plexuscall::remoteIdentity(plexuscall::serverTag(hubs_.ownKey_), p.userId, p.slot);
        return respond(p.reply, named, QString(), { {"callId", *callId}, {"tunnel", true}, {"relay", relay},
                                                    {"expiresAt", static_cast<double>(expiresAtMs)}, {"identity", identity} });
    }

    if (p.op == QLatin1String("callJoined")) {
        // Passed on unread, and only as the host signed it for this session (the client checks it again).
        const auto sealed = sealedIn(frame.value(QLatin1String("sealedKey")));
        const auto keyIndex = plexushub::countIn(frame.value(QLatin1String("keyIndex")), kKeyRingSize - 1);
        const auto members = participantsIn(frame.value(QLatin1String("members")));
        const QString sig = frame.value(QLatin1String("keySig")).toString();
        if (!sealed || !keyIndex || !members
            || !keySigned(route.key, p.hub, p.channel, p.callId, *keyIndex, QByteArray::fromBase64(sealed->toLatin1()),
                          QByteArray::fromBase64(sig.left(128).toLatin1())))
            return respond(p.reply, named, QStringLiteral("CALL_UNAVAILABLE"));
        return respond(p.reply, named, QString(), { {"sealedKey", *sealed}, {"keyIndex", *keyIndex}, {"keySig", sig},
                                                    {"members", visible(*members, hidden)} });
    }

    if (p.op == QLatin1String("callList")) {
        const QJsonValue calls = frame.value(QLatin1String("calls"));
        if (!calls.isArray() || calls.toArray().size() > plexushub::kMaxChannels) return respond(p.reply, named, QStringLiteral("CALL_UNAVAILABLE"));
        QJsonArray out;
        for (const QJsonValue& v : calls.toArray()) {
            const QString channel = v.toObject().value(QLatin1String("channel")).toString();
            const auto members = participantsIn(v.toObject().value(QLatin1String("members")));
            if (!plexushub::isId(channel) || !members) return respond(p.reply, named, QStringLiteral("CALL_UNAVAILABLE"));
            const QJsonArray shown = visible(*members, hidden);
            if (!shown.isEmpty()) out.append(QJsonObject{ {"channel", channel}, {"members", shown} });
        }
        return respond(p.reply, named, QString(), { {"calls", out} });
    }

    // callSet, callModerate: done.
    respond(p.reply, named, QString());
}

void PlexusHubCalls::onUpdate(const PlexusHubs::Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString channel = frame.value(QLatin1String("channel")).toString();
    const auto members = participantsIn(frame.value(QLatin1String("members")));
    if (!plexushub::isId(hub) || !plexushub::isId(channel) || !members) return;

    // Only from the host of a hub this server takes part in, only to its members who joined; nobody its operator blocked (E5).
    const auto taken = hubs_.localStore_.taken(route.linkId, hub);
    if (!taken || taken->state != QLatin1String("member") || !host_.toAccounts) return;
    QSet<uint64_t> joined;
    for (const plexushub::LocalMember& m : hubs_.localStore_.members(route.linkId, hub))
        if (m.state == QLatin1String("joined")) joined.insert(m.userId);
    if (joined.isEmpty()) return;
    const QJsonArray shown = visible(*members, [this](const QString& fp, uint64_t userId) { return hubs_.hidden(fp, userId); });
    host_.toAccounts(joined, MAGIC_HUB_CALL_UPDATE, { {"hostFp", route.fp}, {"hub", hub}, {"channel", channel}, {"members", shown} });
}

void PlexusHubCalls::onKey(const PlexusHubs::Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString channel = frame.value(QLatin1String("channel")).toString();
    const auto keyIndex = plexushub::countIn(frame.value(QLatin1String("keyIndex")), kKeyRingSize - 1);
    const QJsonValue keys = frame.value(QLatin1String("keys"));
    if (!plexushub::isId(hub) || !plexushub::isId(channel) || !keyIndex || !keys.isArray() || keys.toArray().size() > kMaxListed) return;

    // Each sealed key to the one device that holds the session it names, nobody else's.
    // Each signed by the host for its session (checked here too, so nothing else is carried).
    struct Delivery {
        Home home;
        QString sealed;
        QString sig;
    };
    std::vector<Delivery> deliver;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const QJsonValue& v : keys.toArray()) {
            const QJsonObject o = v.toObject();
            const auto userId = synapsys::json::userIdIn(o.value(QLatin1String("userId")));
            const auto callId = plexuscall::hex32In(o.value(QLatin1String("callId")));
            const auto sealed = sealedIn(o.value(QLatin1String("sealedKey")));
            const QString sig = o.value(QLatin1String("keySig")).toString();
            if (!userId || !callId || !sealed
                || !keySigned(route.key, hub, channel, *callId, *keyIndex, QByteArray::fromBase64(sealed->toLatin1()),
                              QByteArray::fromBase64(sig.left(128).toLatin1())))
                continue;
            const auto it = homes_.find(std::make_pair(route.linkId, *callId));
            if (it == homes_.end() || it->second.member != *userId || it->second.hub != hub || it->second.channel != channel) continue;
            deliver.push_back(Delivery{ it->second, *sealed, sig });
        }
    }
    if (!host_.toDevice) return;
    for (const Delivery& d : deliver)
        host_.toDevice(d.home.member, d.home.deviceId, MAGIC_HUB_CALL_KEY, 0,
                       { {"hostFp", route.fp}, {"hub", hub}, {"channel", channel}, {"callId", d.home.callId}, {"sealedKey", d.sealed},
                         {"keyIndex", *keyIndex}, {"keySig", d.sig} });
}

void PlexusHubCalls::onEnded(const PlexusHubs::Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString channel = frame.value(QLatin1String("channel")).toString();
    QString reason = frame.value(QLatin1String("reason")).toString();
    const QJsonValue ended = frame.value(QLatin1String("ended"));
    if (!plexushub::isId(hub) || !plexushub::isId(channel) || !ended.isArray() || ended.toArray().size() > kMaxListed) return;
    if (!validEndReason(reason)) reason = QStringLiteral("host");

    // Only the sessions it names, of this link's host, in that call.
    std::vector<Home> ending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const QJsonValue& v : ended.toArray()) {
            const auto userId = synapsys::json::userIdIn(v.toObject().value(QLatin1String("userId")));
            const auto callId = plexuscall::hex32In(v.toObject().value(QLatin1String("callId")));
            if (!userId || !callId) continue;
            const auto it = homes_.find(std::make_pair(route.linkId, *callId));
            if (it == homes_.end() || it->second.member != *userId || it->second.hub != hub || it->second.channel != channel) continue;
            ending.push_back(it->second);
            homes_.erase(it);
        }
    }
    endHomes(ending, reason);
}

void PlexusHubCalls::endHomes(const std::vector<Home>& homes, const QString& reason, const QString& quietDevice) {
    for (const Home& h : homes) {
        calls_.closeHubHome(h.linkId, h.callId);
        if (host_.toDevice && (quietDevice.isEmpty() || h.deviceId != quietDevice))
            host_.toDevice(h.member, h.deviceId, MAGIC_HUB_CALL_ENDED, 0,
                           { {"hostFp", h.hostFp}, {"hub", h.hub}, {"channel", h.channel}, {"callId", h.callId}, {"reason", reason} });
    }
}

void PlexusHubCalls::homeGone(quint64 linkId, const QString& hub, uint64_t userId, const QString& reason) {
    if (stopped_.load()) return;
    std::vector<Home> ending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = homes_.begin(); it != homes_.end();) {
            const Home& h = it->second;
            if (h.linkId == linkId && h.hub == hub && (userId == 0 || h.member == userId)) {
                ending.push_back(h);
                it = homes_.erase(it);
            } else {
                ++it;
            }
        }
    }
    endHomes(ending, reason);
}

// --- The hub lane, hooks, the thread -----------------------------------------------------------------------------

void PlexusHubCalls::onLive(quint64 linkId, const QJsonObject& frame) {
    if (stopped_.load()) return;
    const auto route = hubs_.routeById(linkId);
    if (!route || !route->hub) return;

    const QString op = frame.value(QLatin1String("op")).toString();
    static const QStringList asks{ QStringLiteral("callTicket"), QStringLiteral("callJoined"), QStringLiteral("callLeave"),
                                   QStringLiteral("callSet"), QStringLiteral("callModerate"), QStringLiteral("callList") };
    if (asks.contains(op)) answerLive(*route, frame);
    else if (op.endsWith(QLatin1String("Answer")) && asks.contains(op.chopped(6))) takeAnswer(*route, frame);
    else if (op == QLatin1String("callUpdate")) onUpdate(*route, frame);
    else if (op == QLatin1String("callKey")) onKey(*route, frame);
    else if (op == QLatin1String("callEnded")) onEnded(*route, frame);
}

void PlexusHubCalls::onLinkCut(quint64 linkId) {
    // Removed, blocked, paused or another server now: its people's sessions here end at once (nobody there to tell), and this
    // server's members' sessions of calls hosted there.
    removeWhere([linkId](const Call&, const Person& p) { return p.linkId == linkId; }, QStringLiteral("link"), false);

    std::vector<Home> ending;
    std::vector<Pending> waiting;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = homes_.begin(); it != homes_.end();) {
            if (it->second.linkId == linkId) {
                ending.push_back(it->second);
                it = homes_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->second.linkId == linkId) {
                waiting.push_back(it->second);
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
    }
    endHomes(ending, QStringLiteral("link"));
    for (const Pending& p : waiting) respond(p.reply, naming(p.hostFp, p.hub, p.channel), QStringLiteral("HOST_OFFLINE"));
}

void PlexusHubCalls::post(Job job) {
    {
        std::lock_guard<std::mutex> lock(jobsMutex_);
        jobs_.push_back(std::move(job));
    }
    jobsCv_.notify_all();
}

void PlexusHubCalls::loop() {
    while (running_.load()) {
        std::vector<Job> jobs;
        {
            std::unique_lock<std::mutex> lock(jobsMutex_);
            jobsCv_.wait_for(lock, std::chrono::milliseconds(500), [this] { return !jobs_.empty() || !running_.load(); });
            jobs.swap(jobs_);
        }
        if (!running_.load()) break;

        for (Job& job : jobs) {
            try {
                job();
            } catch (const std::exception& e) {
                qWarning() << "plexus hub calls: a job failed:" << e.what();
            }
        }

        try {
            const qint64 now = steadyMs();
            timers(now);
            if (now - lastSweepMs_ >= sweepMs()) {
                lastSweepMs_ = now;
                sweep(now);
            }

            // LiveKit's own list of rooms, at the start and now and then: people a restart forgot are taken out too.
            if (hosts() && (lastRoomListMs_ < 0 || now - lastRoomListMs_ >= roomListMs())) {
                lastRoomListMs_ = now;
                sweepRooms();
            }
        } catch (const std::exception& e) {
            qWarning() << "plexus hub calls: the sweep failed:" << e.what();
        }
    }
}

void PlexusHubCalls::timers(qint64 now) {
    std::map<quint64, bool> up;
    for (const PlexusLinks::Peer& p : links_.peers()) up[p.linkId] = p.up && !p.blocked;
    const qint64 wall = QDateTime::currentMSecsSinceEpoch();

    std::vector<Pending> late;
    std::vector<std::pair<Home, QString>> ending;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // Requests the host never answered.
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (now >= it->second.deadlineMs) {
                late.push_back(it->second);
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }

        // This server's members' sessions: the host away too long (V4), or the relay's credentials run out.
        for (auto it = homes_.begin(); it != homes_.end();) {
            Home& h = it->second;
            const bool linkUp = up.count(h.linkId) && up[h.linkId];
            if (linkUp) h.linkDownSinceMs = 0;
            else if (h.linkDownSinceMs == 0) h.linkDownSinceMs = now;

            QString reason;
            if (wall >= h.expiresAtMs) reason = QStringLiteral("time");
            else if (!linkUp && now - h.linkDownSinceMs > linkDownMs()) reason = QStringLiteral("host");
            if (!reason.isEmpty()) {
                ending.emplace_back(h, reason);
                it = homes_.erase(it);
            } else {
                ++it;
            }
        }

        // People of a member server whose link stayed down: noted here, taken out below.
        for (auto& [key, call] : hosted_)
            for (Person& p : call.people) {
                if (!p.linkId) continue;
                const bool linkUp = up.count(p.linkId) && up[p.linkId];
                if (linkUp) p.linkDownSinceMs = 0;
                else if (p.linkDownSinceMs == 0) p.linkDownSinceMs = now;
            }
    }

    for (const Pending& p : late) respond(p.reply, naming(p.hostFp, p.hub, p.channel), QStringLiteral("HOST_OFFLINE"));
    for (const auto& [h, reason] : ending) endHomes({ h }, reason);
    const qint64 limit = linkDownMs();
    removeWhere([now, limit](const Call&, const Person& p) { return p.linkId && p.linkDownSinceMs > 0 && now - p.linkDownSinceMs > limit; },
                QStringLiteral("link"), false);
}

void PlexusHubCalls::sweep(qint64 now) {
    struct Snapshot {
        CallKey key;
        QString type;
        QString room;
        std::vector<Person> people;
    };
    std::vector<Snapshot> calls;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, call] : hosted_) calls.push_back(Snapshot{ key, call.type, call.room, call.people });
    }
    plexushub::HostStore& store = hubs_.hostStore_;

    for (const Snapshot& s : calls) {
        if (stopped_.load()) return;

        // The channel must still be there, holding a call of this kind. A database that does not answer ends nothing: the call
        // is looked at again at the next sweep.
        bool ok = true;
        const auto hub = store.hub(s.key.first, &ok);
        if (!ok) continue;
        const auto channel = hub ? store.channel(s.key.first, s.key.second, &ok) : std::nullopt;
        if (!ok) continue;
        if (!channel || channel->type != s.type) {
            channelGone(s.key.first, s.key.second);
            continue;
        }

        // Each one still in the hub (as the hooks say at once; this is the backstop), within the time, and at LiveKit.
        const auto present = liveKit_.participants(s.room);
        std::map<QString, QString> leaving;   // callId -> reason
        std::set<QString> seen;
        for (const Person& p : s.people) {
            // Each read must answer; one that fails leaves the person as they are until the next sweep.
            const auto banned = store.banned(s.key.first, p.state.fp, p.state.userId);
            bool memberOk = true, rowOk = true;
            const auto member = banned ? store.member(s.key.first, p.state.fp, p.state.userId, &memberOk) : std::nullopt;
            const auto row = banned && memberOk && p.linkId ? store.server(s.key.first, p.state.fp, &rowOk) : std::nullopt;
            if (!banned || !memberOk || !rowOk) continue;

            QString reason;
            if (*banned || hubs_.hidden(p.state.fp, p.state.userId)) {
                reason = QStringLiteral("banned");
            } else if (!member || member->left) {
                reason = QStringLiteral("left");
            } else if (p.linkId) {
                if (!row || row->state != QLatin1String("member")) reason = QStringLiteral("left");
                else if (now - p.startedMs > static_cast<qint64>(config_.maxHours) * 3600 * 1000) reason = QStringLiteral("time");
            }
            if (reason.isEmpty() && present) {
                if (present->contains(p.identity)) seen.insert(p.callId);
                else if (now - std::max(p.ticketMs, p.seenMs) > absentMs()) reason = QStringLiteral("left");
            }
            if (!reason.isEmpty()) leaving[p.callId] = reason;
        }

        // Applied to whoever is still the same session; those LiveKit has are seen now, and told again what they may send
        // when LiveKit never confirmed it (it was not there, or did not answer).
        std::vector<Removed> removed;
        std::set<QString> held;
        std::vector<std::tuple<QString, QString, quint8>> reassert;   // callId, identity, sources
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = hosted_.find(s.key);
            if (it != hosted_.end()) {
                for (std::size_t i = it->second.people.size(); i-- > 0;) {
                    Person& p = it->second.people[i];
                    const auto why = leaving.find(p.callId);
                    if (why != leaving.end()) {
                        removed.push_back(takeOut(it->second, i, why->second, true));
                        continue;
                    }
                    if (seen.count(p.callId)) {
                        p.seenMs = now;
                        if (p.joined && p.confirmed != static_cast<int>(p.granted)) reassert.emplace_back(p.callId, p.identity, p.granted);
                    }
                }
                for (const Person& p : it->second.people) held.insert(p.identity);
                if (it->second.people.empty()) hosted_.erase(it);
            }
        }
        finish(std::move(removed));
        for (const auto& [callId, identity, sources] : reassert) applyGrant(s.key, callId, s.room, identity, sources);

        // Anyone in the room no session holds (a token refreshed through a tunnel, a session ended meanwhile) goes.
        if (present)
            for (const QString& identity : *present)
                if (!held.count(identity)) liveKit_.remove(s.room, identity);
    }
}

void PlexusHubCalls::sweepRooms() {
    const auto rooms = liveKit_.rooms();
    if (!rooms) return;

    // Hub call rooms with no call here (a restart forgot them): everyone in them goes. At most a bounded number a pass.
    std::set<QString> live;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, call] : hosted_) live.insert(call.room);
    }
    int asked = 0;
    for (const QString& room : *rooms) {
        if (!isHubRoom(room) || live.count(room)) continue;
        if (++asked > plexuscall::kMaxListedRooms) break;
        if (const auto present = liveKit_.participants(room))
            for (const QString& identity : *present) liveKit_.remove(room, identity);
    }
}

}
