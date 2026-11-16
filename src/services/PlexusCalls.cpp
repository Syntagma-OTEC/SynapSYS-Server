#include "PlexusCalls.h"

#include "LiveKit.h"
#include "../model/AuditEntry.h"
#include "../network/SecureProtocol.h"
#include "../utils/dotenv.h"

#include <QDateTime>
#include <QDebug>
#include <QFile>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QTcpSocket>
#include <QThread>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <set>

namespace synapsys::services {

using namespace plexuscall;
using plexus::steadyMs;

namespace {
    /** @brief How long a connection to LiveKit may take to come up. */
    constexpr int kConnectTimeoutMs = 5000;

    /** @brief How often this server's own media addresses are looked up again when they come from a host name. */
    constexpr qint64 kResolveEveryMs = 10 * 60 * 1000;

    /** @brief How long the coturn console is given for each step. */
    constexpr int kCliStepMs = 2000;

    /** @brief How long after a failed write of the relay's allowlist it is tried again. */
    constexpr qint64 kAllowlistRetryMs = 60000;

    /** @brief The coturn userdb's tables, as coturn makes them: written if missing, so either may start first. */
    const char* const kTurnSchema[] = {
        "CREATE TABLE IF NOT EXISTS turnusers_lt (realm varchar(127) default '', name varchar(512), hmackey char(128), "
        "PRIMARY KEY (realm,name))",
        "CREATE TABLE IF NOT EXISTS turn_secret (realm varchar(127) default '', value varchar(256), primary key (realm,value))",
        "CREATE TABLE IF NOT EXISTS allowed_peer_ip (realm varchar(127) default '', ip_range varchar(256), primary key (realm,ip_range))",
        "CREATE TABLE IF NOT EXISTS denied_peer_ip (realm varchar(127) default '', ip_range varchar(256), primary key (realm,ip_range))",
        "CREATE TABLE IF NOT EXISTS turn_origin_to_realm (origin varchar(127), realm varchar(127), primary key (origin))",
        "CREATE TABLE IF NOT EXISTS turn_realm_option (realm varchar(127) default '', opt varchar(32), value varchar(128), "
        "primary key (realm,opt))",
        "CREATE TABLE IF NOT EXISTS oauth_key (kid varchar(128), ikm_key varchar(256), timestamp bigint default 0, "
        "lifetime integer default 0, as_rs_alg varchar(64) default '', realm varchar(127), primary key (kid))",
        "CREATE TABLE IF NOT EXISTS admin_user (name varchar(32), realm varchar(127), password varchar(127), primary key (name))",
    };

    QString setting(const char* key) {
        return QString::fromStdString(dotenv::config.get<std::string>(key, "")).trimmed();
    }

    QString b64(const QByteArray& bytes) { return QString::fromLatin1(bytes.toBase64()); }

    /** @return The key of one tunnel connection to LiveKit. */
    QString connKey(quint64 linkId, const QString& callId, int conn) {
        return QStringLiteral("%1/%2/%3").arg(linkId).arg(callId).arg(conn);
    }

    /** @return How the host names its LiveKit in a request head: the address's host, and its port when not the default. */
    QString hostHeader(const QUrl& url) {
        const QString host = url.host().contains(QLatin1Char(':')) ? QStringLiteral("[%1]").arg(url.host()) : url.host();
        return url.port() > 0 ? QStringLiteral("%1:%2").arg(host).arg(url.port()) : host;
    }

    /** @return Whether @p reason is one PLEXUS_CALL_ENDED names. */
    bool knownReason(const QString& reason) {
        return reason == QLatin1String("link") || reason == QLatin1String("host") || reason == QLatin1String("blocked")
            || reason == QLatin1String("time") || reason == QLatin1String("relay");
    }

    /** @brief The most call ids waiting for coturn's console at once. */
    constexpr int kMaxCliQueue = 256;

    /** @return The host a TURN_URLS address names (an IPv6 literal without its brackets). */
    QString turnUrlHost(const QString& url) {
        const QString rest = url.section(QLatin1Char(':'), 1);
        if (rest.startsWith(QLatin1Char('['))) return rest.mid(1, rest.indexOf(QLatin1Char(']')) - 1);
        return rest.section(QLatin1Char(':'), 0, 0);
    }

    /**
     * @brief Cancels the relay sessions of @p callIds at coturn's console: each call's sessions by its user name
     *        ("<expiry>:<callId>", psp), then one by one (cs). Blocks for seconds; touches nothing but its socket.
     */
    void cancelAtConsole(const QString& host, quint16 port, const QString& password, const QStringList& callIds) {
        QTcpSocket socket;
        socket.connectToHost(host, port);
        if (!socket.waitForConnected(kCliStepMs)) {
            qWarning() << "plexus calls: coturn's console (TURN_CLI) did not answer; the relay sessions end with their credentials";
            return;
        }

        // Everything the console says until it is quiet for a moment.
        const auto read = [&socket] {
            QByteArray out;
            while (socket.waitForReadyRead(400) && out.size() < 256 * 1024) out += socket.readAll();
            return out;
        };
        const auto say = [&socket](const QByteArray& line) {
            socket.write(line + "\r\n");
            socket.waitForBytesWritten(kCliStepMs);
        };

        read();
        say(password.toUtf8());
        read();

        static const QRegularExpression sessionId(QStringLiteral("\\bid=([0-9]{1,20})\\b"));
        for (const QString& callId : callIds) {
            if (!isHex32(callId)) continue;
            say("psp " + callId.toLatin1());
            std::set<QString> ids;
            auto matches = sessionId.globalMatch(QString::fromLatin1(read()));
            while (matches.hasNext() && ids.size() < 256) ids.insert(matches.next().captured(1));
            for (const QString& id : ids) {
                say("cs " + id.toLatin1());
                read();
            }
        }
        say("quit");
    }
}

/**
 * @struct PlexusCalls::Relay
 * @brief The connections to this server's LiveKit, on a Qt thread of their own.
 *
 * Everything in it is touched only on that thread: the service hands work
 * over with a queued call, and the sockets' signals arrive there.
 */
struct PlexusCalls::Relay {
    /** @brief One connection to LiveKit for a tunnel connection. */
    struct Up {
        quint64 linkId = 0;
        QString callId;
        int conn = 0;
        QTcpSocket* socket = nullptr;
        plexus::TokenBucket budget{ kConnBurstBytes, kConnBytesPerSecond, 1000 };   ///< What it may send to the member.
        QByteArray head;               ///< Written once the connection is up, alone.
        QByteArray waiting;            ///< The client's bytes, held (within kConnBurstBytes) until LiveKit switched the connection.
        QByteArray answer;             ///< LiveKit's answer, until its blank line.
        qint64 bodyLeft = -1;          ///< What is left of a refusal's body; -1: until LiveKit closes.
        bool upgrade = false;          ///< /rtc: a 101 lets the client's bytes through. /rtc/validate: none ever do.
        bool ready = false;
        bool answered = false;
        bool switched = false;
        bool drainQueued = false;
    };

    QThread thread;

    /**
     * @brief Lives on the thread. Work is handed to it with anchorMutex held, and stop() clears it under the same
     *        mutex before it deletes it there: no hand-over can reach it once it is gone, and every one before is
     *        queued ahead of the deletion.
     */
    std::mutex anchorMutex;
    QObject* anchor = nullptr;
    std::map<QString, Up> ups;
};

// --- Settings ----------------------------------------------------------------------------------------------------

PlexusCalls::Config PlexusCalls::Config::fromEnv(QStringList* warnings) {
    Config c;

    // The relay: a secret and its addresses, both or neither.
    const QString secret = setting("TURN_SECRET");
    const QString urls = setting("TURN_URLS");
    if (!secret.isEmpty() || !urls.isEmpty()) {
        static const QRegularExpression secretShape(QStringLiteral("^[\\x21-\\x7e]{16,256}$"));
        const auto parsed = parseTurnUrls(urls);
        if (!secretShape.match(secret).hasMatch())
            warnings->append(QStringLiteral("TURN_SECRET must be 16 to 256 visible characters; calls hosted on linked servers are off"));
        else if (!parsed)
            warnings->append(QStringLiteral("TURN_URLS must be up to 4 turn: or turns: addresses with a port (turn:host:3479?transport=udp), "
                                            "commas between; calls hosted on linked servers are off"));
        else {
            c.turnSecret = secret.toLatin1();
            c.turnUrls = *parsed;
        }
    }

    c.turnDb = setting("TURN_DB");

    // The coturn console, on this machine only: it takes a password in the clear.
    const QString cli = setting("TURN_CLI");
    if (!cli.isEmpty()) {
        const int colon = cli.lastIndexOf(QLatin1Char(':'));
        const QHostAddress address(colon > 0 ? cli.left(colon).remove(QLatin1Char('[')).remove(QLatin1Char(']')) : QString());
        const int port = colon > 0 ? cli.mid(colon + 1).toInt() : 0;
        const QString password = setting("TURN_CLI_PASSWORD");
        if (address.isNull() || !address.isLoopback() || port < 1 || port > 65535)
            warnings->append(QStringLiteral("TURN_CLI must be coturn's console on this machine, e.g. 127.0.0.1:5766; it is not used"));
        else if (password.isEmpty())
            warnings->append(QStringLiteral("TURN_CLI needs TURN_CLI_PASSWORD; it is not used"));
        else {
            c.turnCliHost = address.toString();
            c.turnCliPort = static_cast<quint16>(port);
            c.turnCliPassword = password;
        }
    }

    // What linked servers' relays may send to; only public addresses are announced.
    for (const QString& part : setting("PLEXUS_MEDIA_ADDRESSES").split(QLatin1Char(','), Qt::SkipEmptyParts)) c.mediaAddresses << part.trimmed();
    const QStringList kept = publicAddresses(c.mediaAddresses);
    if (kept.size() != c.mediaAddresses.size())
        warnings->append(QStringLiteral("PLEXUS_MEDIA_ADDRESSES: only public unicast addresses are announced, %1 per family at most; "
                                        "%2 of %3 are").arg(kMaxMediaPerFamily).arg(kept.size()).arg(c.mediaAddresses.size()));
    c.nodeIp = setting("LIVEKIT_NODE_IP");

    // This machine, as the relay and LiveKit are reached: never an address the relay may send to.
    for (const char* key : { "TURN_RELAY_IP", "TURN_EXTERNAL_IP", "PUBLIC_HOST" }) {
        const QString value = setting(key);
        if (!value.isEmpty() && value.size() <= 253) c.ownHosts << value;
    }

    c.callsPerLink = std::clamp(dotenv::config.get<int>("PLEXUS_CALLS_PER_LINK", kDefaultCallsPerLink), 1, kCallsPerLinkCeiling);
    c.maxHours = std::clamp(dotenv::config.get<int>("PLEXUS_CALL_MAX_HOURS", kDefaultCallMaxHours), 1, kCallMaxHoursCeiling);
    c.testHooks = dotenv::config.get<int>("PLEXUS_TEST_HOOKS", 0) == 1;
    // Test suite only: a wider relay credential burst for tests that start many calls for one member in a row.
    if (c.testHooks) c.relayBurst = std::clamp(dotenv::config.get<int>("PLEXUS_TEST_RELAY_BURST", 0), 0, 1000);
    return c;
}

// --- Life --------------------------------------------------------------------------------------------------------

PlexusCalls::PlexusCalls(PlexusLinks& links, PlexusDm& dm, const LiveKit& liveKit, Config config, Host host)
    : links_(links), dm_(dm), liveKit_(liveKit), config_(std::move(config)), host_(std::move(host)),
      ticketsPerPair_(RateLimiter::refilling(kTicketsPerPair, kTicketsPairWindowSeconds)),
      ticketsPerLink_(RateLimiter::refilling(kTicketsPerLink, kTicketsLinkWindowSeconds)),
      relay_(std::make_unique<Relay>()) {
    hosts_ = liveKit_.enabled();
}

PlexusCalls::~PlexusCalls() {
    stop();
}

void PlexusCalls::start() {
    if (running_.exchange(true)) return;

    // What links say and do reaches the service from here on; the feature is announced only with a way to take part.
    links_.setCallsFeature(hosts() || relays());
    links_.setLiveHandler([this](quint64 linkId, const QJsonObject& frame) { onLive(linkId, frame); });
    links_.setLiveResetHook([this](quint64 linkId) { onLiveReset(linkId); });
    links_.setLinkCutHook([this](quint64 linkId) { onLinkCut(linkId); });
    if (!config_.turnDb.isEmpty()) links_.setMediaListener([this](const QStringList& allowlist) { onAllowlist(allowlist); });

    // The media known without a lookup, so the first announcement is right; a host name is looked up on the thread.
    // This machine's own names too, before the relay's allowlist is first written.
    resolveMedia();
    if (!config_.turnDb.isEmpty()) resolveOwn();

    // The sockets to LiveKit live on a Qt thread with an event loop.
    relay_->thread.setObjectName(QStringLiteral("plexus-calls"));
    relay_->thread.start();
    auto* anchor = new QObject();
    anchor->moveToThread(&relay_->thread);
    {
        std::lock_guard<std::mutex> lock(relay_->anchorMutex);
        relay_->anchor = anchor;
    }

    thread_ = std::thread([this] { loop(); });
}

void PlexusCalls::stop() {
    stopped_.store(true);
    if (!running_.exchange(false)) return;

    jobsCv_.notify_all();
    if (thread_.joinable()) thread_.join();

    // Every connection to LiveKit closed on its own thread, then the thread ended. The anchor is taken away first, under
    // the mutex every hand-over holds; its deletion is queued behind all of them, and waited for without the mutex
    // (the work there hands over too).
    QObject* anchor = nullptr;
    {
        std::lock_guard<std::mutex> lock(relay_->anchorMutex);
        std::swap(anchor, relay_->anchor);
    }
    if (anchor) {
        QMetaObject::invokeMethod(anchor, [this, anchor] {
            for (auto& [key, up] : relay_->ups) {
                up.socket->disconnect();
                up.socket->abort();
                delete up.socket;
            }
            relay_->ups.clear();
            delete anchor;
        }, Qt::BlockingQueuedConnection);
    }
    relay_->thread.quit();
    relay_->thread.wait();
}

// --- Tickets -----------------------------------------------------------------------------------------------------

PlexusCalls::Answer PlexusCalls::ticket(const PlexusDm::Route& route, uint64_t member, const QString& deviceId, uint64_t remote,
                                        const QString& callId, bool here) {
    Answer out;
    const auto fail = [&out](const QString& error) {
        out.error = error;
        return out;
    };

    if (stopped_.load()) return fail(QStringLiteral("SERVER_BUSY"));
    if (!route.calls) return fail(QStringLiteral("NOT_SUPPORTED"));
    if (!route.up) return fail(QStringLiteral("PEER_UNREACHABLE"));

    // Who hosts needs a LiveKit there and a relay on the other side.
    if (here && (!hosts() || !route.media.relay)) return fail(QStringLiteral("NOT_SUPPORTED"));
    if (!here && !route.media.host) return fail(QStringLiteral("NOT_SUPPORTED"));
    if (!here && !relays()) return fail(QStringLiteral("RELAY_UNAVAILABLE"));

    // Each relay ticket is a credential for the relay: the member's budget is spent before any work.
    const qint64 now = steadyMs();
    if (!here && !spendRelayTicket(member)) return fail(QStringLiteral("RATE_LIMITED"));

    // One answer for no conversation and a block either way.
    if (!dm_.callAllowed(route, member, remote)) return fail(QStringLiteral("CALL_UNAVAILABLE"));

    // A call id is one call's: held on this link by another pair, or (hosted there) by another device or link, it is refused.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, h] : hosted_)
            if (h.linkId == route.linkId && h.callId == callId && (h.member != member || h.remote != remote))
                return fail(QStringLiteral("INVALID_FORMAT"));
        const auto other = [&](const CallKey& key, uint64_t m, uint64_t r, const QString& device) {
            if (key.second != callId) return false;
            if (here) return key.first == route.linkId && (m != member || r != remote);
            return key.first != route.linkId || m != member || r != remote || device != deviceId;
        };
        for (const auto& [key, h] : home_)
            if (other(key, h.member, h.remote, h.deviceId)) return fail(QStringLiteral("INVALID_FORMAT"));
        for (const auto& [key, p] : pending_)
            if (other(key, p.member, p.remote, p.deviceId)) return fail(QStringLiteral("INVALID_FORMAT"));

        // A hub call's session (protocol 67) holds its id on its link too.
        if (hubHosted_.count(CallKey{ route.linkId, callId }) || hubHome_.count(CallKey{ route.linkId, callId }))
            return fail(QStringLiteral("INVALID_FORMAT"));
    }

    if (here) {
        // One session per (link, person there); a new call of the same pair takes the old one's place.
        std::optional<Hosted> replaced;
        bool created = false;
        int onLink = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto key = std::make_pair(route.linkId, remote);
            auto it = hosted_.find(key);
            if (it != hosted_.end() && it->second.member != member) return fail(QStringLiteral("CALLS_FULL"));
            if (it != hosted_.end() && it->second.callId != callId) {
                replaced = it->second;
                hosted_.erase(it);
                it = hosted_.end();
            }

            if (it == hosted_.end()) {
                int total = 0;
                for (const auto& [k, h] : hosted_) {
                    ++total;
                    if (h.linkId == route.linkId) ++onLink;
                }
                if (onLink >= config_.callsPerLink || total >= kMaxCallsPerServer) return fail(QStringLiteral("CALLS_FULL"));

                Hosted h;
                h.linkId = route.linkId;
                h.remote = remote;
                h.member = member;
                h.room = roomFor(route.linkId, member, remote);
                h.callId = callId;
                h.startedMs = now;
                hosted_[key] = h;
                created = true;
                ++onLink;
            }
            hosted_[key].ticketMs = now;
        }
        if (replaced) endHosted(*replaced, QStringLiteral("host"), true);
        if (created && host_.audit) host_.audit(model::audit::PlexusCallTicket, { {"alias", route.alias}, {"calls", onLink} });
        updateLive(route.linkId);

        const qint64 seconds = QDateTime::currentSecsSinceEpoch();
        const QString identity = LiveKit::identityForDevice(member, deviceId);
        const quint8 sources = LiveKit::Microphone | LiveKit::ScreenShare | LiveKit::CameraVideo;
        out.payload = QJsonObject{
            {"status", "success"}, {"toServer", route.server}, {"peerId", QString::number(remote)}, {"callId", callId},
            {"url", liveKit_.clientUrl()}, {"token", liveKit_.joinToken(roomFor(route.linkId, member, remote), identity, sources, true, seconds)},
            {"expiresAt", (seconds + LiveKit::kTicketSeconds) * 1000}, {"deviceId", deviceId}, {"identity", identity},
        };
        const QStringList pins = liveKit_.tlsPins();
        if (!pins.isEmpty()) out.payload.insert(QStringLiteral("tlsPins"), QJsonArray::fromStringList(pins));
        return out;
    }

    // There: asked of the host for this device, answered later. One device holds one such call: what it held or asked
    // for before goes, but only once the caps (counted without it) let the new one in.
    const QString slot = randomHex32();
    const CallKey key{ route.linkId, callId };
    std::vector<Home> replaced;
    std::set<quint64> touched{ route.linkId };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto mine = [&](uint64_t m, const QString& device) { return m == member && device == deviceId; };

        int onLink = 0, total = 0, ofMember = 0;
        for (const auto& [k, h] : home_) {
            if (k == key || mine(h.member, h.deviceId)) continue;
            ++total;
            if (h.linkId == route.linkId) ++onLink;
            if (h.member == member) ++ofMember;
        }
        for (const auto& [k, p] : pending_) {
            if (k == key || mine(p.member, p.deviceId)) continue;
            ++total;
            if (p.linkId == route.linkId) ++onLink;
            if (p.member == member) ++ofMember;
        }
        if (onLink >= config_.callsPerLink || total >= kMaxCallsPerServer || ofMember >= kMaxHomesPerMember)
            return fail(QStringLiteral("CALLS_FULL"));

        for (auto it = home_.begin(); it != home_.end();) {
            if (mine(it->second.member, it->second.deviceId)) {
                touched.insert(it->second.linkId);
                if (it->first != key) replaced.push_back(it->second);
                it = home_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (mine(it->second.member, it->second.deviceId)) {
                touched.insert(it->second.linkId);
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }

        Pending p;
        p.linkId = route.linkId;
        p.member = member;
        p.remote = remote;
        p.deviceId = deviceId;
        p.server = route.server;
        p.deadlineMs = now + kTicketAnswerMs;
        pending_[key] = p;
    }
    for (const Home& h : replaced) endHome(h, QStringLiteral("host"), true);
    for (const quint64 linkId : touched) updateLive(linkId);

    if (!live(route.linkId, callId, QStringLiteral("ticket"),
              { {"fromUserId", QString::number(member)}, {"toUserId", QString::number(remote)}, {"slot", slot} })) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.erase(key);
        }
        updateLive(route.linkId);
        return fail(QStringLiteral("PEER_UNREACHABLE"));
    }
    out.pending = true;
    return out;
}

// --- The live lane -----------------------------------------------------------------------------------------------

void PlexusCalls::onLive(quint64 linkId, const QJsonObject& frame) {
    if (stopped_.load()) return;

    // A call named as one, and an op known; anything else is dropped.
    const auto callId = hex32In(frame.value(QStringLiteral("callId")));
    const QString op = frame.value(QStringLiteral("op")).toString();
    if (!callId) return;

    if (op == QLatin1String("ticket")) onTicket(linkId, *callId, frame);
    else if (op == QLatin1String("ticketAnswer")) onTicketAnswer(linkId, *callId, frame);
    else if (op == QLatin1String("open")) onOpen(linkId, *callId, frame);
    else if (op == QLatin1String("data")) onData(linkId, *callId, frame);
    else if (op == QLatin1String("close")) onClose(linkId, *callId, frame);
    else if (op == QLatin1String("end")) onEnd(linkId, *callId, frame);
}

void PlexusCalls::onTicket(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    const auto remote = plexusdm::userIdIn(frame.value(QStringLiteral("fromUserId")));
    const auto member = plexusdm::userIdIn(frame.value(QStringLiteral("toUserId")));
    const auto slot = hex32In(frame.value(QStringLiteral("slot")));
    if (!remote || !member || !slot) return;

    const auto answer = [&](const QString& error) {
        QJsonObject fields;
        if (error.isEmpty()) fields.insert(QStringLiteral("ok"), true);
        else fields.insert(QStringLiteral("error"), error);
        live(linkId, callId, QStringLiteral("ticketAnswer"), fields);
    };

    // The person's budget and the link's, spent before anything is read, so a refusal costs the same as an answer.
    const QString pairKey = QStringLiteral("%1/%2").arg(linkId).arg(*remote);
    const QString linkKey = QString::number(linkId);
    if (!ticketsPerPair_.isAllowed(pairKey) || !ticketsPerLink_.isAllowed(linkKey)) {
        answer(QStringLiteral("RATE_LIMITED"));
        return;
    }
    ticketsPerPair_.recordFailure(pairKey);
    ticketsPerLink_.recordFailure(linkKey);

    // A LiveKit here, a link that agreed on calls, a conversation both accepted and no block: one answer for all.
    const auto route = routeOf(linkId);
    const QString tag = route ? serverTag(route->peerKey) : QString();
    if (!hosts() || !route || !route->calls || tag.isEmpty() || !dm_.callAllowed(*route, *member, *remote)) {
        answer(QStringLiteral("CALL_UNAVAILABLE"));
        return;
    }

    const qint64 now = steadyMs();
    std::optional<Hosted> replaced;
    bool created = false;
    int onLink = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto key = std::make_pair(linkId, *remote);
        auto it = hosted_.find(key);

        // The same call again (a reconnect, another device of theirs): a new slot. Another call of the pair: in place of the old.
        // A call id another pair of the link holds is someone else's.
        const Hosted* holder = hostedByCall(linkId, callId);
        if ((it != hosted_.end() && it->second.callId == callId && it->second.member != *member)
            || (holder && (holder->remote != *remote || holder->member != *member))) {
            answer(QStringLiteral("CALL_UNAVAILABLE"));
            return;
        }
        if (it != hosted_.end() && it->second.callId != callId) {
            replaced = it->second;
            hosted_.erase(it);
            it = hosted_.end();
        }

        if (it == hosted_.end()) {
            int total = 0;
            for (const auto& [k, h] : hosted_) {
                ++total;
                if (h.linkId == linkId) ++onLink;
            }
            if (onLink >= config_.callsPerLink || total >= kMaxCallsPerServer) {
                answer(QStringLiteral("CALLS_FULL"));
                return;
            }

            Hosted h;
            h.linkId = linkId;
            h.remote = *remote;
            h.member = *member;
            h.room = roomFor(linkId, *member, *remote);
            h.callId = callId;
            h.startedMs = now;
            it = hosted_.emplace(key, h).first;
            created = true;
            ++onLink;
        }

        // A participant of another slot is someone else now: taken out by the job below.
        if (!it->second.slot.isEmpty() && it->second.slot != *slot && !replaced) {
            Hosted old = it->second;
            old.conns.clear();
            replaced = old;
        }
        it->second.slot = *slot;
        it->second.identity = remoteIdentity(tag, *remote, *slot);

        // The member's absence is measured from the call's start and their own tickets: the other side asking again
        // never keeps a call alive the member stays away from (17g-7).
        if (created) it->second.ticketMs = now;
    }

    // An old participant goes without a word to the other side: this call goes on.
    if (replaced) {
        const Hosted old = *replaced;
        const bool sameCall = old.callId == callId;
        if (sameCall) {
            post([this, old] { if (!old.identity.isEmpty()) liveKit_.remove(old.room, old.identity); });
        } else {
            endHosted(old, QStringLiteral("host"), true);
        }
    }

    answer(QString());
    if (created && host_.audit && route) host_.audit(model::audit::PlexusCallTicket, { {"alias", route->alias}, {"calls", onLink} });
    updateLive(linkId);
}

void PlexusCalls::onTicketAnswer(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    Pending p;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.find(CallKey{ linkId, callId });
        if (it == pending_.end()) return;
        p = it->second;
        pending_.erase(it);
    }

    QJsonObject answer{ {"toServer", p.server}, {"peerId", QString::number(p.remote)}, {"callId", callId} };
    const bool ok = frame.value(QStringLiteral("ok")).toBool(false);
    if (!ok) {
        // Only the answers the host may give; anything else reads as the one for all.
        QString error = frame.value(QStringLiteral("error")).toString();
        if (error != QLatin1String("CALLS_FULL") && error != QLatin1String("RATE_LIMITED")) error = QStringLiteral("CALL_UNAVAILABLE");
        answer.insert(QStringLiteral("error"), error);
        if (host_.toDevice) host_.toDevice(p.member, p.deviceId, MAGIC_CALL_DM_TICKET_RESPONSE, 1, answer);
        updateLive(linkId);
        return;
    }

    // The relay's credentials, for as long as a call may last: the device cannot swap them in a call.
    const qint64 expires = QDateTime::currentSecsSinceEpoch() + kRelayCredentialSeconds;
    const QString username = turnUsername(expires, callId);
    Home h;
    h.linkId = linkId;
    h.member = p.member;
    h.remote = p.remote;
    h.deviceId = p.deviceId;
    h.callId = callId;
    h.server = p.server;
    h.expiresAtMs = expires * 1000;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        home_[CallKey{ linkId, callId }] = h;
    }

    answer.insert(QStringLiteral("status"), QStringLiteral("success"));
    answer.insert(QStringLiteral("tunnel"), true);
    answer.insert(QStringLiteral("relay"), QJsonObject{ {"urls", QJsonArray::fromStringList(config_.turnUrls)}, {"username", username},
                                                         {"credential", turnCredential(config_.turnSecret, username)} });
    answer.insert(QStringLiteral("expiresAt"), expires * 1000);
    if (!host_.toDevice || !host_.toDevice(p.member, p.deviceId, MAGIC_CALL_DM_TICKET_RESPONSE, 0, answer)) {
        // The device went meanwhile: nobody holds the ticket.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            home_.erase(CallKey{ linkId, callId });
        }
        live(linkId, callId, QStringLiteral("end"), { {"reason", "link"} });
    }
    updateLive(linkId);
}

void PlexusCalls::onOpen(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    const auto conn = connIn(frame.value(QStringLiteral("conn")));
    const auto bytes = bytesIn(frame.value(QStringLiteral("head")), kMaxDataBytes);
    if (!conn) return;

    const auto refuse = [&] {
        live(linkId, callId, QStringLiteral("data"), { {"conn", *conn}, {"data", b64(notFoundAnswer())} });
        live(linkId, callId, QStringLiteral("close"), { {"conn", *conn} });
    };

    // Only GET /rtc and /rtc/validate, with nothing of the device's in it.
    const auto head = bytes ? parseHead(*bytes) : std::nullopt;
    if (!head || (head->path != Path::Rtc && head->path != Path::Validate)) {
        refuse();
        return;
    }

    QString room, identity;
    quint8 sources = 0;
    bool reopened = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        Hosted* h = hostedByCall(linkId, callId);
        if (!h || h->slot.isEmpty()) {
            // No call by that id here, or its person was never asked for.
        } else if (!h->opens.take(1, steadyMs())) {
            // Past the opens the device side allows too (17g-7): each one would mint a token and join LiveKit again.
        } else {
            reopened = h->conns.count(*conn) > 0;
            h->conns[*conn] = Conn{};
            room = h->room;
            identity = h->identity;
            sources = h->sources;
        }
    }
    if (room.isEmpty()) {
        refuse();
        return;
    }
    if (reopened) relayClose(linkId, callId, *conn);

    // The token is minted now, for this connection, with what the session may send now (everything in a DM call), and never
    // leaves this server. What came after the head waits for LiveKit's switch to a WebSocket; /rtc/validate passes nothing of
    // the client's but its head.
    const qint64 seconds = QDateTime::currentSecsSinceEpoch();
    const QString token = liveKit_.joinToken(room, identity, sources, true, seconds);
    const bool upgrade = head->path == Path::Rtc;
    relayOpen(linkId, callId, *conn, rewriteHead(*head, hostHeader(liveKit_.apiUrl()), token), upgrade ? head->rest : QByteArray(), upgrade);
}

void PlexusCalls::onData(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    const auto conn = connIn(frame.value(QStringLiteral("conn")));
    const auto bytes = bytesIn(frame.value(QStringLiteral("data")), kMaxDataBytes);
    if (!conn || !bytes) return;

    const qint64 now = steadyMs();
    enum class To { Nobody, LiveKit, Device, Over } to = To::Nobody;
    Home home;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // A call hosted here: towards LiveKit, within the connection's budget.
        if (Hosted* h = hostedByCall(linkId, callId)) {
            const auto it = h->conns.find(*conn);
            if (it != h->conns.end()) {
                if (it->second.up.take(static_cast<double>(bytes->size()), now)) {
                    to = To::LiveKit;
                } else {
                    h->conns.erase(it);
                    to = To::Over;
                }
            }
        } else {
            // A call of a member here, hosted there: towards the device.
            Home* held = homeByCall(CallKey{ linkId, callId });
            if (held && held->conns.count(*conn)) {
                Conn& c = held->conns[*conn];
                if (c.down.take(static_cast<double>(bytes->size()), now)) {
                    to = To::Device;
                    home = *held;
                } else {
                    held->conns.erase(*conn);
                    home = *held;
                    to = To::Over;
                }
            }
        }
    }

    switch (to) {
        case To::Nobody:
            return;
        case To::LiveKit:
            relayWrite(linkId, callId, *conn, *bytes);
            return;
        case To::Device:
            if (!host_.toDevice(home.member, home.deviceId, MAGIC_PLEXUS_CALL_TUNNEL, 0,
                                { {"callId", callId}, {"conn", *conn}, {"op", "data"}, {"data", b64(*bytes)} })) {
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (Home* h = homeByCall(CallKey{ linkId, callId })) h->conns.erase(*conn);
                }
                live(linkId, callId, QStringLiteral("close"), { {"conn", *conn} });
            }
            return;
        case To::Over:
            // Past the connection's budget: it is closed both ways, and the SDK connects again.
            if (home.callId.isEmpty()) relayClose(linkId, callId, *conn);
            else closeOnDevice(home, *conn);
            live(linkId, callId, QStringLiteral("close"), { {"conn", *conn} });
            return;
    }
}

void PlexusCalls::onClose(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    const auto conn = connIn(frame.value(QStringLiteral("conn")));
    if (!conn) return;

    bool hosted = false;
    Home home;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Hosted* h = hostedByCall(linkId, callId)) {
            hosted = h->conns.erase(*conn) > 0;
        } else if (Home* held = homeByCall(CallKey{ linkId, callId }); held && held->conns.erase(*conn) > 0) {
            home = *held;
        }
    }
    if (hosted) relayClose(linkId, callId, *conn);
    if (!home.callId.isEmpty()) closeOnDevice(home, *conn);
}

void PlexusCalls::onEnd(quint64 linkId, const QString& callId, const QJsonObject& frame) {
    QString reason = frame.value(QStringLiteral("reason")).toString();
    if (!knownReason(reason)) reason = QStringLiteral("host");

    // A call of a member here that the host ended, or one hosted here that the other side ended: nothing is said back.
    std::optional<Home> home;
    std::optional<Hosted> hosted;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = home_.find(CallKey{ linkId, callId });
        if (it != home_.end()) {
            home = it->second;
            home_.erase(it);
        }
        for (auto h = hosted_.begin(); h != hosted_.end(); ++h) {
            if (h->second.linkId != linkId || h->second.callId != callId) continue;
            hosted = h->second;
            hosted_.erase(h);
            break;
        }
    }
    if (home) endHome(*home, reason, false);
    if (hosted) endHosted(*hosted, reason, false);
}

// --- The tunnel from a member's device ---------------------------------------------------------------------------

void PlexusCalls::tunnel(uint64_t member, const QString& deviceId, const QJsonObject& frame) {
    const auto callId = hex32In(frame.value(QStringLiteral("callId")));
    const auto conn = connIn(frame.value(QStringLiteral("conn")));
    const QString op = frame.value(QStringLiteral("op")).toString();
    if (!callId || !conn || stopped_.load()) return;

    const QJsonValue carried = op == QLatin1String("open") && frame.contains(QStringLiteral("head")) ? frame.value(QStringLiteral("head"))
                                                                                                    : frame.value(QStringLiteral("data"));
    const auto bytes = op == QLatin1String("close") ? std::optional<QByteArray>(QByteArray()) : bytesIn(carried, kMaxDataBytes);
    if (!bytes || (op != QLatin1String("open") && op != QLatin1String("data") && op != QLatin1String("close"))) return;

    // Only for a call this very device holds a ticket for, and within the device's own budget of frames: past it the
    // frame is dropped, the connection it was for closed (once), and nothing else is said.
    const qint64 now = steadyMs();
    Home home;
    bool known = false, over = false, reopened = false, pastBudget = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        TunnelBudget& budget = tunnelBudgets_[std::make_pair(member, deviceId)];
        pastBudget = op == QLatin1String("open") ? !budget.opens.take(1, now) : !budget.frames.take(1, now);

        // A DM call's tunnel, or a hub call's (protocol 67).
        Home* found = nullptr;
        for (auto* calls : { &home_, &hubHome_ }) {
            for (auto& [key, h] : *calls)
                if (key.second == *callId && h.member == member && h.deviceId == deviceId) found = &h;
            if (found) break;
        }
        if (found && pastBudget) {
            Home& h = *found;
            known = h.conns.erase(*conn) > 0;
            over = known;
            home = h;
        } else if (found) {
            known = true;
            Home& h = *found;
            if (op == QLatin1String("open")) {
                reopened = h.conns.count(*conn) > 0;
                h.conns[*conn] = Conn{};
            } else if (op == QLatin1String("data")) {
                // Within the connection's budget and the call's (17g-7): one call never takes the link's whole lane.
                const auto c = h.conns.find(*conn);
                if (c == h.conns.end()) known = false;
                else if (!h.up.take(static_cast<double>(bytes->size()), now) || !c->second.up.take(static_cast<double>(bytes->size()), now)) {
                    h.conns.erase(c);
                    over = true;
                }
            } else {
                h.conns.erase(*conn);
            }
            home = h;
        }
    }

    if (pastBudget && !over) return;

    // A connection of no call this device holds: closed on the device, nothing goes anywhere.
    if (!known) {
        if (op != QLatin1String("close") && host_.toDevice)
            host_.toDevice(member, deviceId, MAGIC_PLEXUS_CALL_TUNNEL, 0, { {"callId", *callId}, {"conn", *conn}, {"op", "close"} });
        return;
    }

    if (over) {
        closeOnDevice(home, *conn);
        live(home.linkId, *callId, QStringLiteral("close"), { {"conn", *conn} });
        return;
    }

    bool sent = false;
    if (op == QLatin1String("open")) {
        if (reopened) live(home.linkId, *callId, QStringLiteral("close"), { {"conn", *conn} });
        sent = live(home.linkId, *callId, QStringLiteral("open"), { {"conn", *conn}, {"head", b64(*bytes)} });
    } else if (op == QLatin1String("data")) {
        sent = live(home.linkId, *callId, QStringLiteral("data"), { {"conn", *conn}, {"data", b64(*bytes)} });
    } else {
        live(home.linkId, *callId, QStringLiteral("close"), { {"conn", *conn} });
        return;
    }

    // The link is down or its lane full: the connection is closed, and the SDK tries again.
    if (!sent) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (Home* h = homeByCall(CallKey{ home.linkId, *callId })) h->conns.erase(*conn);
        }
        closeOnDevice(home, *conn);
    }
}

// --- Hooks from the links ----------------------------------------------------------------------------------------

void PlexusCalls::onLiveReset(quint64 linkId) {
    // The connection the lane went on is gone: every tunnel connection of the link with it. The calls stay for a while.
    std::vector<std::pair<QString, int>> upstream;
    std::vector<std::pair<Home, int>> devices;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [key, h] : hosted_) {
            if (h.linkId != linkId) continue;
            for (const auto& [conn, c] : h.conns) upstream.emplace_back(h.callId, conn);
            h.conns.clear();
        }
        for (auto& [id, h] : home_) {
            if (h.linkId != linkId) continue;
            for (const auto& [conn, c] : h.conns) devices.emplace_back(h, conn);
            h.conns.clear();
        }

        // Hub calls' sessions (protocol 67) lose their connections too; the sessions are the hub calls' to end.
        for (auto& [key, h] : hubHosted_) {
            if (h.linkId != linkId) continue;
            for (const auto& [conn, c] : h.conns) upstream.emplace_back(h.callId, conn);
            h.conns.clear();
        }
        for (auto& [key, h] : hubHome_) {
            if (h.linkId != linkId) continue;
            for (const auto& [conn, c] : h.conns) devices.emplace_back(h, conn);
            h.conns.clear();
        }
    }
    for (const auto& [callId, conn] : upstream) relayClose(linkId, callId, conn);
    for (const auto& [home, conn] : devices) closeOnDevice(home, conn);
}

bool PlexusCalls::spendRelayTicket(uint64_t member) {
    std::lock_guard<std::mutex> lock(mutex_);
    const double burst = config_.relayBurst > 0 ? config_.relayBurst : kRelayTicketBurst;
    auto budget = relayTickets_.try_emplace(member, burst, kRelayTicketsPerHour, qint64(3600) * 1000).first;
    return budget->second.take(1, steadyMs());
}

void PlexusCalls::memberGone(uint64_t member) {
    if (member == 0) return;

    // Taken out under the lock, ended outside it, as a cut link's are.
    std::vector<Hosted> hosted;
    std::vector<Home> homes;
    std::set<quint64> links;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = hosted_.begin(); it != hosted_.end();) {
            if (it->second.member != member) {
                ++it;
                continue;
            }
            hosted.push_back(it->second);
            links.insert(it->second.linkId);
            it = hosted_.erase(it);
        }
        for (auto it = home_.begin(); it != home_.end();) {
            if (it->second.member != member) {
                ++it;
                continue;
            }
            homes.push_back(it->second);
            links.insert(it->second.linkId);
            it = home_.erase(it);
        }
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->second.member != member) {
                ++it;
                continue;
            }
            links.insert(it->second.linkId);
            it = pending_.erase(it);
        }
    }

    // The other side hears it ended as after a block; the relay sessions go where the console is there (endHome()).
    for (const Hosted& h : hosted) endHosted(h, QStringLiteral("blocked"), true);
    for (const Home& h : homes) endHome(h, QStringLiteral("blocked"), true);
    for (const quint64 linkId : links) updateLive(linkId);
}

void PlexusCalls::onLinkCut(quint64 linkId) {
    // Removed, blocked, paused or another server now: every call of it ends here, at once.
    std::vector<Hosted> hosted;
    std::vector<Home> homes;
    std::vector<std::pair<CallKey, Pending>> pending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = hosted_.begin(); it != hosted_.end();) {
            if (it->second.linkId == linkId) {
                hosted.push_back(it->second);
                it = hosted_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = home_.begin(); it != home_.end();) {
            if (it->second.linkId == linkId) {
                homes.push_back(it->second);
                it = home_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->second.linkId == linkId) {
                pending.emplace_back(it->first, it->second);
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
    }
    if (hosted.empty() && homes.empty() && pending.empty()) return;

    bool blocked = false;
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId == linkId) blocked = p.blocked;
    const QString reason = blocked ? QStringLiteral("blocked") : QStringLiteral("link");

    // Their relay sessions go too (endHome()), where the console is there to say so.
    for (const Hosted& h : hosted) endHosted(h, reason, false);
    for (const Home& h : homes) endHome(h, reason, false);
    for (const auto& [key, p] : pending) {
        if (host_.toDevice)
            host_.toDevice(p.member, p.deviceId, MAGIC_CALL_DM_TICKET_RESPONSE, 1,
                           { {"toServer", p.server}, {"peerId", QString::number(p.remote)}, {"callId", key.second}, {"error", "PEER_UNREACHABLE"} });
    }
    links_.setCallsLive(linkId, false);
}

void PlexusCalls::onAllowlist(const QStringList& allowlist) {
    {
        std::lock_guard<std::mutex> lock(allowlistMutex_);
        allowlistDue_ = allowlist;
    }
    jobsCv_.notify_all();
}

// --- The service's own thread ------------------------------------------------------------------------------------

void PlexusCalls::post(Job job) {
    {
        std::lock_guard<std::mutex> lock(jobsMutex_);
        jobs_.push_back(std::move(job));
    }
    jobsCv_.notify_all();
}

void PlexusCalls::loop() {
    while (running_.load()) {
        std::vector<Job> jobs;
        {
            std::unique_lock<std::mutex> lock(jobsMutex_);
            jobsCv_.wait_for(lock, std::chrono::milliseconds(500), [this] {
                std::lock_guard<std::mutex> due(allowlistMutex_);
                return !jobs_.empty() || (allowlistDue_.has_value() && steadyMs() >= allowlistRetryAtMs_) || !running_.load();
            });
            jobs.swap(jobs_);
        }
        if (!running_.load()) break;

        for (Job& job : jobs) {
            try {
                job();
            } catch (const std::exception& e) {
                qWarning() << "plexus calls: a job failed:" << e.what();
            }
        }

        std::optional<QStringList> allowlist;
        {
            std::lock_guard<std::mutex> lock(allowlistMutex_);
            if (steadyMs() >= allowlistRetryAtMs_) allowlist.swap(allowlistDue_);
        }
        if (allowlist) writeAllowlist(*allowlist);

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
                sweepListedRooms();
            }
            if (now - lastResolveMs_ >= kResolveEveryMs || (resolving_ && resolving_->done.load())) resolveMedia();

            // This machine's own addresses, kept out of the allowlist: written again when they change.
            if (!config_.turnDb.isEmpty()) {
                if (now - lastResolveOwnMs_ >= kResolveEveryMs || (resolvingOwn_ && resolvingOwn_->done.load())) resolveOwn();
                if (allowlistLast_ && ownAddresses() != ownLast_) {
                    std::lock_guard<std::mutex> lock(allowlistMutex_);
                    if (!allowlistDue_) allowlistDue_ = allowlistLast_;
                }
            }
        } catch (const std::exception& e) {
            qWarning() << "plexus calls: the sweep failed:" << e.what();
        }
    }
}

void PlexusCalls::timers(qint64 now) {
    std::map<quint64, bool> up;
    for (const PlexusLinks::Peer& p : links_.peers()) up[p.linkId] = p.up;
    const qint64 wall = QDateTime::currentMSecsSinceEpoch();

    std::vector<std::pair<CallKey, Pending>> late;
    std::vector<std::pair<Home, QString>> ended;
    std::vector<Hosted> lost;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        // Tickets the host never answered.
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (now >= it->second.deadlineMs) {
                late.emplace_back(it->first, it->second);
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }

        // A member's calls hosted elsewhere: past their credentials, or their link down too long.
        for (auto it = home_.begin(); it != home_.end();) {
            Home& h = it->second;
            const bool linkUp = up.count(h.linkId) && up[h.linkId];
            if (linkUp) h.linkDownSinceMs = 0;
            else if (h.linkDownSinceMs == 0) h.linkDownSinceMs = now;

            QString reason;
            if (wall >= h.expiresAtMs) reason = QStringLiteral("time");
            else if (!linkUp && now - h.linkDownSinceMs > linkDownMs()) reason = QStringLiteral("link");
            if (!reason.isEmpty()) {
                ended.emplace_back(h, reason);
                it = home_.erase(it);
            } else {
                ++it;
            }
        }

        // Calls hosted here whose link stayed down.
        for (auto it = hosted_.begin(); it != hosted_.end();) {
            Hosted& h = it->second;
            const bool linkUp = up.count(h.linkId) && up[h.linkId];
            if (linkUp) h.linkDownSinceMs = 0;
            else if (h.linkDownSinceMs == 0) h.linkDownSinceMs = now;

            if (!linkUp && now - h.linkDownSinceMs > linkDownMs()) {
                lost.push_back(h);
                it = hosted_.erase(it);
            } else {
                ++it;
            }
        }
    }

    for (const auto& [key, p] : late) {
        if (host_.toDevice)
            host_.toDevice(p.member, p.deviceId, MAGIC_CALL_DM_TICKET_RESPONSE, 1,
                           { {"toServer", p.server}, {"peerId", QString::number(p.remote)}, {"callId", key.second}, {"error", "PEER_UNREACHABLE"} });
        updateLive(p.linkId);
    }
    for (const auto& [h, reason] : ended) endHome(h, reason, true);
    for (const Hosted& h : lost) endHosted(h, QStringLiteral("link"), false);
}

void PlexusCalls::sweep(qint64 now) {
    std::vector<Hosted> all;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, h] : hosted_) all.push_back(h);
    }
    std::map<QString, QStringList> inRooms;   // Who LiveKit has in each room asked about.

    for (const Hosted& h : all) {
        QString reason;
        bool seen = false;

        // The conversation and the blocks as they are now, then the time, then whether the member is there.
        const auto route = routeOf(h.linkId);
        if (!route || !route->calls || !dm_.callAllowed(*route, h.member, h.remote)) {
            reason = QStringLiteral("blocked");
        } else if (now - h.startedMs > static_cast<qint64>(config_.maxHours) * 3600 * 1000) {
            reason = QStringLiteral("time");
        } else if (const auto present = liveKit_.participants(h.room)) {
            inRooms[h.room] = *present;
            const QString prefix = LiveKit::identityFor(h.member) + QLatin1Char('.');
            seen = std::any_of(present->begin(), present->end(), [&prefix](const QString& id) { return id.startsWith(prefix); });
            if (!seen && now - std::max(h.ticketMs, h.memberSeenMs) > absentMs()) reason = QStringLiteral("host");
        }

        std::optional<Hosted> ending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = hosted_.find(std::make_pair(h.linkId, h.remote));
            if (it == hosted_.end() || it->second.callId != h.callId) continue;
            if (seen) it->second.memberSeenMs = now;
            if (!reason.isEmpty()) {
                ending = it->second;
                hosted_.erase(it);
            }
        }
        if (ending) endHosted(*ending, reason, true);
    }

    sweepRooms(now, std::move(inRooms));
    sweepHomes(now);
}

void PlexusCalls::sweepRooms(qint64 now, std::map<QString, QStringList> seen) {
    // The rooms of calls ended here lately, as long as a token refreshed in them may last.
    std::vector<QString> recent;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = recentRooms_.begin(); it != recentRooms_.end();) {
            if (now - it->second.second > kRecentRoomMs) {
                it = recentRooms_.erase(it);
                continue;
            }
            if (!seen.count(it->first)) recent.push_back(it->first);
            ++it;
        }
    }
    for (const QString& room : recent)
        if (const auto present = liveKit_.participants(room)) seen[room] = *present;

    removeStrays(seen);
}

void PlexusCalls::sweepListedRooms() {
    const auto rooms = liveKit_.rooms();
    if (!rooms) return;

    // Only the rooms of calls across links, as many as one pass may ask about; the rest wait for the next.
    std::map<QString, QStringList> seen;
    int asked = 0;
    for (const QString& room : *rooms) {
        if (!isLinkRoom(room)) continue;
        if (++asked > kMaxListedRooms) break;
        if (const auto present = liveKit_.participants(room)) seen[room] = *present;
    }
    removeStrays(seen);
}

void PlexusCalls::removeStrays(const std::map<QString, QStringList>& seen) {
    // A remote participant no session holds goes, whatever brought it in (a token LiveKit refreshed through the tunnel,
    // an old slot, a link gone, a call this server forgot when it restarted): such a token buys at most one sweep.
    std::vector<std::pair<QString, QString>> orphans;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::set<std::pair<QString, QString>> held;
        for (const auto& [key, h] : hosted_)
            if (!h.identity.isEmpty()) held.emplace(h.room, h.identity);
        for (const auto& [key, h] : hubHosted_)
            if (!h.identity.isEmpty()) held.emplace(h.room, h.identity);
        for (const auto& [room, present] : seen)
            for (const QString& identity : present)
                if (identity.startsWith(QLatin1Char('r')) && !held.count(std::make_pair(room, identity))) orphans.emplace_back(room, identity);
    }
    for (const auto& [room, identity] : orphans) liveKit_.remove(room, identity);
}

void PlexusCalls::sweepHomes(qint64 now) {
    std::vector<Home> all;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, h] : home_) all.push_back(h);
    }

    // The conversation and the blocks as they are now, as at the ticket; a link gone or blocked is the cut's and the timers'.
    for (const Home& h : all) {
        const auto route = routeOf(h.linkId);
        if (!route || dm_.callAllowed(*route, h.member, h.remote)) continue;

        std::optional<Home> ending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = home_.find(CallKey{ h.linkId, h.callId });
            if (it == home_.end() || it->second.member != h.member || it->second.deviceId != h.deviceId) continue;
            ending = it->second;
            home_.erase(it);
        }
        endHome(*ending, QStringLiteral("blocked"), true);
    }

    // Budgets of devices that hold no call any more, and of members back to a full one.
    std::lock_guard<std::mutex> lock(mutex_);
    std::set<std::pair<uint64_t, QString>> holding;
    for (const auto& [key, h] : home_) holding.emplace(h.member, h.deviceId);
    for (const auto& [key, h] : hubHome_) holding.emplace(h.member, h.deviceId);
    for (auto it = tunnelBudgets_.begin(); it != tunnelBudgets_.end();) {
        if (holding.count(it->first)) ++it;
        else it = tunnelBudgets_.erase(it);
    }
    for (auto it = relayTickets_.begin(); it != relayTickets_.end();) {
        if (it->second.available(now) >= kRelayTicketBurst) it = relayTickets_.erase(it);
        else ++it;
    }
}

void PlexusCalls::endHosted(const Hosted& hosted, const QString& reason, bool tell) {
    for (const auto& [conn, c] : hosted.conns) relayClose(hosted.linkId, hosted.callId, conn);

    // Its room stays watched a while (sweepRooms()), the oldest such going first.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!recentRooms_.count(hosted.room) && static_cast<int>(recentRooms_.size()) >= kMaxRecentRooms) {
            const auto oldest = std::min_element(recentRooms_.begin(), recentRooms_.end(),
                                                 [](const auto& a, const auto& b) { return a.second.second < b.second.second; });
            recentRooms_.erase(oldest);
        }
        recentRooms_[hosted.room] = std::make_pair(hosted.linkId, steadyMs());
    }

    // The person there is taken out at LiveKit (on the service's thread: it waits for LiveKit).
    if (!hosted.identity.isEmpty()) {
        const QString room = hosted.room;
        const QString identity = hosted.identity;
        if (std::this_thread::get_id() == thread_.get_id()) liveKit_.remove(room, identity);
        else post([this, room, identity] { liveKit_.remove(room, identity); });
    }

    if (tell) live(hosted.linkId, hosted.callId, QStringLiteral("end"), { {"reason", reason} });
    updateLive(hosted.linkId);
}

void PlexusCalls::endHome(const Home& home, const QString& reason, bool tell) {
    if (host_.toDevice)
        host_.toDevice(home.member, home.deviceId, MAGIC_PLEXUS_CALL_ENDED, 0,
                       { {"server", home.server}, {"callId", home.callId}, {"reason", reason} });
    if (tell) live(home.linkId, home.callId, QStringLiteral("end"), { {"reason", reason} });

    // Its credentials stay good until they run out (within the relay's quotas); with the console, its sessions end now.
    cutRelaySessions({ home.callId });
    updateLive(home.linkId);
}

void PlexusCalls::closeOnDevice(const Home& home, int conn) {
    if (host_.toDevice)
        host_.toDevice(home.member, home.deviceId, MAGIC_PLEXUS_CALL_TUNNEL, 0, { {"callId", home.callId}, {"conn", conn}, {"op", "close"} });
}

bool PlexusCalls::live(quint64 linkId, const QString& callId, const QString& op, QJsonObject fields) {
    fields.insert(QStringLiteral("callId"), callId);
    fields.insert(QStringLiteral("op"), op);
    return links_.sendLive(linkId, fields);
}

void PlexusCalls::updateLive(quint64 linkId) {
    bool any = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, h] : hosted_) any = any || h.linkId == linkId;
        for (const auto& [id, h] : home_) any = any || h.linkId == linkId;
        for (const auto& [id, p] : pending_) any = any || p.linkId == linkId;
        for (const auto& [key, h] : hubHosted_) any = any || h.linkId == linkId;
        for (const auto& [key, h] : hubHome_) any = any || h.linkId == linkId;
    }
    links_.setCallsLive(linkId, any);
}

std::optional<PlexusDm::Route> PlexusCalls::routeOf(quint64 linkId) const {
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId == linkId) {
            auto r = dm_.route(p.fingerprint);
            if (!r || r->peerKey.isEmpty()) return std::nullopt;
            return r;
        }
    return std::nullopt;
}

PlexusCalls::Hosted* PlexusCalls::hostedByCall(quint64 linkId, const QString& callId) {
    for (auto& [key, h] : hosted_)
        if (h.linkId == linkId && h.callId == callId) return &h;
    const auto hub = hubHosted_.find(CallKey{ linkId, callId });
    return hub != hubHosted_.end() ? &hub->second : nullptr;
}

PlexusCalls::Home* PlexusCalls::homeByCall(const CallKey& key) {
    if (const auto it = home_.find(key); it != home_.end()) return &it->second;
    if (const auto it = hubHome_.find(key); it != hubHome_.end()) return &it->second;
    return nullptr;
}

// --- Hub calls (protocol 67) -------------------------------------------------------------------------------------

bool PlexusCalls::callIdTaken(quint64 linkId, const QString& callId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const CallKey key{ linkId, callId };
    if (home_.count(key) || pending_.count(key) || hubHosted_.count(key) || hubHome_.count(key)) return true;
    for (const auto& [k, h] : hosted_)
        if (h.linkId == linkId && h.callId == callId) return true;
    return false;
}

bool PlexusCalls::openHubSlot(quint64 linkId, const QString& callId, const QString& room, const QString& identity, quint8 sources) {
    if (stopped_.load() || !isHex32(callId)) return false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const CallKey key{ linkId, callId };
        if (home_.count(key) || pending_.count(key) || hubHosted_.count(key) || hubHome_.count(key)) return false;
        for (const auto& [k, h] : hosted_)
            if (h.linkId == linkId && h.callId == callId) return false;

        Hosted h;
        h.linkId = linkId;
        h.room = room;
        h.callId = callId;
        h.slot = identity.section(QLatin1Char('.'), -1);
        h.identity = identity;
        h.startedMs = steadyMs();
        h.ticketMs = h.startedMs;
        h.sources = sources;
        hubHosted_.emplace(key, std::move(h));
    }
    updateLive(linkId);
    return true;
}

void PlexusCalls::setHubSlotSources(quint64 linkId, const QString& callId, quint8 sources) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = hubHosted_.find(CallKey{ linkId, callId });
    if (it != hubHosted_.end()) it->second.sources = sources;
}

void PlexusCalls::closeHubSlot(quint64 linkId, const QString& callId) {
    std::vector<int> conns;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hubHosted_.find(CallKey{ linkId, callId });
        if (it == hubHosted_.end()) return;
        for (const auto& [conn, c] : it->second.conns) conns.push_back(conn);
        hubHosted_.erase(it);
    }

    // Each connection closed at LiveKit and towards the member's server, which closes it on the device.
    for (const int conn : conns) {
        relayClose(linkId, callId, conn);
        live(linkId, callId, QStringLiteral("close"), { {"conn", conn} });
    }
    updateLive(linkId);
}

bool PlexusCalls::openHubHome(quint64 linkId, uint64_t member, const QString& deviceId, const QString& callId, const QString& server,
                              QJsonObject* relay, qint64* expiresAtMs) {
    if (stopped_.load() || !relays() || !isHex32(callId)) return false;

    // The relay's credentials, for as long as a hub session may last (PLEXUS_CALL_MAX_HOURS): the device cannot swap them in a call.
    const qint64 expires = QDateTime::currentSecsSinceEpoch() + static_cast<qint64>(config_.maxHours) * 3600;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const CallKey key{ linkId, callId };
        if (home_.count(key) || pending_.count(key) || hubHosted_.count(key) || hubHome_.count(key)) return false;
        for (const auto& [k, h] : hosted_)
            if (h.linkId == linkId && h.callId == callId) return false;

        Home h;
        h.linkId = linkId;
        h.member = member;
        h.deviceId = deviceId;
        h.callId = callId;
        h.server = server;
        h.expiresAtMs = expires * 1000;
        hubHome_.emplace(key, std::move(h));
    }

    const QString username = turnUsername(expires, callId);
    *relay = QJsonObject{ {"urls", QJsonArray::fromStringList(config_.turnUrls)}, {"username", username},
                          {"credential", turnCredential(config_.turnSecret, username)} };
    *expiresAtMs = expires * 1000;
    updateLive(linkId);
    return true;
}

void PlexusCalls::closeHubHome(quint64 linkId, const QString& callId) {
    Home home;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hubHome_.find(CallKey{ linkId, callId });
        if (it == hubHome_.end()) return;
        home = it->second;
        hubHome_.erase(it);
    }

    // Its connections closed on the device and at the host; its relay sessions end now where the console is there to say so.
    for (const auto& [conn, c] : home.conns) {
        closeOnDevice(home, conn);
        live(linkId, callId, QStringLiteral("close"), { {"conn", conn} });
    }
    cutRelaySessions({ callId });
    updateLive(linkId);
}

// --- The relay's allowlist and console ---------------------------------------------------------------------------

void PlexusCalls::writeAllowlist(const QStringList& taken) {
    // Never this machine's own addresses, whatever a linked server announced: the relay must not reach back into it.
    allowlistLast_ = taken;
    ownLast_ = ownAddresses();
    const QStringList allowlist = withoutOwn(taken, ownLast_);

    static const QString name = QStringLiteral("plexus-turn-db");
    bool ok = false;
    QString why;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
        db.setDatabaseName(config_.turnDb);
        db.setConnectOptions(QStringLiteral("QSQLITE_BUSY_TIMEOUT=3000"));
        if (!db.isValid() || !db.open()) {
            why = db.isValid() ? db.lastError().text() : QStringLiteral("Qt's SQLite driver is missing");
        } else {
            QSqlQuery q(db);
            ok = true;
            for (const char* statement : kTurnSchema) ok = ok && q.exec(QString::fromLatin1(statement));

            // The realm-less rows, exactly the list: what is gone is deleted, what is new is added, in one transaction.
            QStringList present;
            if (ok && db.transaction()) {
                ok = q.exec(QStringLiteral("SELECT ip_range FROM allowed_peer_ip WHERE realm = ''"));
                while (ok && q.next()) present << q.value(0).toString();
                for (const QString& ip : present) {
                    if (!ok || allowlist.contains(ip)) continue;
                    q.prepare(QStringLiteral("DELETE FROM allowed_peer_ip WHERE realm = '' AND ip_range = ?"));
                    q.addBindValue(ip);
                    ok = q.exec();
                }
                for (const QString& ip : allowlist) {
                    if (!ok || present.contains(ip)) continue;
                    q.prepare(QStringLiteral("INSERT INTO allowed_peer_ip (realm, ip_range) VALUES ('', ?)"));
                    q.addBindValue(ip);
                    ok = q.exec();
                }
                ok = ok ? db.commit() : (db.rollback(), false);
            } else {
                ok = false;
            }
            if (!ok) why = q.lastError().text().isEmpty() ? db.lastError().text() : q.lastError().text();
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);

    // coturn runs as a user of its own and reads it.
    if (ok) {
        QFile::setPermissions(config_.turnDb, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther);
    } else {
        qWarning().noquote() << "plexus calls: the relay's allowlist in TURN_DB could not be written:" << why;
        // Tried again in a minute, with the latest list by then.
        std::lock_guard<std::mutex> lock(allowlistMutex_);
        allowlistRetryAtMs_ = steadyMs() + kAllowlistRetryMs;
        if (!allowlistDue_) allowlistDue_ = taken;
    }
}

void PlexusCalls::cutRelaySessions(const QStringList& callIds) {
    if (config_.turnCliHost.isEmpty()) return;

    // Queued for one worker at a time, which takes everything waiting by then; it never touches this object.
    const std::shared_ptr<CliQueue> queue = cli_;
    {
        std::lock_guard<std::mutex> lock(queue->mutex);
        for (const QString& callId : callIds)
            if (isHex32(callId) && !queue->callIds.contains(callId) && queue->callIds.size() < kMaxCliQueue) queue->callIds << callId;
        if (queue->running || queue->callIds.isEmpty()) return;
        queue->running = true;
    }
    std::thread([queue, host = config_.turnCliHost, port = config_.turnCliPort, password = config_.turnCliPassword] {
        for (;;) {
            QStringList batch;
            {
                std::lock_guard<std::mutex> lock(queue->mutex);
                batch.swap(queue->callIds);
                if (batch.isEmpty()) {
                    queue->running = false;
                    return;
                }
            }
            cancelAtConsole(host, port, password, batch);
        }
    }).detach();
}

void PlexusCalls::resolveMedia() {
    QStringList ips;
    if (resolving_) {
        // A lookup under way is waited for; one that ended gives its public addresses.
        if (!resolving_->done.load()) return;
        std::lock_guard<std::mutex> lock(resolving_->mutex);
        ips = publicAddresses(resolving_->addresses);
        resolving_.reset();
    } else {
        lastResolveMs_ = steadyMs();
        if (!hosts()) {
            // Nothing hosted here: no address for anyone's relay to send to.
        } else if (!config_.mediaAddresses.isEmpty()) {
            ips = publicAddresses(config_.mediaAddresses);
        } else if (!config_.nodeIp.isEmpty()) {
            ips = publicAddresses({ config_.nodeIp });
        } else {
            // LiveKit's own host: an address as it is, a name looked up on a thread of its own (DNS may hang).
            const QString host = QUrl(liveKit_.clientUrl()).host();
            const QHostAddress literal(host);
            if (!literal.isNull()) {
                ips = publicAddresses({ literal.toString() });
            } else if (!host.isEmpty()) {
                auto shared = std::make_shared<Resolved>();
                resolving_ = shared;
                std::thread([shared, host] {
                    QStringList found;
                    for (const QHostAddress& a : QHostInfo::fromName(host).addresses()) found << a.toString();
                    {
                        std::lock_guard<std::mutex> lock(shared->mutex);
                        shared->addresses = found;
                    }
                    shared->done.store(true);
                }).detach();

                // Until it ends, what was announced stays; at the start, the flags without addresses.
                if (links_.ownMedia() == Media{}) links_.setOwnMedia(Media{ hosts(), relays(), {} });
                return;
            }
        }
    }

    links_.setOwnMedia(Media{ hosts(), relays(), ips });
}

void PlexusCalls::resolveOwn() {
    if (resolvingOwn_) {
        // A lookup under way is waited for; one that ended is what this machine's names are now.
        if (!resolvingOwn_->done.load()) return;
        std::lock_guard<std::mutex> lock(resolvingOwn_->mutex);
        ownResolved_ = resolvingOwn_->addresses;
        resolvingOwn_.reset();
        return;
    }
    lastResolveOwnMs_ = steadyMs();

    // The names this machine is reached by: PUBLIC_HOST and the like, LiveKit's address, the relay's.
    QStringList names;
    QStringList candidates = config_.ownHosts;
    candidates << QUrl(liveKit_.clientUrl()).host();
    for (const QString& url : config_.turnUrls) candidates << turnUrlHost(url);
    for (const QString& name : candidates)
        if (!name.isEmpty() && QHostAddress(name).isNull() && !names.contains(name)) names << name;
    if (names.isEmpty()) {
        ownResolved_.clear();
        return;
    }

    // On a thread of its own (DNS may hang), as resolveMedia() does.
    auto shared = std::make_shared<Resolved>();
    resolvingOwn_ = shared;
    std::thread([shared, names] {
        QStringList found;
        for (const QString& name : names)
            for (const QHostAddress& a : QHostInfo::fromName(name).addresses()) found << a.toString();
        {
            std::lock_guard<std::mutex> lock(shared->mutex);
            shared->addresses = found;
        }
        shared->done.store(true);
    }).detach();
}

QStringList PlexusCalls::ownAddresses() const {
    QStringList out;
    const auto add = [&out](const QString& text) {
        const QHostAddress a(text);
        if (!a.isNull() && !out.contains(a.toString())) out << a.toString();
    };

    // As written, as announced, as LiveKit's and the relay's addresses are, and as this machine's names resolved.
    for (const QString& text : config_.ownHosts) add(text);
    for (const QString& text : config_.mediaAddresses) add(text);
    add(config_.nodeIp);
    add(QUrl(liveKit_.clientUrl()).host());
    for (const QString& url : config_.turnUrls) add(turnUrlHost(url));
    for (const QString& text : links_.ownMedia().ips) add(text);
    for (const QString& text : ownResolved_) add(text);
    out.sort();
    return out;
}

// --- The connections to LiveKit ----------------------------------------------------------------------------------

bool PlexusCalls::onRelayThread(std::function<void(QObject* anchor)> work) {
    std::lock_guard<std::mutex> lock(relay_->anchorMutex);
    QObject* anchor = relay_->anchor;
    if (!anchor) return false;
    QMetaObject::invokeMethod(anchor, [anchor, work = std::move(work)] { work(anchor); }, Qt::QueuedConnection);
    return true;
}

void PlexusCalls::relayOpen(quint64 linkId, const QString& callId, int conn, const QByteArray& head, const QByteArray& rest, bool upgrade) {
    const QUrl api = liveKit_.apiUrl();
    const bool tls = api.scheme() == QLatin1String("https");
    const QString host = api.host();
    const quint16 port = static_cast<quint16>(api.port(tls ? 443 : 80));
    const bool pinned = liveKit_.apiIsPinned();

    onRelayThread([this, linkId, callId, conn, head, rest, upgrade, tls, host, port, pinned](QObject* anchor) {
        const QString key = connKey(linkId, callId, conn);
        relayCloseUp(key, false);

        QTcpSocket* socket = tls ? new QSslSocket(anchor) : new QTcpSocket(anchor);
        socket->setReadBufferSize(static_cast<qint64>(kConnBurstBytes));
        Relay::Up& up = relay_->ups[key];
        up.linkId = linkId;
        up.callId = callId;
        up.conn = conn;
        up.socket = socket;
        up.head = head;
        up.waiting = rest;
        up.upgrade = upgrade;

        // Up: the head alone; the client's bytes wait for LiveKit's answer.
        const auto ready = [this, key, socket] {
            const auto it = relay_->ups.find(key);
            if (it == relay_->ups.end() || it->second.socket != socket) return;
            it->second.ready = true;
            socket->write(it->second.head);
        };

        if (tls) {
            auto* ssl = static_cast<QSslSocket*>(socket);
            // A pinned certificate is the one trusted there, signed by anyone or nobody; no other gets the token.
            if (pinned) {
                QObject::connect(ssl, &QSslSocket::sslErrors, ssl, [this, ssl](const QList<QSslError>& errors) {
                    if (liveKit_.isPinned(ssl->peerCertificate())) ssl->ignoreSslErrors(errors);
                });
            }
            QObject::connect(ssl, &QSslSocket::encrypted, ssl, [this, ssl, pinned, ready] {
                if (pinned && !liveKit_.isPinned(ssl->peerCertificate())) {
                    ssl->abort();
                    return;
                }
                ready();
            });
        } else {
            QObject::connect(socket, &QAbstractSocket::connected, socket, ready);
        }
        QObject::connect(socket, &QIODevice::readyRead, socket, [this, key] { relayDrain(key); });
        QObject::connect(socket, &QAbstractSocket::disconnected, socket, [this, key] {
            relayDrain(key);
            relayCloseUp(key, true);
        });
        QObject::connect(socket, &QAbstractSocket::errorOccurred, socket, [this, key](QAbstractSocket::SocketError) {
            relayCloseUp(key, true);
        });

        // Up and answered in time, or closed.
        QTimer::singleShot(kConnectTimeoutMs, socket, [this, key, socket] {
            const auto it = relay_->ups.find(key);
            if (it != relay_->ups.end() && it->second.socket == socket && !it->second.answered) relayCloseUp(key, true);
        });

        if (tls) static_cast<QSslSocket*>(socket)->connectToHostEncrypted(host, port);
        else socket->connectToHost(host, port);
    });
}

void PlexusCalls::relayWrite(quint64 linkId, const QString& callId, int conn, const QByteArray& bytes) {
    onRelayThread([this, linkId, callId, conn, bytes](QObject*) {
        const QString key = connKey(linkId, callId, conn);
        const auto it = relay_->ups.find(key);
        if (it == relay_->ups.end()) return;
        Relay::Up& up = it->second;

        // /rtc/validate, or an /rtc LiveKit did not switch: nothing more of the client's goes there.
        if (!up.upgrade || (up.answered && !up.switched)) return;
        if (!up.switched) {
            // Held until the switch, bounded like the connection's budget: a member that floods it before then loses it.
            if (up.waiting.size() + bytes.size() > static_cast<qsizetype>(kConnBurstBytes)) {
                relayCloseUp(key, true);
                return;
            }
            up.waiting += bytes;
            return;
        }
        up.socket->write(bytes);
    });
}

void PlexusCalls::relayClose(quint64 linkId, const QString& callId, int conn) {
    onRelayThread([this, linkId, callId, conn](QObject*) { relayCloseUp(connKey(linkId, callId, conn), false); });
}

void PlexusCalls::relayDrain(const QString& key) {
    const auto it = relay_->ups.find(key);
    if (it == relay_->ups.end()) return;
    Relay::Up& up = it->second;

    // What LiveKit sent, within the connection's budget; the rest waits in the socket, which then stops reading.
    const qint64 now = steadyMs();
    while (up.socket->bytesAvailable() > 0) {
        const qint64 allowance = static_cast<qint64>(up.budget.available(now));
        if (allowance <= 0) {
            if (!up.drainQueued) {
                up.drainQueued = true;
                QTimer::singleShot(100, up.socket, [this, key] {
                    const auto again = relay_->ups.find(key);
                    if (again == relay_->ups.end()) return;
                    again->second.drainQueued = false;
                    relayDrain(key);
                });
            }
            return;
        }
        QByteArray bytes = up.socket->read(std::min<qint64>({ up.socket->bytesAvailable(), allowance, kMaxDataBytes }));
        if (bytes.isEmpty()) return;
        up.budget.take(static_cast<double>(bytes.size()), now);

        // LiveKit's answer, read whole first: only its switch to a WebSocket (101) lets the client's held bytes through.
        // Any other answer, and every /rtc/validate one, goes to the member with its body, then the connection closes.
        if (!up.answered) {
            up.answer += bytes;
            const int end = up.answer.indexOf("\r\n\r\n");
            if (end < 0) {
                if (up.answer.size() > kMaxHeadBytes) {
                    relayCloseUp(key, true);
                    return;
                }
                continue;
            }
            up.answered = true;
            bytes.swap(up.answer);
            up.answer.clear();
            up.switched = up.upgrade && answerStatus(bytes).value_or(0) == 101;
            if (!up.switched) {
                const qint64 length = answerContentLength(bytes);
                up.bodyLeft = length < 0 ? -1 : std::max<qint64>(0, length - (bytes.size() - end - 4));
            }

            if (!upstreamData(up.linkId, up.callId, up.conn, bytes)) return;
            if (up.switched) {
                if (!up.waiting.isEmpty()) up.socket->write(up.waiting);
                up.waiting.clear();
            } else if (up.bodyLeft == 0) {
                relayCloseUp(key, true);
                return;
            } else if (up.bodyLeft < 0) {
                // A body of no stated length: until LiveKit closes, or a moment.
                QTimer::singleShot(kConnectTimeoutMs, up.socket, [this, key, socket = up.socket] {
                    const auto again = relay_->ups.find(key);
                    if (again != relay_->ups.end() && again->second.socket == socket) relayCloseUp(key, true);
                });
            }
            continue;
        }

        if (!upstreamData(up.linkId, up.callId, up.conn, bytes)) return;
        if (!up.switched && up.bodyLeft > 0) {
            up.bodyLeft = std::max<qint64>(0, up.bodyLeft - bytes.size());
            if (up.bodyLeft == 0) {
                relayCloseUp(key, true);
                return;
            }
        }
    }
}

void PlexusCalls::relayCloseUp(const QString& key, bool tell) {
    const auto it = relay_->ups.find(key);
    if (it == relay_->ups.end()) return;
    const Relay::Up up = it->second;
    relay_->ups.erase(it);

    up.socket->disconnect();
    up.socket->abort();
    up.socket->deleteLater();
    if (tell) upstreamClosed(up.linkId, up.callId, up.conn);
}

bool PlexusCalls::upstreamData(quint64 linkId, const QString& callId, int conn, const QByteArray& bytes) {
    // The lane's budget spent, or the link gone: the connection is closed both ways.
    if (live(linkId, callId, QStringLiteral("data"), { {"conn", conn}, {"data", b64(bytes)} })) return true;
    relayClose(linkId, callId, conn);
    upstreamClosed(linkId, callId, conn);
    return false;
}

void PlexusCalls::upstreamClosed(quint64 linkId, const QString& callId, int conn) {
    bool known = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Hosted* h = hostedByCall(linkId, callId)) known = h->conns.erase(conn) > 0;
    }
    if (known) live(linkId, callId, QStringLiteral("close"), { {"conn", conn} });
}

}
