/**
 * @file PlexusCallRules.h
 * @brief DM calls across links (17g-4, link feature "call/v1"): what needs no socket, database or LiveKit.
 *
 * A call lives on one server's LiveKit, the host's. The member whose server
 * does not host reaches it only through their own server: the signalling as
 * tunnel connections over the link's live lane (PLEXUS_LINK_LIVE), the media
 * only through their own server's TURN relay, which forwards to linked
 * servers' media addresses and nowhere else. Here: the relay's credentials,
 * the names LiveKit knows a call and its people by, the request head the
 * host lets through to its LiveKit (and what it takes out of it), the media
 * addresses a server announces and the ones taken from another, and the
 * limits. Header-only, so each is unit tested (tests/tst_plexuscall.cpp).
 *
 * The other server is never trusted: every field it sends is read as if
 * hostile, and what does not read as its kind says is dropped whole.
 */

#pragma once

#include "PlexusRules.h"
#include "../services/PlexusWire.h"

#include <sodium.h>

#include <QByteArray>
#include <QCryptographicHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QMessageAuthenticationCode>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <cstdint>
#include <optional>

namespace synapsys::services::plexuscall {

    // --- Names ------------------------------------------------------------------------------------------

    // The feature a link carries these under is plexus::kFeatureCall ("call/v1", PlexusRules.h).

    /** @brief The queued item a server announces its media with: {host, relay, ips}. */
    inline const QString kMediaKind = QStringLiteral("call/media/v1");

    // --- Limits -----------------------------------------------------------------------------------------

    /** @brief Calls hosted for one link at once when PLEXUS_CALLS_PER_LINK does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultCallsPerLink = 4;
    inline constexpr int kCallsPerLinkCeiling = 32;

    /** @brief Calls across links one server hosts at once, and takes part in as the home side, each. */
    inline constexpr int kMaxCallsPerServer = 32;

    /** @brief The longest a call across a link lasts when PLEXUS_CALL_MAX_HOURS does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultCallMaxHours = 8;
    inline constexpr int kCallMaxHoursCeiling = 24;

    /** @brief How long a relay credential lasts: the SDK cannot swap ICE servers in a call, so as long as a call may. */
    inline constexpr qint64 kRelayCredentialSeconds = 8 * 3600;

    /** @brief Tickets the host takes per (link, person there) in ten minutes, and per link in an hour. */
    inline constexpr int kTicketsPerPair = 10;
    inline constexpr int kTicketsPairWindowSeconds = 600;
    inline constexpr int kTicketsPerLink = 60;
    inline constexpr int kTicketsLinkWindowSeconds = 3600;

    /** @brief Signal connections one call may have open through a tunnel, numbered 1 to this. */
    inline constexpr int kMaxConns = 4;

    /** @brief Bytes a second one tunnel connection carries each way, and the burst it may run ahead by. */
    inline constexpr double kConnBytesPerSecond = 64 * 1024;
    inline constexpr double kConnBurstBytes = 256 * 1024;

    /** @brief The most bytes one data frame carries (before base64), and the longest request head. */
    inline constexpr int kMaxDataBytes = 48 * 1024;
    inline constexpr int kMaxHeadBytes = 16 * 1024;

    /** @brief The live lane's own budget per link, each way: frames a second (a burst of four seconds) and bytes a minute. */
    inline constexpr int kLiveFramesPerSecond = 200;
    inline constexpr qint64 kLiveBytesPerMinute = 4 * 1024 * 1024;

    /** @brief How long the home server waits for the host's answer to a ticket. */
    inline constexpr qint64 kTicketAnswerMs = 10000;

    /** @brief The host's sweep: how often it looks, how long its member may be away, how long the link may be down. */
    inline constexpr qint64 kSweepMs = 15000;
    inline constexpr qint64 kMemberAbsentMs = 120000;
    inline constexpr qint64 kLinkDownMs = 20000;

    /** @brief The same under PLEXUS_TEST_HOOKS, so a test sees them in seconds. */
    inline constexpr qint64 kTestSweepMs = 1000;
    inline constexpr qint64 kTestMemberAbsentMs = 4000;
    inline constexpr qint64 kTestLinkDownMs = 2000;

    /** @brief Media addresses a server announces and takes from another, per family. */
    inline constexpr int kMaxMediaPerFamily = 4;

    /**
     * @brief Changes of a linked server's media taken at once and an hour (17g-7): past them the latest change waits
     *        for the budget, then is taken and audited; more than kMediaChurnPerMinute in a minute is a strike.
     */
    inline constexpr double kMediaChangeBurst = 6;
    inline constexpr double kMediaChangesPerHour = 12;
    inline constexpr int kMediaChurnPerMinute = 10;

    /**
     * @brief Bytes a second one call's tunnel carries from the member's device towards the host, all its connections
     *        together, and the burst (17g-7): signalling only, so one call never takes the link's whole live lane, and
     *        PLEXUS_CALLS_PER_LINK's default of them fit the pace a server keeps on it.
     */
    inline constexpr double kCallUpBytesPerSecond = 12 * 1024;
    inline constexpr double kCallUpBurstBytes = 128 * 1024;

    /** @brief The most relay addresses TURN_URLS may list. */
    inline constexpr int kMaxTurnUrls = 4;

    /** @brief Relay tickets (calls hosted there) one member gets: a burst of three, then six an hour; and Homes at once. */
    inline constexpr double kRelayTicketBurst = 3;
    inline constexpr double kRelayTicketsPerHour = 6;
    inline constexpr int kMaxHomesPerMember = 2;

    /** @brief PLEXUS_CALL_TUNNEL frames one device may send: data and close a second (with a burst), and opens per ten seconds. */
    inline constexpr double kTunnelFramesPerSecond = 100;
    inline constexpr double kTunnelFrameBurst = 200;
    inline constexpr double kTunnelOpens = 8;
    inline constexpr qint64 kTunnelOpensWindowMs = 10000;

    /**
     * @brief How long the host still looks into the room of a call it ended, and how many such rooms it keeps:
     *        a token LiveKit refreshed through the tunnel lasts minutes, and joins an ended call's room again.
     */
    inline constexpr qint64 kRecentRoomMs = 15 * 60 * 1000;
    inline constexpr int kMaxRecentRooms = 64;

    /**
     * @brief How often the host lists LiveKit's rooms (and once at its start) for remote participants no call holds,
     *        as after a restart, which forgets every call; the same under PLEXUS_TEST_HOOKS; and the most link rooms
     *        one pass looks into.
     */
    inline constexpr qint64 kRoomListMs = 60000;
    inline constexpr qint64 kTestRoomListMs = 2000;
    inline constexpr int kMaxListedRooms = 256;

    // --- Fields -----------------------------------------------------------------------------------------

    /** @brief Whether @p text is 32 lower-case hex digits: a call id or a slot. */
    inline bool isHex32(const QString& text) {
        if (text.size() != 32) return false;
        for (const QChar c : text)
            if (!((c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('a') && c <= QLatin1Char('f')))) return false;
        return true;
    }

    /** @return @p v when it is a call id or a slot (isHex32()); nothing for anything else. */
    inline std::optional<QString> hex32In(const QJsonValue& v) {
        if (!v.isString() || !isHex32(v.toString())) return std::nullopt;
        return v.toString();
    }

    /** @return A tunnel connection's number, 1 to kMaxConns; nothing for anything else. */
    inline std::optional<int> connIn(const QJsonValue& v) {
        const auto n = plexus::wholeNumber(v, 1, kMaxConns);
        if (!n) return std::nullopt;
        return static_cast<int>(*n);
    }

    /** @return Base64 of at most @p maxBytes bytes, strictly decoded; nothing for anything else (an empty string is nothing too). */
    inline std::optional<QByteArray> bytesIn(const QJsonValue& v, int maxBytes) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.isEmpty() || text.size() > (maxBytes / 3 + 2) * 4) return std::nullopt;
        const auto decoded = QByteArray::fromBase64Encoding(text.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.isEmpty() || decoded.decoded.size() > maxBytes) return std::nullopt;
        return decoded.decoded;
    }

    /** @return 16 random bytes as 32 hex digits: a slot. */
    inline QString randomHex32() { return QString::fromLatin1(plexus::randomBytes(16).toHex()); }

    // --- Relay credentials ------------------------------------------------------------------------------

    /** @return The relay user name for @p callId, valid until @p expiresAtSeconds: "<expiry>:<callId>". */
    inline QString turnUsername(qint64 expiresAtSeconds, const QString& callId) {
        return QStringLiteral("%1:%2").arg(expiresAtSeconds).arg(callId);
    }

    /** @return Its credential, as coturn's use-auth-secret checks it: base64(HMAC-SHA1(secret, user name)). */
    inline QString turnCredential(const QByteArray& secret, const QString& username) {
        return QString::fromLatin1(QMessageAuthenticationCode::hash(username.toUtf8(), secret, QCryptographicHash::Sha1).toBase64());
    }

    /**
     * @brief Reads TURN_URLS: up to kMaxTurnUrls turn: or turns: addresses with a port, commas between.
     * @return Them, or nothing when any is not one (calls then have no relay).
     */
    inline std::optional<QStringList> parseTurnUrls(const QString& text) {
        static const QRegularExpression shape(
            QStringLiteral("^turns?:(\\[[0-9a-fA-F:.]{2,45}\\]|[A-Za-z0-9.-]{1,253}):[0-9]{1,5}(\\?transport=(udp|tcp))?$"));
        QStringList out;
        for (const QString& part : text.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
            const QString url = part.trimmed();
            const auto m = shape.match(url);
            if (!m.hasMatch() || out.size() >= kMaxTurnUrls) return std::nullopt;
            const int port = url.section(QLatin1Char(':'), -1).section(QLatin1Char('?'), 0, 0).toInt();
            if (port < 1 || port > 65535) return std::nullopt;
            if (!out.contains(url)) out << url;
        }
        if (out.isEmpty()) return std::nullopt;
        return out;
    }

    // --- Names LiveKit knows ----------------------------------------------------------------------------

    /**
     * @return The tag of a server's identity key, as a client names that server's people by:
     *         BLAKE2b-128 over "synapsys-vault-server-v1\0" and the key, 32 lower-case hex digits (client LocalVault::serverTag()).
     */
    inline QString serverTag(const QByteArray& identityKey) {
        if (identityKey.size() != crypto_sign_PUBLICKEYBYTES) return {};
        static const QByteArray tag("synapsys-vault-server-v1", 25);   // with its terminating zero
        unsigned char out[16];
        crypto_generichash_state state;
        crypto_generichash_init(&state, nullptr, 0, sizeof(out));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(tag.constData()), static_cast<unsigned long long>(tag.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(identityKey.constData()),
                                  static_cast<unsigned long long>(identityKey.size()));
        crypto_generichash_final(&state, out, sizeof(out));
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(out), sizeof(out)).toHex());
    }

    /** @return The host's room for a call between its member and a person over a link. */
    inline QString roomFor(quint64 linkId, uint64_t member, uint64_t remote) {
        return QStringLiteral("x%1_%2_%3").arg(linkId).arg(member).arg(remote);
    }

    /**
     * @return Whether @p room is named as roomFor() names one: x<link>_<member>_<remote>, each a number without
     *         leading zeros. The host's sweep of LiveKit's rooms looks into these and no other.
     */
    inline bool isLinkRoom(const QString& room) {
        static const QRegularExpression shape(QStringLiteral("^x(?:0|[1-9][0-9]{0,19})_(?:0|[1-9][0-9]{0,19})_(?:0|[1-9][0-9]{0,19})$"));
        return room.size() <= 64 && shape.match(room).hasMatch();
    }

    /** @return A remote participant at the host: their store key on the member's client, and the call's slot. */
    inline QString remoteIdentity(const QString& tag, uint64_t remote, const QString& slot) {
        return QStringLiteral("r%1-%2.%3").arg(tag).arg(remote).arg(slot);
    }

    // --- The request head -------------------------------------------------------------------------------

    /** @brief What the host makes of a tunnel connection's request head. */
    enum class Path {
        Rtc,       ///< GET /rtc: the signal connection; let through.
        Validate,  ///< GET /rtc/validate: the SDK asking why a join failed; let through the same way.
        V1,        ///< /rtc/v1...: carries the device's details inside; refused (404), the SDK falls back to /rtc.
        Refused,   ///< Anything else: 404.
    };

    /** @brief A head, read. */
    struct Head {
        Path path = Path::Refused;
        QString version;                          ///< HTTP/1.1
        QStringList query;                        ///< "key=value" as sent (values left encoded), minus what is dropped.
        QStringList headers;                      ///< "Name: value" lines that are kept.
        QString wsKey;                            ///< Sec-WebSocket-Key, checked (Rtc only).
        QByteArray rest;                          ///< Bytes after the head: the first of the connection's data, held until LiveKit switched.
    };

    /** @brief Query parameters that say what device and software a member uses, and a token passed the old way: never let through. */
    inline bool droppedParameter(const QString& key) {
        static const QStringList dropped{ QStringLiteral("os"), QStringLiteral("os_version"), QStringLiteral("device_model"),
                                          QStringLiteral("sdk"), QStringLiteral("version"), QStringLiteral("browser"),
                                          QStringLiteral("browser_version"), QStringLiteral("network"), QStringLiteral("access_token") };
        return dropped.contains(key);
    }

    /**
     * @brief The client's headers passed on as they are; every other one goes (User-Agent and the like).
     *
     * Connection, Upgrade, the key and the version are the host's own (rewriteHead()), and nothing that
     * says how long a body is or asks for one (Content-Length, Transfer-Encoding, Expect) is ever passed.
     */
    inline bool keptHeader(const QString& lowerName, Path path) {
        if (lowerName == QLatin1String("accept")) return true;
        return path == Path::Rtc && (lowerName == QLatin1String("sec-websocket-protocol") || lowerName == QLatin1String("sec-websocket-extensions"));
    }

    /** @brief Whether @p text is a WebSocket key: base64 of 16 bytes, 24 characters. */
    inline bool isWebSocketKey(const QString& text) {
        if (text.size() != 24) return false;
        const auto decoded = QByteArray::fromBase64Encoding(text.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == 16 && decoded.decoded.toBase64() == text.toLatin1();
    }

    /**
     * @brief Reads a tunnel connection's request head.
     *
     * The path may carry one segment before /rtc (the client's own route
     * token), which goes. Host, Authorization and the connection's own
     * headers are set by the host, so whatever came is dropped, as is every
     * header and query parameter that is not needed. GET /rtc needs a
     * WebSocket key and version 13, each once.
     *
     * @param bytes The head through its blank line, and maybe bytes after it; at most kMaxHeadBytes before the blank line.
     * @return It, or nothing when it is not a GET head that reads.
     */
    inline std::optional<Head> parseHead(const QByteArray& bytes) {
        const int end = bytes.indexOf("\r\n\r\n");
        if (end < 0 || end > kMaxHeadBytes) return std::nullopt;

        Head head;
        head.rest = bytes.mid(end + 4);
        const QList<QByteArray> lines = bytes.left(end).split('\n');
        if (lines.isEmpty() || lines.size() > 64) return std::nullopt;

        // Printable ASCII only, each line ended by CR LF.
        QStringList text;
        for (QByteArray line : lines) {
            if (line.endsWith('\r')) line.chop(1);
            for (const char c : line)
                if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e) return std::nullopt;
            text << QString::fromLatin1(line);
        }
        for (int i = 0; i < lines.size() - 1; ++i)
            if (!lines.at(i).endsWith('\r')) return std::nullopt;

        // The request line: GET <path>[?<query>] HTTP/1.x
        const QStringList request = text.first().split(QLatin1Char(' '));
        if (request.size() != 3 || request.at(0) != QLatin1String("GET")) return std::nullopt;
        if (request.at(2) != QLatin1String("HTTP/1.1") && request.at(2) != QLatin1String("HTTP/1.0")) return std::nullopt;
        head.version = request.at(2);

        const QString target = request.at(1);
        if (target.size() > 8192 || !target.startsWith(QLatin1Char('/')) || target.contains(QLatin1Char('#'))) return std::nullopt;
        const int mark = target.indexOf(QLatin1Char('?'));
        QString path = mark < 0 ? target : target.left(mark);
        const QString query = mark < 0 ? QString() : target.mid(mark + 1);

        // One route segment before /rtc, as the client's tunnel may leave it, goes.
        static const QRegularExpression routed(QStringLiteral("^/[A-Za-z0-9_-]{1,64}(/rtc(/.*)?)$"));
        if (!path.startsWith(QLatin1String("/rtc"))) {
            const auto m = routed.match(path);
            if (m.hasMatch()) path = m.captured(1);
        }
        if (path == QLatin1String("/rtc")) head.path = Path::Rtc;
        else if (path == QLatin1String("/rtc/validate")) head.path = Path::Validate;
        else if (path == QLatin1String("/rtc/v1") || path.startsWith(QLatin1String("/rtc/v1/"))) head.path = Path::V1;
        else head.path = Path::Refused;

        // The query, minus what says who and what the device is.
        static const QRegularExpression keyShape(QStringLiteral("^[A-Za-z0-9_.-]{1,64}$"));
        const QStringList pairs = query.split(QLatin1Char('&'), Qt::SkipEmptyParts);
        if (pairs.size() > 32) return std::nullopt;
        for (const QString& pair : pairs) {
            const int eq = pair.indexOf(QLatin1Char('='));
            const QString key = eq < 0 ? pair : pair.left(eq);
            if (!keyShape.match(key).hasMatch()) return std::nullopt;
            if (droppedParameter(key.toLower())) continue;
            head.query << pair;
        }

        // The headers it needs, nothing else; the key and the version once each.
        int keys = 0, versions = 0;
        QString version;
        for (int i = 1; i < text.size(); ++i) {
            const QString& line = text.at(i);
            const int colon = line.indexOf(QLatin1Char(':'));
            if (colon <= 0) return std::nullopt;
            const QString name = line.left(colon).trimmed();
            if (name.contains(QLatin1Char(' '))) return std::nullopt;
            const QString lower = name.toLower();
            const QString value = line.mid(colon + 1).trimmed();
            if (lower == QLatin1String("sec-websocket-key")) {
                ++keys;
                head.wsKey = value;
            } else if (lower == QLatin1String("sec-websocket-version")) {
                ++versions;
                version = value;
            } else if (keptHeader(lower, head.path)) {
                head.headers << name + QStringLiteral(": ") + value;
            }
        }
        if (head.path == Path::Rtc && (keys != 1 || versions != 1 || !isWebSocketKey(head.wsKey) || version != QLatin1String("13")))
            return std::nullopt;
        if (head.path != Path::Rtc) head.wsKey.clear();
        return head;
    }

    /**
     * @return The head written for the host's LiveKit: its path, @p host, a token minted now, the connection's own headers
     *         (an upgrade with the client's checked key for /rtc, "Connection: close" for /rtc/validate), and only what was kept.
     */
    inline QByteArray rewriteHead(const Head& head, const QString& host, const QString& token) {
        QString target = head.path == Path::Validate ? QStringLiteral("/rtc/validate") : QStringLiteral("/rtc");
        if (!head.query.isEmpty()) target += QLatin1Char('?') + head.query.join(QLatin1Char('&'));

        QString out = QStringLiteral("GET %1 %2\r\nHost: %3\r\nAuthorization: Bearer %4\r\n").arg(target, head.version, host, token);
        if (head.path == Path::Rtc)
            out += QStringLiteral("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %1\r\nSec-WebSocket-Version: 13\r\n").arg(head.wsKey);
        else
            out += QStringLiteral("Connection: close\r\n");
        for (const QString& line : head.headers) out += line + QStringLiteral("\r\n");
        out += QStringLiteral("\r\n");
        return out.toLatin1();
    }

    /** @return The status of an answer's head ("HTTP/1.x <three digits> ..."); nothing for anything else. */
    inline std::optional<int> answerStatus(const QByteArray& head) {
        const int eol = head.indexOf("\r\n");
        const QList<QByteArray> first = (eol < 0 ? head : head.left(eol)).split(' ');
        if (first.size() < 2 || (first.at(0) != "HTTP/1.1" && first.at(0) != "HTTP/1.0")) return std::nullopt;
        const QByteArray code = first.at(1);
        if (code.size() != 3 || !std::all_of(code.begin(), code.end(), [](char c) { return c >= '0' && c <= '9'; })) return std::nullopt;
        return code.toInt();
    }

    /** @return An answer's Content-Length (through its blank line), up to 1 MiB; -1 when it has none or one that does not read. */
    inline qint64 answerContentLength(const QByteArray& head) {
        const int end = head.indexOf("\r\n\r\n");
        for (const QByteArray& raw : (end < 0 ? head : head.left(end)).split('\n')) {
            const QByteArray line = raw.trimmed();
            const int colon = line.indexOf(':');
            if (colon <= 0 || line.left(colon).trimmed().toLower() != "content-length") continue;
            bool ok = false;
            const qint64 n = line.mid(colon + 1).trimmed().toLongLong(&ok);
            return ok && n >= 0 && n <= 1024 * 1024 ? n : -1;
        }
        return -1;
    }

    /** @return The answer to a head that is not let through. */
    inline QByteArray notFoundAnswer() {
        return QByteArrayLiteral("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    // --- Media addresses --------------------------------------------------------------------------------

    /**
     * @brief Whether @p a is a public unicast address: one a relay on the internet may send to.
     *
     * Never loopback, private, shared (100.64/10), link-local, multicast,
     * documentation, benchmarking or reserved ranges; for IPv6 only global
     * unicast (2000::/3) without documentation (2001:db8::/32, 3fff::/20), Teredo or 6to4, and never an
     * IPv4-mapped one.
     */
    inline bool isPublicUnicast(const QHostAddress& a) {
        if (a.isNull()) return false;

        if (a.protocol() == QAbstractSocket::IPv4Protocol) {
            const quint32 ip = a.toIPv4Address();
            const auto in = [ip](quint32 base, int bits) { return (ip >> (32 - bits)) == (base >> (32 - bits)); };
            return !(in(0x00000000, 8) || in(0x0A000000, 8) || in(0x64400000, 10) || in(0x7F000000, 8) || in(0xA9FE0000, 16)
                     || in(0xAC100000, 12) || in(0xC0000000, 24) || in(0xC0000200, 24) || in(0xC0586300, 24) || in(0xC0A80000, 16)
                     || in(0xC6120000, 15) || in(0xC6336400, 24) || in(0xCB007100, 24) || in(0xE0000000, 4) || in(0xF0000000, 4));
        }

        if (a.protocol() == QAbstractSocket::IPv6Protocol) {
            const Q_IPV6ADDR ip = a.toIPv6Address();
            if ((ip[0] & 0xE0) != 0x20) return false;                                   // 2000::/3
            if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) return false;   // 2001:db8::/32
            if (ip[0] == 0x3f && ip[1] == 0xff && (ip[2] & 0xF0) == 0x00) return false;            // 3fff::/20, documentation too
            if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x00 && ip[3] == 0x00) return false;   // 2001::/32
            if (ip[0] == 0x20 && ip[1] == 0x02) return false;                            // 2002::/16
            return true;
        }
        return false;
    }

    /**
     * @return @p allowlist without this server's own addresses (@p own, any text QHostAddress reads):
     *         the relay must never be pointed back at this machine, whatever a linked server announces.
     */
    inline QStringList withoutOwn(const QStringList& allowlist, const QStringList& own) {
        QList<QHostAddress> mine;
        for (const QString& text : own) {
            const QHostAddress a(text);
            if (!a.isNull()) mine << a;
        }
        QStringList out;
        for (const QString& ip : allowlist) {
            const QHostAddress a(ip);
            const bool isMine = std::any_of(mine.begin(), mine.end(), [&a](const QHostAddress& m) { return m.isEqual(a, QHostAddress::StrictConversion); });
            if (!isMine) out << ip;
        }
        return out;
    }

    /** @brief What a server says of its calls: whether it hosts them, whether it relays its members, and where its media is. */
    struct Media {
        bool host = false;
        bool relay = false;
        QStringList ips;   ///< Public unicast, at most kMaxMediaPerFamily per family, canonical text.

        bool operator==(const Media& o) const { return host == o.host && relay == o.relay && ips == o.ips; }
        bool operator!=(const Media& o) const { return !(*this == o); }
    };

    /**
     * @brief Keeps of @p candidates the public unicast addresses, in canonical form, at most kMaxMediaPerFamily per family.
     * @param candidates As written (an operator's list) or as received; anything that is not exactly an address is left out.
     */
    inline QStringList publicAddresses(const QStringList& candidates) {
        QStringList out;
        int v4 = 0, v6 = 0;
        for (const QString& text : candidates) {
            if (text.isEmpty() || text.size() > 45) continue;
            const QHostAddress a(text);
            if (!isPublicUnicast(a)) continue;

            // Exactly an address, as it prints: no short forms ("1.2.3"), no scope, no zeros spelled out.
            const QString canonical = a.toString();
            if (canonical.compare(text, Qt::CaseInsensitive) != 0 || out.contains(canonical)) continue;
            const bool four = a.protocol() == QAbstractSocket::IPv4Protocol;
            if ((four ? v4 : v6) >= kMaxMediaPerFamily) continue;
            (four ? v4 : v6) += 1;
            out << canonical;
        }
        return out;
    }

    /**
     * @brief Notes @p address (where a proved connection of a link came from or went to) in @p seen, newest first,
     *        at most kMaxMediaPerFamily per family; only a public unicast address counts (an IPv4-mapped one as IPv4).
     * @return Whether @p seen changed.
     */
    inline bool noteSeenAddress(QStringList& seen, const QString& address) {
        QHostAddress a(address);
        bool mapped = false;
        const quint32 v4 = a.toIPv4Address(&mapped);
        if (mapped && a.protocol() == QAbstractSocket::IPv6Protocol) a = QHostAddress(v4);
        if (!isPublicUnicast(a)) return false;

        const QString canonical = a.toString();
        if (!seen.isEmpty() && seen.front() == canonical) return false;
        seen.removeAll(canonical);
        seen.prepend(canonical);

        // The oldest of a family past the cap goes.
        const bool four = a.protocol() == QAbstractSocket::IPv4Protocol;
        int same = 0;
        for (auto it = seen.begin(); it != seen.end();) {
            const bool itFour = QHostAddress(*it).protocol() == QAbstractSocket::IPv4Protocol;
            if (itFour == four && ++same > kMaxMediaPerFamily) it = seen.erase(it);
            else ++it;
        }
        return true;
    }

    /**
     * @return The addresses of @p announced the relay may send to (17g-7): those among @p seen, the addresses the
     *         link's own proved connections came from or went to; all of them when @p anyAddress (PLEXUS_MEDIA_ANY_ADDRESS).
     *         The rest (refused()) are shown to the operator and audited, never allowed.
     */
    inline QStringList tiedAddresses(const QStringList& announced, const QStringList& seen, bool anyAddress) {
        if (anyAddress) return announced;
        QStringList out;
        for (const QString& ip : announced)
            if (seen.contains(ip)) out << ip;
        return out;
    }

    /** @return The addresses of @p announced that tiedAddresses() leaves out. */
    inline QStringList refusedAddresses(const QStringList& announced, const QStringList& seen, bool anyAddress) {
        QStringList out;
        if (anyAddress) return out;
        for (const QString& ip : announced)
            if (!seen.contains(ip)) out << ip;
        return out;
    }

    /** @return The media item's body as it goes on the link. */
    inline QJsonObject mediaJson(const Media& m) {
        return QJsonObject{ {"host", m.host}, {"relay", m.relay}, {"ips", QJsonArray::fromStringList(m.ips)} };
    }

    /**
     * @brief Reads a call/media/v1 body from another server.
     * @return It, its addresses cut to the public ones; nothing when it is not one (host and relay true or false, ips a list of strings).
     */
    inline std::optional<Media> parseMedia(const QJsonObject& o) {
        const QJsonValue host = o.value(QStringLiteral("host"));
        const QJsonValue relay = o.value(QStringLiteral("relay"));
        const QJsonValue ips = o.value(QStringLiteral("ips"));
        if (!host.isBool() || !relay.isBool() || !ips.isArray() || ips.toArray().size() > 32) return std::nullopt;

        QStringList candidates;
        for (const QJsonValue& v : ips.toArray()) {
            if (!v.isString()) return std::nullopt;
            candidates << v.toString();
        }

        Media m;
        m.host = host.toBool();
        m.relay = relay.toBool();
        m.ips = publicAddresses(candidates);
        return m;
    }

    // --- Who hosts --------------------------------------------------------------------------------------

    /** @brief What a call with a person over a link can use, from this server's flags and the other's announced ones. */
    struct Ways {
        bool host = false;    ///< Hosted there: the other server hosts and this one relays its member.
        bool relay = false;   ///< Hosted here: this server hosts and the other relays its member.
    };

    /** @return The ways a call can go between this server (@p own) and one that announced @p peer over a link with call/v1. */
    inline Ways waysWith(const Media& own, const Media& peer, bool linkHasCalls) {
        Ways w;
        if (!linkHasCalls) return w;
        w.host = peer.host && own.relay;
        w.relay = peer.relay && own.host;
        return w;
    }

}
