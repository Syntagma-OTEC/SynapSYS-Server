/**
 * @file tst_plexuscall.cpp
 * @brief DM calls across links (17g-4a): the relay's credentials, the names LiveKit knows, the request head, media addresses.
 *
 * Everything here is rules/plexus/PlexusCallRules.h, which needs no socket: the
 * TURN credential against the vector in SecureProtocol.h, TURN_URLS read
 * strictly, the server tag a client names remote people by, the request head
 * the host lets through (and what it takes out of it, and puts in of its
 * own), how it reads LiveKit's answer, the media addresses a server announces
 * and takes from another, the relay's allowlist without this server's own,
 * and who may host.
 */

#include <QtTest>

#include "src/rules/plexus/PlexusCallRules.h"

#include <sodium.h>

using namespace synapsys::services::plexuscall;

namespace {
    /** @brief A head as the SDK sends it through a client's tunnel, with what must not reach the host's LiveKit. */
    QByteArray sdkHead(const QByteArray& path, const QByteArray& extra = QByteArray()) {
        return "GET " + path + " HTTP/1.1\r\n"
               "Host: 127.0.0.1:40123\r\n"
               "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.placeholder\r\n"
               "User-Agent: livekit-rust/0.7 (Linux)\r\n"
               "Connection: Upgrade\r\n"
               "Upgrade: websocket\r\n"
               "Sec-WebSocket-Version: 13\r\n"
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
               "X-Device: laptop\r\n"
               "\r\n" + extra;
    }
}

class TestPlexusCall : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void turnCredentialMatchesTheVector() {
        // SecureProtocol.h, protocol 63: the same as coturn's use-auth-secret and the spike's python and openssl.
        const QString username = turnUsername(2524608000, QStringLiteral("0123456789abcdef0123456789abcdef"));
        QCOMPARE(username, QStringLiteral("2524608000:0123456789abcdef0123456789abcdef"));
        QCOMPARE(turnCredential("synapsys-17g4-test-secret", username), QStringLiteral("pO89MyA1AN1H4FTILHyMfBsi8Yc="));

        // Another secret, another expiry or another call: another credential.
        QVERIFY(turnCredential("synapsys-17g4-test-secrex", username) != QStringLiteral("pO89MyA1AN1H4FTILHyMfBsi8Yc="));
        QVERIFY(turnCredential("synapsys-17g4-test-secret", turnUsername(2524608001, QStringLiteral("0123456789abcdef0123456789abcdef")))
                != QStringLiteral("pO89MyA1AN1H4FTILHyMfBsi8Yc="));
    }

    void turnUrlsAreReadStrictly() {
        const auto two = parseTurnUrls(QStringLiteral(" turn:relay.example.org:3479?transport=udp , turn:203.0.113.7:3479?transport=tcp"));
        QVERIFY(two);
        QCOMPARE(*two, (QStringList{ QStringLiteral("turn:relay.example.org:3479?transport=udp"),
                                     QStringLiteral("turn:203.0.113.7:3479?transport=tcp") }));
        QVERIFY(parseTurnUrls(QStringLiteral("turns:relay.example.org:443")));
        QVERIFY(parseTurnUrls(QStringLiteral("turn:[2001:db8::1]:3479")));

        for (const QString& bad : { QString(), QStringLiteral("stun:relay.example.org:3478"), QStringLiteral("turn:relay.example.org"),
                                    QStringLiteral("turn:relay.example.org:0"), QStringLiteral("turn:relay.example.org:70000"),
                                    QStringLiteral("turn:relay.example.org:3479?transport=sctp"), QStringLiteral("turn:user@relay:3479"),
                                    QStringLiteral("turn:a:1,turn:b:2,turn:c:3,turn:d:4,turn:e:5") })
            QVERIFY2(!parseTurnUrls(bad), qPrintable(bad));
    }

    void namesLiveKitKnows() {
        // The tag is the client's LocalVault::serverTag(): BLAKE2b-128 over the label with its zero, then the key.
        QByteArray key(crypto_sign_PUBLICKEYBYTES, '\x42');
        const QByteArray input = QByteArray("synapsys-vault-server-v1", 25) + key;
        unsigned char out[16];
        crypto_generichash(out, sizeof(out), reinterpret_cast<const unsigned char*>(input.constData()), static_cast<unsigned long long>(input.size()),
                           nullptr, 0);
        const QString tag = serverTag(key);
        QCOMPARE(tag, QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(out), sizeof(out)).toHex()));
        QCOMPARE(tag.size(), 32);
        QVERIFY(serverTag(QByteArray(31, 'x')).isEmpty());

        QCOMPARE(roomFor(7, 11, 13), QStringLiteral("x7_11_13"));

        // The rooms the host's sweep of LiveKit's list looks into: exactly roomFor()'s shape.
        QVERIFY(isLinkRoom(roomFor(7, 11, 13)));
        QVERIFY(isLinkRoom(roomFor(18446744073709551615ULL, 0, 18446744073709551615ULL)));
        for (const char* other : { "x7_11", "x7_11_13_", "x07_11_13", "x7_11_013", "c7", "d7_11", "X7_11_13", "x7_11_13 ", "x_11_13", "xa_1_2", "" })
            QVERIFY2(!isLinkRoom(QString::fromLatin1(other)), other);
        const QString slot(32, QLatin1Char('a'));
        QCOMPARE(remoteIdentity(tag, 99, slot), QStringLiteral("r%1-99.%2").arg(tag, slot));

        QVERIFY(isHex32(randomHex32()));
        QVERIFY(randomHex32() != randomHex32());
        QVERIFY(!isHex32(QString(32, QLatin1Char('A'))));
        QVERIFY(!isHex32(QString(31, QLatin1Char('a'))));
    }

    void liveFieldsAreReadStrictly() {
        QCOMPARE(connIn(QJsonValue(1)).value_or(0), 1);
        QCOMPARE(connIn(QJsonValue(kMaxConns)).value_or(0), kMaxConns);
        QVERIFY(!connIn(QJsonValue(0)));
        QVERIFY(!connIn(QJsonValue(kMaxConns + 1)));
        QVERIFY(!connIn(QJsonValue(1.5)));
        QVERIFY(!connIn(QJsonValue(QStringLiteral("1"))));

        QCOMPARE(bytesIn(QJsonValue(QString::fromLatin1(QByteArray("abc").toBase64())), 8).value_or(QByteArray()), QByteArray("abc"));
        QVERIFY(!bytesIn(QJsonValue(QString::fromLatin1(QByteArray(9, 'x').toBase64())), 8));
        QVERIFY(!bytesIn(QJsonValue(QStringLiteral("!!!!")), 8));
        QVERIFY(!bytesIn(QJsonValue(QString()), 8));
        QVERIFY(!bytesIn(QJsonValue(3), 8));
    }

    void headIsRewritten() {
        const auto head = parseHead(sdkHead("/r0utetoken/rtc?access_token=x&auto_subscribe=0&sdk=cpp&version=1.12.2&protocol=16&os=linux"
                                            "&os_version=6.17&device_model=Laptop%20X&adaptive_stream=1", "first-bytes"));
        QVERIFY(head);
        QCOMPARE(head->path, Path::Rtc);
        QCOMPARE(head->rest, QByteArray("first-bytes"));

        const QByteArray out = rewriteHead(*head, QStringLiteral("127.0.0.1:7880"), QStringLiteral("minted.token.here"));
        QVERIFY(out.startsWith("GET /rtc?auto_subscribe=0&protocol=16&adaptive_stream=1 HTTP/1.1\r\n"));
        QVERIFY(out.contains("\r\nHost: 127.0.0.1:7880\r\n"));
        QVERIFY(out.contains("\r\nAuthorization: Bearer minted.token.here\r\n"));
        QVERIFY(out.contains("\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        QVERIFY(out.contains("\r\nUpgrade: websocket\r\n"));
        QVERIFY(out.endsWith("\r\n\r\n"));
        for (const char* gone : { "placeholder", "User-Agent", "livekit-rust", "X-Device", "os=", "os_version", "device_model", "sdk=",
                                  "version=1.12", "access_token", "40123", "r0utetoken" })
            QVERIFY2(!out.contains(gone), gone);
        QCOMPARE(out.count("Host:"), 1);
        QCOMPARE(out.count("Authorization:"), 1);
        QCOMPARE(out.count("Connection:"), 1);
        QVERIFY(out.contains("\r\nConnection: Upgrade\r\n"));
        QVERIFY(out.contains("\r\nSec-WebSocket-Version: 13\r\n"));
    }

    void theConnectionsHeadersAreTheHosts() {
        // Whatever the client says of the connection or a body never reaches LiveKit: the host writes its own.
        const QByteArray smuggling = "GET /rtc?protocol=16 HTTP/1.1\r\n"
                                     "Connection: keep-alive, Upgrade\r\n"
                                     "Upgrade: websocket, h2c\r\n"
                                     "Transfer-Encoding: chunked\r\n"
                                     "Content-Length: 5\r\n"
                                     "Expect: 100-continue\r\n"
                                     "Sec-WebSocket-Version: 13\r\n"
                                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                     "Sec-WebSocket-Protocol: signal\r\n"
                                     "\r\n"
                                     "GET /twirp/livekit.RoomService/ListRooms HTTP/1.1\r\n\r\n";
        const auto head = parseHead(smuggling);
        QVERIFY(head);
        QCOMPARE(head->rest, QByteArray("GET /twirp/livekit.RoomService/ListRooms HTTP/1.1\r\n\r\n"));
        const QByteArray out = rewriteHead(*head, QStringLiteral("h"), QStringLiteral("t"));
        QVERIFY(!out.contains("twirp"));
        for (const char* gone : { "keep-alive", "h2c", "Transfer-Encoding", "Content-Length", "Expect", "100-continue" })
            QVERIFY2(!out.contains(gone), gone);
        QCOMPARE(out.count("Connection:"), 1);
        QCOMPARE(out.count("Upgrade: websocket\r\n"), 1);
        QVERIFY(out.contains("\r\nSec-WebSocket-Protocol: signal\r\n"));

        // /rtc needs one key of 16 bytes and version 13.
        const auto rtcWith = [](const QByteArray& lines) { return parseHead("GET /rtc HTTP/1.1\r\n" + lines + "\r\n"); };
        QVERIFY(rtcWith("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Version: 13\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZXg=\r\n"));
        QVERIFY(!rtcWith("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        QVERIFY(isWebSocketKey(QStringLiteral("dGhlIHNhbXBsZSBub25jZQ==")));
        QVERIFY(!isWebSocketKey(QStringLiteral("dGhlIHNhbXBsZSBub25jZR==")));

        // /rtc/validate: a plain GET that closes, nothing of an upgrade.
        const QByteArray validate = rewriteHead(*parseHead(QByteArray(smuggling).replace("GET /rtc?", "GET /rtc/validate?")), QStringLiteral("h"),
                                                QStringLiteral("t"));
        QVERIFY(validate.startsWith("GET /rtc/validate?protocol=16 HTTP/1.1\r\n"));
        QVERIFY(validate.contains("\r\nConnection: close\r\n"));
        QCOMPARE(validate.count("Connection:"), 1);
        for (const char* gone : { "Upgrade", "Sec-WebSocket", "Transfer-Encoding", "Content-Length" }) QVERIFY2(!validate.contains(gone), gone);
        QVERIFY(parseHead("GET /rtc/validate HTTP/1.1\r\n\r\n"));
    }

    void liveKitsAnswerIsRead() {
        QCOMPARE(answerStatus("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n").value_or(0), 101);
        QCOMPARE(answerStatus("HTTP/1.1 401 Unauthorized\r\n\r\n").value_or(0), 401);
        QCOMPARE(answerStatus("HTTP/1.0 200\r\n\r\n").value_or(0), 200);
        for (const QByteArray& bad : { QByteArray("HTTP/2 101 x\r\n\r\n"), QByteArray("HTTP/1.1 1010 x\r\n\r\n"),
                                       QByteArray("HTTP/1.1 10a x\r\n\r\n"), QByteArray("GET / HTTP/1.1\r\n\r\n"), QByteArray() })
            QVERIFY2(!answerStatus(bad), bad.constData());

        QCOMPARE(answerContentLength("HTTP/1.1 401 X\r\ncontent-length: 6\r\n\r\ndenied"), qint64(6));
        QCOMPARE(answerContentLength("HTTP/1.1 200 X\r\nContent-Length:0\r\n\r\n"), qint64(0));
        QCOMPARE(answerContentLength("HTTP/1.1 200 X\r\n\r\nContent-Length: 6\r\n"), qint64(-1));
        QCOMPARE(answerContentLength("HTTP/1.1 200 X\r\nContent-Length: -1\r\n\r\n"), qint64(-1));
        QCOMPARE(answerContentLength("HTTP/1.1 200 X\r\nContent-Length: 99999999999\r\n\r\n"), qint64(-1));
    }

    void onlyRtcAndValidatePass() {
        QCOMPARE(parseHead(sdkHead("/rtc"))->path, Path::Rtc);
        QCOMPARE(parseHead(sdkHead("/rtc/validate?protocol=16"))->path, Path::Validate);
        QVERIFY(rewriteHead(*parseHead(sdkHead("/rtc/validate?protocol=16")), QStringLiteral("h"), QStringLiteral("t"))
                    .startsWith("GET /rtc/validate?protocol=16 HTTP/1.1\r\n"));

        // /rtc/v1 carries the device inside its join request: refused, the SDK falls back to /rtc.
        QCOMPARE(parseHead(sdkHead("/rtc/v1?join_request=abc"))->path, Path::V1);
        QCOMPARE(parseHead(sdkHead("/tok/rtc/v1/validate"))->path, Path::V1);
        for (const char* other : { "/twirp/livekit.RoomService/ListRooms", "/rtc/", "/a/b/rtc", "/", "/rtcx" })
            QVERIFY2(parseHead(sdkHead(other))->path == Path::Refused, other);

        // Not a GET head that reads: nothing at all.
        QVERIFY(!parseHead("POST /rtc HTTP/1.1\r\nHost: x\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc HTTP/1.1\r\nHost: x\r\n"));
        QVERIFY(!parseHead("GET /rtc HTTP/2\r\nHost: x\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc HTTP/1.1\nHost: x\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc HTTP/1.1\r\nHost: x\x01\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc?a b=1 HTTP/1.1\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc HTTP/1.1\r\n" + QByteArray(kMaxHeadBytes, 'a') + "\r\n\r\n"));
        QVERIFY(!parseHead("GET /rtc?k%00=1 HTTP/1.1\r\n\r\n"));
    }

    void mediaIsPublicOnly() {
        const QStringList kept = publicAddresses({ QStringLiteral("10.0.0.1"), QStringLiteral("192.168.1.2"), QStringLiteral("127.0.0.1"),
                                                   QStringLiteral("100.64.0.1"), QStringLiteral("169.254.1.1"), QStringLiteral("172.16.0.1"),
                                                   QStringLiteral("224.0.0.1"), QStringLiteral("203.0.113.5"), QStringLiteral("0.0.0.0"),
                                                   QStringLiteral("1.2.3"), QStringLiteral("fe80::1"), QStringLiteral("fd00::1"),
                                                   QStringLiteral("::1"), QStringLiteral("::ffff:8.8.8.8"), QStringLiteral("2001:db8::1"),
                                                   QStringLiteral("2002::1"), QStringLiteral("8.8.8.8"), QStringLiteral("2A00:1450::1"),
                                                   QStringLiteral("8.8.8.8"), QStringLiteral("not an address") });
        QCOMPARE(kept, (QStringList{ QStringLiteral("8.8.8.8"), QStringLiteral("2a00:1450::1") }));

        // Both IPv6 documentation prefixes: 2001:db8::/32 and 3fff::/20.
        QVERIFY(!isPublicUnicast(QHostAddress(QStringLiteral("3fff::1"))));
        QVERIFY(!isPublicUnicast(QHostAddress(QStringLiteral("3fff:fff:ffff::1"))));
        QVERIFY(isPublicUnicast(QHostAddress(QStringLiteral("3fff:1000::1"))));
        QVERIFY(!isPublicUnicast(QHostAddress(QStringLiteral("2001:db8:1::1"))));

        // At most four of each family.
        QStringList many;
        for (int i = 1; i <= 6; ++i) many << QStringLiteral("9.9.9.%1").arg(i) << QStringLiteral("2a00:1450::%1").arg(i);
        const QStringList capped = publicAddresses(many);
        QCOMPARE(capped.size(), 2 * kMaxMediaPerFamily);
        QCOMPARE(capped.filter(QStringLiteral(":")).size(), kMaxMediaPerFamily);

        // The item: read strictly, its addresses cut to the public ones.
        const auto m = parseMedia(QJsonObject{ {"host", true}, {"relay", false}, {"ips", QJsonArray{ "10.1.1.1", "9.9.9.9" }} });
        QVERIFY(m);
        QVERIFY(m->host && !m->relay);
        QCOMPARE(m->ips, QStringList{ QStringLiteral("9.9.9.9") });
        QCOMPARE(parseMedia(mediaJson(*m)).value_or(Media{}), *m);
        QVERIFY(!parseMedia(QJsonObject{ {"host", 1}, {"relay", false}, {"ips", QJsonArray{}} }));
        QVERIFY(!parseMedia(QJsonObject{ {"host", true}, {"relay", false}, {"ips", QJsonArray{ 1 }} }));
        QVERIFY(!parseMedia(QJsonObject{ {"host", true}, {"relay", false} }));
    }

    void theAllowlistNeverHoldsThisServer() {
        // Whatever a linked server announced, this machine's own addresses stay out, however they are written.
        const QStringList announced{ QStringLiteral("8.8.8.8"), QStringLiteral("9.9.9.9"), QStringLiteral("2a00:1450::1"),
                                     QStringLiteral("2a00:1450::2") };
        QCOMPARE(withoutOwn(announced, { QStringLiteral("9.9.9.9"), QStringLiteral("2A00:1450:0:0::2"), QStringLiteral("not an address"),
                                         QString() }),
                 (QStringList{ QStringLiteral("8.8.8.8"), QStringLiteral("2a00:1450::1") }));
        QCOMPARE(withoutOwn(announced, {}), announced);
        QVERIFY(withoutOwn(announced, announced).isEmpty());
    }

    void theRelayTakesOnlyAddressesTheLinkIsSeenAt() {
        // 17g-7: where a link's proved connections came from or went to, newest first, public only, four per family.
        QStringList seen;
        QVERIFY(noteSeenAddress(seen, QStringLiteral("8.8.8.8")));
        QVERIFY(!noteSeenAddress(seen, QStringLiteral("8.8.8.8")));
        QVERIFY(!noteSeenAddress(seen, QStringLiteral("127.0.0.1")));
        QVERIFY(!noteSeenAddress(seen, QStringLiteral("10.0.0.5")));
        QVERIFY(!noteSeenAddress(seen, QString()));
        QVERIFY(noteSeenAddress(seen, QStringLiteral("::ffff:9.9.9.9")));                 // an IPv4-mapped peer, as IPv4
        QVERIFY(noteSeenAddress(seen, QStringLiteral("2A00:1450:0:0::1")));
        QCOMPARE(seen, (QStringList{ QStringLiteral("2a00:1450::1"), QStringLiteral("9.9.9.9"), QStringLiteral("8.8.8.8") }));
        QVERIFY(noteSeenAddress(seen, QStringLiteral("8.8.8.8")));                        // seen again: first again
        QCOMPARE(seen.front(), QStringLiteral("8.8.8.8"));

        for (int i = 1; i <= 6; ++i) noteSeenAddress(seen, QStringLiteral("1.1.1.%1").arg(i));
        QCOMPARE(seen.size(), kMaxMediaPerFamily + 1);
        QCOMPARE(seen.front(), QStringLiteral("1.1.1.6"));
        QVERIFY(!seen.contains(QStringLiteral("8.8.8.8")));                              // the oldest IPv4 went
        QVERIFY(seen.contains(QStringLiteral("2a00:1450::1")));                          // the other family stays

        // Only the announced addresses among those seen; the rest shown and audited as refused. With
        // PLEXUS_MEDIA_ANY_ADDRESS every announced one, none refused.
        const QStringList announced{ QStringLiteral("1.1.1.6"), QStringLiteral("203.0.114.9"), QStringLiteral("2a00:1450::1") };
        QCOMPARE(tiedAddresses(announced, seen, false), (QStringList{ QStringLiteral("1.1.1.6"), QStringLiteral("2a00:1450::1") }));
        QCOMPARE(refusedAddresses(announced, seen, false), QStringList{ QStringLiteral("203.0.114.9") });
        QCOMPARE(tiedAddresses(announced, {}, false), QStringList());
        QCOMPARE(tiedAddresses(announced, {}, true), announced);
        QVERIFY(refusedAddresses(announced, {}, true).isEmpty());
    }

    void oneCallNeverTakesTheLane() {
        // 17g-7: what one call's device sends towards the host, all connections together, and PLEXUS_CALLS_PER_LINK's
        // default of them, stay within the pace a server keeps on the link's live lane (80 % of its budget).
        QVERIFY(kCallUpBytesPerSecond * 60 * kDefaultCallsPerLink <= kLiveBytesPerMinute * synapsys::services::plexus::kPaceShare);
        QVERIFY(kCallUpBytesPerSecond < kMaxConns * kConnBytesPerSecond);
        QVERIFY(kCallUpBurstBytes >= kMaxDataBytes);                                      // one frame always fits

        // Media changes: a burst a restart's two announcements fit in, a few an hour, churn past a minute's few.
        QVERIFY(kMediaChangeBurst >= 2 && kMediaChangeBurst < kMediaChurnPerMinute);
        QVERIFY(kMediaChangesPerHour <= 60);
    }

    void whoHosts() {
        const Media both{ true, true, {} };
        const Media hostOnly{ true, false, {} };
        const Media relayOnly{ false, true, {} };

        // Hosted there needs their LiveKit and this relay; hosted here this LiveKit and their relay.
        Ways w = waysWith(both, both, true);
        QVERIFY(w.host && w.relay);
        w = waysWith(relayOnly, hostOnly, true);
        QVERIFY(w.host && !w.relay);
        w = waysWith(hostOnly, relayOnly, true);
        QVERIFY(!w.host && w.relay);
        w = waysWith(hostOnly, hostOnly, true);
        QVERIFY(!w.host && !w.relay);

        // A link without call/v1: none, whatever was announced.
        w = waysWith(both, both, false);
        QVERIFY(!w.host && !w.relay);
    }
};

QTEST_APPLESS_MAIN(TestPlexusCall)
#include "tst_plexuscall.moc"
