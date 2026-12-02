/**
 * @file tst_plexus.cpp
 * @brief The rules of Plexus links (17g-1) that need no database and no socket.
 *
 * What an alias, a fingerprint and an address may be; when the next dial is
 * due; which version and features two servers agree on; which of two
 * connections stays; which received items are taken; what a queue has room
 * for and what the sweep leaves alone; the inbound budgets and the strikes;
 * and the bytes each end signs in the hello, with the hello's own reading.
 */

#include "src/plexus/link/PlexusAddress.h"
#include "src/plexus/link/PlexusDialer.h"
#include "src/rules/plexus/PlexusRules.h"
#include "src/plexus/link/PlexusWire.h"
#include "src/shared/IdentityFingerprint.h"
#include "src/shared/SecureProtocol.h"

#include <QtTest>
#include <sodium.h>

using namespace synapsys::services::plexus;

class TestPlexus : public QObject {
    Q_OBJECT

private:
    static QByteArray key(char fill) { return QByteArray(32, fill); }

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void aliases() {
        QVERIFY(validAlias(QStringLiteral("kestrel")));
        QVERIFY(validAlias(QStringLiteral("basalt-2")));
        QVERIFY(validAlias(QStringLiteral("a")));
        QVERIFY(validAlias(QString(32, QLatin1Char('q'))));

        QVERIFY(!validAlias(QString()));
        QVERIFY(!validAlias(QString(33, QLatin1Char('q'))));
        QVERIFY(!validAlias(QStringLiteral("2quarry")));       // a letter first
        QVERIFY(!validAlias(QStringLiteral("-fernhill")));
        QVERIFY(!validAlias(QStringLiteral("Aurora")));        // lowered before it is checked
        QVERIFY(!validAlias(QStringLiteral("syn tagma")));
        QVERIFY(!validAlias(QStringLiteral("syn_tagma")));
        QVERIFY(!validAlias(QStringLiteral("kestrél")));

        QCOMPARE(normalizedAlias(QStringLiteral("  Aurora ")), QStringLiteral("aurora"));
        QVERIFY(validAlias(normalizedAlias(QStringLiteral("  Aurora "))));
    }

    void fingerprints() {
        const QByteArray identity = key('\x07');
        const QByteArray raw = fingerprintOf(identity);
        QCOMPARE(raw.size(), 32);

        // Formatted exactly as the startup log and the clients print it.
        const QString printed = synapsys::network::identityFingerprint(identity);
        QCOMPARE(formatFingerprint(raw), printed);

        // Read back however it was copied: any case, colons, spaces, none.
        QCOMPARE(*parseFingerprint(printed), raw);
        QCOMPARE(*parseFingerprint(printed.toUpper()), raw);
        QCOMPARE(*parseFingerprint(QString(printed).replace(QLatin1Char(':'), QLatin1Char(' '))), raw);
        QCOMPARE(*parseFingerprint(QString(printed).remove(QLatin1Char(':'))), raw);

        // The whole 32 bytes, hex only.
        QVERIFY(!parseFingerprint(printed.left(printed.size() - 1)));
        QVERIFY(!parseFingerprint(printed + QStringLiteral("0")));
        QVERIFY(!parseFingerprint(QString(printed).replace(0, 1, QStringLiteral("g"))));
        QVERIFY(!parseFingerprint(QString()));
        QVERIFY(!parseFingerprint(QString(500, QLatin1Char('a'))));

        QVERIFY(sameFingerprint(raw, *parseFingerprint(printed)));
        QVERIFY(!sameFingerprint(raw, fingerprintOf(key('\x08'))));
        QVERIFY(!sameFingerprint(raw, raw.left(16)));
        QVERIFY(shortFingerprint(raw).startsWith(printed.left(19)));
    }

    void addresses() {
        auto a = Address::parse(QStringLiteral("chat.example.org"));
        QVERIFY(a);
        QCOMPARE(a->host, QStringLiteral("chat.example.org"));
        QCOMPARE(a->port, quint16(0));
        QVERIFY(!a->isIpAddress());

        a = Address::parse(QStringLiteral(" Chat.Example.ORG:4000 "));
        QVERIFY(a);
        QCOMPARE(a->host, QStringLiteral("chat.example.org"));
        QCOMPARE(a->port, quint16(4000));

        a = Address::parse(QStringLiteral("127.0.0.1:1644"));
        QVERIFY(a && a->isIpAddress() && a->port == 1644);

        a = Address::parse(QStringLiteral("[::1]:9000"));
        QVERIFY(a && a->host == QStringLiteral("::1") && a->port == 9000);
        a = Address::parse(QStringLiteral("::1"));
        QVERIFY(a && a->port == 0);

        QVERIFY(!Address::parse(QString()));
        QVERIFY(!Address::parse(QStringLiteral("https://chat.example.org")));
        QVERIFY(!Address::parse(QStringLiteral("chat.example.org/path")));
        QVERIFY(!Address::parse(QStringLiteral("chat example.org")));
        QVERIFY(!Address::parse(QStringLiteral("chat.example.org:0")));
        QVERIFY(!Address::parse(QStringLiteral("chat.example.org:70000")));
        QVERIFY(!Address::parse(QStringLiteral("1644")));
        QVERIFY(!Address::parse(QStringLiteral("127.1")));
        QVERIFY(!Address::parse(QString(300, QLatin1Char('a'))));

        QCOMPARE(serviceRecordName(QStringLiteral("chat.example.org")), QStringLiteral("_synapsys._tcp.chat.example.org"));
    }

    void internalAddresses() {
        // What a service record may not point a name at, unless the operator typed it.
        for (const char* a : { "127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.3.4", "0.0.0.0", "::1", "fe80::1",
                               "fd00::5", "::ffff:192.168.1.1", "::" })
            QVERIFY2(isInternalAddress(QString::fromLatin1(a)), a);
        for (const char* a : { "8.8.8.8", "93.184.216.34", "2001:4860:4860::8888", "::ffff:8.8.8.8", "chat.example.org" })
            QVERIFY2(!isInternalAddress(QString::fromLatin1(a)), a);

        // 17g-7: what Qt does not name, and IPv4 addresses carried inside IPv6 (NAT64, 6to4) judged as themselves.
        for (const char* a : { "0.1.2.3", "100.64.0.1", "100.100.100.200", "100.127.255.254", "198.18.0.1", "198.19.255.1", "224.0.0.1",
                               "239.1.2.3", "240.0.0.1", "255.255.255.255", "ff02::1", "64:ff9b::10.0.0.9", "64:ff9b::127.0.0.1",
                               "64:ff9b:1::8.8.8.8", "2002:c0a8:0101::1", "2002:7f00:0001::" })
            QVERIFY2(isInternalAddress(QString::fromLatin1(a)), a);
        for (const char* a : { "100.63.255.255", "100.128.0.1", "198.17.255.255", "198.20.0.1", "64:ff9b::8.8.8.8", "2002:0808:0808::1",
                               "223.255.255.255" })
            QVERIFY2(!isInternalAddress(QString::fromLatin1(a)), a);
    }

    void serviceAnswerParsing() {
        // A DNS answer as res_nquery() gives it: one question, two SRV answers, the second's target compressed.
        QByteArray m = QByteArray::fromHex("1234818000010002000000");
        m.append('\0');                                                      // no additional records (arcount low byte)
        // _synapsys._tcp.chat.exmple at offset 12; "chat" begins at 12 + 10 + 5 = 27 (0x1b).
        for (const char* label : { "_synapsys", "_tcp", "chat", "exmple" }) {
            m.append(char(qstrlen(label)));
            m.append(label);
        }
        m.append('\0');
        m.append(QByteArray::fromHex("00210001"));                         // SRV, IN
        const auto srv = [](quint16 prio, quint16 weight, quint16 port, const QByteArray& target) {
            QByteArray rdata;
            rdata.append(char(prio >> 8)).append(char(prio & 0xff)).append(char(weight >> 8)).append(char(weight & 0xff));
            rdata.append(char(port >> 8)).append(char(port & 0xff)).append(target);
            QByteArray rr = QByteArray::fromHex("c00c002100010000003c");     // name: the question's, SRV, IN, TTL 60
            rr.append(char(rdata.size() >> 8)).append(char(rdata.size() & 0xff)).append(rdata);
            return rr;
        };
        m.append(srv(10, 5, 1644, QByteArray::fromHex("0161") + QByteArray::fromHex("c01b")));  // a.<chat.exmple>
        m.append(srv(20, 0, 4000, QByteArray::fromHex("00")));                                 // "." : no service
        bool ok = false;
        const QList<ServiceRecord> records = parseServiceAnswer(m, &ok);
        QVERIFY(ok);
        QCOMPARE(records.size(), 2);
        QCOMPARE(records.at(0).target, QStringLiteral("a.chat.exmple"));
        QCOMPARE(records.at(0).port, quint16(1644));
        QCOMPARE(records.at(0).priority, quint16(10));
        QCOMPARE(records.at(0).weight, quint16(5));
        QCOMPARE(records.at(1).target, QStringLiteral("."));

        // Cut short or nonsense: refused, never read past the end.
        for (int cut = 0; cut < m.size(); ++cut) {
            bool partial = true;
            parseServiceAnswer(m.left(cut), &partial);
        }
        QVERIFY(parseServiceAnswer(QByteArray("short"), &ok).isEmpty() && !ok);
    }

    void serviceRecords() {
        // Lower priority first; "." alone says there is no service; a bad target is left out.
        const ServiceAnswer ordered = orderServiceRecords({ { QStringLiteral("b.example.org."), 2000, 20, 0 },
                                                            { QStringLiteral("a.example.org."), 1000, 10, 0 },
                                                            { QStringLiteral("bad host"), 1000, 5, 0 } },
                                                          [](quint32) { return 0u; });
        QCOMPARE(ordered.endpoints.size(), 2);
        QCOMPARE(ordered.endpoints.at(0).host, QStringLiteral("a.example.org"));
        QCOMPARE(ordered.endpoints.at(1).port, quint16(2000));

        const ServiceAnswer none = orderServiceRecords({ { QStringLiteral("."), 0, 0, 0 } });
        QVERIFY(none.declined);
        QVERIFY(none.endpoints.isEmpty());

        // A hostile answer is cut short.
        QList<ServiceRecord> many;
        for (int i = 0; i < 100; ++i) many.append({ QStringLiteral("h%1.example.org").arg(i), 1644, 0, 0 });
        QCOMPARE(orderServiceRecords(many).endpoints.size(), kMaxEndpoints);
    }

    void backoffSchedule() {
        // 5 s doubling to 5 min, each within ±20 %.
        const qint64 expected[] = { 5000, 10000, 20000, 40000, 80000, 160000, 300000, 300000 };
        for (int failures = 1; failures <= 8; ++failures) {
            const qint64 base = expected[failures - 1];
            QCOMPARE(backoffMs(failures, 0.0), static_cast<qint64>(base * 0.8));
            const qint64 high = backoffMs(failures, 0.999999);
            QVERIFY(high <= static_cast<qint64>(base * 1.2) && high >= static_cast<qint64>(base * 1.19));
            QCOMPARE(backoffMs(failures, 0.5), base);
        }

        // A long run of failures stays at the cap.
        QCOMPARE(backoffMs(1000, 0.5), kBackoffCapMs);

        // The shortened timers of the test hooks follow the same rule.
        QCOMPARE(backoffMs(1, 0.5, 1000, 4000), qint64(1000));
        QCOMPARE(backoffMs(5, 0.5, 1000, 4000), qint64(4000));
    }

    void versionsAndFeatures() {
        QCOMPARE(*agreeVersion(1, 1, 1, 1), 1);
        QCOMPARE(*agreeVersion(1, 3, 2, 5), 3);   // the highest both speak
        QCOMPARE(*agreeVersion(2, 5, 1, 3), 3);
        QVERIFY(!agreeVersion(1, 1, 2, 4));      // none in common
        QVERIFY(!agreeVersion(1, 1, 3, 2));      // not a range
        QVERIFY(!agreeVersion(1, 1, 0, 1));

        QCOMPARE(commonFeatures({ kFeatureLink, QStringLiteral("dm/v1") }, { QStringLiteral("dm/v1"), QStringLiteral("hub/v1"), kFeatureLink }),
                 QStringList({ kFeatureLink, QStringLiteral("dm/v1") }));
        QVERIFY(commonFeatures({ kFeatureLink }, { QStringLiteral("hub/v1") }).isEmpty());
    }

    void lowerFingerprintKeepsItsDial() {
        const QByteArray low = QByteArray::fromHex("00ff") + QByteArray(30, '\x11');
        const QByteArray high = QByteArray::fromHex("0100") + QByteArray(30, '\x00');

        // Each side works it out alike: the one the lower one dialed stays.
        QVERIFY(keepDialedByMe(low, high));
        QVERIFY(!keepDialedByMe(high, low));

        for (int i = 0; i < 50; ++i) {
            const QByteArray a = fingerprintOf(randomBytes(32));
            const QByteArray b = fingerprintOf(randomBytes(32));
            QVERIFY(keepDialedByMe(a, b) != keepDialedByMe(b, a));
        }
    }

    void receiveOrderAndDuplicates() {
        // In order, once each.
        QCOMPARE(decideReceive(0, 1, false), Receive::Take);
        QCOMPARE(decideReceive(1, 2, false), Receive::Take);
        QCOMPARE(decideReceive(2, 2, false), Receive::Duplicate);
        QCOMPARE(decideReceive(2, 1, false), Receive::Duplicate);
        QCOMPARE(decideReceive(2, 1, true), Receive::Duplicate);

        // A gap closes the link; one the sender marks as a jump (expired items, a new connection) is taken.
        QCOMPARE(decideReceive(2, 4, false), Receive::Gap);
        QCOMPARE(decideReceive(2, 4, true), Receive::Take);
        QCOMPARE(decideReceive(0, 57, true), Receive::Take);
        QCOMPARE(decideReceive(0, 0, true), Receive::Gap);

        // What the sender marks: the first on a connection, and one after a hole.
        QVERIFY(sendsAsJump(true, 0, 1));
        QVERIFY(sendsAsJump(true, 5, 6));
        QVERIFY(!sendsAsJump(false, 5, 6));
        QVERIFY(sendsAsJump(false, 5, 8));
        QVERIFY(!sendsAsJump(false, 0, 3));
    }

    void queueBoundsAndExpiry() {
        // Full in items or in bytes refuses; nothing else is pushed out.
        QVERIFY(queueHasRoom(0, 0, 100, 10, 1000));
        QVERIFY(queueHasRoom(9, 900, 100, 10, 1000));
        QVERIFY(!queueHasRoom(10, 0, 1, 10, 1000));
        QVERIFY(!queueHasRoom(9, 901, 100, 10, 1000));

        QVERIFY(isExpired(1000, 1000));
        QVERIFY(isExpired(1000, 1001));
        QVERIFY(!isExpired(1000, 999));

        // What is out on the connection is not expired under it.
        QCOMPARE(sweepFloor(true, 42), quint64(42));
        QCOMPARE(sweepFloor(false, 42), quint64(0));

        // An item fits in one frame of the 4 MiB cap once it is base64.
        QVERIFY((kMaxItemBodyBytes + 2) / 3 * 4 + 1024 < 4 * 1024 * 1024);
    }

    void kinds() {
        QVERIFY(validKind(QStringLiteral("test/echo")));
        QVERIFY(validKind(QStringLiteral("dm.v1_item-2")));
        QVERIFY(!validKind(QString()));
        QVERIFY(!validKind(QStringLiteral("/echo")));
        QVERIFY(!validKind(QStringLiteral("Test/echo")));
        QVERIFY(!validKind(QStringLiteral("test echo")));
        QVERIFY(!validKind(QString(33, QLatin1Char('k'))));
    }

    void inboundLimitsAndStrikes() {
        // 2 items a second with a burst of 8, and bytes a minute.
        InboundLimiter limiter(2, 1000);
        const qint64 t0 = 1'000'000;
        for (int i = 0; i < 8; ++i) QVERIFY(limiter.admitItem(10, t0));
        QVERIFY(!limiter.admitItem(10, t0));
        QVERIFY(!limiter.admitItem(10, t0 + 400));
        QVERIFY(limiter.admitItem(10, t0 + 520));       // one back after half a second

        // Acknowledgements and liveness do not spend the item budget, and have their own: four times it.
        InboundLimiter control(2, 1000);
        for (int i = 0; i < 8; ++i) QVERIFY(control.admitItem(10, t0));
        for (int i = 0; i < 2 * kControlPerItem * kBurstSeconds; ++i) QVERIFY(control.admitControl(t0));
        QVERIFY(!control.admitControl(t0));
        QVERIFY(!control.admitItem(10, t0));

        InboundLimiter bytes(1000, 500);
        QVERIFY(bytes.admitItem(400, t0));
        QVERIFY(!bytes.admitItem(200, t0));            // over the bytes, so not counted against the items either
        QVERIFY(bytes.admitItem(100, t0));
        QVERIFY(bytes.admitItem(100, t0 + 12000));     // a fifth of the minute back

        // Each side paces to 80 % of the lower of its own and the other's announced limit.
        QCOMPARE(paceOf(50, 10), 8.0);
        QCOMPARE(paceOf(10, 50), 8.0);
        QCOMPARE(paceOf(50, 0), 40.0);
        QCOMPARE(paceOf(1, 1), 1.0);

        // Five within ten minutes pause; spread wider they do not.
        StrikeCounter strikes;
        for (int i = 0; i < kStrikesToPause - 1; ++i) QVERIFY(!strikes.strike(t0 + i * 1000));
        QVERIFY(strikes.strike(t0 + 5000));

        StrikeCounter slow;
        for (int i = 0; i < 10; ++i) QVERIFY(!slow.strike(t0 + i * (kStrikeWindowMs / 4 + 1)));

        strikes.clear();
        QCOMPARE(strikes.count(), 0);
        QVERIFY(!strikes.strike(t0 + 6000));
    }

    void aPaceKeepsWhatIsLeftAcrossConnections() {
        // 17g-7: a link's pace is reshaped on a new connection, not made anew full. What is left stays (at most the
        // new size), and it refills at the new rate from then on.
        const qint64 t0 = 1'000'000;
        TokenBucket pace(100, 100, 60000);
        QVERIFY(pace.take(90, t0));
        pace.reshape(100, 100, 60000, t0 + 600);        // a reconnect 0.6 s later: 1 token back, not 90
        QVERIFY(pace.available(t0 + 600) < 12);
        QVERIFY(!pace.take(50, t0 + 600));

        // A lower limit announced by the other side: the tokens are clamped to the new size, and refill at its rate.
        TokenBucket full(100, 100, 60000);
        full.reshape(40, 40, 60000, t0);
        QCOMPARE(full.available(t0), 40.0);
        QVERIFY(full.take(40, t0));
        QVERIFY(!full.has(1, t0 + 1000));               // 40 a minute: two-thirds of a token after a second
        QVERIFY(full.has(1, t0 + 1600));

        // A higher one keeps the tokens it had: the size grows, the tokens come at the new rate.
        TokenBucket low(10, 10, 60000);
        QVERIFY(low.take(10, t0));
        low.reshape(100, 600, 60000, t0);
        QVERIFY(!low.has(11, t0));
        QVERIFY(low.has(10, t0 + 1000));                // 600 a minute: ten a second
    }

    void helloMessageBytes() {
        const QByteArray signer = key('\x01');
        const QByteArray peer = key('\x02');
        const QByteArray nonce(32, '\x03');
        const QByteArray binding(32, '\x04');

        // The domain, then each field with its 32-bit big-endian length.
        const QByteArray m = synapsys::network::plexusLinkMessage(signer, peer, nonce, binding);
        QByteArray expected = QByteArrayLiteral("SynapSYS/plexus/link/v1");
        for (const QByteArray& f : { signer, peer, nonce, binding }) {
            expected.append(QByteArray::fromHex("00000020"));
            expected.append(f);
        }
        QCOMPARE(m, expected);

        // Each end signs its own view: swapping the keys, or another session, is another message.
        QVERIFY(m != synapsys::network::plexusLinkMessage(peer, signer, nonce, binding));
        QVERIFY(m != synapsys::network::plexusLinkMessage(signer, peer, nonce, QByteArray(32, '\x05')));

        // A signature over it verifies with the key and nothing else.
        QByteArray pk(crypto_sign_PUBLICKEYBYTES, '\0'), sk(crypto_sign_SECRETKEYBYTES, '\0');
        crypto_sign_keypair(reinterpret_cast<unsigned char*>(pk.data()), reinterpret_cast<unsigned char*>(sk.data()));
        const QByteArray signed_ = synapsys::network::plexusLinkMessage(pk, peer, nonce, binding);
        QByteArray sig(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(sig.data()), nullptr,
                             reinterpret_cast<const unsigned char*>(signed_.constData()), signed_.size(),
                             reinterpret_cast<const unsigned char*>(sk.constData()));
        QVERIFY(verifySignature(pk, sig, signed_));
        QVERIFY(!verifySignature(pk, sig, synapsys::network::plexusLinkMessage(pk, peer, nonce, QByteArray(32, '\x06'))));
        QVERIFY(!verifySignature(peer, sig, signed_));
    }

    void helloPayloads() {
        Hello h;
        h.serverKey = key('\x09');
        h.nonce = randomBytes(kNonceBytes);
        h.versionMin = 1;
        h.versionMax = 1;
        h.features = { kFeatureLink };
        h.maxAttachmentMb = 25;
        h.epoch = randomBytes(kEpochBytes);
        h.itemsPerSecond = 50;
        h.mbPerMinute = 64;

        // Read back as written; the response needs its signature.
        const QJsonObject o = helloJson(h);
        auto back = parseHello(o, false);
        QVERIFY(back);
        QCOMPARE(back->serverKey, h.serverKey);
        QCOMPARE(back->nonce, h.nonce);
        QCOMPARE(back->epoch, h.epoch);
        QCOMPARE(back->features, h.features);
        QCOMPARE(back->maxAttachmentMb, 25);
        QCOMPARE(back->itemsPerSecond, 50);
        QCOMPARE(back->mbPerMinute, 64);
        QVERIFY(!parseHello(o, true));

        h.signature = QByteArray(64, '\x0a');
        QVERIFY(parseHello(helloJson(h), true));

        // Anything off is refused whole.
        const auto without = [&](const char* field, const QJsonValue& value) {
            QJsonObject bad = o;
            if (value.isUndefined()) bad.remove(QLatin1String(field));
            else bad.insert(QLatin1String(field), value);
            return parseHello(bad, false).has_value();
        };
        QVERIFY(!without("serverKey", QJsonValue::Undefined));
        QVERIFY(!without("serverKey", QString::fromLatin1(QByteArray(31, 'k').toBase64())));
        QVERIFY(!without("nonce", QStringLiteral("not base64 !!")));
        QVERIFY(!without("epoch", QString::fromLatin1(QByteArray(17, 'e').toBase64())));
        QVERIFY(!without("linkVersions", QJsonArray{ 2, 1 }));
        QVERIFY(!without("linkVersions", QJsonArray{ 1 }));
        QVERIFY(!without("linkVersions", QJsonArray{ 1.5, 2 }));
        QVERIFY(!without("maxAttachmentMb", -1));
        QVERIFY(!without("maxAttachmentMb", 5000));
        QVERIFY(!without("limits", QJsonValue::Undefined));
        QVERIFY(!without("limits", QJsonObject{ {"itemsPerSecond", 0}, {"mbPerMinute", 64} }));
        QVERIFY(!without("limits", QJsonObject{ {"itemsPerSecond", 50} }));
        QVERIFY(!without("features", QJsonArray{ QStringLiteral("Not A Kind") }));
        QJsonArray tooMany;
        for (int i = 0; i <= kMaxFeatures; ++i) tooMany.append(QStringLiteral("f%1").arg(i));
        QVERIFY(!without("features", tooMany));

        QVERIFY(!exactBase64(QJsonValue(QString::fromLatin1(QByteArray(31, 'x').toBase64())), 32));
        QVERIFY(exactBase64(QJsonValue(QString::fromLatin1(QByteArray(32, 'x').toBase64())), 32));
        QVERIFY(!wholeNumber(QJsonValue(3.5), 0, 10));
        QVERIFY(!wholeNumber(QJsonValue(11), 0, 10));
        QCOMPARE(*wholeNumber(QJsonValue(7), 0, 10), qint64(7));
    }
};

QTEST_GUILESS_MAIN(TestPlexus)
#include "tst_plexus.moc"
