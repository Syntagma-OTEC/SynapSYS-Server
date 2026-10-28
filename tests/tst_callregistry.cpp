/**
 * @file tst_callregistry.cpp
 * @brief Calls in memory and the tickets for them: one call each, a new key on every leave, tickets used once.
 *
 * Also LiveKit's side as far as it needs no LiveKit: the configuration it
 * refuses, and the tickets it signs.
 */

#include <QtTest>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageAuthenticationCode>

#include "src/services/CallRegistry.h"
#include "src/services/LiveKit.h"

using synapsys::services::CallRegistry;
using synapsys::services::LiveKit;

namespace {
    CallRegistry::Member member(uint64_t id, int socket = 10) {
        CallRegistry::Member m;
        m.userId = id;
        m.socket = socket;
        return m;
    }

    const QString kSecret = QStringLiteral("0123456789abcdef0123456789abcdef");

    QJsonObject payloadOf(const QString& token) {
        const QStringList parts = token.split(QLatin1Char('.'));
        if (parts.size() != 3) return {};
        return QJsonDocument::fromJson(QByteArray::fromBase64(parts[1].toLatin1(), QByteArray::Base64UrlEncoding)).object();
    }
}

class TestCallRegistry : public QObject {
    Q_OBJECT

private slots:
    void aTicketIsUsedOnce();
    void aTicketIsForOneChannelAndAWhile();
    void joiningGivesTheCallsKey();
    void oneCallAtATime();
    void leavingChangesTheKey();
    void theLastOneOutEndsTheCall();
    void leavingFromAnotherConnectionDoesNot();
    void aFullCallTakesNobodyNew();
    void moderationIsKeptApart();
    void configurationIsChecked();
    void theTicketSaysWhatItAllows();
    void theSignatureIsHs256();
};

void TestCallRegistry::aTicketIsUsedOnce() {
    CallRegistry r;
    r.issueTicket(1, 100, { LiveKit::Microphone, true }, 1000);

    const auto grant = r.takeTicket(1, 100, 2000);
    QVERIFY(grant.has_value());
    QCOMPARE(grant->sources, quint8(LiveKit::Microphone));
    QVERIFY(!r.takeTicket(1, 100, 2000).has_value());
}

void TestCallRegistry::aTicketIsForOneChannelAndAWhile() {
    CallRegistry r;
    r.issueTicket(1, 100, {}, 1000);
    QVERIFY(!r.takeTicket(1, 200, 1000).has_value());

    // A wrong channel used it up.
    QVERIFY(!r.takeTicket(1, 100, 1000).has_value());

    r.issueTicket(1, 100, {}, 1000);
    QVERIFY(!r.takeTicket(1, 100, 1000 + CallRegistry::kTicketGraceMs + 1).has_value());

    // Nor one from the future.
    r.issueTicket(1, 100, {}, 5000);
    QVERIFY(!r.takeTicket(1, 100, 4000).has_value());
}

void TestCallRegistry::joiningGivesTheCallsKey() {
    CallRegistry r;
    CallRegistry::Key a, b;
    CallRegistry::Departure left;
    QVERIFY(r.join(100, member(1), a, left));
    QVERIFY(r.join(100, member(2), b, left));

    QCOMPARE(a.bytes.size(), CallRegistry::kKeyBytes);
    QCOMPARE(a.bytes, b.bytes);
    QCOMPARE(a.index, 0);
    QCOMPARE(r.size(100), 2);
    QCOMPARE(r.callOf(2), uint64_t(100));
}

void TestCallRegistry::oneCallAtATime() {
    CallRegistry r;
    CallRegistry::Key key;
    CallRegistry::Departure left;
    r.join(100, member(1), key, left);
    r.join(100, member(2), key, left);

    QVERIFY(r.join(200, member(1), key, left));
    QCOMPARE(left.channelId, uint64_t(100));
    QCOMPARE(left.remaining, std::vector<uint64_t>{ 2 });
    QCOMPARE(r.callOf(1), uint64_t(200));
    QCOMPARE(r.size(100), 1);

    // Joining the call one is in again changes nothing but the connection.
    QVERIFY(r.join(200, member(1, 11), key, left));
    QCOMPARE(left.channelId, uint64_t(0));
    QCOMPARE(r.member(1)->socket, 11);
    QCOMPARE(r.size(200), 1);
}

void TestCallRegistry::leavingChangesTheKey() {
    CallRegistry r;
    CallRegistry::Key first;
    CallRegistry::Departure left;
    r.join(100, member(1), first, left);
    r.join(100, member(2), first, left);
    r.join(100, member(3), first, left);

    const CallRegistry::Departure gone = r.leave(2);
    QCOMPARE(gone.channelId, uint64_t(100));
    QCOMPARE(gone.remaining, (std::vector<uint64_t>{ 1, 3 }));
    QVERIFY(gone.key.bytes != first.bytes);
    QCOMPARE(gone.key.index, 1);
    QCOMPARE(r.key(100).bytes, gone.key.bytes);

    // Round the ring.
    for (int i = 0; i < CallRegistry::kKeyRingSize; ++i) {
        r.join(100, member(50 + i), first, left);
        r.leave(50 + i);
    }
    QCOMPARE(r.key(100).index, 1);
}

void TestCallRegistry::theLastOneOutEndsTheCall() {
    CallRegistry r;
    CallRegistry::Key key;
    CallRegistry::Departure left;
    r.join(100, member(1), key, left);

    const CallRegistry::Departure gone = r.leave(1);
    QCOMPARE(gone.channelId, uint64_t(100));
    QVERIFY(gone.remaining.empty());
    QVERIFY(gone.key.bytes.isEmpty());
    QVERIFY(r.calls().empty());
    QVERIFY(r.key(100).bytes.isEmpty());

    // A new call starts over, with a new key.
    CallRegistry::Key again;
    r.join(100, member(1), again, left);
    QVERIFY(again.bytes != key.bytes);
    QCOMPARE(again.index, 0);
}

void TestCallRegistry::leavingFromAnotherConnectionDoesNot() {
    CallRegistry r;
    CallRegistry::Key key;
    CallRegistry::Departure left;
    r.join(100, member(1, 10), key, left);

    QCOMPARE(r.leave(1, 11).channelId, uint64_t(0));
    QCOMPARE(r.callOf(1), uint64_t(100));
    QCOMPARE(r.leave(1, 10).channelId, uint64_t(100));
    QCOMPARE(r.leave(1).channelId, uint64_t(0));
}

void TestCallRegistry::aFullCallTakesNobodyNew() {
    CallRegistry r;
    CallRegistry::Key key;
    CallRegistry::Departure left;
    for (int i = 1; i <= CallRegistry::kMaxMembers; ++i) QVERIFY(r.join(100, member(i), key, left));

    QVERIFY(!r.join(100, member(1000), key, left));
    QCOMPARE(r.callOf(1000), uint64_t(0));

    // Someone already there may come back from another connection.
    QVERIFY(r.join(100, member(1, 99), key, left));
}

void TestCallRegistry::moderationIsKeptApart() {
    CallRegistry r;
    QVERIFY(!r.moderation(1).muted);

    r.setModeration(1, { true, false });
    QVERIFY(r.moderation(1).muted);
    QVERIFY(!r.moderation(1).deafened);

    // Holds outside any call, and goes with forget().
    r.setModeration(1, { false, false });
    QVERIFY(!r.moderation(1).muted);
    r.setModeration(2, { false, true });
    r.forget(2);
    QVERIFY(!r.moderation(2).deafened);
}

void TestCallRegistry::configurationIsChecked() {
    QVERIFY(LiveKit(QStringLiteral("ws://10.0.0.1:7880"), QString(), QStringLiteral("APIkey"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("wss://media.example.org"), QString(), QStringLiteral("k"), kSecret).enabled());

    // Off when nothing is set, and refused when something is wrong.
    QVERIFY(!LiveKit(QString(), QString(), QString(), QString()).enabled());
    QVERIFY(!LiveKit(QStringLiteral("http://10.0.0.1:7880"), QString(), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://user:pw@10.0.0.1"), QString(), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1/rtc?x=1"), QString(), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1"), QStringLiteral("ftp://10.0.0.1"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1"), QString(), QStringLiteral("k y"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1"), QString(), QStringLiteral("k"), QStringLiteral("short")).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1"), QString(), QStringLiteral("k"), kSecret + QStringLiteral(" x")).enabled());

    // The admin token goes over plain http only to this machine or the local network.
    QVERIFY(!LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QString(), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("wss://media.example.org"), QStringLiteral("http://media.example.org"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QStringLiteral("http://127.0.0.1:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QStringLiteral("http://localhost:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QStringLiteral("http://192.168.1.20:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QStringLiteral("https://203.0.113.5:7880"), QStringLiteral("k"), kSecret).enabled());
}

void TestCallRegistry::theTicketSaysWhatItAllows() {
    const LiveKit lk(QStringLiteral("ws://10.0.0.1:7880"), QString(), QStringLiteral("APIkey"), kSecret);

    const QJsonObject p = payloadOf(lk.joinToken(QStringLiteral("c5"), QStringLiteral("u7"), LiveKit::Microphone, true, 1000));
    QCOMPARE(p["iss"].toString(), QStringLiteral("APIkey"));
    QCOMPARE(p["sub"].toString(), QStringLiteral("u7"));
    QCOMPARE(p["exp"].toInteger(), qint64(1000 + LiveKit::kTicketSeconds));
    QVERIFY(!p.contains("name"));

    const QJsonObject v = p["video"].toObject();
    QCOMPARE(v["room"].toString(), QStringLiteral("c5"));
    QVERIFY(v["roomJoin"].toBool());
    QVERIFY(v["canPublish"].toBool());
    QCOMPARE(v["canPublishSources"].toArray(), QJsonArray{ QStringLiteral("microphone") });
    QVERIFY(!v["canPublishData"].toBool());
    QVERIFY(!v["canUpdateOwnMetadata"].toBool());
    QVERIFY(!v.contains("roomAdmin"));

    // A listener may publish nothing at all: no sources must not mean every source.
    const QJsonObject listener = payloadOf(lk.joinToken(QStringLiteral("c5"), QStringLiteral("u7"), 0, false, 1000))["video"].toObject();
    QVERIFY(!listener["canPublish"].toBool());
    QVERIFY(!listener["canSubscribe"].toBool());

    // Calls off: no ticket.
    QVERIFY(LiveKit(QString(), QString(), QString(), QString()).joinToken(QStringLiteral("c5"), QStringLiteral("u7"), 0, true, 1000).isEmpty());
}

void TestCallRegistry::theSignatureIsHs256() {
    const QString token = LiveKit::sign({ { "sub", "u1" } }, kSecret.toLatin1());
    const QStringList parts = token.split(QLatin1Char('.'));
    QCOMPARE(parts.size(), 3);

    const QJsonObject header = QJsonDocument::fromJson(QByteArray::fromBase64(parts[0].toLatin1(), QByteArray::Base64UrlEncoding)).object();
    QCOMPARE(header["alg"].toString(), QStringLiteral("HS256"));

    const QByteArray mac = QMessageAuthenticationCode::hash((parts[0] + QLatin1Char('.') + parts[1]).toLatin1(),
                                                            kSecret.toLatin1(), QCryptographicHash::Sha256);
    QCOMPARE(parts[2].toLatin1(), mac.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QTEST_GUILESS_MAIN(TestCallRegistry)
#include "tst_callregistry.moc"
