/**
 * @file tst_callregistry.cpp
 * @brief Calls in memory and the tickets for them: one call each, a new key on every leave, tickets used once.
 *
 * Also LiveKit's side as far as it needs no LiveKit: the configuration it
 * refuses, and the tickets it signs; and voice channels' rooms: who hears
 * whom in them, moves, and what a room and a channel's settings may be.
 */

#include <QtTest>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageAuthenticationCode>

#include <atomic>
#include <thread>

#include "src/services/CallRegistry.h"
#include "src/services/LiveKit.h"
#include "src/services/VoiceRooms.h"
#include "src/services/WatchSessions.h"

using synapsys::services::CallRegistry;
using synapsys::services::LiveKit;
using synapsys::services::VoiceRooms;
using synapsys::services::WatchSessions;

namespace {
    CallRegistry::Member member(uint64_t id, int socket = 10) {
        CallRegistry::Member m;
        m.userId = id;
        m.socket = socket;
        return m;
    }

    const QString kSecret = QStringLiteral("0123456789abcdef0123456789abcdef");

    using Ids = std::vector<uint64_t>;

    /** @return The route each member was sent last, after @p channel's routes are worked out again. */
    QHash<uint64_t, CallRegistry::Route> routesOf(CallRegistry& calls, uint64_t channel) {
        calls.reroute(channel);
        QHash<uint64_t, CallRegistry::Route> out;
        for (const CallRegistry::Member& m : calls.members(channel)) out.insert(m.userId, m.route);
        return out;
    }

    /** @brief Puts @p ids into @p channel's call, all in the lobby. */
    void fill(CallRegistry& calls, uint64_t channel, const Ids& ids) {
        for (uint64_t id : ids) {
            CallRegistry::Key key;
            CallRegistry::Departure left;
            calls.join(channel, member(id), key, left);
        }
    }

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
    void aStageRoomBoundsItsAudienceAndSpeakers();
    void aChangeOfRoomEndsAPlaceOnStageAndAHand();
    void aRoomScreenStaysInItsRoom();
    void aTicketIsForOneChannelAndAWhile();
    void joiningGivesTheCallsKey();
    void goingLiveIsCountedAndTimed();
    void oneCallAtATime();
    void leavingChangesTheKey();
    void theLastOneOutEndsTheCall();
    void leavingFromAnotherConnectionDoesNot();
    void aFullCallTakesNobodyNew();
    void moderationIsKeptApart();
    void configurationIsChecked();
    void certificatePinsAreChecked();
    void theTicketSaysWhatItAllows();
    void roomsSplitWhoHearsWhom();
    void aWhisperReachesOnlyItsTargets();
    void aWhisperSkipsWhoeverIsBlocked();
    void aBroadcastReachesTheWholeCall();
    void aPrioritySpeakerIsToldToTheirRoom();
    void onlyChangedRoutesAreSent();
    void aFullRoomTakesNobodyByThemselves();
    void aFullCallWorksOutItsRoutes();
    void aStageSeatIsCountedAndTakenInOneStep();
    void aStageLimitCountsTheAudienceOnly();
    void aWatchSessionIsNotTakenOver();
    void endedItemsEndTheirSessionsWhateverTheCount();
    void anEmptiedRoomSendsItsPeopleToTheLobby();
    void comingBackKeepsTheRoom();
    void roomsAndSettingsAreChecked();
    void roomsComeInOrder();
    void aRoomKeepsThatItsRolesAreGone();
    void anEmptyTemporaryRoomExpires();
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

void TestCallRegistry::goingLiveIsCountedAndTimed() {
    CallRegistry r;
    CallRegistry::Key key;
    CallRegistry::Departure left;
    QVERIFY(r.join(100, member(1), key, left));
    QVERIFY(r.join(100, member(2), key, left));
    QCOMPARE(r.liveCount(100), 0);

    // Live from the first picture; showing more keeps the time, the title follows.
    QCOMPARE(r.setStream(1, true, false, QStringLiteral("Speed run"), 1000), uint64_t(100));
    QCOMPARE(r.setStream(1, true, true, QStringLiteral("Speed run, any%"), 5000), uint64_t(100));
    CallRegistry::Member m = *r.member(1);
    QVERIFY(m.screen && m.camera);
    QCOMPARE(m.liveSinceMs, qint64(1000));
    QCOMPARE(m.title, QStringLiteral("Speed run, any%"));
    QCOMPARE(r.liveCount(100), 1);

    // Ending clears it all; someone outside a call shows nothing.
    r.setStream(1, false, false, QStringLiteral("ignored"), 6000);
    m = *r.member(1);
    QVERIFY(!m.live());
    QCOMPARE(m.liveSinceMs, qint64(0));
    QVERIFY(m.title.isEmpty());
    QCOMPARE(r.liveCount(100), 0);
    QCOMPARE(r.setStream(9, true, false, QString(), 1), uint64_t(0));

    // Watching only, then talking along.
    QCOMPARE(r.setVoice(2, false), uint64_t(100));
    QVERIFY(!r.member(2)->voice);
    r.setVoice(2, true);
    QVERIFY(r.member(2)->voice);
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

    // Who set it is kept with it, for lifting it later.
    r.setModeration(3, { true, false, 42 });
    QCOMPARE(r.moderation(3).setBy, uint64_t(42));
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
    QVERIFY(LiveKit(QStringLiteral("wss://203.0.113.5:7443"), QStringLiteral("http://127.0.0.1:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("wss://203.0.113.5:7443"), QStringLiteral("http://localhost:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("wss://203.0.113.5:7443"), QStringLiteral("http://192.168.1.20:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("wss://203.0.113.5:7443"), QStringLiteral("https://203.0.113.5:7443"), QStringLiteral("k"), kSecret).enabled());

    // Clients get plain ws:// only on this machine or the local network too.
    QVERIFY(!LiveKit(QStringLiteral("ws://203.0.113.5:7880"), QStringLiteral("http://127.0.0.1:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://media.example.org"), QStringLiteral("http://127.0.0.1:7880"), QStringLiteral("k"), kSecret).enabled());
    QVERIFY(LiveKit(QStringLiteral("ws://localhost:7880"), QString(), QStringLiteral("k"), kSecret).enabled());
}

void TestCallRegistry::certificatePinsAreChecked() {
    const QString a = QStringLiteral("69:E0:6D:49:AD:34:FD:05:E2:FD:BD:5E:D8:DD:60:AD:53:7C:EA:90:04:58:1C:52:91:C3:0E:C3:BE:1E:C0:21");
    const QString b = QString(64, QLatin1Char('b'));
    const QString wss = QStringLiteral("wss://203.0.113.5:7443");

    // As openssl prints them or bare, one or several; handed out as lower-case hex.
    const LiveKit one(wss, QString(), QStringLiteral("k"), kSecret, a);
    QVERIFY(one.enabled());
    QCOMPARE(one.tlsPins(), QStringList{ QStringLiteral("69e06d49ad34fd05e2fdbd5ed8dd60ad537cea9004581c5291c30ec3be1ec021") });
    const LiveKit two(wss, QString(), QStringLiteral("k"), kSecret, a + QStringLiteral(" , ") + b);
    QVERIFY(two.enabled());
    QCOMPARE(two.tlsPins().size(), 2);
    QVERIFY(LiveKit(wss, QString(), QStringLiteral("k"), kSecret).tlsPins().isEmpty());

    // Anything else turns calls off rather than trusting less than asked.
    QVERIFY(!LiveKit(wss, QString(), QStringLiteral("k"), kSecret, b.left(63)).enabled());
    QVERIFY(!LiveKit(wss, QString(), QStringLiteral("k"), kSecret, QString(64, QLatin1Char('g'))).enabled());
    QVERIFY(!LiveKit(wss, QString(), QStringLiteral("k"), kSecret, QStringList(5, b).join(QLatin1Char(','))).enabled());
    QVERIFY(!LiveKit(QStringLiteral("ws://10.0.0.1:7880"), QString(), QStringLiteral("k"), kSecret, b).enabled());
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

void TestCallRegistry::roomsSplitWhoHearsWhom() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3, 4 });
    QCOMPARE(calls.move(3, 7, 50, 0), CallRegistry::Move::Moved);
    QCOMPARE(calls.move(4, 7, 50, 0), CallRegistry::Move::Moved);

    const auto routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 2 }));
    QCOMPARE(routes[1].sources, Ids({ 2 }));
    QCOMPARE(routes[3].audience, Ids({ 4 }));
    QCOMPARE(routes[4].sources, Ids({ 3 }));
    QVERIFY(routes[1].whisperers.empty());
    QCOMPARE(calls.roomSize(7, 50), 2);
    QCOMPARE(calls.roomSize(7, 0), 2);
}

void TestCallRegistry::aWhisperReachesOnlyItsTargets() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3, 4 });
    calls.move(3, 7, 50, 0);
    calls.move(4, 7, 50, 0);

    // To one person: only they hear it, and only they are told; the rest of
    // the whisperer's room hears them no more while it lasts.
    QCOMPARE(calls.setTalk(1, CallRegistry::Talk::Whisper, { 3 }, {}), uint64_t(7));
    auto routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 3 }));
    QCOMPARE(routes[3].sources, Ids({ 1, 4 }));
    QCOMPARE(routes[3].whisperers, Ids({ 1 }));
    QCOMPARE(routes[4].sources, Ids({ 3 }));
    QVERIFY(routes[4].whisperers.empty());
    QVERIFY(routes[2].sources.empty());
    QCOMPARE(routes[1].sources, Ids({ 2 }));  // They still hear their own room.

    // To a room: everyone in it.
    calls.setTalk(1, CallRegistry::Talk::Whisper, {}, { 50 });
    routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 3, 4 }));
    QCOMPARE(routes[4].whisperers, Ids({ 1 }));

    // Letting go: back to their room, and the targets are forgotten.
    calls.setTalk(1, CallRegistry::Talk::Normal, { 3 }, { 50 });
    routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 2 }));
    QVERIFY(calls.member(1)->whisperUsers.empty());
    QVERIFY(routes[3].whisperers.empty());

    QCOMPARE(calls.setTalk(99, CallRegistry::Talk::Whisper, { 1 }, {}), uint64_t(0));
}

void TestCallRegistry::aWhisperSkipsWhoeverIsBlocked() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3, 4 });
    calls.move(3, 7, 50, 0);
    calls.move(4, 7, 50, 0);

    // 3 blocked 1, and 1 blocked 4: either way round, the whisper does not reach them.
    const auto blocked = [](uint64_t a, uint64_t b) {
        return (a == 1 && b == 3) || (a == 3 && b == 1) || (a == 1 && b == 4) || (a == 4 && b == 1);
    };

    calls.setTalk(1, CallRegistry::Talk::Whisper, { 2, 3 }, { 50 });
    calls.reroute(7, blocked);
    QCOMPARE(calls.member(1)->route.audience, Ids({ 2 }));
    QVERIFY(calls.member(3)->route.whisperers.empty());
    QVERIFY(calls.member(4)->route.whisperers.empty());
    QCOMPARE(calls.member(2)->route.whisperers, Ids({ 1 }));

    // Not blocked: as before.
    calls.reroute(7);
    QCOMPARE(calls.member(1)->route.audience, Ids({ 2, 3, 4 }));
}

void TestCallRegistry::aBroadcastReachesTheWholeCall() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    calls.move(3, 7, 50, 0);

    calls.setTalk(1, CallRegistry::Talk::Broadcast, { 3 }, { 50 });
    const auto routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 2, 3 }));
    QCOMPARE(routes[3].sources, Ids({ 1 }));
    QVERIFY(routes[3].whisperers.empty());
    QVERIFY(calls.member(1)->whisperUsers.empty());
}

void TestCallRegistry::aPrioritySpeakerIsToldToTheirRoom() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    calls.move(3, 7, 50, 0);

    calls.setTalk(1, CallRegistry::Talk::Priority, {}, {});
    const auto routes = routesOf(calls, 7);
    QCOMPARE(routes[1].audience, Ids({ 2 }));
    QCOMPARE(routes[2].priority, Ids({ 1 }));
    QVERIFY(routes[3].priority.empty());
    QVERIFY(routes[1].priority.empty());
}

void TestCallRegistry::onlyChangedRoutesAreSent() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    QCOMPARE(calls.reroute(7).size(), std::size_t(3));  // Never sent yet.
    QVERIFY(calls.reroute(7).empty());

    calls.move(3, 7, 50, 0);
    QCOMPARE(calls.reroute(7).size(), std::size_t(3));  // 3 hears nobody now, 1 and 2 no longer hear 3.

    calls.setTalk(3, CallRegistry::Talk::Priority, {}, {});
    QVERIFY(calls.reroute(7).empty());  // Alone in their room: nobody to turn down.

    QVERIFY(calls.reroute(8).empty());
}

void TestCallRegistry::aFullRoomTakesNobodyByThemselves() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    QCOMPARE(calls.move(1, 7, 50, 2), CallRegistry::Move::Moved);
    QCOMPARE(calls.move(2, 7, 50, 2), CallRegistry::Move::Moved);
    QCOMPARE(calls.move(3, 7, 50, 2), CallRegistry::Move::Full);
    QCOMPARE(calls.move(3, 7, 50, 0), CallRegistry::Move::Moved);   // A moderator's move ignores the limit.
    QCOMPARE(calls.move(3, 7, 50, 2), CallRegistry::Move::AlreadyThere);
    QCOMPARE(calls.move(3, 8, 0, 0), CallRegistry::Move::NotInCall);
    QCOMPARE(calls.move(9, 7, 0, 0), CallRegistry::Move::NotInCall);
}

void TestCallRegistry::aFullCallWorksOutItsRoutes() {
    // The routes of a call this size were once built in a hash that grew while a reference into it was held.
    CallRegistry calls;
    const int n = CallRegistry::kMaxMembers;
    QCOMPARE(n, 250);

    Ids all;
    for (int i = 1; i <= n; ++i) all.push_back(static_cast<uint64_t>(i));
    fill(calls, 7, all);
    QCOMPARE(calls.size(7), n);

    // Three rooms, and every talk mode among them.
    for (int i = 1; i <= n; ++i) calls.move(static_cast<uint64_t>(i), 7, static_cast<uint64_t>(50 + i % 3), 0);
    for (int i = 1; i <= n; ++i) {
        const uint64_t id = static_cast<uint64_t>(i);
        if (i % 11 == 0) calls.setTalk(id, CallRegistry::Talk::Broadcast, {}, {});
        else if (i % 7 == 0) calls.setTalk(id, CallRegistry::Talk::Priority, {}, {});
        else if (i % 5 == 0) calls.setTalk(id, CallRegistry::Talk::Whisper, { 1, 2, 3 }, { 51 });
    }

    const auto blocked = [](uint64_t a, uint64_t b) { return a == 10 && b == 1; };
    const auto changed = calls.reroute(7, blocked);
    QCOMPARE(static_cast<int>(changed.size()), n);

    for (const CallRegistry::Member& m : calls.members(7)) {
        const CallRegistry::Route& r = m.route;
        QVERIFY(m.routed);
        QVERIFY(std::is_sorted(r.audience.begin(), r.audience.end()));
        QVERIFY(std::is_sorted(r.sources.begin(), r.sources.end()));
        QVERIFY(!std::binary_search(r.audience.begin(), r.audience.end(), m.userId));
        QVERIFY(!std::binary_search(r.sources.begin(), r.sources.end(), m.userId));
    }

    // 11 broadcasts to everyone; 1 talks normally in room 1 (1 % 3), which 44 shares, so 1 hears 44 and 11.
    const CallRegistry::Member one = *calls.member(1);
    QVERIFY(std::binary_search(one.route.sources.begin(), one.route.sources.end(), uint64_t(11)));
    QVERIFY(std::binary_search(one.route.sources.begin(), one.route.sources.end(), uint64_t(4)));
    QVERIFY(!std::binary_search(one.route.sources.begin(), one.route.sources.end(), uint64_t(10)));  // Blocked whisperer.
    QVERIFY(!calls.member(11)->route.audience.empty());
    QCOMPARE(static_cast<int>(calls.member(11)->route.audience.size()), n - 1);

    // Nothing changed: nothing is sent again.
    QVERIFY(calls.reroute(7, blocked).empty());
}

void TestCallRegistry::aStageSeatIsCountedAndTakenInOneStep() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3, 4 });
    for (uint64_t id : { 1, 2, 3, 4 }) calls.move(id, 7, 50, 0);

    QVERIFY(calls.trySetStage(1, 7, 50, 2, true, false));
    QVERIFY(calls.trySetStage(2, 7, 50, 2, false, false));
    QVERIFY(!calls.trySetStage(3, 7, 50, 2, true, false));
    QVERIFY(!calls.member(3)->onStage);
    QCOMPARE(calls.stageCount(7, 50), 2);

    // The owner's seat does not wait for a free one; someone not in that room or call has none.
    QVERIFY(calls.trySetStage(3, 7, 50, 2, true, true));
    QCOMPARE(calls.stageCount(7, 50), 3);
    QVERIFY(!calls.trySetStage(4, 7, 99, 2, true, false));
    QVERIFY(!calls.trySetStage(4, 8, 50, 2, true, false));
    QVERIFY(!calls.trySetStage(9, 7, 50, 2, true, false));

    // Already up: it stays up even on a full stage.
    QVERIFY(calls.trySetStage(1, 7, 50, 2, true, false));
    QCOMPARE(calls.stageCount(7, 50), 3);

    // Many at once never pass the cap.
    CallRegistry crowd;
    Ids ids;
    for (int i = 1; i <= 100; ++i) ids.push_back(static_cast<uint64_t>(i));
    fill(crowd, 7, ids);
    for (uint64_t id : ids) crowd.move(id, 7, 50, 0);
    std::atomic<int> got{ 0 };
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
        threads.emplace_back([&, t] {
            for (int i = 1 + t; i <= 100; i += 4)
                if (crowd.trySetStage(static_cast<uint64_t>(i), 7, 50, 8, true, false)) ++got;
        });
    for (std::thread& th : threads) th.join();
    QCOMPARE(got.load(), 8);
    QCOMPARE(crowd.stageCount(7, 50), 8);
}

void TestCallRegistry::aStageLimitCountsTheAudienceOnly() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3, 4 });

    // Two on the stage, one in the audience: a limit of 1 audience is full, the speakers did not use it.
    QCOMPARE(calls.move(1, 7, 50, 1, true), CallRegistry::Move::Moved);
    QCOMPARE(calls.move(2, 7, 50, 1, true), CallRegistry::Move::Full);
    QVERIFY(calls.trySetStage(1, 7, 50, 8, true, false));
    QCOMPARE(calls.move(2, 7, 50, 1, true), CallRegistry::Move::Moved);
    QCOMPARE(calls.move(3, 7, 50, 1, true), CallRegistry::Move::Full);

    // Counted the old way, the stage's own people use the limit up.
    QCOMPARE(calls.move(4, 7, 50, 2, false), CallRegistry::Move::Full);
    QCOMPARE(calls.move(4, 7, 50, 2, true), CallRegistry::Move::Moved);
}

void TestCallRegistry::aWatchSessionIsNotTakenOver() {
    WatchSessions sessions;
    WatchSessions::Session s;
    s.channelId = 7;
    s.sourceChannelId = 70;
    s.itemId = 700;
    s.hostId = 1;

    // The host may pick another item; another host may not replace the session, in one step with the check.
    QVERIFY(sessions.start(s));
    s.itemId = 701;
    QVERIFY(sessions.start(s));
    QCOMPARE(sessions.session(7)->itemId, uint64_t(701));

    WatchSessions::Session other = s;
    other.hostId = 2;
    other.itemId = 999;
    QVERIFY(!sessions.start(other));
    QCOMPARE(sessions.session(7)->hostId, uint64_t(1));
    QCOMPARE(sessions.session(7)->itemId, uint64_t(701));

    QVERIFY(sessions.end(7));
    QVERIFY(sessions.start(other));
}

void TestCallRegistry::endedItemsEndTheirSessionsWhateverTheCount() {
    WatchSessions sessions;
    for (uint64_t channel = 1; channel <= 3; ++channel) {
        WatchSessions::Session s;
        s.channelId = channel;
        s.sourceChannelId = 100 + channel;
        s.itemId = 5000 + channel;
        s.hostId = channel;
        QVERIFY(sessions.start(s));
    }

    // A purge names a great many messages; only the ones some session shows matter.
    std::vector<uint64_t> gone;
    for (uint64_t id = 1; id <= 100000; ++id) gone.push_back(id * 10);
    QVERIFY(sessions.endShowing(gone).empty());

    gone.push_back(5002);
    const std::vector<uint64_t> ended = sessions.endShowing(gone);
    QCOMPARE(ended, std::vector<uint64_t>({ 2 }));
    QVERIFY(!sessions.session(2));
    QVERIFY(sessions.session(1));
    QVERIFY(sessions.session(3));
    QVERIFY(sessions.endShowing({}).empty());
}

void TestCallRegistry::anEmptiedRoomSendsItsPeopleToTheLobby() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    calls.move(1, 7, 50, 0);
    calls.move(2, 7, 50, 0);
    calls.move(3, 7, 60, 0);

    Ids moved = calls.emptyRoom(7, 50);
    std::sort(moved.begin(), moved.end());
    QCOMPARE(moved, Ids({ 1, 2 }));
    QCOMPARE(calls.member(1)->roomId, uint64_t(0));
    QCOMPARE(calls.member(3)->roomId, uint64_t(60));
    QVERIFY(calls.emptyRoom(7, 0).empty());  // The lobby is never emptied.
}

void TestCallRegistry::comingBackKeepsTheRoom() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2 });
    calls.move(1, 7, 50, 0);
    calls.setTalk(1, CallRegistry::Talk::Broadcast, {}, {});
    calls.reroute(7);

    // A second connection takes over: same room, talking normally, sent a route again.
    CallRegistry::Key key;
    CallRegistry::Departure left;
    QVERIFY(calls.join(7, member(1, 11), key, left));
    QCOMPARE(calls.member(1)->roomId, uint64_t(50));
    QCOMPARE(calls.member(1)->talk, CallRegistry::Talk::Normal);
    QCOMPARE(calls.member(1)->socket, 11);

    const auto changed = calls.reroute(7);
    QVERIFY(std::any_of(changed.cbegin(), changed.cend(), [](const auto& c) { return c.first == 1; }));
}

void TestCallRegistry::roomsAndSettingsAreChecked() {
    VoiceRooms::Room room;
    room.name = QStringLiteral("Raid team");
    QVERIFY(VoiceRooms::checkRoom(room).isEmpty());

    room.name.clear();
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_NAME"));
    room.name = QString(VoiceRooms::kMaxNameLength + 1, QLatin1Char('a'));
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_NAME"));
    room.name = QStringLiteral("ok");
    room.limit = VoiceRooms::kMaxLimit + 1;
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_LIMIT"));
    room.limit = 5;
    room.roles = QVector<quint64>(VoiceRooms::kMaxRoles + 1, 3);
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("TOO_MANY_ROLES"));

    VoiceRooms::Settings s;
    QVERIFY(VoiceRooms::validSettings(s));
    for (int kbps : { 64, 96, 128, 256 }) QVERIFY(VoiceRooms::validBitrate(kbps));
    for (int kbps : { 0, 32, 100, 512 }) QVERIFY(!VoiceRooms::validBitrate(kbps));
    s.maxRooms = 0;
    QVERIFY(!VoiceRooms::validSettings(s));
    s.maxRooms = VoiceRooms::kMaxRooms + 1;
    QVERIFY(!VoiceRooms::validSettings(s));
    s.maxRooms = 3;
    s.defaultLimit = -1;
    QVERIFY(!VoiceRooms::validSettings(s));
    s.defaultLimit = 0;

    // Streaming: a known picture cap, and 1 to 16 people live.
    for (int cap : { -1, 3 }) {
        VoiceRooms::Settings v = s;
        v.videoCap = cap;
        QVERIFY(!VoiceRooms::validSettings(v));
    }
    for (int most : { 0, VoiceRooms::kMaxStreams + 1 }) {
        VoiceRooms::Settings v = s;
        v.maxStreams = most;
        QVERIFY(!VoiceRooms::validSettings(v));
    }
    s.videoCap = VoiceRooms::Video720p30;
    s.maxStreams = 1;
    QVERIFY(VoiceRooms::validSettings(s));

    VoiceRooms rooms;
    QCOMPARE(rooms.settings(7).bitrateKbps, VoiceRooms::kDefaultBitrate);
    s.defaultLimit = 4;
    rooms.setSettings(7, s);
    QCOMPARE(rooms.settings(7).defaultLimit, 4);
}

void TestCallRegistry::roomsComeInOrder() {
    VoiceRooms rooms;
    auto make = [](uint64_t id, int position, bool temporary) {
        VoiceRooms::Room r;
        r.id = id;
        r.channelId = 7;
        r.name = QString::number(id);
        r.position = position;
        r.temporary = temporary;
        return r;
    };
    rooms.put(make(30, 0, true));
    rooms.put(make(20, 1, false));
    rooms.put(make(10, 0, false));
    rooms.put(make(25, 0, true));

    Ids order;
    for (const VoiceRooms::Room& r : rooms.rooms(7)) order.push_back(r.id);
    QCOMPARE(order, Ids({ 10, 20, 25, 30 }));
    QCOMPARE(rooms.nextPosition(7), 2);
    QCOMPARE(rooms.count(7), 4);

    VoiceRooms::Room renamed = make(20, 1, false);
    renamed.name = QStringLiteral("Quiet corner");
    rooms.put(renamed);
    QCOMPARE(rooms.room(7, 20)->name, QStringLiteral("Quiet corner"));
    QCOMPARE(rooms.count(7), 4);

    QVERIFY(rooms.remove(7, 20));
    QVERIFY(!rooms.remove(7, 20));
    QVERIFY(!rooms.room(7, 20));
    QVERIFY(!rooms.room(8, 10));

    rooms.dropChannel(7);
    QCOMPARE(rooms.count(7), 0);
    QVERIFY(rooms.channels().empty());
}

void TestCallRegistry::aRoomKeepsThatItsRolesAreGone() {
    VoiceRooms rooms;
    VoiceRooms::Room room;
    room.id = 5;
    room.channelId = 7;
    room.name = QStringLiteral("Staff");
    room.roles = { 3 };
    rooms.put(room);
    QVERIFY(!rooms.room(7, 5)->rolesGone);

    // Its last role went: no roles, and shut rather than open to everyone.
    room.roles.clear();
    room.rolesGone = true;
    rooms.put(room);
    QVERIFY(rooms.room(7, 5)->rolesGone);
    QVERIFY(rooms.room(7, 5)->roles.isEmpty());
}

void TestCallRegistry::anEmptyTemporaryRoomExpires() {
    VoiceRooms rooms;
    VoiceRooms::Room temp;
    temp.id = 40;
    temp.channelId = 7;
    temp.name = QStringLiteral("pip's room");
    temp.temporary = true;
    rooms.put(temp, 1000);

    VoiceRooms::Room kept = temp;
    kept.id = 41;
    kept.temporary = false;
    rooms.put(kept, 1000);

    const qint64 grace = VoiceRooms::kTemporaryGraceMs;
    QVERIFY(rooms.expired(1000 + grace - 1).empty());
    QCOMPARE(rooms.expired(1000 + grace).size(), std::size_t(1));

    // Someone came in: the clock stops, and starts again once they left.
    rooms.noteOccupied(7, { 40 }, 2000);
    QVERIFY(rooms.expired(1000 + 10 * grace).empty());
    rooms.noteOccupied(7, {}, 5000);
    rooms.noteOccupied(7, {}, 9000);  // Still empty: the time it went empty holds.
    QVERIFY(rooms.expired(5000 + grace - 1).empty());
    QCOMPARE(rooms.expired(5000 + grace).front().id, uint64_t(40));
}

void TestCallRegistry::aStageRoomBoundsItsAudienceAndSpeakers() {
    VoiceRooms::Room room;
    room.name = QStringLiteral("Town hall");
    room.stage = true;

    // A stage always has a bounded audience, of up to two hundred; the speakers come on top.
    room.limit = 0;
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_LIMIT"));
    room.limit = VoiceRooms::kMaxAudience;
    QVERIFY(VoiceRooms::checkRoom(room).isEmpty());
    room.limit = VoiceRooms::kMaxAudience + 1;
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_LIMIT"));
    room.limit = 40;

    for (int speakers : { 0, VoiceRooms::kMaxSpeakers + 1 }) {
        room.maxSpeakers = speakers;
        QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("INVALID_SPEAKERS"));
    }
    room.maxSpeakers = VoiceRooms::kMaxSpeakers;
    room.speakerRoles = QVector<quint64>(VoiceRooms::kMaxRoles + 1, 3);
    QCOMPARE(VoiceRooms::checkRoom(room), QStringLiteral("TOO_MANY_ROLES"));

    // An open room keeps its own limit, and none at all is still none.
    VoiceRooms::Room open;
    open.name = QStringLiteral("Quiet corner");
    open.limit = 0;
    QVERIFY(VoiceRooms::checkRoom(open).isEmpty());
    open.limit = VoiceRooms::kMaxAudience;
    QCOMPARE(VoiceRooms::checkRoom(open), QStringLiteral("INVALID_LIMIT"));
}

void TestCallRegistry::aChangeOfRoomEndsAPlaceOnStageAndAHand() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    for (uint64_t id : { 1, 2, 3 }) QCOMPARE(calls.move(id, 7, 50, 0), CallRegistry::Move::Moved);

    QCOMPARE(calls.setStage(1, true, true, false), uint64_t(7));
    calls.setStage(2, true, false, false);
    calls.setHand(3, 1000);
    QCOMPARE(calls.stageCount(7, 50), 2);
    QVERIFY(calls.member(1)->stageByRole);
    QVERIFY(!calls.member(2)->stageByRole);
    QCOMPARE(calls.member(3)->handSinceMs, qint64(1000));

    // Brought up, a hand comes down; sent down, the role does not take them back up.
    calls.setStage(3, true, false, false);
    QCOMPARE(calls.member(3)->handSinceMs, qint64(0));
    calls.setStage(1, false, false, true);
    QVERIFY(calls.member(1)->keptDown);
    QVERIFY(!calls.member(1)->onStage);

    // Another room, or the room gone: nothing of the stage stays.
    calls.setHand(1, 2000);
    QCOMPARE(calls.move(1, 7, 0, 0), CallRegistry::Move::Moved);
    QVERIFY(!calls.member(1)->keptDown);
    QCOMPARE(calls.member(1)->handSinceMs, qint64(0));
    calls.emptyRoom(7, 50);
    QCOMPARE(calls.stageCount(7, 50), 0);
    QVERIFY(!calls.member(2)->onStage);
}

void TestCallRegistry::aRoomScreenStaysInItsRoom() {
    CallRegistry calls;
    fill(calls, 7, { 1, 2, 3 });
    for (uint64_t id : { 1, 2 }) calls.move(id, 7, 50, 0);

    // One screen in room 50: the others there see who shares; the lobby has none.
    calls.setStream(1, true, false, QString(), 1000);
    QCOMPARE(calls.roomSharer(7, 50, 0), uint64_t(1));
    QCOMPARE(calls.roomSharer(7, 50, 1), uint64_t(0));
    QCOMPARE(calls.roomSharer(7, 0, 0), uint64_t(0));

    // Watching it, once; again is no change.
    QVERIFY(calls.setWatching(2, 1));
    QVERIFY(!calls.setWatching(2, 1));
    QCOMPARE(calls.member(2)->watching, uint64_t(1));

    // A move ends the watching, and the sharer's move ends the share.
    calls.move(2, 7, 0, 0);
    QCOMPARE(calls.member(2)->watching, uint64_t(0));
    calls.move(1, 7, 60, 0);
    QVERIFY(!calls.member(1)->screen);
    QCOMPARE(calls.member(1)->liveSinceMs, qint64(0));
    QCOMPARE(calls.roomSharer(7, 60, 0), uint64_t(0));

    // Started under one lock: not where someone shares, not in a room one has left.
    calls.move(2, 7, 50, 0);
    calls.setStream(1, false, false, QString(), 1500);
    calls.move(1, 7, 50, 0);
    QVERIFY(calls.startRoomScreen(1, 50, 1600));
    QVERIFY(!calls.startRoomScreen(2, 50, 1700));
    QVERIFY(!calls.startRoomScreen(3, 50, 1700));  // 3 is in the lobby, not room 50.
    QCOMPARE(calls.member(1)->liveSinceMs, qint64(1600));
    calls.move(1, 7, 60, 0);

    // An emptied room ends both too.
    calls.move(3, 7, 60, 0);
    calls.setStream(3, true, false, QString(), 2000);
    calls.setWatching(1, 3);
    calls.emptyRoom(7, 60);
    QVERIFY(!calls.member(3)->screen);
    QCOMPARE(calls.member(1)->watching, uint64_t(0));
}

QTEST_GUILESS_MAIN(TestCallRegistry)
#include "tst_callregistry.moc"
