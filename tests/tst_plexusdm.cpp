/**
 * @file tst_plexusdm.cpp
 * @brief Cross-server DMs (17g-2a): the gate, the limits, the item kinds read strictly, and the head rules.
 *
 * Everything here is services/PlexusDmRules.h, which needs no database: what
 * the recipient's server answers for each state of a pair and setting, that
 * every item kind reads back what it wrote and refuses what a hostile server
 * might send instead, and when a peer's head is kept, asked about or a fork.
 */

#include <QtTest>

#include "src/services/PlexusDmRules.h"

#include <sodium.h>

#include <map>

using namespace synapsys::services::plexusdm;
namespace keylog = synapsys::services::keylog;

namespace {
    QString hex64(char c) { return QString(64, QLatin1Char(c)); }

    QString randomB64(int bytes) {
        QByteArray b(bytes, '\0');
        randombytes_buf(b.data(), static_cast<size_t>(b.size()));
        return QString::fromLatin1(b.toBase64());
    }

    QString deviceId(int n) { return QStringLiteral("%1").arg(n, 32, 16, QLatin1Char('0')); }

    QJsonObject keyJson(const QString& device, bool own) {
        return QJsonObject{ {"deviceId", device}, {"own", own}, {"ratchetKey", randomB64(32)}, {"prevChain", "0"}, {"msgNum", "3"},
                            {"nonce", randomB64(24)}, {"ciphertext", randomB64(48)} };
    }

    QJsonObject envelopeJson(const QJsonArray& keys, bool withOwnVersion) {
        QJsonObject o{ {"body", QJsonObject{ {"ciphertext", randomB64(40)}, {"nonce", randomB64(24)} }}, {"keys", keys},
                       {"listVersion", "4"} };
        if (withOwnVersion) o.insert("ownListVersion", "2");
        return o;
    }

    /** @brief A tree in memory, every perfect subtree kept, for consistency proofs. */
    struct Tree {
        keylog::Frontier frontier;
        std::map<std::pair<int, uint64_t>, QByteArray> nodes;

        void append(const QByteArray& bytes) {
            QList<QPair<keylog::NodeRef, QByteArray>> made;
            frontier.append(keylog::leafHash(bytes), &made);
            for (const auto& [ref, hash] : made) nodes[{ ref.level, ref.index }] = hash;
        }

        keylog::NodeSource source() const {
            return [this](int level, uint64_t index) -> std::optional<QByteArray> {
                const auto it = nodes.find({ level, index });
                if (it == nodes.end()) return std::nullopt;
                return it->second;
            };
        }

        QByteArray root(uint64_t size) const { return *keylog::rootOf(size, source()); }
    };

    struct Signer {
        QByteArray pub, sec;
        Signer() {
            pub.resize(crypto_sign_PUBLICKEYBYTES);
            sec.resize(crypto_sign_SECRETKEYBYTES);
            crypto_sign_keypair(reinterpret_cast<unsigned char*>(pub.data()), reinterpret_cast<unsigned char*>(sec.data()));
        }
        Sth head(uint64_t size, const QByteArray& root, qint64 ts = 1700000000000) const {
            Sth s{ size, root, ts, QByteArray(crypto_sign_BYTES, '\0') };
            const QByteArray m = synapsys::network::keyLogHeadMessage(pub, size, root, ts);
            crypto_sign_detached(reinterpret_cast<unsigned char*>(s.signature.data()), nullptr,
                                 reinterpret_cast<const unsigned char*>(m.constData()), m.size(),
                                 reinterpret_cast<const unsigned char*>(sec.constData()));
            return s;
        }
    };
}

class TestPlexusDm : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void fieldsAreReadStrictly() {
        QVERIFY(serverIn(hex64('a')));
        QVERIFY(serverIn(hex64('A')));
        QCOMPARE(serverIn(hex64('f'))->size(), 32);
        QVERIFY(!serverIn(hex64('a').left(63)));
        QVERIFY(!serverIn(hex64('a') + QLatin1Char('a')));
        QVERIFY(!serverIn(hex64('g')));
        QVERIFY(!serverIn(QJsonValue(42)));
        QCOMPARE(serverHex(QByteArray(32, '\xab')), QStringLiteral("ab").repeated(32));

        QCOMPARE(*userIdIn(QStringLiteral("12345")), uint64_t(12345));
        for (const char* bad : { "0", "", "-1", " 1", "1 ", "+1", "1e3", "123456789012345678901" })
            QVERIFY2(!userIdIn(QString::fromLatin1(bad)), bad);
        QVERIFY(!userIdIn(QJsonValue(12345)));

        QVERIFY(idIn(randomB64(16)));
        QVERIFY(!idIn(randomB64(15)));
        QVERIFY(!idIn(randomB64(17)));

        QCOMPARE(*sizeIn(QJsonValue(0)), uint64_t(0));
        QVERIFY(!sizeIn(QJsonValue(-1)));
        QVERIFY(!sizeIn(QJsonValue(1.5)));
        QVERIFY(!sizeIn(QJsonValue(QStringLiteral("3"))));
        QVERIFY(!sizeIn(QJsonValue(9007199254740992.0)));

        QVERIFY(namesServer(QJsonObject{ {"toServer", "x"} }));
        QVERIFY(namesServer(QJsonObject{ {"fromServer", "x"} }));
        QVERIFY(namesServer(QJsonObject{ {"server", "x"} }));
        QVERIFY(!namesServer(QJsonObject{ {"toUserId", "1"} }));

        QVERIFY(isLookupName(QStringLiteral("robin")));
        QVERIFY(!isLookupName(QStringLiteral("ro")));
        QVERIFY(!isLookupName(QStringLiteral("has space")));
        QVERIFY(!isLookupName(QStringLiteral("0123456789abcdef0123456789abcdef")));  // the shape of an account id
    }

    void theLimitsAreTheContracts() {
        QCOMPARE(kLookupsPerRemoteAccount, 20);
        QCOMPARE(kRequestsPerRemoteAccount, 10);
        QCOMPARE(kLookupsPerLink, 600);
        QCOMPARE(kRequestsPerLink, 300);
        QCOMPARE(kLookupsPerLocalSender, 30);
        QCOMPARE(kRequestsPerLocalSender, 20);
        QCOMPARE(kKeysTtlMs, qint64(60000));
        QCOMPARE(kHeadMinGapMs, qint64(60000));
        QCOMPARE(kHeadMaxGapMs, qint64(600000));
        QCOMPARE(kKeepPastQueueMs, qint64(24) * 3600 * 1000);
        QCOMPARE(kConsAttempts, 3);
        QCOMPARE(kRequestsPerMemberPerLink, 20);
        QCOMPARE(kind::all().size(), 13);
    }

    void theGateAnswersForEveryState() {
        const PairRow none;
        const PairRow theyAsked{ true, false, false };
        const PairRow weAsked{ true, false, true };
        const PairRow accepted{ true, true, false };

        // By name: anyone there who takes requests; off only for those the member began or accepted.
        QVERIFY(keysAnswered(true, true, true, none));
        QVERIFY(!keysAnswered(true, false, true, none));
        QVERIFY(!keysAnswered(true, true, false, none));
        QVERIFY(!keysAnswered(true, true, false, theyAsked));
        QVERIFY(keysAnswered(true, true, false, weAsked));
        QVERIFY(keysAnswered(true, true, false, accepted));

        // By id: never without a pair, so no id can be walked.
        QVERIFY(!keysAnswered(false, true, true, none));
        QVERIFY(keysAnswered(false, true, true, theyAsked));
        QVERIFY(!keysAnswered(false, true, false, theyAsked));
        QVERIFY(keysAnswered(false, true, false, accepted));
        QVERIFY(!keysAnswered(false, false, true, accepted));

        // One-time prekeys: only an accepted pair.
        QVERIFY(!mayGiveOneTimeKeys(none));
        QVERIFY(!mayGiveOneTimeKeys(theyAsked));
        QVERIFY(!mayGiveOneTimeKeys(weAsked));
        QVERIFY(mayGiveOneTimeKeys(accepted));

        // Requests: a person's by the setting, a device session only in an accepted conversation.
        QVERIFY(requestDelivered(false, true, true, none));
        QVERIFY(!requestDelivered(false, true, false, none));
        QVERIFY(requestDelivered(false, true, false, weAsked));
        QVERIFY(!requestDelivered(false, false, true, none));
        QVERIFY(!requestDelivered(true, true, true, theyAsked));
        QVERIFY(requestDelivered(true, true, false, accepted));

        QVERIFY(acceptTaken(weAsked));
        QVERIFY(!acceptTaken(theyAsked));
        QVERIFY(!acceptTaken(accepted));
        QVERIFY(mayAccept(theyAsked));
        QVERIFY(!mayAccept(weAsked));
        QVERIFY(!mayAccept(none));

        // Receipts and "keys gone" only for a pair the member began or accepted; crossing requests meet.
        QVERIFY(receiptsAllowed(weAsked));
        QVERIFY(receiptsAllowed(accepted));
        QVERIFY(!receiptsAllowed(theyAsked));
        QVERIFY(!receiptsAllowed(none));
        QVERIFY(rejectAllowed(weAsked));
        QVERIFY(!rejectAllowed(theyAsked));
        QVERIFY(requestsCross(weAsked));
        QVERIFY(!requestsCross(theyAsked));
        QVERIFY(!requestsCross(accepted));
        QVERIFY(requestMeetsTheirs(theyAsked));
        QVERIFY(!requestMeetsTheirs(weAsked));

        QVERIFY(messagesAllowed(accepted));
        QVERIFY(!messagesAllowed(theyAsked));
        QVERIFY(!messagesAllowed(none));
    }

    void keyQuestionsAndAnswersRoundTrip() {
        KeysQuestion q;
        q.id = newId();
        q.fromUserId = 77;
        q.byName = true;
        q.name = QStringLiteral("robin");
        q.knownSize = 5;
        q.witnessSize = 9;
        const auto back = KeysQuestion::parse(q.toBody());
        QVERIFY(back);
        QCOMPARE(back->id, q.id);
        QCOMPARE(back->name, q.name);
        QVERIFY(back->byName);
        QCOMPARE(back->witnessSize, uint64_t(9));

        q.byName = false;
        q.userId = 42;
        q.want = Want::List;
        const auto byId = KeysQuestion::parse(q.toBody());
        QVERIFY(byId && !byId->byName && byId->userId == 42 && byId->want == Want::List);

        // A lookup by name is for a bundle, and for a name a server could give.
        QJsonObject o = QJsonDocument::fromJson(q.toBody()).object();
        o["by"] = "name";
        o["name"] = "robin";
        o["want"] = "identity";
        QVERIFY(!KeysQuestion::parse(bodyOf(o)));
        o["want"] = "bundle";
        o["name"] = "a b";
        QVERIFY(!KeysQuestion::parse(bodyOf(o)));
        o["name"] = "robin";
        QVERIFY(KeysQuestion::parse(bodyOf(o)));
        o["by"] = "email";
        QVERIFY(!KeysQuestion::parse(bodyOf(o)));

        KeysAnswer a;
        a.id = q.id;
        a.toUserId = 77;
        a.status = KeysAnswer::Status::Found;
        a.answer = QJsonObject{ {"userId", "42"} };
        a.consistency = QList<QByteArray>{ QByteArray(32, 'x') };
        a.consistencyFrom = 3;
        const auto ab = KeysAnswer::parse(a.toBody());
        QVERIFY(ab && ab->status == KeysAnswer::Status::Found && ab->consistency && ab->consistency->size() == 1);
        QVERIFY(!ab->witnessConsistency);

        // A proof longer than any tree has is no proof.
        QJsonObject huge = QJsonDocument::fromJson(a.toBody()).object();
        QJsonArray hashes;
        for (int i = 0; i <= kMaxProofHashes; ++i) hashes.append(QString::fromLatin1(QByteArray(32, 'y').toBase64()));
        huge["consistency"] = QJsonObject{ {"from", 3}, {"proof", hashes} };
        QVERIFY(!KeysAnswer::parse(bodyOf(huge)));

        // Not found is one shape, whoever was asked about.
        KeysAnswer nf;
        nf.id = q.id;
        nf.toUserId = 77;
        nf.status = KeysAnswer::Status::NotFound;
        nf.answer = QJsonObject{ {"leak", "x"} };
        QCOMPARE(QJsonDocument::fromJson(nf.toBody()).object().keys(), QStringList({ "id", "status", "toUserId" }));
    }

    void requestsCarryTheirFirstMessage() {
        RequestItem r;
        r.id = newId();
        r.fromUserId = 1;
        r.fromName = QStringLiteral("robin");
        r.fromDeviceId = deviceId(1);
        r.toUserId = 2;
        r.toDeviceId = deviceId(2);
        r.ephemeralPublicKey = randomB64(32);
        r.spkKeyId = QStringLiteral("7000");
        First f;
        f.sendId = newId();
        f.timestampMs = 123;
        QVERIFY(parseEnvelope(envelopeJson({ keyJson(deviceId(2), false), keyJson(deviceId(3), false), keyJson(deviceId(9), true) }, true),
                              true, &f.envelope).isEmpty());
        r.first = f;

        // Only the peer's keys cross; the sender's own stay at home.
        const QJsonObject wire = QJsonDocument::fromJson(r.toBody()).object();
        QCOMPARE(wire.value("first").toObject().value("keys").toArray().size(), 2);
        const auto back = RequestItem::parse(r.toBody());
        QVERIFY(back && back->first);
        QCOMPARE(back->first->sendId, f.sendId);
        QVERIFY(back->first->envelope.peerKeyFor(deviceId(3)));
        QVERIFY(!back->first->envelope.peerKeyFor(deviceId(9)));

        // A device session carries none; a first message with an own key on the link is refused.
        QJsonObject device = wire;
        device["device"] = true;
        QVERIFY(!RequestItem::parse(bodyOf(device)));
        QJsonObject own = wire;
        QJsonObject first = own.value("first").toObject();
        QJsonArray keys = first.value("keys").toArray();
        keys.append(keyJson(deviceId(9), true));
        first["keys"] = keys;
        own["first"] = first;
        QVERIFY(!RequestItem::parse(bodyOf(own)));

        // Malformed fields, each alone.
        for (const auto& [key, value] : std::vector<std::pair<QString, QJsonValue>>{
                 { "toDeviceId", "XYZ" }, { "spkKeyId", "0" }, { "ephemeralPublicKey", randomB64(31) }, { "device", "yes" },
                 { "opkKeyId", "-3" }, { "fromUserId", "0" }, { "fromName", "has space" }, { "fromName", 7 },
                 { "fromName", QString(33, QLatin1Char('n')) } }) {
            QJsonObject bad = wire;
            bad[key] = value;
            QVERIFY2(!RequestItem::parse(bodyOf(bad)), qPrintable(key));
        }
    }

    void controlsAndMessagesRoundTrip() {
        ControlItem c{ newId(), 5, deviceId(5), 6, deviceId(6), QStringLiteral("robin") };
        QVERIFY(ControlItem::parse(c.toBody(kind::Accept), kind::Accept));
        QCOMPARE(ControlItem::parse(c.toBody(kind::Accept), kind::Accept)->fromName, QStringLiteral("robin"));

        // An acceptance names who accepted, as a name a server could give, or it is dropped.
        ControlItem nameless = c;
        nameless.fromName = QStringLiteral("x y");
        QVERIFY(!ControlItem::parse(nameless.toBody(kind::Accept), kind::Accept));
        QVERIFY(ControlItem::parse(nameless.toBody(kind::End), kind::End));
        QVERIFY(ControlItem::parse(c.toBody(kind::Reject), kind::Reject));
        QVERIFY(ControlItem::parse(c.toBody(kind::End), kind::End));

        // Only "the keys are gone" crosses: a person's no never does.
        QJsonObject reject = QJsonDocument::fromJson(c.toBody(kind::Reject)).object();
        reject["reason"] = "DECLINED";
        QVERIFY(!ControlItem::parse(bodyOf(reject), kind::Reject));

        MessageItem m;
        m.id = newId();
        m.sendId = newId();
        m.fromUserId = 5;
        m.fromDeviceId = deviceId(5);
        m.toUserId = 6;
        m.timestampMs = 99;
        QVERIFY(parseEnvelope(envelopeJson({ keyJson(deviceId(6), false), keyJson(deviceId(4), true) }, true), true, &m.envelope).isEmpty());
        const auto back = MessageItem::parse(m.toBody());
        QVERIFY(back);
        QCOMPARE(back->envelope.keys.size(), 1);
        QCOMPARE(back->envelope.keys.first().deviceId, deviceId(6));

        m.edit = QStringLiteral("abc");
        QCOMPARE(MessageItem::parse(m.toBody())->edit, QStringLiteral("abc"));
        m.edit = QString(33, QLatin1Char('e'));
        QVERIFY(!MessageItem::parse(m.toBody()));

        // A body past the cap, or keys for too many devices, or one device twice.
        Envelope e;
        QJsonObject longBody = envelopeJson({ keyJson(deviceId(6), false) }, false);
        longBody["body"] = QJsonObject{ {"ciphertext", randomB64(kMaxBodyBytes + 3)}, {"nonce", randomB64(24)} };
        QCOMPARE(parseEnvelope(longBody, false, &e), QStringLiteral("MESSAGE_TOO_LONG"));
        QJsonArray many;
        for (int i = 0; i < 2 * kDeviceCeiling + 1; ++i) many.append(keyJson(deviceId(i + 1), false));
        QCOMPARE(parseEnvelope(envelopeJson(many, false), false, &e), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parseEnvelope(envelopeJson({ keyJson(deviceId(1), false), keyJson(deviceId(1), false) }, false), false, &e),
                 QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parseEnvelope(envelopeJson({ keyJson(deviceId(1), false) }, false), true, &e), QStringLiteral("INVALID_FORMAT"));

        // Half by half: the home server's own devices, the recipient's server its member's.
        Envelope halves;
        QVERIFY(parseEnvelope(envelopeJson({ keyJson(deviceId(6), false), keyJson(deviceId(7), false), keyJson(deviceId(4), true) }, true),
                              true, &halves).isEmpty());
        QVERIFY(ownKeysMatch(halves, { deviceId(4) }, 2));
        QVERIFY(!ownKeysMatch(halves, { deviceId(4) }, 3));
        QVERIFY(!ownKeysMatch(halves, {}, 2));
        QVERIFY(peerKeysMatch(halves, { deviceId(6), deviceId(7) }, 4));
        QVERIFY(!peerKeysMatch(halves, { deviceId(6) }, 4));
        QVERIFY(!peerKeysMatch(halves, { deviceId(6), deviceId(7) }, 5));
    }

    void receiptsRefusalsAndListChanges() {
        QByteArray id;
        const QByteArray body = doneBody(newId(), { Receipt{ newId(), 1, 2 }, Receipt{ newId(), 3, 4 } });
        const auto receipts = parseDone(body, &id);
        QVERIFY(receipts && receipts->size() == 2 && id.size() == kIdBytes);

        QList<Receipt> tooMany;
        for (int i = 0; i <= kMaxReceipts; ++i) tooMany << Receipt{ newId(), 1, 2 };
        QVERIFY(!parseDone(doneBody(newId(), tooMany), &id));
        QVERIFY(!parseDone(doneBody(newId(), {}), &id));

        RefusedItem r{ newId(), newId(), 1, 2, QStringLiteral("DEVICES_CHANGED"), 7u };
        const auto back = RefusedItem::parse(r.toBody());
        QVERIFY(back && back->listVersion && *back->listVersion == 7u);
        r.error = QStringLiteral("<script>");
        QCOMPARE(RefusedItem::parse(r.toBody())->error, QStringLiteral("SERVER_ERROR"));

        DevChangeItem d;
        d.id = newId();
        d.fromUserId = 9;
        d.toUserIds = { 1, 2, 2, 3 };
        d.version = 4;
        const auto dback = DevChangeItem::parse(d.toBody());
        QVERIFY(dback && dback->toUserIds.size() == 3);
        d.toUserIds.clear();
        for (int i = 1; i <= kMaxNamedUsers + 1; ++i) d.toUserIds << uint64_t(i);
        QVERIFY(!DevChangeItem::parse(d.toBody()));

        ConsItem c{ newId(), 3, 8, std::nullopt };
        QVERIFY(ConsItem::parse(c.questionBody(), false));
        const auto refusal = ConsItem::parse(c.answerBody(), true);
        QVERIFY(refusal && !refusal->proof);
        c.proof = QList<QByteArray>{ QByteArray(32, 'p') };
        QVERIFY(ConsItem::parse(c.answerBody(), true)->proof);
        ConsItem backwards{ newId(), 8, 3, std::nullopt };
        QVERIFY(!ConsItem::parse(backwards.questionBody(), false));

        for (const QByteArray& junk : { QByteArray("[]"), QByteArray("not json"), QByteArray("{}"), QByteArray() }) {
            QVERIFY(!KeysQuestion::parse(junk));
            QVERIFY(!MessageItem::parse(junk));
            QVERIFY(!RequestItem::parse(junk));
            QVERIFY(!parseHead(junk));
        }
    }

    void headsAreKeptAskedAboutOrForks() {
        Tree t;
        for (int i = 0; i < 13; ++i) t.append(QByteArrayLiteral("leaf-") + QByteArray::number(i));
        Signer s;
        const Sth h5 = s.head(5, t.root(5));
        const Sth h13 = s.head(13, t.root(13));
        const Sth other5 = s.head(5, QByteArray(32, 'z'));

        QVERIFY(sthSigned(s.pub, h5));
        QVERIFY(!sthSigned(Signer().pub, h5));
        Sth tampered = h5;
        tampered.size = 6;
        QVERIFY(!sthSigned(s.pub, tampered));

        const auto parsed = sthIn(h13.toJson());
        QVERIFY(parsed && parsed->same(h13));
        QJsonObject numberTime = h13.toJson();
        numberTime["timestamp"] = 5;
        QVERIFY(!sthIn(numberTime));
        QVERIFY(parseHead(headBody(newId(), h13)));

        QCOMPARE(headStep(std::nullopt, h5), HeadStep::Adopt);
        QCOMPARE(headStep(h5, h5), HeadStep::Same);
        QCOMPARE(headStep(h5, other5), HeadStep::Contradicts);
        QCOMPARE(headStep(h5, h13), HeadStep::AskProof);
        QCOMPARE(headStep(h13, h5), HeadStep::Older);

        const auto proof = keylog::consistencyProof(5, 13, t.source());
        QVERIFY(proof);
        QVERIFY(consistent(h5, h13, *proof));
        QVERIFY(!consistent(other5, h13, *proof));
        QVERIFY(!consistent(h13, h5, *proof));
        QVERIFY(consistent(h5, h5, {}));
        QVERIFY(!consistent(h5, other5, {}));
    }

    void framesToDevicesNameTheServer() {
        const QJsonObject r = remoteReceiveFrame(hex64('c'), QStringLiteral("kestrel"), 42, deviceId(1), 7, QJsonObject{}, QJsonObject{},
                                                 QStringLiteral("s"));
        QCOMPARE(r.value("fromServer").toString(), hex64('c'));
        QCOMPARE(r.value("fromUserId").toString(), QStringLiteral("42"));
        QVERIFY(!r.contains("toServer"));
        const QJsonObject c = remoteCopyFrame(hex64('c'), QStringLiteral("kestrel"), 42, deviceId(1), 7, QJsonObject{}, QJsonObject{},
                                              QStringLiteral("s"));
        QCOMPARE(c.value("toServer").toString(), hex64('c'));
        QCOMPARE(c.value("toUserId").toString(), QStringLiteral("42"));
    }
};

QTEST_APPLESS_MAIN(TestPlexusDm)
#include "tst_plexusdm.moc"
