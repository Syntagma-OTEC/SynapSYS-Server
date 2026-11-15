/**
 * @file tst_plexushub.cpp
 * @brief Plexus Hubs (17g-5): the signed messages against the shared vectors, cards, acts, and every item kind read strictly.
 *
 * Everything here is services/PlexusHubRules.h, which needs no database. The
 * vectors are workbench/17G5-VECTORS.md's (the client checks the same ones):
 * fixed seeds, the bytes hubMemberMessage() and hubPostMessage() frame, and
 * the Ed25519 signatures over them. Then the card and the act as a host
 * checks them, the limits on names, texts and emoji, and each item kind:
 * what it writes reads back, and what a hostile server might send instead
 * does not read.
 */

#include <QtTest>

#include "src/services/PlexusHubRules.h"
#include "src/services/PlexusRules.h"

#include <sodium.h>

using namespace synapsys::services::plexushub;
namespace plexus = synapsys::services::plexus;

namespace {
    struct Keys {
        QByteArray pub, sec;
    };

    QByteArray seedFrom(char start) {
        QByteArray s(32, '\0');
        for (int i = 0; i < 32; ++i) s[i] = static_cast<char>(start + i);
        return s;
    }

    Keys keysOf(const QByteArray& seed) {
        Keys k;
        k.pub.resize(crypto_sign_PUBLICKEYBYTES);
        k.sec.resize(crypto_sign_SECRETKEYBYTES);
        crypto_sign_seed_keypair(reinterpret_cast<unsigned char*>(k.pub.data()), reinterpret_cast<unsigned char*>(k.sec.data()),
                                 reinterpret_cast<const unsigned char*>(seed.constData()));
        return k;
    }

    QByteArray sign(const Keys& k, const QByteArray& message) {
        QByteArray sig(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(sig.data()), nullptr, reinterpret_cast<const unsigned char*>(message.constData()),
                             static_cast<unsigned long long>(message.size()), reinterpret_cast<const unsigned char*>(k.sec.constData()));
        return sig;
    }

    QByteArray hex(const char* text) { return QByteArray::fromHex(text); }

    const QString kHub = QStringLiteral("00112233445566778899aabbccddeeff");
    const QString kChannel = QStringLiteral("0123456789abcdef0123456789abcdef");
    const QString kPost = QStringLiteral("fedcba9876543210fedcba9876543210");

    QJsonObject actJson(const QString& op) {
        QJsonObject o{ {"opId", QString(32, QLatin1Char('a'))}, {"op", op}, {"channel", kChannel}, {"postId", kPost},
                       {"time", 1767225601000.0}, {"sig", QString::fromLatin1(QByteArray(64, '\x01').toBase64())} };
        if (op == QLatin1String("post") || op == QLatin1String("edit")) o.insert("text", QStringLiteral("hello"));
        if (op == QLatin1String("react") || op == QLatin1String("unreact")) o.insert("emoji", QString::fromUtf8("\xf0\x9f\x91\x8d"));
        return o;
    }
}

class TestPlexusHub : public QObject {
    Q_OBJECT

    Keys host_, home_, author_;

private slots:
    void initTestCase() {
        QVERIFY(sodium_init() >= 0);
        host_ = keysOf(seedFrom(0x00));
        home_ = keysOf(seedFrom(0x20));
        author_ = keysOf(seedFrom(0x40));
    }

    // --- The shared vectors ---------------------------------------------------------------------------------

    void keysMatchTheVectors() {
        QCOMPARE(host_.pub.toHex(), QByteArray("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"));
        QCOMPARE(home_.pub.toHex(), QByteArray("29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"));
        QCOMPARE(author_.pub.toHex(), QByteArray("2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d"));
        QCOMPARE(fpOf(host_.pub), QStringLiteral("9d24e2eeaf27c2a088a564a32fc03a882dcd9804dbc0d03a119491e54ba0c933"));
        QCOMPARE(fpOf(home_.pub), QStringLiteral("25843b3a196efcefbf5b1390d78db52babc290f100cb8455508ebcfb9923ba58"));
    }

    void memberCardMatchesTheVector() {
        Card c;
        c.fp = fpOf(home_.pub);
        c.userId = 42;
        c.username = QStringLiteral("kestrel");
        c.displayName = QString::fromUtf8("Kestrel \xc3\x84");
        c.avatarHash = QStringLiteral("5f3c2a1b0e9d8c7b6a5f4e3d2c1b0a99887766554433221100ffeeddccbbaa99");
        c.signPub = author_.pub;
        c.issuedAt = 1767225600000LL;
        const QByteArray message = c.message(host_.pub, kHub, home_.pub);
        QCOMPARE(message.toHex(), QByteArray(
            "53796e61705359532f706c657875732f6875622f6d656d6265722f76310000002003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc86"
            "64125531b80000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141bccaf0b22e1a94d34d0b"
            "c7361e526d0bfe12c89794bc9322966dd7000000023432000000076b65737472656c0000000a4b65737472656c20c384000000403566336332613162"
            "306539643863376236613566346533643263316230613939383837373636353534343333323231313030666665656464636362626161393900000020"
            "2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d0000000d31373637323235363030303030"));
        c.cardSig = sign(home_, message);
        QCOMPARE(c.cardSig.toHex(), QByteArray("1236f0d70b1c65fc917356030e9021faf41a0eddf201a33a0c611b1558bb1845951772d3ad96b7a13830700b2a7d346f"
                                               "3cec38cfc3fea61d6dc8a1717cdb300e"));
        QVERIFY(c.signedBy(host_.pub, kHub, home_.pub));

        // Not by the host, not for another hub, not on another host, not under another fingerprint.
        QVERIFY(!c.signedBy(host_.pub, kHub, host_.pub));
        QVERIFY(!c.signedBy(host_.pub, QString(32, QLatin1Char('1')), home_.pub));
        QVERIFY(!c.signedBy(home_.pub, kHub, home_.pub));
        Card other = c;
        other.fp = fpOf(host_.pub);
        QVERIFY(!other.signedBy(host_.pub, kHub, home_.pub));
        Card renamed = c;
        renamed.username = QStringLiteral("basalt");
        QVERIFY(!renamed.signedBy(host_.pub, kHub, home_.pub));
        // The name and the picture shown are signed too.
        Card shownOther = c;
        shownOther.displayName = QStringLiteral("Kestrel");
        QVERIFY(!shownOther.signedBy(host_.pub, kHub, home_.pub));
        Card otherPicture = c;
        otherPicture.avatarHash.clear();
        QVERIFY(!otherPicture.signedBy(host_.pub, kHub, home_.pub));
    }

    void postMessagesMatchTheVectors_data() {
        QTest::addColumn<QString>("op");
        QTest::addColumn<QByteArray>("payload");
        QTest::addColumn<QByteArray>("hash");
        QTest::addColumn<QByteArray>("sig");
        QTest::newRow("post") << "post" << hex("68656c6c6f2068756220c3a4")
                              << QByteArray("0b4d31108e46fc5144c7a915cfeaeb0a541fdeba5ede7baf609c4a6897f1e496")
                              << QByteArray("f0662ff95ed7dde8f6530d1f5576fc2c9114cbc09f9e640b09ae7f85e7f6b5885d2d1ecd7991ad191c1184174831e7dc"
                                            "1352274efde92d765be9f64bf2ac1e00");
        QTest::newRow("edit") << "edit" << QByteArray("edited")
                              << QByteArray("8da47deb2c31403440edf4e9426d3ed4eb9dc88fd3de027edd25bd1fa976f92f")
                              << QByteArray("5bb4af8d0c8ce8100551eda4988eb19039dbd8084c826d58a42a4385ac47493dd010765803628477e2ec30302fb6a80f"
                                            "af53ea333a8f93dfa0a8aef17580c305");
        QTest::newRow("delete") << "delete" << QByteArray()
                                << QByteArray("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                                << QByteArray("356324ea0bcaf64f3f7731048ade8753c2d31e8cc34645aa9d30b7da7353c228d6b35346d99077f61be6529ad2ac549d"
                                              "771608f391e366c46d6f436bdf779406");
        QTest::newRow("react") << "react" << hex("f09f918d")
                               << QByteArray("e338a8b257972826322af4b211ffc3efff1faab55e720138b0d4058f22f65b65")
                               << QByteArray("4fdb25644e35585fd1281b52b426680cff676248ede65f55c346e4a148dca1de3cc3ee99e5aac29e9494e59336c25d3b"
                                             "ccca12fff57d62cba76f592e11d7bf0f");
        QTest::newRow("unreact") << "unreact" << hex("f09f918d")
                                 << QByteArray("e338a8b257972826322af4b211ffc3efff1faab55e720138b0d4058f22f65b65")
                                 << QByteArray("07184bf0e33b20d8ecde8a4f9467b899fa2d6179013aaad93e680411d6dbc6e68ca35469be11c5184977cbe4159492a3"
                                               "8ea86221fb3cf7a0f29d0112d932130b");
    }

    void postMessagesMatchTheVectors() {
        QFETCH(QString, op);
        QFETCH(QByteArray, payload);
        QFETCH(QByteArray, hash);
        QFETCH(QByteArray, sig);

        Act a;
        a.opId = QString(32, QLatin1Char('b'));
        a.op = op;
        a.channel = kChannel;
        a.postId = kPost;
        a.time = 1767225601000LL;
        if (op == QLatin1String("post") || op == QLatin1String("edit")) a.text = QString::fromUtf8(payload);
        if (op == QLatin1String("react") || op == QLatin1String("unreact")) a.emoji = QString::fromUtf8(payload);
        QCOMPARE(a.payload(), payload);
        QCOMPARE(payloadHash(a.payload()).toHex(), hash);

        const QByteArray message = a.message(host_.pub, kHub, home_.pub, 42);
        QCOMPARE(message.left(27), QByteArray("SynapSYS/plexus/hub/post/v1"));
        a.sig = sign(author_, message);
        QCOMPARE(a.sig.toHex(), sig);
        QVERIFY(a.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));

        // Bound to the time, the author, the server and the act.
        Act later = a;
        later.time += 1;
        QVERIFY(!later.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
        QVERIFY(!a.signedBy(home_.pub, host_.pub, kHub, home_.pub, 42));
        QVERIFY(!a.signedBy(author_.pub, host_.pub, kHub, home_.pub, 43));
        QVERIFY(!a.signedBy(author_.pub, host_.pub, kHub, host_.pub, 42));
        Act moved = a;
        moved.channel = QString(32, QLatin1Char('c'));
        QVERIFY(!moved.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
    }

    void thePostSignatureDoesNotCoverAnEdit() {
        Act post;
        post.op = QStringLiteral("post");
        post.channel = kChannel;
        post.postId = kPost;
        post.time = 1767225601000LL;
        post.text = QStringLiteral("same words");
        post.sig = sign(author_, post.message(host_.pub, kHub, home_.pub, 42));
        Act edit = post;
        edit.op = QStringLiteral("edit");
        QVERIFY(!edit.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
    }

    // --- Cards and acts as read ----------------------------------------------------------------------------

    void cardsReadStrictly() {
        Card c;
        c.fp = fpOf(home_.pub);
        c.userId = 7;
        c.username = QStringLiteral("syntagma");
        c.displayName = QStringLiteral("Syntagma");
        c.signPub = author_.pub;
        c.issuedAt = 5;
        c.cardSig = QByteArray(64, '\x02');
        const auto back = Card::parse(c.json());
        QVERIFY(back);
        QCOMPARE(back->fp, c.fp);
        QCOMPARE(back->userId, c.userId);
        QCOMPARE(back->username, c.username);
        QCOMPARE(back->signPub, c.signPub);
        QCOMPARE(back->cardSig, c.cardSig);

        const auto broken = [&](const char* key, const QJsonValue& v) {
            QJsonObject o = c.json();
            o.insert(QLatin1String(key), v);
            return !Card::parse(o);
        };
        QVERIFY(broken("fp", QString(64, QLatin1Char('G'))));
        QVERIFY(broken("fp", QString(63, QLatin1Char('a'))));
        QVERIFY(broken("userId", QStringLiteral("0")));
        QVERIFY(broken("userId", 7));
        QVERIFY(broken("username", QStringLiteral("no spaces allowed")));
        QVERIFY(broken("signPub", QString::fromLatin1(QByteArray(31, 'x').toBase64())));
        QVERIFY(broken("cardSig", QStringLiteral("!!")));
        QVERIFY(broken("issuedAt", 0));
        QVERIFY(broken("issuedAt", QStringLiteral("5")));

        // Signed as shown: a display name the cleaning would change, or a hash that is not one, does not read.
        QJsonObject odd = c.json();
        odd.insert("displayName", QString::fromUtf8("a\xe2\x80\xae" "b"));
        QVERIFY(!Card::parse(odd));
        odd.insert("displayName", QStringLiteral("Clean Name"));
        QCOMPARE(Card::parse(odd)->displayName, QStringLiteral("Clean Name"));
        odd.insert("avatarHash", QStringLiteral("not a hash"));
        QVERIFY(!Card::parse(odd));
    }

    void actsReadStrictly() {
        QString why;
        for (const char* op : { "post", "edit", "delete", "react", "unreact" }) {
            const auto a = Act::parse(actJson(QLatin1String(op)), &why);
            QVERIFY2(a, op);
            QVERIFY(why.isEmpty());
            QCOMPARE(Act::parse(a->json(), &why)->payload(), a->payload());
        }

        const auto refused = [&](QJsonObject o, const char* expect) {
            const bool gone = !Act::parse(o, &why);
            return gone && why == QLatin1String(expect);
        };
        QJsonObject o = actJson("post");
        o.insert("op", "pin");
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = actJson("post");
        o.insert("postId", QString(32, QLatin1Char('A')));
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = actJson("post");
        o.insert("text", QString());
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = actJson("post");
        o.insert("text", QString(kMaxTextChars, QLatin1Char('x')));
        QVERIFY(Act::parse(o, &why));
        o.insert("text", QString(kMaxTextChars + 1, QLatin1Char('x')));
        QVERIFY(refused(o, "TOO_LONG"));
        o = actJson("react");
        o.insert("emoji", QString(kMaxEmojiBytes + 1, QLatin1Char('x')));
        QVERIFY(refused(o, "TOO_LONG"));
        o.insert("emoji", QStringLiteral("a b"));
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = actJson("delete");
        o.insert("time", 0);
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = actJson("delete");
        o.insert("sig", QString::fromLatin1(QByteArray(63, '\x01').toBase64()));
        QVERIFY(refused(o, "INVALID_FORMAT"));
    }

    void namesTextsAndTimes() {
        QCOMPARE(cleanText(QStringLiteral("  my   hub "), kMaxNameChars), QStringLiteral("my hub"));
        QCOMPARE(cleanText(QString::fromUtf8("a\x01" "b"), kMaxNameChars), QStringLiteral("a b"));
        QVERIFY(cleanText(QString(kMaxNameChars + 1, QLatin1Char('n')), kMaxNameChars).isEmpty());
        QCOMPARE(cleanText(QStringLiteral("line one\nline two"), kMaxDescriptionChars, true), QStringLiteral("line one\nline two"));
        QCOMPARE(cleanText(QStringLiteral("line one\nline two"), kMaxNameChars), QStringLiteral("line one line two"));
        QVERIFY(validEmoji(QString::fromUtf8("\xf0\x9f\x91\x8d")));
        QVERIFY(!validEmoji(QString()));
        QVERIFY(!validEmoji(QStringLiteral("\n")));
        QVERIFY(validChannelType(QStringLiteral("announcement")));
        QVERIFY(!validChannelType(QStringLiteral("voice")));

        const qint64 now = 1767225600000LL;
        QVERIFY(actTimeOk(now, now));
        QVERIFY(actTimeOk(now - kMaxActAgeMs, now));
        QVERIFY(!actTimeOk(now - kMaxActAgeMs - 1, now));
        QVERIFY(actTimeOk(now + kMaxActAheadMs, now));
        QVERIFY(!actTimeOk(now + kMaxActAheadMs + 1, now));
        QVERIFY(!actTimeOk(0, now));

        QVERIFY(isId(kHub));
        QVERIFY(!isId(kHub.toUpper()));
        QVERIFY(isId(newId()));
        QVERIFY(isFp(fpOf(host_.pub)));
        QCOMPARE(knownError(QStringLiteral("HUB_FULL")), QStringLiteral("HUB_FULL"));
        QCOMPARE(knownError(QStringLiteral("PEER_UNREACHABLE")), QStringLiteral("PEER_UNREACHABLE"));
        QCOMPARE(knownError(QStringLiteral("<script>")), QStringLiteral("SERVER_ERROR"));
    }

    void kindsAndTheFeature() {
        for (const QString& k : kind::all()) QVERIFY2(plexus::validKind(k), qPrintable(k));
        QVERIFY(plexus::ownFeatures(false).contains(QStringLiteral("hub/v1")));
        QVERIFY(plexus::ownFeatures(true).contains(QStringLiteral("hub/v1")));
        QVERIFY(plexus::ownFeatures(true).contains(QStringLiteral("call/v1")));
    }

    // --- Items ---------------------------------------------------------------------------------------------

    void itemsReadBackWhatTheyWrite() {
        const auto invite = InviteItem::parse(InviteItem{ kHub, QStringLiteral("Basalt"), QStringLiteral("rocks"), 3 }.body());
        QVERIFY(invite && invite->name == QLatin1String("Basalt") && invite->servers == 3);
        QVERIFY(AnswerItem::parse(AnswerItem{ kHub, true }.body())->accept);
        QCOMPARE(WithdrawItem::parse(WithdrawItem{ kHub }.body())->hub, kHub);
        QCOMPARE(RemovedItem::parse(RemovedItem{ kHub, QStringLiteral("closed") }.body())->reason, QStringLiteral("closed"));

        InfoItem info;
        info.hub = kHub;
        info.name = QStringLiteral("Basalt");
        info.servers = 2;
        info.members = 9;
        Channel c;
        c.id = kChannel;
        c.name = QStringLiteral("lobby");
        info.channels.append(c.json());
        const auto infoBack = InfoItem::parse(info.body());
        QVERIFY(infoBack && infoBack->members == 9 && infoBack->channels.size() == 1);

        Card card;
        card.fp = fpOf(home_.pub);
        card.userId = 42;
        card.username = QStringLiteral("kestrel");
        card.signPub = author_.pub;
        card.issuedAt = 9;
        card.cardSig = QByteArray(64, '\x03');
        const auto join = JoinItem::parse(JoinItem{ kHub, card, QStringLiteral("aGk=") }.body());
        QVERIFY(join && join->card.userId == 42 && join->avatar == QLatin1String("aGk="));
        const auto joined = JoinedItem::parse(JoinedItem{ kHub, 42, false, QStringLiteral("HUB_FULL") }.body());
        QVERIFY(joined && !joined->ok && joined->error == QLatin1String("HUB_FULL"));

        LeaveItem leave;
        leave.hub = kHub;
        leave.userId = 42;
        QCOMPARE(LeaveItem::parse(leave.body())->reason, QStringLiteral("left"));
        leave.reason = QStringLiteral("deleted");
        leave.removePosts = true;
        const auto gone = LeaveItem::parse(leave.body());
        QVERIFY(gone && gone->removePosts && !gone->removeReactions);

        QString why;
        Act act = *Act::parse(actJson("post"), &why);
        const auto op = OpItem::parse(OpItem{ kHub, 42, act, QByteArray() }.body());
        QVERIFY(op && op->userId == 42 && op->act.text == QLatin1String("hello") && op->signPub.isEmpty());
        // With the key the home server checked the act against.
        const auto keyed = OpItem::parse(OpItem{ kHub, 42, act, author_.pub }.body());
        QVERIFY(keyed && keyed->signPub == author_.pub);
        QJsonObject badKey = objectIn(OpItem{ kHub, 42, act, author_.pub }.body()).value();
        badKey.insert("signPub", QStringLiteral("c2hvcnQ="));
        QVERIFY(!OpItem::parse(bodyOf(badKey)));
        QString hub, opId;
        uint64_t user = 0;
        QVERIFY(OpItem::header(OpItem{ kHub, 42, act, QByteArray() }.body(), &hub, &user, &opId));
        QCOMPARE(opId, act.opId);
        const auto state = OpStateItem::parse(OpStateItem{ kHub, act.opId, 42, QStringLiteral("stored"), 12, QString() }.body());
        QVERIFY(state && state->seq == 12);
    }

    void hostileItemsDoNotRead() {
        QVERIFY(!InviteItem::parse(QByteArray("[]")));
        QVERIFY(!InviteItem::parse(bodyOf({ {"hub", kHub}, {"name", ""}, {"description", ""}, {"servers", 1} })));
        QVERIFY(!InviteItem::parse(bodyOf({ {"hub", kHub}, {"name", "x"}, {"description", ""}, {"servers", -1} })));
        QVERIFY(!AnswerItem::parse(bodyOf({ {"hub", kHub}, {"accept", "yes"} })));
        QVERIFY(!RemovedItem::parse(bodyOf({ {"hub", kHub}, {"reason", "because"} })));

        // Info: more than fifty channels, one twice, or one of no known type.
        Channel c;
        c.id = kChannel;
        c.name = QStringLiteral("lobby");
        QJsonArray twice{ c.json(), c.json() };
        QVERIFY(!InfoItem::parse(bodyOf({ {"hub", kHub}, {"name", "x"}, {"description", ""}, {"servers", 1}, {"members", 1}, {"channels", twice} })));
        QJsonArray many;
        for (int i = 0; i <= kMaxChannels; ++i) {
            Channel each;
            each.id = QStringLiteral("%1").arg(i, 32, 16, QLatin1Char('0'));
            each.name = QStringLiteral("c%1").arg(i);
            many.append(each.json());
        }
        QVERIFY(!InfoItem::parse(bodyOf({ {"hub", kHub}, {"name", "x"}, {"description", ""}, {"servers", 1}, {"members", 1}, {"channels", many} })));
        QJsonObject voice = c.json();
        voice.insert("type", "voice");
        QVERIFY(!InfoItem::parse(bodyOf({ {"hub", kHub}, {"name", "x"}, {"description", ""}, {"servers", 1}, {"members", 1},
                                          {"channels", QJsonArray{ voice }} })));

        // A join with no card, or a picture past the cap.
        QVERIFY(!JoinItem::parse(bodyOf({ {"hub", kHub} })));
        Card card;
        card.fp = fpOf(home_.pub);
        card.userId = 1;
        card.username = QStringLiteral("kestrel");
        card.signPub = author_.pub;
        card.issuedAt = 9;
        card.cardSig = QByteArray(64, '\x03');
        QVERIFY(!JoinItem::parse(bodyOf({ {"hub", kHub}, {"card", card.json()},
                                          {"avatar", QString(synapsys::services::plexusdm::kMaxPictureBase64 + 4, QLatin1Char('A'))} })));

        QVERIFY(!LeaveItem::parse(bodyOf({ {"hub", kHub}, {"userId", "42"}, {"reason", "bored"} })));
        // removePosts counts only on a deletion.
        const auto left = LeaveItem::parse(bodyOf({ {"hub", kHub}, {"userId", "42"}, {"removePosts", true} }));
        QVERIFY(left && !left->removePosts);

        QVERIFY(!OpItem::parse(bodyOf({ {"hub", kHub}, {"userId", "42"} })));
        QVERIFY(!OpStateItem::parse(bodyOf({ {"hub", kHub}, {"opId", kPost}, {"userId", "42"}, {"state", "expired"} })));
        QVERIFY(!JoinedItem::parse(bodyOf({ {"hub", kHub}, {"userId", "x"}, {"ok", true} })));
    }
};

QTEST_GUILESS_MAIN(TestPlexusHub)
#include "tst_plexushub.moc"
