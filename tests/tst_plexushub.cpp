/**
 * @file tst_plexushub.cpp
 * @brief Plexus Hubs (17g-5, 17g-6a): the signed messages against the shared vectors, cards, acts, ranks, and every item kind
 *        read strictly.
 *
 * Everything here is services/PlexusHubRules.h, which needs no database. The
 * vectors are workbench/17G5-VECTORS.md's and, for protocol 65's acts,
 * workbench/17G6A-VECTORS.md's (the client checks the same ones):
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

    // --- Protocol 65: the shared vectors of workbench/17G6A-VECTORS.md ---------------------------------------

    /** @return The vectors' act @p name, its fields filled in as the vectors say (unsigned). */
    static Act vectorAct(const QString& name) {
        const QString target = fpOf(keysOf(seedFrom(0x00)).pub);   // The host's fp, userId 7.
        const QString opId = QStringLiteral("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        Act a;
        a.opId = opId;
        a.time = 1767225601000LL;
        a.channel = kChannel;
        a.postId = kPost;
        a.op = name;
        if (name == QLatin1String("reply")) {
            a.postId = QStringLiteral("aabbccddeeff00112233445566778899");
            a.thread = kPost;
            a.text = QString::fromUtf8("a reply \xc3\xbc");
        } else if (name == QLatin1String("role") || name == QLatin1String("kick") || name == QLatin1String("ban") || name == QLatin1String("unban")
                   || name.startsWith(QLatin1String("channel"))) {
            a.channel = kHub;
            a.postId = opId;
            a.targetFp = target;
            a.targetUserId = 7;
            if (name == QLatin1String("role")) a.role = QStringLiteral("moderator");
            if (name == QLatin1String("ban")) a.removePosts = true;
            if (name == QLatin1String("channel add")) {
                a.op = QStringLiteral("channel");
                a.targetFp.clear();
                a.targetUserId = 0;
                a.sub = QStringLiteral("add");
                a.type = QStringLiteral("announcement");
                a.name = QStringLiteral("news");
            }
            if (name == QLatin1String("channel rename")) {
                a.op = QStringLiteral("channel");
                a.targetFp.clear();
                a.targetUserId = 0;
                a.sub = QStringLiteral("rename");
                a.targetChannel = kChannel;
                a.name = QStringLiteral("lobby-2");
            }
        }
        return a;
    }

    void protocol65ActsMatchTheVectors_data() {
        QTest::addColumn<QByteArray>("hash");
        QTest::addColumn<QByteArray>("message");
        QTest::addColumn<QByteArray>("sig");
        QTest::newRow("reply") << QByteArray("1b1a5e3b712f858138e3649602e519ca96a12abb74717f212ece1d40719c08f4")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030313233343536373839616263646566303132333435363738396162636465660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7000000023432000000057265706c79000000206161"
                    "6262636364646565666630303131323233333434353536363737383839390000000d3137363732323536303130303000"
                    "0000201b1a5e3b712f858138e3649602e519ca96a12abb74717f212ece1d40719c08f4")
                << QByteArray("7d2bf78792fb5418dfa7051bbaae8c9f06f375aa4883b49e6f5a1e46558a07ad8a5bfdd72feb426a5d2999719a2a0630128a1aadd8f6df55775084619c2dc401");
        QTest::newRow("remove") << QByteArray("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030313233343536373839616263646566303132333435363738396162636465660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd70000000234320000000672656d6f76650000002066"
                    "656463626139383736353433323130666564636261393837363534333231300000000d31373637323235363031303030"
                    "000000200e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray("5fa55e7e6294be27ce73f6735036a036a3f3e6f0bae9eaafd41c30e090c94c9c99aeaf6d1c29579ca42f56358eef306a36e4f5c82036a9c2a4f03dace909b400");
        QTest::newRow("pin") << QByteArray("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030313233343536373839616263646566303132333435363738396162636465660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd70000000234320000000370696e0000002066656463"
                    "626139383736353433323130666564636261393837363534333231300000000d31373637323235363031303030000000"
                    "200e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray("3761543b8c651a78afdc7dfa7d47e58ff0db3c5fb5ceae4f32325f65782b2f5b3a422f0ba761663123531f1b3cfe48e57d66bc3e6de2f2e1fbde7f51edab380f");
        QTest::newRow("unpin") << QByteArray("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030313233343536373839616263646566303132333435363738396162636465660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd700000002343200000005756e70696e000000206665"
                    "6463626139383736353433323130666564636261393837363534333231300000000d3137363732323536303130303000"
                    "0000200e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
                << QByteArray("5138fd61dcbc7b95dc667d0267dd4c152ac50dc9bf8a6e30aae8a6f238371bd0aa056807ca973831e46c75e9d2f78637fae7d31300e695634601481abd6ed302");
        QTest::newRow("role") << QByteArray("833aec21eb1a962177938e0898625a26e6b458a09027ebd803f40e15dd2c64fb")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd700000002343200000004726f6c6500000020306631"
                    "65326433633462356136393738383739366135623463336432653166300000000d313736373232353630313030300000"
                    "0020833aec21eb1a962177938e0898625a26e6b458a09027ebd803f40e15dd2c64fb")
                << QByteArray("134542c8dc7835cbabc75e109c52b1b12b01ea8ae9a880c30f40531204f8fa0cc5aa83b87aeeccf500cf27b6aeb2059763faabc3453802dba686a7594565780f");
        QTest::newRow("kick") << QByteArray("a8d773504842ee608c81988330488cfdd71ddcd7b75f055aac24fef204d3120a")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7000000023432000000046b69636b00000020306631"
                    "65326433633462356136393738383739366135623463336432653166300000000d313736373232353630313030300000"
                    "0020a8d773504842ee608c81988330488cfdd71ddcd7b75f055aac24fef204d3120a")
                << QByteArray("f195b7e19b1c12797794c39aa6f83b837f192e13f3047d7b9763140f6f736156aafdb9d6b611ca48ccaf6fd208272db69a72711fadefcbbd5b04d2af9b2de503");
        QTest::newRow("ban") << QByteArray("de55e31df9d105e4a22336e4df046f850741a8da7176d9bc644302df969fd153")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd70000000234320000000362616e0000002030663165"
                    "326433633462356136393738383739366135623463336432653166300000000d31373637323235363031303030000000"
                    "20de55e31df9d105e4a22336e4df046f850741a8da7176d9bc644302df969fd153")
                << QByteArray("029d4f6ba592a54c244e16804094ef0d1eaab3e2cdffbea1de5a419ae566e74bd1481e3afd3ac4ecc372fd0c1d0e17502c2c5aa2f824d87eaed2b9c90c3be100");
        QTest::newRow("unban") << QByteArray("a8d773504842ee608c81988330488cfdd71ddcd7b75f055aac24fef204d3120a")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd700000002343200000005756e62616e000000203066"
                    "3165326433633462356136393738383739366135623463336432653166300000000d3137363732323536303130303000"
                    "000020a8d773504842ee608c81988330488cfdd71ddcd7b75f055aac24fef204d3120a")
                << QByteArray("3e514d50d4da4d90ce738ec853784b57dcd3ca632033a5b23630efabc75f5d136d1b50f68d9b0bf8e41c30b6a16b2352ac45cbc6748aa45e34e3032c1dd02009");
        QTest::newRow("channel add") << QByteArray("f74cf88b842e5bf7377926f8a0ac4b14b7196aafb3bdf74a04f2e20649cacd8c")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7000000023432000000076368616e6e656c00000020"
                    "30663165326433633462356136393738383739366135623463336432653166300000000d313736373232353630313030"
                    "3000000020f74cf88b842e5bf7377926f8a0ac4b14b7196aafb3bdf74a04f2e20649cacd8c")
                << QByteArray("4015d138975bcf4d2b7b351468171211a18dca1cf808b2e2eaff440d67b4614298d9695aa31094add4bffc8e3b40821cfeffd4413d64832eea9020795c903a09");
        QTest::newRow("channel rename") << QByteArray("bd7129f8d64491d1c6d1e299253f271aecd01acd9fef89440bf7a90abc9a0919")
                << QByteArray(
                    "53796e61705359532f706c657875732f6875622f706f73742f76310000002003a107bff3ce10be1d70dd18e74bc09967"
                    "e4d6309ba50d5f1ddc8664125531b8000000203030313132323333343435353636373738383939616162626363646465"
                    "6566660000002030303131323233333434353536363737383839396161626263636464656566660000002029acbae141"
                    "bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7000000023432000000076368616e6e656c00000020"
                    "30663165326433633462356136393738383739366135623463336432653166300000000d313736373232353630313030"
                    "3000000020bd7129f8d64491d1c6d1e299253f271aecd01acd9fef89440bf7a90abc9a0919")
                << QByteArray("afa8f413437fdd9f055ced878af65d0185eb6d0469b4af4c771b3cf77fa4c921397cdaadae67a1261afda28a7bf611831112e29f8603de5f8457bf72cec51109");
    }

    void protocol65ActsMatchTheVectors() {
        QFETCH(QByteArray, hash);
        QFETCH(QByteArray, message);
        QFETCH(QByteArray, sig);

        Act a = vectorAct(QString::fromLatin1(QTest::currentDataTag()));
        QCOMPARE(payloadHash(a.payload()).toHex(), hash);
        const QByteArray bytes = a.message(host_.pub, kHub, home_.pub, 42);
        QCOMPARE(bytes.toHex(), message);
        a.sig = sign(author_, bytes);
        QCOMPARE(a.sig.toHex(), sig);
        QVERIFY(a.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));

        // What a client sends reads back as the same act, signature and all.
        QString why;
        const auto back = Act::parse(a.json(), &why);
        QVERIFY2(back, qPrintable(why));
        QCOMPARE(back->payload(), a.payload());
        QVERIFY(back->signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
    }

    void protocol65FailingCases() {
        const auto signedAct = [&](const QString& name) {
            Act a = vectorAct(name);
            a.sig = sign(author_, a.message(host_.pub, kHub, home_.pub, 42));
            return a;
        };

        // The payload is bound: another role, another removePosts, another root.
        Act role = signedAct(QStringLiteral("role"));
        role.role = QStringLiteral("admin");
        QVERIFY(!role.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
        Act ban = signedAct(QStringLiteral("ban"));
        ban.removePosts = false;
        QVERIFY(!ban.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
        Act reply = signedAct(QStringLiteral("reply"));
        reply.thread = reply.postId;
        QVERIFY(!reply.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));

        // The op is bound: a pin is no unpin, a remove no delete.
        Act pin = signedAct(QStringLiteral("pin"));
        pin.op = QStringLiteral("unpin");
        QVERIFY(!pin.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
        Act remove = signedAct(QStringLiteral("remove"));
        remove.op = QStringLiteral("delete");
        QVERIFY(!remove.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));

        // An act on the hub names the hub as its channel.
        Act moved = signedAct(QStringLiteral("role"));
        moved.channel = kChannel;
        QVERIFY(!moved.signedBy(author_.pub, host_.pub, kHub, home_.pub, 42));
    }

    void protocol65ActsReadStrictly() {
        QString why;
        const auto refused = [&](const QJsonObject& o, const char* expect) {
            const bool gone = !Act::parse(o, &why);
            return gone && why == QLatin1String(expect);
        };
        const auto json = [&](const QString& name) {
            Act a = vectorAct(name);
            a.sig = QByteArray(64, '\x01');
            return a.json();
        };

        // Acts on the hub: postId is the opId; the target is a member; roles are three.
        QJsonObject o = json(QStringLiteral("role"));
        o.insert("postId", kPost);
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("role"));
        o.insert("role", "owner");
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("kick"));
        o.insert("target", QJsonObject{ {"fp", QString(64, QLatin1Char('A'))}, {"userId", "7"} });
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("kick"));
        o.insert("target", QJsonObject{ {"fp", fpOf(host_.pub)}, {"userId", 7} });
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("ban"));
        o.remove("removePosts");
        QVERIFY(refused(o, "INVALID_FORMAT"));

        // Replies: a root that is an id, and not the reply itself; text as a post's.
        o = json(QStringLiteral("reply"));
        o.insert("thread", o.value("postId"));
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("reply"));
        o.insert("text", QString(kMaxTextChars + 1, QLatin1Char('x')));
        QVERIFY(refused(o, "TOO_LONG"));

        // Channel acts: a known sub, a target channel where one is acted on, a name in bounds, a position where moved.
        o = json(QStringLiteral("channel rename"));
        o.insert("sub", "archive");
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("channel rename"));
        o.remove("target");
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("channel add"));
        o.insert("name", QString(kMaxChannelNameChars + 1, QLatin1Char('n')));
        QVERIFY(refused(o, "TOO_LONG"));
        o = json(QStringLiteral("channel add"));
        o.insert("type", "voice");
        QVERIFY(refused(o, "INVALID_FORMAT"));
        o = json(QStringLiteral("channel add"));
        o.insert("sub", "move");
        o.insert("target", kChannel);
        QVERIFY(refused(o, "INVALID_FORMAT"));   // move needs a position
        o.insert("position", 3);
        const auto moved = Act::parse(o, &why);
        QVERIFY(moved && moved->position == 3 && moved->name.isEmpty());
        QCOMPARE(moved->payload(), QByteArray("move\n") + kChannel.toLatin1() + "\n\n3\n");

        // Fields an op does not use never reach its payload.
        o = json(QStringLiteral("pin"));
        o.insert("text", "ignored");
        o.insert("target", QJsonObject{ {"fp", fpOf(host_.pub)}, {"userId", "7"} });
        QVERIFY(Act::parse(o, &why)->payload().isEmpty());
    }

    void ranksDecideWhoMayAct() {
        using R = Rank;
        // Moderators remove, pin and kick below them; admins also ban and make moderators; the owner makes admins.
        QVERIFY(rights("remove", R::Moderator, R::Member).isEmpty());
        QVERIFY(!rights("remove", R::Moderator, R::Moderator).isEmpty());
        QVERIFY(!rights("remove", R::Moderator, R::Admin).isEmpty());
        QVERIFY(!rights("remove", R::Member, R::Member).isEmpty());
        QVERIFY(rights("pin", R::Moderator, R::Owner).isEmpty());
        QVERIFY(!rights("unpin", R::Member, R::Member).isEmpty());
        QVERIFY(rights("kick", R::Moderator, R::Member).isEmpty());
        QVERIFY(!rights("ban", R::Moderator, R::Member).isEmpty());
        QVERIFY(rights("ban", R::Admin, R::Moderator).isEmpty());
        QVERIFY(!rights("ban", R::Admin, R::Admin).isEmpty());
        QVERIFY(rights("unban", R::Owner, R::Admin).isEmpty());
        QVERIFY(rights("role", R::Admin, R::Member, "moderator").isEmpty());
        QVERIFY(rights("role", R::Admin, R::Moderator, "member").isEmpty());
        QVERIFY(!rights("role", R::Admin, R::Member, "admin").isEmpty());
        QVERIFY(!rights("role", R::Admin, R::Admin, "member").isEmpty());
        QVERIFY(rights("role", R::Owner, R::Admin, "moderator").isEmpty());
        QVERIFY(rights("role", R::Owner, R::Member, "admin").isEmpty());
        QVERIFY(!rights("role", R::Owner, R::Member, "owner").isEmpty());
        QVERIFY(!rights("role", R::Moderator, R::Member, "member").isEmpty());
        QVERIFY(rights("channel", R::Admin, R::Member).isEmpty());
        QVERIFY(!rights("channel", R::Moderator, R::Member).isEmpty());
        QCOMPARE(rankOf(QStringLiteral("admin")), R::Admin);
        QCOMPARE(rankOf(QStringLiteral("anything")), R::Member);
        QCOMPARE(roleName(R::Owner), QStringLiteral("owner"));
        QCOMPARE(knownError(QStringLiteral("BANNED")), QStringLiteral("BANNED"));
    }

    void hubOutReadsStrictly() {
        const auto out = OutItem::parse(OutItem{ kHub, 42, QStringLiteral("banned") }.body());
        QVERIFY(out && out->userId == 42 && out->reason == QLatin1String("banned"));
        QVERIFY(!OutItem::parse(bodyOf({ {"hub", kHub}, {"userId", "42"}, {"reason", "bored"} })));
        QVERIFY(!OutItem::parse(bodyOf({ {"hub", kHub}, {"userId", 42}, {"reason", "removed"} })));
        QVERIFY(!OutItem::parse(bodyOf({ {"hub", "x"}, {"userId", "42"}, {"reason", "removed"} })));
        QVERIFY(kind::all().contains(QStringLiteral("hub/out")));

        // A hub/op carrying a protocol 65 act reads back whole.
        Act ban = vectorAct(QStringLiteral("ban"));
        ban.sig = QByteArray(64, '\x05');
        const auto op = OpItem::parse(OpItem{ kHub, 42, ban, QByteArray() }.body());
        QVERIFY(op && op->act.op == QLatin1String("ban") && op->act.removePosts && op->act.targetUserId == 7);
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
        o.insert("op", "shout");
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
