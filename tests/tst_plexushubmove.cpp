/**
 * @file tst_plexushubmove.cpp
 * @brief Moving a hub (17g-6d, protocol 68): the signed move against the shared vector, the former hosts' chain, the copy's
 *        sections and counts, and every item and page read strictly.
 *
 * Everything here is rules/plexus/PlexusHubMoveRules.h, which needs no database.
 * The vector is workbench/17G6D-VECTORS.md's (the client checks the same):
 * fixed seeds, the bytes hubMovedMessage() frames, and the Ed25519 signature
 * over them. Then the chain as a client and a target check it (a broken
 * link, a wrong fingerprint, a chain that does not end at the current host),
 * the counts a target holds a copy to, and each item kind and copy item:
 * what it writes reads back, and what a hostile server might send instead
 * does not read.
 */

#include <QtTest>

#include "src/rules/plexus/PlexusHubMoveRules.h"

#include <sodium.h>

using namespace synapsys::services::plexushub;
namespace hm = synapsys::services::plexushub::move;

namespace {
    struct Keys {
        QByteArray pub, sec;
    };

    QByteArray seedFrom(int start) {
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

    const QString kHub = QStringLiteral("0123456789abcdef0123456789abcdef");
    const QString kChannel = QStringLiteral("fedcba9876543210fedcba9876543210");
    const QString kPost = QStringLiteral("00112233445566778899aabbccddeeff");
    constexpr qint64 kTime = 1794787200000;   // The vector's time (ms).

    /** @brief One link of a chain: @p from hands the hub to @p to at @p time. */
    hm::HostLink link(const Keys& from, const Keys& to, qint64 time) {
        hm::HostLink h;
        h.fp = fpOf(from.pub);
        h.key = from.pub;
        h.next = fpOf(to.pub);
        h.time = time;
        h.sig = sign(from, hm::movedMessage(from.pub, kHub, to.pub, time));
        return h;
    }

    QByteArray body(const QJsonObject& o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); }

    hm::Counts someCounts() {
        hm::Counts c;
        c.channels = 3;
        c.servers = 4;
        c.cards = 9;
        c.members = 7;
        c.roles = 1;
        c.bans = 1;
        c.posts = 12;
        c.replies = 3;
        c.pins = 2;
        c.reactions = 5;
        c.avatars = 2;
        c.files = 2;
        c.chunks = 3;
        return c;
    }

    /** @brief A post still there, as an old host exports it. */
    QJsonObject livePost() {
        return QJsonObject{ {"postId", kPost}, {"ch", kChannel}, {"seq", 4}, {"fp", QString(64, QLatin1Char('a'))}, {"userId", "7"},
                            {"time", 1794787100000.0}, {"stored", 1794787100500.0}, {"text", "hello"}, {"sig", b64(QByteArray(64, '\x01'))},
                            {"signPub", b64(QByteArray(32, '\x02'))},
                            {"files", QJsonArray{ QJsonObject{ {"id", QString(32, QLatin1Char('c'))}, {"hash", QString(64, QLatin1Char('d'))},
                                                               {"size", 300000} } }} };
    }
}

class TestPlexusHubMove : public QObject {
    Q_OBJECT

    Keys a_, b_, c_;

private slots:
    void initTestCase() {
        QVERIFY(sodium_init() >= 0);
        a_ = keysOf(seedFrom(0x40));
        b_ = keysOf(seedFrom(0x60));
        c_ = keysOf(seedFrom(0x80));
    }

    // --- The vector ------------------------------------------------------------------------------------------

    void theMovedMessageVector() {
        QCOMPARE(a_.pub.toHex(), QByteArray("2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d"));
        QCOMPARE(b_.pub.toHex(), QByteArray("174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd5"));
        QCOMPARE(fpOf(a_.pub), QStringLiteral("73311cc3291ac657c613ceec10638e6620e765d67c997bc03b19a90f76833df7"));
        QCOMPARE(fpOf(b_.pub), QStringLiteral("265d732cc182b962252bc7ddf25bf19c8dca63dc0d3948f94f34dabeb6ab232d"));
        QCOMPARE(fpOf(c_.pub), QStringLiteral("4751f97efe39887f6e336523d7443b8232d6b3bc85e86e8d1b4644c68aa143db"));

        const QByteArray message = hm::movedMessage(a_.pub, kHub, b_.pub, kTime);
        QCOMPARE(message.toHex(), QByteArray("53796e61705359532f706c657875732f6875622f6d6f7665642f7631000000202543b92ff1095511476adc8369db6ddc93366"
                                             "5a11978dda1404ee1066ca9559d00000020303132333435363738396162636465663031323334353637383961626364656600"
                                             "000020174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd50000000d31373934373837323030303030"));
        const QByteArray sig = sign(a_, message);
        QCOMPARE(sig.toHex(), QByteArray("ba64f521e812a6f5287b4d2dcce3c0730dad8c17b6fc2f817d518ded048df4b166cad5ba2a7cd7c6cbf999aea99bed07b5"
                                         "6e081147549c73d6b9f99fc18ec200"));
        QVERIFY(synapsys::services::plexus::verifySignature(a_.pub, sig, message));

        // The second move of the vector's chain: B hands the hub to C a second later.
        QCOMPARE(link(b_, c_, kTime + 1000).sig.toHex(),
                 QByteArray("2738f378f52c8e6cfd2bf494cc78aab9db9140764c527cd19783e9a77f9152f831c89a314345c98cf89808eaaac7f7c6efaa967987f34fe679366435fe58a80c"));

        // Failing: another hub, another new key, another time, the new host's key signing.
        QVERIFY(!synapsys::services::plexus::verifySignature(a_.pub, sig, hm::movedMessage(a_.pub, kChannel, b_.pub, kTime)));
        QVERIFY(!synapsys::services::plexus::verifySignature(a_.pub, sig, hm::movedMessage(a_.pub, kHub, c_.pub, kTime)));
        QVERIFY(!synapsys::services::plexus::verifySignature(a_.pub, sig, hm::movedMessage(a_.pub, kHub, b_.pub, kTime + 1)));
        QVERIFY(!synapsys::services::plexus::verifySignature(b_.pub, sig, message));
    }

    // --- The chain -----------------------------------------------------------------------------------------

    void aChainLeadsToTheCurrentHost() {
        const std::vector<hm::HostLink> none;
        QVERIFY(hm::chainValid(none, kHub, a_.pub));

        const std::vector<hm::HostLink> one{ link(a_, b_, kTime) };
        QVERIFY(hm::chainValid(one, kHub, b_.pub));
        QVERIFY(!hm::chainValid(one, kHub, c_.pub));                 // Not ending at the host asked about.
        QVERIFY(!hm::chainValid(one, kChannel, b_.pub));             // Another hub's.

        const std::vector<hm::HostLink> two{ link(a_, b_, kTime), link(b_, c_, kTime + 1000) };
        QVERIFY(hm::chainValid(two, kHub, c_.pub));
        QVERIFY(!hm::chainValid(two, kHub, b_.pub));
        QVERIFY(hm::inChain(two, fpOf(a_.pub)) && hm::inChain(two, fpOf(b_.pub)) && !hm::inChain(two, fpOf(c_.pub)));

        // A broken link: a signature changed, a key swapped for another's, a fingerprint that is not the key's, a gap, time back.
        auto broken = two;
        broken[0].sig[5] = static_cast<char>(broken[0].sig[5] ^ 0x40);
        QVERIFY(!hm::chainValid(broken, kHub, c_.pub));
        broken = two;
        broken[1].key = a_.pub;
        QVERIFY(!hm::chainValid(broken, kHub, c_.pub));
        broken = two;
        broken[0].fp = fpOf(c_.pub);
        QVERIFY(!hm::chainValid(broken, kHub, c_.pub));
        const std::vector<hm::HostLink> gap{ link(a_, b_, kTime), link(a_, c_, kTime + 1000) };
        QVERIFY(!hm::chainValid(gap, kHub, c_.pub));
        const std::vector<hm::HostLink> back{ link(a_, b_, kTime + 5000), link(b_, c_, kTime) };
        QVERIFY(!hm::chainValid(back, kHub, c_.pub));

        // Read strictly: what it writes reads back; a wrong fingerprint, a short key or signature, a link to itself does not.
        const auto read = hm::chainIn(hm::chainJson(two));
        QVERIFY(read && read->size() == 2 && hm::chainValid(*read, kHub, c_.pub));
        QJsonObject wrongFp = two[0].json();
        wrongFp.insert("fp", fpOf(b_.pub));
        QVERIFY(!hm::HostLink::parse(wrongFp));
        QJsonObject shortKey = two[0].json();
        shortKey.insert("key", b64(a_.pub.left(31)));
        QVERIFY(!hm::HostLink::parse(shortKey));
        QJsonObject shortSig = two[0].json();
        shortSig.insert("sig", b64(two[0].sig.left(63)));
        QVERIFY(!hm::HostLink::parse(shortSig));
        QJsonObject self = two[0].json();
        self.insert("next", fpOf(a_.pub));
        QVERIFY(!hm::HostLink::parse(self));
        QJsonArray tooLong;
        for (int i = 0; i <= hm::kMaxChain; ++i) tooLong.append(two[0].json());
        QVERIFY(!hm::chainIn(tooLong));
        QVERIFY(hm::chainIn(QJsonValue()) && hm::chainIn(QJsonValue())->empty());
    }

    // --- Items ---------------------------------------------------------------------------------------------

    void theMovedItemCarriesTheChainItsSignatureEnds() {
        hm::MovedItem m;
        m.hub = kHub;
        m.newFp = fpOf(b_.pub);
        m.newKey = b_.pub;
        m.time = kTime;
        m.sig = sign(a_, hm::movedMessage(a_.pub, kHub, b_.pub, kTime));
        m.hosts = { link(a_, b_, kTime) };
        m.servers = { fpOf(a_.pub), fpOf(c_.pub) };
        const auto read = hm::MovedItem::parse(m.body());
        QVERIFY(read);
        QVERIFY(read->signedBy(a_.pub));
        QVERIFY(!read->signedBy(c_.pub));
        QCOMPARE(read->servers, m.servers);

        // The last link must be that very signature; newFp must be newKey's; the chain must not be empty.
        auto other = m;
        other.hosts = { link(a_, b_, kTime + 1) };
        QVERIFY(!hm::MovedItem::parse(other.body())->signedBy(a_.pub));
        QJsonObject o = QJsonDocument::fromJson(m.body()).object();
        o.insert("newFp", fpOf(c_.pub));
        QVERIFY(!hm::MovedItem::parse(body(o)));
        o = QJsonDocument::fromJson(m.body()).object();
        o.insert("hosts", QJsonArray());
        QVERIFY(!hm::MovedItem::parse(body(o)));
        o = QJsonDocument::fromJson(m.body()).object();
        o.insert("servers", QJsonArray{ "nothex" });
        QVERIFY(!hm::MovedItem::parse(body(o)));
    }

    void theOtherKindsReadStrictly() {
        QCOMPARE(hm::kind::all().size(), 5);
        for (const QString& k : hm::kind::all()) QCOMPARE(k, k.toLower());

        hm::AskItem a;
        a.hub = kHub;
        a.name = QStringLiteral("Lounge");
        a.description = QStringLiteral("for all");
        a.members = 7;
        a.posts = 15;
        a.bytes = 600000;
        a.servers = { fpOf(c_.pub) };
        a.counts = someCounts();
        a.by = QStringLiteral("owner");
        const auto ask = hm::AskItem::parse(a.body());
        QVERIFY(ask && ask->counts == a.counts && ask->servers == a.servers && ask->by == a.by && ask->bytes == a.bytes);
        QJsonObject o = QJsonDocument::fromJson(a.body()).object();
        o.insert("by", "anyone");
        QVERIFY(!hm::AskItem::parse(body(o)));
        o = QJsonDocument::fromJson(a.body()).object();
        o.insert("servers", QJsonArray{ fpOf(c_.pub), fpOf(c_.pub) });
        QVERIFY(!hm::AskItem::parse(body(o)));

        const auto answer = hm::AnswerItem::parse(hm::AnswerItem{ kHub, true, { fpOf(c_.pub) } }.body());
        QVERIFY(answer && answer->accept && answer->unlinked == QStringList{ fpOf(c_.pub) });
        QVERIFY(!hm::AnswerItem::parse(body({ {"hub", kHub}, {"accept", "yes"} })));

        const auto ready = hm::ReadyItem::parse(hm::ReadyItem{ kHub, someCounts() }.body());
        QVERIFY(ready && ready->counts == someCounts());

        for (const char* reason : { "refused", "cancelled", "stalled", "limits", "invalid", "collision" })
            QVERIFY(hm::CancelItem::parse(hm::CancelItem{ kHub, QString::fromLatin1(reason) }.body()));
        QVERIFY(!hm::CancelItem::parse(hm::CancelItem{ kHub, QStringLiteral("bored") }.body()));
        QVERIFY(!hm::CancelItem::parse(hm::CancelItem{ QStringLiteral("x"), QStringLiteral("stalled") }.body()));
    }

    // --- Counts and sections -------------------------------------------------------------------------------------

    void countsAreHeldToWhatAHubCanHold() {
        const hm::Counts c = someCounts();
        const auto read = hm::Counts::parse(c.json());
        QVERIFY(read && *read == c);
        QCOMPARE(c.total(), 3 + 4 + 9 + 7 + 1 + 1 + 12 + 3 + 5 + 2 + 3);

        // A count missing, negative, beyond a hub's limits, more pins than posts, fewer chunks than files: refused.
        QJsonObject o = c.json();
        o.remove("bans");
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("posts", -1);
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("channels", kMaxChannels + 1);
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("roles", kMaxRoleHolders + 1);
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("pins", 13);
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("chunks", 1);
        QVERIFY(!hm::Counts::parse(o));
        o = c.json();
        o.insert("files", 1.5);
        QVERIFY(!hm::Counts::parse(o));

        hm::Counts more = c;
        ++more.reactions;
        QVERIFY(more != c);
    }

    void theFrozenCountsHoldToTheAcceptedEstimate() {
        // 17g-7: twice the estimate, a fixed slack, and what may have come per hour since the ask (at most two days of it).
        hm::Counts estimate = someCounts();
        QVERIFY(hm::withinEstimate(estimate, estimate, 0));

        hm::Counts frozen = estimate;
        frozen.posts = 2 * estimate.posts + hm::kEstimateSlack + hm::kGrowthItemsPerHour;
        QVERIFY(hm::withinEstimate(frozen, estimate, 0));
        ++frozen.posts;
        QVERIFY(!hm::withinEstimate(frozen, estimate, 0));
        QVERIFY(hm::withinEstimate(frozen, estimate, 2 * 3600 * 1000));

        // A hostile old host's counts far beyond what was accepted fail at once, however long the operator took.
        frozen = estimate;
        frozen.replies = hm::kMaxPosts;
        QVERIFY(!hm::withinEstimate(frozen, estimate, 1000LL * 3600 * 1000));
        frozen = estimate;
        frozen.members = 2 * estimate.members + hm::kEstimateSlack + hm::kGrowthMembersPerHour * hm::kGrowthHoursCap + 1;
        QVERIFY(!hm::withinEstimate(frozen, estimate, 1000LL * 3600 * 1000));
        frozen.members -= 1;
        QVERIFY(hm::withinEstimate(frozen, estimate, 1000LL * 3600 * 1000));
    }

    void theSectionsComeInOrder() {
        QCOMPARE(hm::sections().first(), QStringLiteral("meta"));
        QCOMPARE(hm::sections().last(), QStringLiteral("files"));
        QString s = QStringLiteral("meta");
        QStringList walked{ s };
        while (!(s = hm::nextSection(s)).isEmpty()) walked << s;
        QCOMPARE(walked, hm::sections());
        QVERIFY(hm::nextSection(QStringLiteral("pins")).isEmpty());
        QVERIFY(hm::validCursor(QString(256, QLatin1Char('a'))));
        QVERIFY(!hm::validCursor(QString(257, QLatin1Char('a'))));
    }

    // --- The copy's items -------------------------------------------------------------------------------------

    void theMetaNamesTheChainBeforeThisMove() {
        hm::Meta m;
        m.hub = kHub;
        m.name = QStringLiteral("Lounge");
        m.creatorFp = fpOf(a_.pub);
        m.creator = 3;
        m.createdAt = kTime - 100000;
        m.hosts = { link(c_, a_, kTime - 50000) };
        m.counts = someCounts();
        m.bytes = 600000;
        const auto read = hm::Meta::parse(m.json());
        QVERIFY(read && read->creator == 3 && read->hosts.size() == 1 && hm::chainValid(read->hosts, kHub, a_.pub));
        QJsonObject o = m.json();
        o.insert("creator", "x7");
        QVERIFY(!hm::Meta::parse(o));
        o = m.json();
        o.insert("creatorFp", "");
        QVERIFY(!hm::Meta::parse(o));
        o = m.json();
        o.insert("name", "");
        QVERIFY(!hm::Meta::parse(o));
    }

    void aPostCarriesWhereEachSignatureWasMade() {
        // Still there, signed for the exporting host: no host field; the target fills in the exporter.
        const QString exporter = fpOf(a_.pub);
        auto p = hm::postIn(livePost(), kHub, exporter);
        QVERIFY(p);
        QCOMPARE(p->hostFp, exporter);
        QCOMPARE(p->files.size(), std::size_t(1));
        QCOMPARE(p->files.front().size, qint64(300000));

        // Signed for an earlier host: kept as it was; written back out it says so.
        QJsonObject earlier = livePost();
        earlier.insert("host", fpOf(c_.pub));
        earlier.insert("edit", QJsonObject{ {"time", 1794787150000.0}, {"text", "hello again"}, {"sig", b64(QByteArray(64, ''))},
                                            {"signPub", b64(QByteArray(32, ''))} });
        p = hm::postIn(earlier, kHub, exporter);
        QVERIFY(p && p->hostFp == fpOf(c_.pub) && p->edited && p->editHostFp == exporter && p->editFiles.empty());
        const QJsonObject out = hm::postJson(*p);
        QCOMPARE(out.value("host").toString(), fpOf(c_.pub));
        QCOMPARE(out.value("edit").toObject().value("host").toString(), exporter);
        QVERIFY(hm::postIn(out, kHub, fpOf(b_.pub)));

        // Deleted and removed: no words kept, the deletion's or removal's own signature and host.
        const QJsonObject del{ {"postId", kPost}, {"ch", kChannel}, {"seq", 4}, {"fp", QString(64, QLatin1Char('a'))}, {"userId", "7"},
                               {"del", QJsonObject{ {"time", 1794787160000.0}, {"sig", b64(QByteArray(64, ''))}, {"signPub", b64(QByteArray(32, ''))} }} };
        p = hm::postIn(del, kHub, exporter);
        QVERIFY(p && p->deleted && p->delHostFp == exporter && p->text.isEmpty());
        QJsonObject delWords = del;
        delWords.insert("text", "kept?");
        QVERIFY(!hm::postIn(delWords, kHub, exporter));
        const QJsonObject removed{ {"postId", kPost}, {"ch", kChannel}, {"seq", 4}, {"fp", QString(64, QLatin1Char('a'))}, {"userId", "7"},
                                   {"removed", QJsonObject{ {"time", 1794787160000.0}, {"byFp", exporter}, {"byUserId", "0"} }} };
        p = hm::postIn(removed, kHub, exporter);
        QVERIFY(p && p->removed && p->removedSig.isEmpty() && p->removedHostFp.isEmpty());
        QJsonObject halfSigned = removed;
        halfSigned.insert("removed", QJsonObject{ {"time", 1794787160000.0}, {"byFp", exporter}, {"byUserId", "5"}, {"sig", b64(QByteArray(64, ''))} });
        QVERIFY(!hm::postIn(halfSigned, kHub, exporter));

        // As a fresh write is held: words too long, a short signature, an edit adding a file, a pinned reply, a reply to itself.
        QJsonObject bad = livePost();
        bad.insert("text", QString(kMaxTextChars + 1, QLatin1Char('x')));
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("sig", b64(QByteArray(63, '')));
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("edit", QJsonObject{ {"time", 1794787150000.0}, {"text", "more"}, {"sig", b64(QByteArray(64, ''))},
                                        {"signPub", b64(QByteArray(32, ''))},
                                        {"files", QJsonArray{ QJsonObject{ {"id", QString(32, QLatin1Char('e'))}, {"hash", QString(64, QLatin1Char('d'))},
                                                                           {"size", 1} } }} });
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("thread", QString(32, QLatin1Char('9')));
        bad.insert("pinned", true);
        bad.insert("pinnedAt", 1794787170000.0);
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("thread", kPost);
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("host", "former");
        QVERIFY(!hm::postIn(bad, kHub, exporter));
        bad = livePost();
        bad.insert("replies", QJsonObject{ {"seq", 1}, {"count", 2}, {"last", 1.0} });
        QVERIFY(!hm::postIn(bad, kHub, exporter));
    }

    void cardsMembersRolesBansReactionsPicturesFiles() {
        const QString exporter = fpOf(a_.pub);
        Card card;
        card.fp = fpOf(b_.pub);
        card.userId = 9;
        card.username = QStringLiteral("someone");
        card.signPub = QByteArray(32, '');
        card.issuedAt = kTime;
        card.cardSig = QByteArray(64, '');
        auto c = hm::cardIn(card.json(), exporter);
        QVERIFY(c && c->host == exporter);
        card.host = fpOf(c_.pub);
        c = hm::cardIn(card.json(), exporter);
        QVERIFY(c && c->host == fpOf(c_.pub));
        QJsonObject badCard = card.json();
        badCard.insert("host", 3);
        QVERIFY(!hm::cardIn(badCard, exporter));

        // The home server's key goes with the card (17g-6d), and only the one its fingerprint names.
        card.serverKey = b_.pub;
        c = hm::cardIn(card.json(), exporter);
        QVERIFY(c && c->serverKey == b_.pub);
        card.serverKey = c_.pub;
        QVERIFY(!hm::cardIn(card.json(), exporter));
        card.serverKey.clear();
        QVERIFY(!card.json().contains("serverKey"));

        const auto member = hm::memberIn(hm::memberJson(Member{ kHub, card, kTime, true }), kHub, exporter);
        QVERIFY(member && member->left && member->card.host == fpOf(c_.pub));

        const auto role = hm::roleIn(hm::roleJson(RoleRow{ kHub, card.fp, 9, QStringLiteral("moderator"), QString(), 0, kTime }), kHub);
        QVERIFY(role && role->role == QLatin1String("moderator") && role->byFp.isEmpty());
        QVERIFY(!hm::roleIn(hm::roleJson(RoleRow{ kHub, card.fp, 9, QStringLiteral("owner"), QString(), 0, kTime }), kHub));
        const auto ban = hm::banIn(hm::banJson(BanRow{ kHub, card.fp, 9, exporter, 3, kTime }), kHub);
        QVERIFY(ban && ban->byUserId == 3);
        QVERIFY(!hm::banIn(hm::banJson(BanRow{ kHub, QStringLiteral("x"), 9, exporter, 3, kTime }), kHub));

        Reaction r;
        r.emoji = QString::fromUtf8("\xf0\x9f\x91\x8d");
        r.fp = card.fp;
        r.userId = 9;
        r.sig = QByteArray(64, '	');
        r.time = kTime;
        r.on = false;
        const auto reaction = hm::reactionIn(hm::reactionJson(kPost, r));
        QVERIFY(reaction && reaction->first == kPost && !reaction->second.on);
        QJsonObject badReaction = hm::reactionJson(kPost, r);
        badReaction.insert("emoji", "two words");
        QVERIFY(!hm::reactionIn(badReaction));

        const hm::AvatarPiece piece{ card.fp, 9, QString(64, QLatin1Char('f')), 1, 3, QStringLiteral("AAAA") };
        const auto readPiece = hm::AvatarPiece::parse(piece.json());
        QVERIFY(readPiece && readPiece->part == 1 && readPiece->parts == 3);
        QVERIFY(!hm::AvatarPiece::parse(hm::AvatarPiece{ card.fp, 9, QString(64, QLatin1Char('f')), 3, 3, QStringLiteral("AAAA") }.json()));
        QVERIFY(!hm::AvatarPiece::parse(hm::AvatarPiece{ card.fp, 9, QString(64, QLatin1Char('f')), 0, 1,
                                                         QString(hm::kAvatarPieceChars + 1, QLatin1Char('A')) }.json()));

        // A file as the target fetches it: chunks as its size makes them, within the target's cap for the hub.
        const hm::FileItem f{ QString(32, QLatin1Char('c')), QString(64, QLatin1Char('d')), 300000, 2, card.fp, 9, kPost, kChannel };
        QVERIFY(hm::FileItem::parse(f.json(), 1 << 20));
        QVERIFY(!hm::FileItem::parse(f.json(), 1000));
        hm::FileItem wrongChunks = f;
        wrongChunks.chunks = 1;
        QVERIFY(!hm::FileItem::parse(wrongChunks.json(), 1 << 20));
    }

    void moveActsAreSignedLikeAnyOther() {
        // move {target}: payload "move:<fp>"; movecancel: payload "movecancel"; both on the hub (channel = hub, postId = opId).
        const QString opId = QString(32, QLatin1Char('a'));
        QString why;
        const auto move = Act::parse({ {"opId", opId}, {"op", "move"}, {"channel", kHub}, {"postId", opId}, {"time", 1794787200000.0},
                                       {"sig", b64(QByteArray(64, ''))}, {"target", fpOf(b_.pub)} }, &why);
        QVERIFY(move && move->onHub() && moveOp(move->op));
        QCOMPARE(move->payload(), QByteArray("move:") + fpOf(b_.pub).toLatin1());
        QCOMPARE(move->json().value("target").toString(), fpOf(b_.pub));
        const auto cancel = Act::parse({ {"opId", opId}, {"op", "movecancel"}, {"channel", kHub}, {"postId", opId}, {"time", 1794787200000.0},
                                         {"sig", b64(QByteArray(64, ''))} }, &why);
        QVERIFY(cancel && cancel->payload() == QByteArray("movecancel"));
        QVERIFY(!Act::parse({ {"opId", opId}, {"op", "move"}, {"channel", kHub}, {"postId", opId}, {"time", 1794787200000.0},
                              {"sig", b64(QByteArray(64, ''))}, {"target", "nothex"} }, &why));
        QVERIFY(!Act::parse({ {"opId", opId}, {"op", "move"}, {"channel", kHub}, {"postId", kPost}, {"time", 1794787200000.0},
                              {"sig", b64(QByteArray(64, ''))}, {"target", fpOf(b_.pub)} }, &why));

        // A real signature by the owner verifies only for the host it was made for.
        const Keys owner = keysOf(seedFrom(0xa0));
        Act act = *move;
        act.sig = sign(owner, act.message(a_.pub, kHub, a_.pub, 3));
        QVERIFY(act.signedBy(owner.pub, a_.pub, kHub, a_.pub, 3));
        QVERIFY(!act.signedBy(owner.pub, b_.pub, kHub, a_.pub, 3));

        // The errors a host passes on as they are.
        for (const char* e : { "MOVING", "MOVED", "MOVE_PENDING", "TOO_LARGE", "MOVE_FAILED" }) QCOMPARE(knownError(QString::fromLatin1(e)), QString::fromLatin1(e));
        QVERIFY(RemovedItem::parse(RemovedItem{ kHub, QStringLiteral("moved") }.body()));
        OpStateItem stored{ kHub, opId, 3, QStringLiteral("stored"), 0, QString(), QString(), { fpOf(c_.pub) } };
        const auto readState = OpStateItem::parse(stored.body());
        QVERIFY(readState && readState->unlinked == QStringList{ fpOf(c_.pub) });
        OpStateItem moved{ kHub, opId, 3, QStringLiteral("refused"), 0, QStringLiteral("MOVED"), fpOf(b_.pub), {} };
        QCOMPARE(OpStateItem::parse(moved.body())->newHostFp, fpOf(b_.pub));
        InfoItem info{ kHub, QStringLiteral("Lounge"), QString(), 2, 3, QJsonArray(), QJsonObject{ {"to", fpOf(b_.pub)}, {"state", "copying"}, {"done", 4}, {"total", 9} } };
        const auto readInfo = InfoItem::parse(info.body());
        QVERIFY(readInfo && readInfo->moving.value("state").toString() == QLatin1String("copying"));
        info.moving.insert("state", "elsewhere");
        QVERIFY(InfoItem::parse(info.body())->moving.isEmpty());
    }
};

QTEST_APPLESS_MAIN(TestPlexusHubMove)
#include "tst_plexushubmove.moc"
