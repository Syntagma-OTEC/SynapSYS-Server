#include <QtTest>

#include "src/model/SearchText.h"
#include "src/services/SearchIndex.h"
#include "src/shared/NCCrypt.h"

#include <QElapsedTimer>

using synapsys::services::SearchIndex;
namespace search = synapsys::model::search;

namespace {
    constexpr uint64_t kGeneral = 1001, kRandom = 1002, kSecret = 1003;
    constexpr uint64_t kAlice = 7, kBob = 8;

    uint32_t keyOf(uint64_t channel) { return static_cast<uint32_t>(channel * 2654435761u); }

    SearchIndex::Entry entry(uint64_t id, uint64_t channel, uint64_t author, const QString& text, int64_t ts = 0) {
        SearchIndex::Entry e;
        e.id = id;
        e.channelId = channel;
        e.authorId = author;
        e.timestampMs = ts ? ts : static_cast<int64_t>(id) * 1000;
        e.content = QString::fromStdString(NCCrypt(keyOf(channel)).msgEncrypt(text.toStdString()));
        return e;
    }

    QString sealed(uint64_t channel, const QString& text) {
        return QString::fromStdString(NCCrypt(keyOf(channel)).msgEncrypt(text.toStdString()));
    }

    SearchIndex::Query everywhere(const QString& text = {}) {
        SearchIndex::Query q;
        q.text = text;
        q.channels = { kGeneral, kRandom, kSecret };
        return q;
    }

    std::vector<uint64_t> ids(const SearchIndex& index, const SearchIndex::Query& q) {
        const auto r = index.search(q);
        return r ? r->ids : std::vector<uint64_t>{};
    }

    std::unique_ptr<SearchIndex> built(const std::vector<SearchIndex::Entry>& entries) {
        auto index = std::make_unique<SearchIndex>([](uint64_t channel) { return keyOf(channel); });
        index->beginBuild(static_cast<int64_t>(entries.size()));
        for (const auto& e : entries) index->buildAdd(e);
        index->finishBuild();
        return index;
    }
}

class TestSearchIndex : public QObject {
    Q_OBJECT
private slots:
    void wordsAreFolded() {
        const QSet<QString> w = search::words(QStringLiteral("Café CAFÉ naïve Straße, don't 42x"));
        QVERIFY(w.contains(QStringLiteral("cafe")));
        QVERIFY(w.contains(QStringLiteral("naive")));
        QVERIFY(w.contains(QStringLiteral("don")));
        QVERIFY(w.contains(QStringLiteral("t")));
        QVERIFY(w.contains(QStringLiteral("42x")));
        QCOMPARE(w.size(), 6);
    }

    void scriptsWithoutSpacesAreSplitByCharacter() {
        const QSet<QString> w = search::words(QStringLiteral("東京タワーhello"));
        QVERIFY(w.contains(QStringLiteral("東")));
        QVERIFY(w.contains(QStringLiteral("京")));
        QVERIFY(w.contains(QStringLiteral("hello")));
    }

    void quotedTermsAreWhole() {
        const auto t = search::terms(QStringLiteral("deploy \"Staging\" deploy"));
        QCOMPARE(t.size(), 2);
        QCOMPARE(t[0].word, QStringLiteral("deploy"));
        QVERIFY(!t[0].exact);
        QCOMPARE(t[1].word, QStringLiteral("staging"));
        QVERIFY(t[1].exact);
    }

    void oneByteTermsAreWholeWords() {
        // Bytes, not characters: a Latin letter is a whole word, a CJK character (three bytes) still a start.
        const auto t = search::terms(QStringLiteral("a 7 ж 東 ab"));
        QCOMPARE(t.size(), 5);
        QVERIFY(t[0].exact && t[1].exact);
        QVERIFY(!t[2].exact && !t[3].exact && !t[4].exact);

        auto index = built({ entry(1, kGeneral, kAlice, QStringLiteral("a apple")), entry(2, kGeneral, kBob, QStringLiteral("apple")) });
        QCOMPARE(ids(*index, everywhere(QStringLiteral("a"))), std::vector<uint64_t>{ 1 });
    }

    void markupIsNotText() {
        const QString key(43, QLatin1Char('K'));
        const QString content = QStringLiteral("<reply:12345@99><img:%1:%2:png:10x10:100:holiday%20photo.png>"
                                               "<file:%1:%2:2048:quarterly-report.pdf>hey <@4242> look at <#77> "
                                               "https://example.com")
                                    .arg(QString(32, QLatin1Char('a')), key);

        const search::Searchable s = search::searchable(content);
        QVERIFY(s.has & search::HasImage);
        QVERIFY(s.has & search::HasFile);
        QVERIFY(s.has & search::HasLink);
        QVERIFY(!(s.has & search::HasVideo));
        QCOMPARE(s.mentions, QVector<quint64>{ 4242 });

        const QSet<QString> w = search::words(s.text);
        QVERIFY(w.contains(QStringLiteral("holiday")));
        QVERIFY(w.contains(QStringLiteral("quarterly")));
        QVERIFY(w.contains(QStringLiteral("hey")));

        // Never the blob's key, its id, or anybody's number.
        QVERIFY(!w.contains(key.toCaseFolded()));
        QVERIFY(!w.contains(QStringLiteral("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")));
        QVERIFY(!w.contains(QStringLiteral("4242")));
        QVERIFY(!w.contains(QStringLiteral("12345")));
        QVERIFY(!w.contains(QStringLiteral("77")));
    }

    void notReadyUntilBuilt() {
        SearchIndex index([](uint64_t c) { return keyOf(c); });
        QVERIFY(!index.search(everywhere(QStringLiteral("x"))).has_value());

        index.beginBuild(1);
        index.buildAdd(entry(1, kGeneral, kAlice, QStringLiteral("hello")));
        QVERIFY(!index.search(everywhere(QStringLiteral("hello"))).has_value());

        index.finishBuild();
        QCOMPARE(ids(index, everywhere(QStringLiteral("hello"))), std::vector<uint64_t>{ 1 });
    }

    void oneAuthorCannotFillTheDictionaryInADay() {
        // Distinct words by one author on one day, past what the share lets in.
        const int share = SearchIndex::kNewWordsPerAuthorPerDay;
        std::vector<SearchIndex::Entry> entries;
        QString junk;
        uint64_t id = 1;
        for (int i = 0; i < share + 50; ++i) {
            junk += QStringLiteral("junk%1x ").arg(i);
            if ((i + 1) % 100 == 0) { entries.push_back(entry(id++, kGeneral, kBob, junk, 1000)); junk.clear(); }
        }
        entries.push_back(entry(id++, kGeneral, kBob, QStringLiteral("junk%1x").arg(share + 49), 1000));

        // Another author's new words are theirs to add, the same day.
        entries.push_back(entry(id++, kGeneral, kAlice, QStringLiteral("zebra"), 2000));
        // And the same author on another day.
        const int64_t nextDay = 2 * 24 * 60 * 60 * 1000LL;
        entries.push_back(entry(id++, kGeneral, kBob, QStringLiteral("quokka"), nextDay));

        auto index = built(entries);
        QCOMPARE(ids(*index, everywhere(QStringLiteral("\"junk0x\""))).size(), size_t(1));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("\"junk%1x\"").arg(share + 49))).size(), size_t(0));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("\"zebra\""))).size(), size_t(1));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("\"quokka\""))).size(), size_t(1));
    }

    void findsByWordsPrefixesAndAll() {
        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("The deployment went fine")),
            entry(2, kGeneral, kBob,   QStringLiteral("deploy to staging now")),
            entry(3, kRandom,  kAlice, QStringLiteral("lunch? staging is down")),
            entry(4, kRandom,  kBob,   QStringLiteral("Deployed. Staging is green.")),
        });

        QCOMPARE(ids(*index, everywhere(QStringLiteral("deploy"))), (std::vector<uint64_t>{ 4, 2, 1 }));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("\"deploy\""))), std::vector<uint64_t>{ 2 });
        QCOMPARE(ids(*index, everywhere(QStringLiteral("STAGING deploy"))), (std::vector<uint64_t>{ 4, 2 }));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("staging nothere"))), std::vector<uint64_t>{});
        QCOMPARE(index->search(everywhere(QStringLiteral("deploy")))->total, 3);
    }

    void oneMessageAddsOnlyBoundedKeys() {
        // 400 distinct words and 60 mentions: only the first of each are found by.
        QStringList words;
        for (int i = 0; i < 400; ++i) words << QStringLiteral("w%1x").arg(i, 4, 10, QLatin1Char('0'));
        QString mentions;
        for (int i = 1; i <= 60; ++i) mentions += QStringLiteral("<@%1> ").arg(1000 + i);

        auto index = built({ entry(1, kGeneral, kAlice, words.join(QLatin1Char(' ')) + QLatin1Char(' ') + mentions) });
        QCOMPARE(ids(*index, everywhere(QStringLiteral("w0000x"))), std::vector<uint64_t>{ 1 });
        QCOMPARE(ids(*index, everywhere(QStringLiteral("w0199x"))), std::vector<uint64_t>{ 1 });
        QCOMPARE(ids(*index, everywhere(QStringLiteral("w0200x"))), std::vector<uint64_t>{});
        QCOMPARE(ids(*index, everywhere(QStringLiteral("w0399x"))), std::vector<uint64_t>{});

        SearchIndex::Query q = everywhere();
        q.mentions = { 1001 };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });
        q.mentions = { 1060 };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{});
    }

    void threadsAreReadWhereTheirChannelIs() {
        constexpr uint64_t kThread = 900;
        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("alpha")),
            entry(2, kThread,  kBob,   QStringLiteral("alpha in a thread")),
            entry(3, kSecret,  kBob,   QStringLiteral("alpha secret")),
        });

        SearchIndex::Query q;
        q.text = QStringLiteral("alpha");
        q.channels = { kGeneral };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });

        q.parentOf = [](uint64_t c) { return c == 900 ? kGeneral : uint64_t{ 0 }; };
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 2, 1 }));

        q.notChannels = { kThread };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });
    }

    void queriesWithoutWordsGiveTheNewestFirstPage() {
        std::vector<SearchIndex::Entry> all;
        for (uint64_t id = 1; id <= 40; ++id) all.push_back(entry(id, kGeneral, kAlice, QStringLiteral("m%1").arg(id), static_cast<int64_t>(id) * 1000));
        auto index = built(all);

        SearchIndex::Query q = everywhere();
        q.afterMs = 10'500;   // ids 11 and up
        const auto r = index->search(q);
        QVERIFY(r.has_value());
        QCOMPARE(r->total, 30);
        QCOMPARE(r->ids.size(), size_t{ 25 });
        QCOMPARE(r->ids.front(), uint64_t{ 40 });
        QVERIFY(r->more);
    }

    void findsWhatPingsSomeone() {
        // Carol (9) is pinged by name, by a reply, by a role she has (40) and by @everyone; only where
        // the server let the author ping is a role or @everyone a ping at all.
        constexpr uint64_t kCarol = 9, kRole = 40, kOtherRole = 41;
        auto stamped = [](SearchIndex::Entry e, bool any, std::vector<uint64_t> roles) {
            e.mayPingAny = any;
            e.mentionRoles = std::move(roles);
            return e;
        };
        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("hi <@9>")),
            entry(2, kGeneral, kAlice, QStringLiteral("<reply:1@9>thanks")),
            stamped(entry(3, kGeneral, kAlice, QStringLiteral("<@&40> meeting")), false, { kRole }),
            entry(4, kGeneral, kAlice, QStringLiteral("<@&40> not let ping")),
            stamped(entry(5, kGeneral, kAlice, QStringLiteral("<@everyone> lunch")), true, {}),
            entry(6, kGeneral, kAlice, QStringLiteral("<@here> just words")),
            stamped(entry(7, kGeneral, kAlice, QStringLiteral("<@&41> others")), false, { kOtherRole }),
            entry(8, kGeneral, kBob,   QStringLiteral("<@9> from bob")),
            entry(9, kGeneral, kAlice, QStringLiteral("nothing for carol")),
        });

        SearchIndex::Query q = everywhere();
        q.pings = SearchIndex::Pings{ kCarol, { kRole }, true };
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 8, 5, 3, 2, 1 }));

        // Each kind alone.
        q.pings = SearchIndex::Pings{ kCarol, {}, false };
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 8, 2, 1 }));
        q.pings = SearchIndex::Pings{ 0, { kRole }, false };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 3 });
        q.pings = SearchIndex::Pings{ 0, {}, true };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 5 });

        // Not from someone left out, as a block leaves them.
        q.pings = SearchIndex::Pings{ kCarol, { kRole }, true };
        q.skipAuthors = { kBob };
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 5, 3, 2, 1 }));

        // An edit keeps what the message was let ping when sent; words it drops stop pinging.
        index->edit(3, sealed(kGeneral, QStringLiteral("<@&40> moved to 3pm")));
        index->edit(5, sealed(kGeneral, QStringLiteral("lunch, no ping now")));
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 3, 2, 1 }));

        // Nothing pings nobody.
        q.pings = SearchIndex::Pings{};
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{});
    }

    void onlyWhereAllowed() {
        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("plans")),
            entry(2, kSecret,  kAlice, QStringLiteral("secret plans")),
        });

        SearchIndex::Query q = everywhere(QStringLiteral("plans"));
        q.channels = { kGeneral };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });
        QCOMPARE(index->search(q)->total, 1);

        q.channels.clear();
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{});
    }

    void filters() {
        const QString file = QStringLiteral("<file:%1:%2:10:notes.txt>see attached")
                                 .arg(QString(32, QLatin1Char('b')), QString(43, QLatin1Char('k')));

        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("hello <@8>"), 1000),
            entry(2, kGeneral, kBob,   QStringLiteral("hello there"), 2000),
            entry(3, kRandom,  kAlice, file, 3000),
            entry(4, kRandom,  kBob,   QStringLiteral("hello https://example.org"), 4000),
        });

        SearchIndex::Query q = everywhere();
        q.authors = { kAlice };
        QCOMPARE(ids(*index, q), (std::vector<uint64_t>{ 3, 1 }));

        q = everywhere(QStringLiteral("hello"));
        q.mentions = { kBob };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });

        q = everywhere();
        q.has = search::HasFile;
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 3 });

        q = everywhere(QStringLiteral("notes"));
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 3 });

        q = everywhere(QStringLiteral("hello"));
        q.has = search::HasLink;
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 4 });

        q = everywhere(QStringLiteral("hello"));
        q.afterMs = 1000;
        q.beforeMs = 4000;
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 2 });

        index->setPinned(2, true);
        q = everywhere();
        q.pinned = true;
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 2 });
    }

    void pagesNewestFirst() {
        std::vector<SearchIndex::Entry> entries;
        for (uint64_t i = 1; i <= 60; ++i) entries.push_back(entry(i, kGeneral, kAlice, QStringLiteral("ping %1").arg(i)));
        auto index = built(entries);

        SearchIndex::Query q = everywhere(QStringLiteral("ping"));
        auto first = index->search(q);
        QCOMPARE(first->total, 60);
        QCOMPARE(static_cast<int>(first->ids.size()), 25);
        QCOMPARE(first->ids.front(), uint64_t{60});
        QCOMPARE(first->ids.back(), uint64_t{36});
        QVERIFY(first->more);

        q.olderThan = first->ids.back();
        auto second = index->search(q);
        QCOMPARE(second->ids.front(), uint64_t{35});
        QCOMPARE(second->total, 60);

        q.olderThan = 11;
        auto last = index->search(q);
        QCOMPARE(static_cast<int>(last->ids.size()), 10);
        QVERIFY(!last->more);
    }

    void aWideQueryTakesAWholeResultListInOnePass() {
        std::vector<SearchIndex::Entry> entries;
        for (uint64_t i = 1; i <= 300; ++i) entries.push_back(entry(i, kGeneral, kAlice, QStringLiteral("ping %1").arg(i)));
        auto index = built(entries);

        // Ordinarily a hundred at most, whatever is asked for.
        SearchIndex::Query q = everywhere(QStringLiteral("ping"));
        q.limit = 500;
        QCOMPARE(static_cast<int>(index->search(q)->ids.size()), 100);

        // Wide, all of them at once, newest first, and nothing more to ask for.
        q.wide = true;
        const auto all = index->search(q);
        QCOMPARE(static_cast<int>(all->ids.size()), 300);
        QCOMPARE(all->ids.front(), uint64_t{300});
        QCOMPARE(all->ids.back(), uint64_t{1});
        QVERIFY(!all->more);
    }

    void changesAreFollowed() {
        auto index = built({
            entry(1, kGeneral, kAlice, QStringLiteral("old words")),
            entry(2, kGeneral, kBob,   QStringLiteral("stay here")),
        });

        index->edit(1, sealed(kGeneral, QStringLiteral("new words")));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("old"))), std::vector<uint64_t>{});
        QCOMPARE(ids(*index, everywhere(QStringLiteral("new"))), std::vector<uint64_t>{ 1 });

        // Edited, it keeps its place by id.
        QCOMPARE(ids(*index, everywhere(QStringLiteral("words"))), std::vector<uint64_t>{ 1 });

        index->move(2, kRandom);
        SearchIndex::Query q = everywhere(QStringLiteral("stay"));
        q.channels = { kGeneral };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{});
        q.channels = { kRandom };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 2 });

        index->reassignAuthor(kBob, 999);
        q = everywhere();
        q.authors = { 999 };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 2 });
        q.authors = { kBob };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{});

        index->remove(1);
        QCOMPARE(ids(*index, everywhere(QStringLiteral("new"))), std::vector<uint64_t>{});
        index->add(entry(3, kGeneral, kAlice, QStringLiteral("fresh")));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("fresh"))), std::vector<uint64_t>{ 3 });
        QCOMPARE(index->size(), 2);
    }

    void changesDuringTheBuildArePlayedBack() {
        SearchIndex index([](uint64_t c) { return keyOf(c); });
        index.beginBuild(3);
        index.buildAdd(entry(1, kGeneral, kAlice, QStringLiteral("first draft")));

        // Arrive while it builds, some about messages it has not read yet.
        index.edit(1, sealed(kGeneral, QStringLiteral("final text")));
        index.add(entry(5, kGeneral, kBob, QStringLiteral("live message")));
        index.remove(2);
        index.setPinned(3, true);

        index.buildAdd(entry(2, kGeneral, kAlice, QStringLiteral("doomed")));
        index.buildAdd(entry(3, kGeneral, kAlice, QStringLiteral("pinned later")));
        index.buildAdd(entry(5, kGeneral, kBob, QStringLiteral("live message")));
        index.finishBuild();

        QCOMPARE(ids(index, everywhere(QStringLiteral("draft"))), std::vector<uint64_t>{});
        QCOMPARE(ids(index, everywhere(QStringLiteral("final"))), std::vector<uint64_t>{ 1 });
        QCOMPARE(ids(index, everywhere(QStringLiteral("doomed"))), std::vector<uint64_t>{});
        QCOMPARE(ids(index, everywhere(QStringLiteral("live"))), std::vector<uint64_t>{ 5 });

        SearchIndex::Query q = everywhere();
        q.pinned = true;
        QCOMPARE(ids(index, q), std::vector<uint64_t>{ 3 });
        QCOMPARE(index.size(), 3);
    }

    void manyRetiredAreSweptOut() {
        std::vector<SearchIndex::Entry> entries;
        for (uint64_t i = 1; i <= 5000; ++i) entries.push_back(entry(i, kGeneral, kAlice, QStringLiteral("word%1 common").arg(i % 7)));
        auto index = built(entries);

        std::vector<uint64_t> gone;
        for (uint64_t i = 1; i <= 4000; ++i) gone.push_back(i);
        index->remove(gone);
        QCOMPARE(index->size(), 1000);

        const auto r = index->search(everywhere(QStringLiteral("common")));
        QCOMPARE(r->total, 1000);
        QCOMPARE(r->ids.front(), uint64_t{5000});

        index->edit(4500, sealed(kGeneral, QStringLiteral("changed")));
        QCOMPARE(ids(*index, everywhere(QStringLiteral("changed"))), std::vector<uint64_t>{ 4500 });
    }

    void unreadableIsStillFoundByAuthor() {
        SearchIndex::Entry e = entry(1, kGeneral, kAlice, QStringLiteral("x"));
        e.content = QStringLiteral("not ciphertext at all");
        auto index = built({ e });

        SearchIndex::Query q = everywhere();
        q.authors = { kAlice };
        QCOMPARE(ids(*index, q), std::vector<uint64_t>{ 1 });
    }

    void fast() {
        // A large server's history: what a query costs once it is in.
        const QStringList vocabulary = QStringLiteral(
            "alpha beta gamma delta epsilon release build deploy staging server client window socket "
            "theme picture message channel member role invite lunch coffee meeting tomorrow today").split(QLatin1Char(' '));

        std::vector<SearchIndex::Entry> entries;
        const int n = 200000;
        entries.reserve(n);
        QRandomGenerator rng(42);
        for (int i = 1; i <= n; ++i) {
            QStringList words;
            for (int w = 0; w < 12; ++w) words << vocabulary.at(static_cast<int>(rng.bounded(vocabulary.size())));
            words << QStringLiteral("unique%1").arg(i);
            entries.push_back(entry(static_cast<uint64_t>(i), i % 3 == 0 ? kRandom : kGeneral,
                                    static_cast<uint64_t>(i % 50 + 1), words.join(QLatin1Char(' '))));
        }

        QElapsedTimer clock;
        clock.start();
        auto index = built(entries);
        qInfo() << "built" << n << "messages in" << clock.elapsed() << "ms";

        auto time = [&](const QString& label, const SearchIndex::Query& q) {
            QElapsedTimer t;
            t.start();
            const auto r = index->search(q);
            qInfo().noquote() << label << ":" << r->total << "matches in" << t.nsecsElapsed() / 1000 << "us";
            return *r;
        };

        QCOMPARE(time("rare word", everywhere(QStringLiteral("unique123456"))).ids, std::vector<uint64_t>{ 123456 });
        time("two common words", everywhere(QStringLiteral("deploy staging")));
        time("prefix of many", everywhere(QStringLiteral("unique1")));

        SearchIndex::Query q = everywhere(QStringLiteral("coffee"));
        q.authors = { 7 };
        time("word from one author", q);

        SearchIndex::Query all = everywhere();
        all.authors = { 7 };
        time("one author, no words", all);
    }
};

QTEST_GUILESS_MAIN(TestSearchIndex)
#include "tst_searchindex.moc"
