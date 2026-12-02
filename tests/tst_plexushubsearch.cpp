/**
 * @file tst_plexushubsearch.cpp
 * @brief The search indexes of hosted Plexus Hubs (17g-6b, plexus/hubs/PlexusHubSearch.h), against a store played in memory.
 *
 * What is checked: an index is built on the builder thread, never on the asker's (the first search is answered "building"
 * with a time to ask again); results newest first with paging, channel, author and has; posts added, edited and removed
 * keep it up to date; a dropped index is built again no sooner than the rebuild gap; at most kMaxHubs indexes are kept,
 * the least recently searched going first.
 */

#include "src/plexus/hubs/PlexusHubSearch.h"

#include <QElapsedTimer>
#include <QTest>
#include <QThread>

#include <atomic>

using namespace synapsys::services::plexushub;

namespace {
    QString id(int n) { return QStringLiteral("%1").arg(n, 32, 16, QLatin1Char('0')); }
    const QString kFp = QString(64, QLatin1Char('a'));
    const QString kChLobby = id(0xc1);
    const QString kChMedia = id(0xc2);

    SearchQuery words(const QString& text) {
        SearchQuery q;
        q.text = text;
        return q;
    }
}

class TestPlexusHubSearch : public QObject {
    Q_OBJECT

    /** @brief The played store: posts per hub, oldest first. */
    std::map<QString, std::vector<HubSearch::Doc>> store_;
    std::atomic<int> loads_{0};
    std::atomic<bool> slow_{false};
    Qt::HANDLE askerThread_ = nullptr;
    std::atomic<bool> builtOnAsker_{false};

    HubSearch::Loader loader() {
        return [this](const QString& hub, int limit, const std::function<void(const HubSearch::Doc&)>& visit) {
            ++loads_;
            if (QThread::currentThreadId() == askerThread_) builtOnAsker_ = true;
            if (slow_) QThread::msleep(300);
            const auto& docs = store_[hub];
            const int from = std::max(0, static_cast<int>(docs.size()) - limit);
            for (int i = from; i < static_cast<int>(docs.size()); ++i) visit(docs[static_cast<std::size_t>(i)]);
            return true;
        };
    }

    /** @brief Searches until the index answers (it is built on its own thread meanwhile). */
    static HubSearch::Found settled(HubSearch& s, const QString& hub, const SearchQuery& q, int* buildingAnswers = nullptr) {
        QElapsedTimer clock;
        clock.start();
        HubSearch::Found f;
        do {
            f = s.search(hub, q, { kChLobby, kChMedia });
            if (!f.building) return f;
            if (buildingAnswers) ++*buildingAnswers;
            if (f.retryAfterSeconds < 1) return f;
            QThread::msleep(50);
        } while (clock.elapsed() < 15000);
        return f;
    }

private slots:
    void initTestCase() {
        askerThread_ = QThread::currentThreadId();
        for (int i = 0; i < 40; ++i)
            store_[id(1)].push_back(HubSearch::Doc{ id(100 + i), i % 2 ? kChLobby : kChMedia, kFp, static_cast<uint64_t>(1 + i % 3), 1000 + i,
                                                    QStringLiteral("zephyr %1 %2").arg(i).arg(i == 7 ? QStringLiteral("https://example.org") : QString()) });
    }

    void buildsOffTheAskersThreadAndFindsNewestFirst() {
        HubSearch s(loader());
        slow_ = true;
        int building = 0;
        SearchQuery q = words(QStringLiteral("zeph"));
        q.limit = 25;
        HubSearch::Found f = settled(s, id(1), q, &building);
        slow_ = false;
        QVERIFY(f.ok);
        QVERIFY(building >= 1);
        QVERIFY(!builtOnAsker_);
        QCOMPARE(f.total, 40);
        QCOMPARE(static_cast<int>(f.postIds.size()), 25);
        QCOMPARE(f.postIds.front(), id(139));
        QVERIFY(f.more);
        q.offset = 25;
        f = s.search(id(1), q, { kChLobby, kChMedia });
        QCOMPARE(static_cast<int>(f.postIds.size()), 15);
        QVERIFY(!f.more);

        // Channel, author, has.
        q = words(QStringLiteral("zephyr"));
        q.channel = kChLobby;
        QCOMPARE(s.search(id(1), q, { kChLobby, kChMedia }).total, 20);
        q = words(QStringLiteral("zephyr"));
        q.authorFp = kFp;
        q.authorUserId = 2;
        QCOMPARE(s.search(id(1), q, { kChLobby, kChMedia }).total, 13);
        q = SearchQuery();
        q.has = QStringLiteral("link");
        f = s.search(id(1), q, { kChLobby, kChMedia });
        QCOMPARE(f.total, 1);
        QCOMPARE(f.postIds.front(), id(107));
        QCOMPARE(loads_.load(), 1);
    }

    void changesKeepItUpToDate() {
        HubSearch s(loader());
        QVERIFY(settled(s, id(1), words(QStringLiteral("zephyr"))).ok);
        s.added(id(1), HubSearch::Doc{ id(500), kChLobby, kFp, 9, 5000, QStringLiteral("quokka") });
        HubSearch::Found f = s.search(id(1), words(QStringLiteral("quokka")), { kChLobby, kChMedia });
        QCOMPARE(f.total, 1);
        s.edited(id(1), HubSearch::Doc{ id(500), kChLobby, kFp, 9, 5000, QStringLiteral("wombat") });
        QCOMPARE(s.search(id(1), words(QStringLiteral("quokka")), { kChLobby, kChMedia }).total, 0);
        QCOMPARE(s.search(id(1), words(QStringLiteral("wombat")), { kChLobby, kChMedia }).total, 1);
        s.removed(id(1), id(500));
        QCOMPARE(s.search(id(1), words(QStringLiteral("wombat")), { kChLobby, kChMedia }).total, 0);
        // A channel gone from the hub is not searched.
        QCOMPARE(s.search(id(1), words(QStringLiteral("zephyr")), { kChLobby }).total, 20);
    }

    void aDroppedIndexIsBuiltAgainNoSoonerThanTheGap() {
        HubSearch s(loader());
        QVERIFY(settled(s, id(1), words(QStringLiteral("zephyr"))).ok);
        s.drop(id(1));
        const HubSearch::Found f = s.search(id(1), words(QStringLiteral("zephyr")), { kChLobby, kChMedia });
        QVERIFY(f.building);
        QVERIFY(f.retryAfterSeconds >= 2);
        QVERIFY(f.retryAfterSeconds <= HubSearch::kRebuildGapMs / 1000 + 1);
    }

    void theLeastRecentlySearchedGoesFirst() {
        for (int h = 2; h <= 6; ++h)
            store_[id(h)].push_back(HubSearch::Doc{ id(900 + h), kChLobby, kFp, 1, 10, QStringLiteral("hub%1").arg(h) });
        HubSearch s(loader());
        for (int h = 2; h <= 5; ++h) QVERIFY(settled(s, id(h), words(QStringLiteral("hub"))).ok);
        QCOMPARE(s.indexedPosts(), 4);
        QVERIFY(settled(s, id(6), words(QStringLiteral("hub"))).ok);
        QCOMPARE(s.indexedPosts(), 4);
        // Hub 2 went (searched first); it is built again when searched.
        const int before = loads_.load();
        QVERIFY(settled(s, id(2), words(QStringLiteral("hub2"))).ok);
        QCOMPARE(loads_.load(), before + 1);
        s.stop();
        QVERIFY(!s.search(id(3), words(QStringLiteral("hub")), { kChLobby }).ok);
    }
};

QTEST_GUILESS_MAIN(TestPlexusHubSearch)
#include "tst_plexushubsearch.moc"
