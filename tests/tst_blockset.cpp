/**
 * @file tst_blockset.cpp
 * @brief The blocks in memory: one way each, capped, and gone with an account.
 *
 * Every direct message asks this set whether either side blocked the other,
 * so what it answers is the DM guard; the database only keeps it.
 */

#include <QtTest>
#include "src/services/BlockSet.h"

using synapsys::services::BlockSet;

class TestBlockSet : public QObject {
    Q_OBJECT

private slots:
    void aBlockGoesOneWay();
    void blockingTwiceChangesNothing();
    void selfAndZeroAreRefused();
    void theCapHolds();
    void listIsNewestFirst();
    void removeOnlyWhatIsThere();
    void forgetTakesBothSides();
};

void TestBlockSet::aBlockGoesOneWay() {
    BlockSet set;
    QCOMPARE(set.add(1, 2, 100), BlockSet::Added::New);

    QVERIFY(set.blocks(1, 2));
    QVERIFY(!set.blocks(2, 1));
    QCOMPARE(set.since(1, 2), qint64(100));
    QCOMPARE(set.since(2, 1), qint64(0));
}

void TestBlockSet::blockingTwiceChangesNothing() {
    BlockSet set;
    set.add(1, 2, 100);

    QCOMPARE(set.add(1, 2, 200), BlockSet::Added::Already);
    QCOMPARE(set.since(1, 2), qint64(100));
    QCOMPARE(set.countOf(1), 1);
}

void TestBlockSet::selfAndZeroAreRefused() {
    BlockSet set;
    QCOMPARE(set.add(1, 1, 1), BlockSet::Added::Invalid);
    QCOMPARE(set.add(0, 1, 1), BlockSet::Added::Invalid);
    QCOMPARE(set.add(1, 0, 1), BlockSet::Added::Invalid);

    QCOMPARE(set.countOf(1), 0);
    QCOMPARE(set.countOf(0), 0);
}

void TestBlockSet::theCapHolds() {
    BlockSet set;
    for (uint64_t who = 2; who < 2 + BlockSet::kMaxPerUser; ++who)
        QCOMPARE(set.add(1, who, 1), BlockSet::Added::New);

    QCOMPARE(set.add(1, 1'000'000, 1), BlockSet::Added::Full);
    QCOMPARE(set.countOf(1), BlockSet::kMaxPerUser);

    // One removed makes room for one more.
    QVERIFY(set.remove(1, 2));
    QCOMPARE(set.add(1, 1'000'000, 1), BlockSet::Added::New);
}

void TestBlockSet::listIsNewestFirst() {
    BlockSet set;
    set.add(1, 5, 300);
    set.add(1, 3, 100);
    set.add(1, 4, 300);
    set.add(1, 2, 200);

    const auto list = set.of(1);
    QCOMPARE(list.size(), size_t(4));
    QCOMPARE(list[0].userId, uint64_t(4));
    QCOMPARE(list[1].userId, uint64_t(5));
    QCOMPARE(list[2].userId, uint64_t(2));
    QCOMPARE(list[3].userId, uint64_t(3));
    QVERIFY(set.of(9).empty());
}

void TestBlockSet::removeOnlyWhatIsThere() {
    BlockSet set;
    set.add(1, 2, 1);

    QVERIFY(!set.remove(2, 1));
    QVERIFY(!set.remove(1, 3));
    QVERIFY(set.remove(1, 2));
    QVERIFY(!set.remove(1, 2));
    QVERIFY(!set.blocks(1, 2));
}

void TestBlockSet::forgetTakesBothSides() {
    BlockSet set;
    set.add(1, 2, 1);
    set.add(1, 3, 1);
    set.add(3, 1, 1);
    set.add(4, 1, 1);
    set.add(4, 5, 1);

    set.forget(1);

    QCOMPARE(set.countOf(1), 0);
    QVERIFY(!set.blocks(3, 1));
    QVERIFY(!set.blocks(4, 1));
    QVERIFY(set.blocks(4, 5));
    QCOMPARE(set.countOf(3), 0);
}

QTEST_APPLESS_MAIN(TestBlockSet)
#include "tst_blockset.moc"
