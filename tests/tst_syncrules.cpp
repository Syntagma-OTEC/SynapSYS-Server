/**
 * @file tst_syncrules.cpp
 * @brief The rules of the sync log that need no database (SyncRules.h).
 *
 * Which sizes a sealed entry may have and how an append is read, which once
 * entries are refused as duplicates, how the cap is counted and what makes
 * room under it, when a compaction may start, add pages and commit, which
 * attachments an account may pin, and the catch-up relay's small rules.
 */

#include <QtTest>
#include "src/controller/handlers/SyncRules.h"

namespace sync = synapsys::controller::sync;
namespace devices = synapsys::controller::devices;
using synapsys::model::DeviceState;

namespace {
    QString hexId(char c) { return QString(32, QLatin1Char(c)); }

    QString b64(qint64 bytes, char fill = 'x') { return QString::fromLatin1(QByteArray(static_cast<int>(bytes), fill).toBase64()); }

    QString tag(char fill) { return b64(sync::kTagBytes, fill); }

    QJsonObject entry(int kind = 1, qint64 blobBytes = 256 + sync::kSealOverhead, bool once = false, char tagFill = 't') {
        return QJsonObject{ {"skv", 1}, {"tag", tag(tagFill)}, {"once", once}, {"kind", kind}, {"blob", b64(blobBytes)} };
    }

    sync::EntryIn parsed(const QJsonObject& o) { return sync::parseEntry(o); }

    sync::EntryIn onceEntry(char tagFill, bool once = true) {
        sync::EntryIn e;
        e.once = once;
        e.tag = QByteArray(sync::kTagBytes, tagFill);
        return e;
    }

    QVector<sync::PinRef> pins(std::initializer_list<qint64> sizes) {
        QVector<sync::PinRef> out;
        char c = 'a';
        for (const qint64 s : sizes) out.append({ hexId(c++), s });
        return out;
    }

    constexpr qint64 MiB = 1024 * 1024;
}

class TestSyncRules : public QObject {
    Q_OBJECT

private slots:
    // --- Sizes ---------------------------------------------------------------

    void onlyABucketPlusTheSealIsASealedSize() {
        for (const qint64 b : sync::kBuckets) {
            QVERIFY(sync::isSealedSize(b + sync::kSealOverhead));
            QVERIFY(!sync::isSealedSize(b));
            QVERIFY(!sync::isSealedSize(b + sync::kSealOverhead - 1));
            QVERIFY(!sync::isSealedSize(b + sync::kSealOverhead + 1));
        }
        QVERIFY(!sync::isSealedSize(0));
        QVERIFY(!sync::isSealedSize(sync::kSealOverhead));
        QVERIFY(!sync::isSealedSize(4 * MiB + sync::kSealOverhead));
        QCOMPARE(sync::kMaxBlobBytes, MiB + 40);
    }

    void anEntryReadsOnlyInItsShape() {
        const sync::EntryIn ok = parsed(entry(2, 1024 + 40, true));
        QVERIFY(ok.error.isEmpty());
        QCOMPARE(ok.skv, 1u);
        QCOMPARE(ok.kind, sync::Kind::Message);
        QVERIFY(ok.once);
        QCOMPARE(ok.tag.size(), sync::kTagBytes);
        QCOMPARE(ok.blob.size(), 1024 + 40);

        // Sizes off the buckets, an empty blob, one past the largest.
        QCOMPARE(parsed(entry(1, 300)).error, QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parsed(entry(1, 256)).error, QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parsed(entry(1, 0)).error, QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parsed(entry(1, MiB + 41)).error, QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parsed(entry(1, 4 * MiB + 40)).error, QStringLiteral("INVALID_FORMAT"));
        QVERIFY(parsed(entry(1, MiB + 40)).error.isEmpty());

        // Kinds 1..4 only; a snapshot page is never once.
        QCOMPARE(parsed(entry(0)).error, QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(parsed(entry(5)).error, QStringLiteral("INVALID_FORMAT"));
        QVERIFY(parsed(entry(4)).error.isEmpty());
        QCOMPARE(parsed(entry(3, 296, true)).error, QStringLiteral("INVALID_FORMAT"));

        // The SK version from 1; a tag of exactly 32 bytes; once a flag or absent.
        QJsonObject o = entry();
        o["skv"] = 0;
        QCOMPARE(parsed(o).error, QStringLiteral("INVALID_FORMAT"));
        o = entry();
        o["tag"] = b64(31);
        QCOMPARE(parsed(o).error, QStringLiteral("INVALID_FORMAT"));
        o = entry();
        o["once"] = "yes";
        QCOMPARE(parsed(o).error, QStringLiteral("INVALID_FORMAT"));
        o = entry();
        o.remove("once");
        QVERIFY(parsed(o).error.isEmpty());
        QVERIFY(!parsed(o).once);
        QCOMPARE(sync::parseEntry(QJsonValue(5)).error, QStringLiteral("INVALID_FORMAT"));
    }

    void pinsAndCompactionIdsHaveTheirPlaces() {
        QJsonObject message = entry(2);
        message["pins"] = QJsonArray{ hexId('a'), hexId('b') };
        QCOMPARE(parsed(message).pins, (QStringList{ hexId('a'), hexId('b') }));

        // Pins on a message or a page only; ids of 32 hex digits, each once, sixteen at most.
        QJsonObject item = entry(1);
        item["pins"] = QJsonArray{ hexId('a') };
        QCOMPARE(parsed(item).error, QStringLiteral("INVALID_FORMAT"));
        QJsonObject page = entry(3);
        page["pins"] = QJsonArray{ hexId('a') };
        QVERIFY(parsed(page).error.isEmpty());

        message["pins"] = QJsonArray{ hexId('a'), hexId('a') };
        QCOMPARE(parsed(message).error, QStringLiteral("INVALID_FORMAT"));
        message["pins"] = QJsonArray{ QStringLiteral("ABCDEF0123456789ABCDEF0123456789") };
        QCOMPARE(parsed(message).error, QStringLiteral("INVALID_FORMAT"));
        QJsonArray many;
        for (int i = 0; i <= sync::kMaxPinsPerEntry; ++i) many.append(QString::number(i).rightJustified(32, QLatin1Char('0')));
        message["pins"] = many;
        QCOMPARE(parsed(message).error, QStringLiteral("INVALID_FORMAT"));
        many.removeLast();
        message["pins"] = many;
        QVERIFY(parsed(message).error.isEmpty());

        // A compaction id only on a page.
        page = entry(3);
        page["compactionId"] = hexId('c');
        QCOMPARE(parsed(page).compactionId, hexId('c'));
        item = entry(1);
        item["compactionId"] = hexId('c');
        QCOMPARE(parsed(item).error, QStringLiteral("INVALID_FORMAT"));
        page["compactionId"] = QStringLiteral("short");
        QCOMPARE(parsed(page).error, QStringLiteral("INVALID_FORMAT"));
    }

    void anAppendIsRefusedWholeOnlyForItsFrame() {
        QVector<sync::EntryIn> out;
        QCOMPARE(sync::parseAppend(QJsonObject{}, &out), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(sync::parseAppend(QJsonObject{ {"entries", QJsonArray{}} }, &out), QStringLiteral("INVALID_FORMAT"));

        QJsonArray tooMany;
        for (int i = 0; i <= sync::kMaxEntriesPerAppend; ++i) tooMany.append(entry());
        QCOMPARE(sync::parseAppend(QJsonObject{ {"entries", tooMany} }, &out), QStringLiteral("INVALID_FORMAT"));

        // Three entries of 1 MiB are past the 2.75 MiB an append carries.
        const QJsonArray tooLarge{ entry(1, MiB + 40), entry(1, MiB + 40), entry(1, MiB + 40) };
        QCOMPARE(sync::parseAppend(QJsonObject{ {"entries", tooLarge} }, &out), QStringLiteral("INVALID_FORMAT"));
        QVERIFY(out.isEmpty());

        // One bad entry is that entry's error alone.
        const QJsonArray mixed{ entry(), entry(9), entry(2, 296, true) };
        QVERIFY(sync::parseAppend(QJsonObject{ {"entries", mixed} }, &out).isEmpty());
        QCOMPARE(out.size(), 3);
        QVERIFY(out[0].error.isEmpty());
        QCOMPARE(out[1].error, QStringLiteral("INVALID_FORMAT"));
        QVERIFY(out[2].error.isEmpty());

        // At most kMaxPinsPerAppend pins in all.
        QJsonArray pinned;
        for (int e = 0; e < 17; ++e) {
            QJsonObject m = entry(2);
            QJsonArray ids;
            for (int i = 0; i < sync::kMaxPinsPerEntry; ++i) ids.append(QString::number(e * 100 + i).rightJustified(32, QLatin1Char('0')));
            m["pins"] = ids;
            pinned.append(m);
        }
        QCOMPARE(sync::parseAppend(QJsonObject{ {"entries", pinned} }, &out), QStringLiteral("INVALID_FORMAT"));
    }

    void sequenceNumbersAreWholeAndBounded() {
        QCOMPARE(*sync::seqIn(QJsonValue(0)), 0);
        QCOMPARE(*sync::seqIn(QJsonValue(12345)), 12345);
        QCOMPARE(*sync::seqIn(QJsonValue(QStringLiteral("9007199254740991"))), sync::kMaxSeq);
        QVERIFY(!sync::seqIn(QJsonValue(QStringLiteral("9007199254740992"))));
        QVERIFY(!sync::seqIn(QJsonValue(-1)));
        QVERIFY(!sync::seqIn(QJsonValue(1.5)));
        QVERIFY(!sync::seqIn(QJsonValue(QStringLiteral("12a"))));
        QVERIFY(!sync::seqIn(QJsonValue(QStringLiteral(""))));
        QVERIFY(!sync::seqIn(QJsonValue(true)));
    }

    // --- Tags ------------------------------------------------------------------

    void aOnceTagIsTakenOnce() {
        // On file already: refused.
        QSet<QByteArray> onFile{ QByteArray(sync::kTagBytes, 'a') };
        QCOMPARE(sync::onceConflicts({ onceEntry('a'), onceEntry('b') }, onFile), (QVector<bool>{ true, false }));

        // Twice in one append: the first is taken, the second refused.
        QCOMPARE(sync::onceConflicts({ onceEntry('c'), onceEntry('c'), onceEntry('c') }, {}), (QVector<bool>{ false, true, true }));
    }

    void entriesThatAreNotOnceRepeatFreely() {
        // An item may be written again and again, and never stops a once entry.
        QCOMPARE(sync::onceConflicts({ onceEntry('i', false), onceEntry('i', false), onceEntry('i', true), onceEntry('i', false) }, {}),
                 (QVector<bool>{ false, false, false, false }));
        QSet<QByteArray> onFile{ QByteArray(sync::kTagBytes, 'i') };
        QCOMPARE(sync::onceConflicts({ onceEntry('i', false) }, onFile), (QVector<bool>{ false }));

        // An entry that did not read counts for nothing.
        sync::EntryIn broken = onceEntry('d');
        broken.error = QStringLiteral("INVALID_FORMAT");
        QCOMPARE(sync::onceConflicts({ broken, onceEntry('d') }, {}), (QVector<bool>{ false, false }));
    }

    // --- Caps ---------------------------------------------------------------------

    void theCapIsHeldToItsBounds() {
        QCOMPARE(sync::capBytesFromMb(sync::kDefaultLogMb), 1024 * MiB);
        QCOMPARE(sync::capBytesFromMb(1), 16 * MiB);
        QCOMPARE(sync::capBytesFromMb(-5), 16 * MiB);
        QCOMPARE(sync::capBytesFromMb(100000), 16384 * MiB);
        QCOMPARE(sync::capBytesFromMb(16384), 16384 * MiB);
    }

    void roomIsMadeFromTheOldestPinsOnlyWhenThatIsEnough() {
        // Under the cap, or exactly at it: nothing goes.
        sync::Room r = sync::makeRoom(90, 100, 10, pins({ 5, 5 }));
        QVERIFY(r.fits);
        QCOMPARE(r.unpin, 0);
        QCOMPARE(r.freed, 0);

        // Over it: the oldest pins, as many as it takes.
        r = sync::makeRoom(95, 100, 20, pins({ 6, 10, 30 }));
        QVERIFY(r.fits);
        QCOMPARE(r.unpin, 2);
        QCOMPARE(r.freed, 16);
        r = sync::makeRoom(95, 100, 20, pins({ 6, 8, 30 }));
        QVERIFY(r.fits);
        QCOMPARE(r.unpin, 3);

        // Not enough even with every pin gone: refused, and nothing goes for it.
        r = sync::makeRoom(95, 100, 60, pins({ 6, 8, 30 }));
        QVERIFY(!r.fits);
        QCOMPARE(r.unpin, 0);
        QCOMPARE(r.freed, 0);
        QVERIFY(!sync::makeRoom(100, 100, 1, {}).fits);
        QVERIFY(!sync::makeRoom(-1, 100, 1, {}).fits);
    }

    void aCompactionsPagesCountApartUpToTheCap() {
        QVERIFY(sync::pageFits(0, 100, 100));
        QVERIFY(sync::pageFits(60, 100, 40));
        QVERIFY(!sync::pageFits(61, 100, 40));
        QVERIFY(!sync::pageFits(-1, 100, 1));
    }

    void aReadPageTakesWhatFitsButAlwaysOne() {
        QCOMPARE(sync::entriesForPage({}, 10), 0);
        QCOMPARE(sync::entriesForPage({ 5 * MiB, 10 }, 10), 1);
        QCOMPARE(sync::entriesForPage({ MiB, MiB, MiB, MiB, MiB }, 10), 2);
        QCOMPARE(sync::entriesForPage({ 10, 10, 10 }, 2), 2);
    }

    void aReadFetchesExactlyTheSizedEntries() {
        // One more than asked is sized: it shows there is more, and is not fetched.
        const sync::PagePlan plan = sync::planPage({ 11, 12, 15 }, { 10, 10, 10 }, 2, 10);
        QCOMPARE(plan.seqs, (QVector<qint64>{ 11, 12 }));
        QVERIFY(plan.more);
        QCOMPARE(plan.upto, 12);

        // Bytes cut the page short, but never below one entry, and the numbers keep their gaps.
        const sync::PagePlan bytes = sync::planPage({ 20, 25, 40 }, { MiB, MiB, MiB }, 10, 0);
        QCOMPARE(bytes.seqs, (QVector<qint64>{ 20, 25 }));
        QVERIFY(bytes.more);
        QCOMPARE(bytes.upto, 25);

        const sync::PagePlan big = sync::planPage({ 7 }, { 5 * MiB }, 10, 3);
        QCOMPARE(big.seqs, (QVector<qint64>{ 7 }));
        QVERIFY(!big.more);
        QCOMPARE(big.upto, 7);
    }

    void aReadMovesTheReaderOnlyAsFarAsItLooked() {
        // Nothing there: the reader stays where it is.
        const sync::PagePlan none = sync::planPage({}, {}, 10, 42);
        QVERIFY(none.seqs.isEmpty());
        QVERIFY(!none.more);
        QCOMPARE(none.upto, 42);

        // upto is the last number looked at, whether or not its entry is handed back in the end.
        const sync::PagePlan all = sync::planPage({ 43, 44, 45 }, { 10, 10, 10 }, 256, 42);
        QCOMPARE(all.upto, 45);
        QVERIFY(!all.more);

        // Never behind where the read started, and nothing for numbers that do not match their sizes.
        QCOMPARE(sync::planPage({ 5 }, { 10 }, 10, 9).upto, 9);
        const sync::PagePlan torn = sync::planPage({ 43, 44 }, { 10 }, 10, 42);
        QVERIFY(torn.seqs.isEmpty());
        QCOMPARE(torn.upto, 42);
    }

    // --- Compaction --------------------------------------------------------------------

    void oneCompactionRunsPerAccount() {
        const QString a = hexId('a'), b = hexId('b');
        const sync::Lease none;
        QVERIFY(!none.held(1000));
        QVERIFY(!none.lapsed(1000));
        QVERIFY(sync::mayBegin(none, a, 1000).isEmpty());

        const sync::Lease running{ hexId('1'), a, 5000 };
        QVERIFY(running.held(4999));
        QVERIFY(!running.held(5000));
        QVERIFY(running.lapsed(5000));
        QCOMPARE(sync::mayBegin(running, b, 4000), QStringLiteral("BUSY"));
        // The holder may start again; anyone may once it lapsed.
        QVERIFY(sync::mayBegin(running, a, 4000).isEmpty());
        QVERIFY(sync::mayBegin(running, b, 5000).isEmpty());
    }

    void onlyTheHolderAddsPagesWhileItsLeaseRuns() {
        const QString a = hexId('a'), b = hexId('b');
        const sync::Lease running{ hexId('1'), a, 5000 };
        QVERIFY(sync::mayAppendPage(running, a, 4000, QString()).isEmpty());
        QVERIFY(sync::mayAppendPage(running, a, 4000, hexId('1')).isEmpty());
        QCOMPARE(sync::mayAppendPage(running, a, 4000, hexId('2')), QStringLiteral("NO_COMPACTION"));
        QCOMPARE(sync::mayAppendPage(running, b, 4000, QString()), QStringLiteral("NO_COMPACTION"));
        QCOMPARE(sync::mayAppendPage(running, a, 5000, QString()), QStringLiteral("NO_COMPACTION"));
        QCOMPARE(sync::mayAppendPage(sync::Lease{}, a, 0, QString()), QStringLiteral("NO_COMPACTION"));
    }

    void aCommitReadsOnlyInItsShape() {
        sync::Commit c;
        QJsonObject o{ {"compactionId", hexId('1')}, {"uptoSeq", 40}, {"pageSeqs", QJsonArray{ 52, "50", 51 }},
                       {"unpin", QJsonArray{ hexId('f') }} };
        QVERIFY(sync::parseCommit(o, &c).isEmpty());
        QCOMPARE(c.uptoSeq, 40);
        QCOMPARE(c.pageSeqs, (QVector<qint64>{ 50, 51, 52 }));
        QCOMPARE(c.unpin, QStringList{ hexId('f') });

        QJsonObject bad = o;
        bad["pageSeqs"] = QJsonArray{ 50, 50 };
        QCOMPARE(sync::parseCommit(bad, &c), QStringLiteral("INVALID_FORMAT"));
        bad["pageSeqs"] = QJsonArray{};
        QCOMPARE(sync::parseCommit(bad, &c), QStringLiteral("INVALID_FORMAT"));
        bad = o;
        bad["uptoSeq"] = 0;
        QCOMPARE(sync::parseCommit(bad, &c), QStringLiteral("INVALID_FORMAT"));
        bad = o;
        bad["compactionId"] = QStringLiteral("x");
        QCOMPARE(sync::parseCommit(bad, &c), QStringLiteral("INVALID_FORMAT"));
        bad = o;
        bad["unpin"] = QJsonArray{ hexId('f'), hexId('f') };
        QCOMPARE(sync::parseCommit(bad, &c), QStringLiteral("INVALID_FORMAT"));
    }

    void aCommitReplacesOnlyWhatItsPagesOutlive() {
        const QString a = hexId('a');
        const sync::Lease running{ hexId('1'), a, 5000 };
        const QVector<qint64> pending{ 50, 51, 52, 53 };
        sync::Commit c;
        c.compactionId = hexId('1');
        c.uptoSeq = 40;
        c.pageSeqs = { 50, 51, 52 };

        QVERIFY(sync::checkCommit(running, a, 4000, c, pending, 60).isEmpty());

        // Only the holder, under its id, while the lease runs.
        QCOMPARE(sync::checkCommit(running, hexId('b'), 4000, c, pending, 60), QStringLiteral("NO_COMPACTION"));
        QCOMPARE(sync::checkCommit(running, a, 5000, c, pending, 60), QStringLiteral("NO_COMPACTION"));
        sync::Commit other = c;
        other.compactionId = hexId('2');
        QCOMPARE(sync::checkCommit(running, a, 4000, other, pending, 60), QStringLiteral("NO_COMPACTION"));

        // The pages lie past what they replace, and that is a number the log handed out.
        sync::Commit late = c;
        late.uptoSeq = 50;
        QCOMPARE(sync::checkCommit(running, a, 4000, late, pending, 60), QStringLiteral("INVALID_FORMAT"));
        late.uptoSeq = 45;
        QCOMPARE(sync::checkCommit(running, a, 4000, late, pending, 45), QStringLiteral("INVALID_FORMAT"));

        // Every page is one this compaction uploaded and has not committed.
        sync::Commit foreign = c;
        foreign.pageSeqs = { 50, 54 };
        QCOMPARE(sync::checkCommit(running, a, 4000, foreign, pending, 60), QStringLiteral("INVALID_FORMAT"));
        sync::Commit empty = c;
        empty.pageSeqs.clear();
        QCOMPARE(sync::checkCommit(running, a, 4000, empty, pending, 60), QStringLiteral("INVALID_FORMAT"));
    }

    void committedPagesMovePastTheLogsEnd() {
        // Uploaded as 50, 52, 53 while others appended up to 59: committed as 60, 62, 63, in their order.
        const QVector<qint64> pages{ 50, 52, 53 };
        const qint64 shift = sync::pageShift(pages, 60);
        QCOMPARE(shift, 10);
        QVector<qint64> moved;
        for (const qint64 p : pages) moved << p + shift;
        QCOMPARE(moved, (QVector<qint64>{ 60, 62, 63 }));
        QVERIFY(std::is_sorted(moved.cbegin(), moved.cend()));

        // Nothing to move: no pages, or pages already at the end.
        QCOMPARE(sync::pageShift({}, 60), 0);
        QCOMPARE(sync::pageShift({ 60, 61 }, 60), 0);
    }

    void aLapsedLeaseIsSettledByTheSweep() {
        const sync::Lease none;
        QVERIFY(!none.lapsed(1000));
        const sync::Lease running{ hexId('1'), hexId('a'), 5000 };
        QVERIFY(!running.lapsed(4999));
        QVERIFY(running.lapsed(5000));
        QVERIFY(running.lapsed(9000));
    }

    // --- Pins ----------------------------------------------------------------------------

    void onlyADirectMessageFileOfTheAccountsIsPinned() {
        const sync::AttachmentFacts sent{ true, true, 7, 9 };
        QVERIFY(sync::mayPin(sent, 7));
        QVERIFY(sync::mayPin(sent, 9));
        QVERIFY(!sync::mayPin(sent, 8));
        QVERIFY(!sync::mayPin(sent, 0));

        // A channel file, or one gone already.
        QVERIFY(!sync::mayPin(sync::AttachmentFacts{ true, false, 7, 0 }, 7));
        QVERIFY(!sync::mayPin(sync::AttachmentFacts{ false, true, 7, 9 }, 7));
    }

    void roomIsNeverMadeFromPinsTheSameAppendKeeps() {
        // The oldest is 'a', but an earlier entry of the frame was told it keeps it: 'b' goes instead.
        const QVector<sync::PinRef> oldest = pins({ 4 * MiB, 4 * MiB, 4 * MiB });
        const QSet<QString> keep{ hexId('a') };
        const QVector<sync::PinRef> candidates = sync::trimCandidates(oldest, keep);
        QCOMPARE(candidates.size(), 2);
        QCOMPARE(candidates.front().attachmentId, hexId('b'));

        const sync::Room room = sync::makeRoom(16 * MiB, 16 * MiB, 3 * MiB, candidates);
        QVERIFY(room.fits);
        QCOMPARE(room.unpin, 1);
        QCOMPARE(candidates[0].attachmentId, hexId('b'));

        // Every pin kept: no room, and the entry is refused rather than a kept pin let go of.
        const QSet<QString> all{ hexId('a'), hexId('b'), hexId('c') };
        QVERIFY(sync::trimCandidates(oldest, all).isEmpty());
        QVERIFY(!sync::makeRoom(16 * MiB, 16 * MiB, 3 * MiB, sync::trimCandidates(oldest, all)).fits);
    }

    void onlyPinsTheLogDoesNotHoldAreLetGo() {
        // The sweep and the append's release alike: what SQL holds stays, each other file goes once.
        const QStringList ids{ hexId('a'), hexId('b'), hexId('c'), hexId('b') };
        const QSet<QString> held{ hexId('b') };
        QCOMPARE(sync::pinsNotHeld(ids, held), (QStringList{ hexId('a'), hexId('c') }));
        QCOMPARE(sync::pinsNotHeld(ids, QSet<QString>{ hexId('a'), hexId('b'), hexId('c') }), QStringList());
        QCOMPARE(sync::pinsNotHeld({}, held), QStringList());
    }

    // --- Budgets and catch-up ------------------------------------------------------------

    void anAppendBudgetRefillsSteadily() {
        sync::ByteBudget b = sync::ByteBudget::full(100, 10, 0);
        QVERIFY(b.take(100, 0));
        QVERIFY(!b.take(1, 0));
        QCOMPARE(b.secondsUntil(25), 3);
        QVERIFY(!b.take(25, 2000));
        QVERIFY(b.take(25, 3000));
        // Never past what it holds.
        QVERIFY(!b.take(101, 1000000));
        QVERIFY(b.take(100, 1000000));
    }

    void catchUpIsBetweenTwoListedDevices() {
        const QStringList list{ hexId('a'), hexId('b') };
        QVERIFY(sync::mayOffer(list, hexId('a'), hexId('b')).isEmpty());
        QCOMPARE(sync::mayOffer(list, hexId('a'), hexId('a')), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(sync::mayOffer(list, hexId('a'), hexId('c')), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(sync::mayOffer(list, hexId('c'), hexId('a')), QStringLiteral("NOT_ALLOWED"));

        QCOMPARE(sync::reasonIn(QJsonValue(QStringLiteral("DONE"))), QStringLiteral("DONE"));
        QCOMPARE(sync::reasonIn(QJsonValue(QStringLiteral("done"))), QStringLiteral("ENDED"));
        QCOMPARE(sync::reasonIn(QJsonValue()), QStringLiteral("ENDED"));
        QCOMPARE(sync::reasonIn(QJsonValue(QString(33, QLatin1Char('A')))), QStringLiteral("ENDED"));
    }

    void syncFramesAreForLinkedDevicesOnly() {
        for (const quint32 magic : { quint32(MAGIC_SYNC_APPEND), quint32(MAGIC_SYNC_READ), quint32(MAGIC_SYNC_COMPACT_BEGIN),
                                     quint32(MAGIC_SYNC_COMPACT_COMMIT), quint32(MAGIC_SYNC_SET_ENABLED),
                                     quint32(MAGIC_SYNC_PEER_OFFER), quint32(MAGIC_SYNC_PEER_MSG), quint32(MAGIC_SYNC_PEER_END) }) {
            QVERIFY(devices::isDmRequest(magic));
            QCOMPARE(devices::gateRefusal(magic, DeviceState::Linked), nullptr);
            QCOMPARE(QString::fromLatin1(devices::gateRefusal(magic, DeviceState::First)), QStringLiteral("DEVICE_NOT_LINKED"));
            QCOMPARE(QString::fromLatin1(devices::gateRefusal(magic, DeviceState::Unlinked)), QStringLiteral("DEVICE_NOT_LINKED"));
            QCOMPARE(QString::fromLatin1(devices::gateRefusal(magic, DeviceState::None)), QStringLiteral("DEVICE_REQUIRED"));
        }
    }
};

QTEST_MAIN(TestSyncRules)
#include "tst_syncrules.moc"
