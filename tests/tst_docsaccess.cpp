/**
 * @file tst_docsaccess.cpp
 * @brief Who may read and edit which docs page: model::docs::rightsFor() and the rows a page is sent.
 * @author SashexSRB
 */

#include <QtTest>
#include "src/model/Docs.h"

namespace docs = synapsys::model::docs;

class TestDocsAccess : public QObject {
    Q_OBJECT

    static constexpr quint64 kEveryone = 1;
    static constexpr quint64 kEditors = 10;
    static constexpr quint64 kInterns = 11;

    static docs::PageInfo page(quint64 id, quint64 parent, QVector<docs::AccessRow> rows = {}) {
        docs::PageInfo p;
        p.id = id;
        p.parentId = parent;
        p.access = rows;
        return p;
    }

private slots:
    void noRowsFollowTheChannel() {
        const std::vector<docs::PageInfo> pages{ page(1, 0), page(2, 1) };
        const auto r = docs::rightsFor(pages, { kEveryone }, kEveryone, true, true, false);
        QVERIFY(r.value(1).read && r.value(1).edit);
        QVERIFY(r.value(2).read && r.value(2).edit);

        const auto reader = docs::rightsFor(pages, { kEveryone }, kEveryone, true, false, false);
        QVERIFY(reader.value(2).read && !reader.value(2).edit);

        const auto outsider = docs::rightsFor(pages, { kEveryone }, kEveryone, false, true, false);
        QVERIFY(!outsider.value(1).read && !outsider.value(1).edit);
    }

    void aRoleSayingYesWinsOverEveryoneSayingNo() {
        const std::vector<docs::PageInfo> pages{ page(1, 0, { { kEveryone, docs::Grant::No, docs::Grant::Inherit },
                                                              { kEditors, docs::Grant::Yes, docs::Grant::Inherit } }) };
        QVERIFY(!docs::rightsFor(pages, { kEveryone }, kEveryone, true, true, false).value(1).read);
        QVERIFY(docs::rightsFor(pages, { kEveryone, kEditors }, kEveryone, true, true, false).value(1).read);
    }

    void aRoleSayingYesWinsOverAnotherSayingNo() {
        const std::vector<docs::PageInfo> pages{ page(1, 0, { { kEditors, docs::Grant::Inherit, docs::Grant::Yes },
                                                              { kInterns, docs::Grant::Inherit, docs::Grant::No } }) };
        QVERIFY(!docs::rightsFor(pages, { kEveryone, kInterns }, kEveryone, true, true, false).value(1).edit);
        QVERIFY(docs::rightsFor(pages, { kEveryone, kInterns, kEditors }, kEveryone, true, true, false).value(1).edit);
    }

    void aPageNeverGivesMoreThanTheChannel() {
        const std::vector<docs::PageInfo> pages{ page(1, 0, { { kEditors, docs::Grant::Yes, docs::Grant::Yes } }) };
        const auto r = docs::rightsFor(pages, { kEveryone, kEditors }, kEveryone, true, false, false);
        QVERIFY(r.value(1).read);
        QVERIFY(!r.value(1).edit);
        QVERIFY(!docs::rightsFor(pages, { kEveryone, kEditors }, kEveryone, false, true, false).value(1).read);
    }

    void pagesBelowFollowAndNeverWiden() {
        // Hidden above: hidden below, whatever the page below says.
        const std::vector<docs::PageInfo> pages{ page(1, 0, { { kEveryone, docs::Grant::No, docs::Grant::Inherit } }),
                                                 page(2, 1, { { kEveryone, docs::Grant::Yes, docs::Grant::Yes } }),
                                                 page(3, 2) };
        const auto r = docs::rightsFor(pages, { kEveryone }, kEveryone, true, true, false);
        QVERIFY(!r.value(1).read);
        QVERIFY(!r.value(2).read);
        QVERIFY(!r.value(3).read && !r.value(3).edit);

        // Read only above: read only below.
        const std::vector<docs::PageInfo> locked{ page(1, 0, { { kEveryone, docs::Grant::Inherit, docs::Grant::No } }), page(2, 1) };
        const auto l = docs::rightsFor(locked, { kEveryone }, kEveryone, true, true, false);
        QVERIFY(l.value(2).read && !l.value(2).edit);
    }

    void managersSeeEveryPageTheChannelLetsThem() {
        const std::vector<docs::PageInfo> pages{ page(1, 0, { { kEveryone, docs::Grant::No, docs::Grant::No } }), page(2, 1) };
        const auto r = docs::rightsFor(pages, { kEveryone }, kEveryone, true, true, true);
        QVERIFY(r.value(2).read && r.value(2).edit);
        QVERIFY(!docs::rightsFor(pages, { kEveryone }, kEveryone, true, false, true).value(2).edit);
    }

    void aChainThatLeadsNowhereIsNoWayIn() {
        // A parent that is not there, and a loop: neither reaches the top.
        const std::vector<docs::PageInfo> pages{ page(1, 99), page(2, 3), page(3, 2) };
        const auto r = docs::rightsFor(pages, { kEveryone }, kEveryone, true, true, false);
        QVERIFY(!r.value(1).read);
        QVERIFY(!r.value(2).read);
        QVERIFY(!r.value(3).read);
    }

    void rowsAreReadStrictly() {
        QVERIFY(docs::accessFrom(QJsonArray{}).has_value());
        QVERIFY(!docs::accessFrom(QJsonValue(QStringLiteral("x"))).has_value());
        QVERIFY(!docs::accessFrom(QJsonArray{ QJsonObject{ {"roleId", "0"}, {"read", 2}, {"edit", 0} } }).has_value());

        // The same role twice is refused; rows that say nothing are left out.
        const QJsonObject row{ {"roleId", "10"}, {"read", 2}, {"edit", 0} };
        QVERIFY(!docs::accessFrom(QJsonArray{ row, row }).has_value());
        const auto kept = docs::accessFrom(QJsonArray{ row, QJsonObject{ {"roleId", "11"}, {"read", 0}, {"edit", 0} } });
        QVERIFY(kept && kept->size() == 1);

        // An unknown grant reads as Inherit; too many rows are refused.
        QCOMPARE(docs::grantFrom(QJsonValue(7)), docs::Grant::Inherit);
        QJsonArray many;
        for (int i = 0; i <= docs::kMaxAccessRows; ++i) many.append(QJsonObject{ {"roleId", QString::number(100 + i)}, {"read", 2} });
        QVERIFY(!docs::accessFrom(many).has_value());
    }

    void aPageOfCommentsAlwaysFitsOneAnswer() {
        // The count caps bound how many comments a page keeps, the byte cap how much: all of it, framed with each
        // comment's own overhead, stays well under a frame (16 MiB) however it is split across answers.
        QVERIFY(docs::kMaxSealedCommentChars <= 12 * 1024);
        QVERIFY(docs::kMaxCommentBytesPerPage >= docs::kMaxSealedCommentChars);
        QVERIFY(docs::kMaxCommentBytesPerPage <= 4 * 1024 * 1024);

        // At the cap, in comments of the longest size, a page keeps 170 or so, not the 10,000 the count caps allow.
        const int most = docs::kMaxCommentBytesPerPage / docs::kMaxSealedCommentChars;
        QVERIFY(most < (docs::kMaxOpenThreads + docs::kMaxResolvedThreads + 1) * (docs::kMaxReplies + 1));
    }
};

QTEST_APPLESS_MAIN(TestDocsAccess)
#include "tst_docsaccess.moc"
