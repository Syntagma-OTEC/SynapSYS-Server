/**
 * @file tst_listrepeats.cpp
 * @brief When a repeating list item's next copy is due, and which list templates are kept: model/Lists.h.
 * @author SashexSRB
 */

#include <QtTest>
#include "src/model/Lists.h"

namespace lists = synapsys::model::lists;

class TestListRepeats : public QObject {
    Q_OBJECT

    static QJsonObject entry(const QString& name, int colour) { return QJsonObject{ {"name", name}, {"colour", colour} }; }

    static QJsonObject roadmap() {
        return QJsonObject{ {"name", "Roadmap"}, {"columns", QJsonArray{ entry("Ideas", 0), entry("Done", 3) }},
                            {"labels", QJsonArray{ entry("Bug", 4) }},
                            {"items", QJsonArray{ QJsonObject{ {"title", "First"}, {"column", 0}, {"label", 0}, {"checklist", QJsonArray{ "a" }} } }} };
    }

private slots:
    void eachRepeatStepsOnce() {
        const QDate today(2026, 1, 1);
        QCOMPARE(lists::nextDue("2026-03-10", lists::Daily, today), QStringLiteral("2026-03-11"));
        QCOMPARE(lists::nextDue("2026-03-10", lists::Weekly, today), QStringLiteral("2026-03-17"));
        QCOMPARE(lists::nextDue("2026-03-10", lists::Fortnightly, today), QStringLiteral("2026-03-24"));
        QCOMPARE(lists::nextDue("2026-01-31", lists::Monthly, today), QStringLiteral("2026-02-28"));
        QCOMPARE(lists::nextDue("2028-02-29", lists::Yearly, today), QStringLiteral("2029-02-28"));
    }

    void oneDoneLateComesBackAfterToday() {
        const QDate today(2026, 11, 6);
        QCOMPARE(lists::nextDue("2026-10-01", lists::Weekly, today), QStringLiteral("2026-11-12"));
        QCOMPARE(lists::nextDue("2026-11-06", lists::Daily, today), QStringLiteral("2026-11-07"));
        QCOMPARE(lists::nextDue("1990-01-01", lists::Daily, today), QStringLiteral("2026-11-07"));
    }

    void noRepeatOrNoDueGivesNothing() {
        const QDate today(2026, 11, 6);
        QVERIFY(lists::nextDue("2026-11-06", lists::NoRepeat, today).isEmpty());
        QVERIFY(lists::nextDue(QString(), lists::Weekly, today).isEmpty());
        QVERIFY(lists::nextDue("2026-11-06", 9, today).isEmpty());
        QVERIFY(lists::nextDue("not a date", lists::Weekly, today).isEmpty());
    }

    void repeatIsReadWithinRange() {
        QCOMPARE(lists::ItemInfo::fromJson(QJsonObject{ {"repeat", 4} }).repeat, 4);
        QCOMPARE(lists::ItemInfo::fromJson(QJsonObject{ {"repeat", 99} }).repeat, lists::kRepeats - 1);
        QCOMPARE(lists::ItemInfo::fromJson(QJsonObject{ {"repeat", -3} }).repeat, 0);
        QVERIFY(!lists::ItemInfo{}.toJson().contains("repeat"));
    }

    void aWellFormedTemplateIsKeptTidied() {
        QJsonObject t = roadmap();
        t["name"] = "  Road   map ";
        const auto kept = lists::templateFrom(t);
        QVERIFY(kept);
        QCOMPARE((*kept)["name"].toString(), QStringLiteral("Road map"));
        QCOMPARE((*kept)["items"].toArray().size(), 1);
        QVERIFY(!kept->contains("extra"));
    }

    void malformedTemplatesAreRefused_data() {
        QTest::addColumn<QString>("field");
        QTest::addColumn<QJsonValue>("value");
        QTest::newRow("no name") << "name" << QJsonValue("   ");
        QTest::newRow("long name") << "name" << QJsonValue(QString(lists::kMaxNameChars + 1, 'x'));
        QTest::newRow("no columns") << "columns" << QJsonValue(QJsonArray());
        QTest::newRow("bad colour") << "columns" << QJsonValue(QJsonArray{ entry("A", lists::kColours) });
        QTest::newRow("too many labels") << "labels" << QJsonValue([] { QJsonArray a; for (int i = 0; i <= lists::kMaxLabels; ++i) a.append(entry("L", 0)); return a; }());
        QTest::newRow("item in no column") << "items" << QJsonValue(QJsonArray{ QJsonObject{ {"title", "x"}, {"column", 2}, {"label", -1}, {"checklist", QJsonArray()} } });
        QTest::newRow("item with no label") << "items" << QJsonValue(QJsonArray{ QJsonObject{ {"title", "x"}, {"column", 0}, {"label", 1}, {"checklist", QJsonArray()} } });
        QTest::newRow("untitled item") << "items" << QJsonValue(QJsonArray{ QJsonObject{ {"title", " "}, {"column", 0}, {"label", -1}, {"checklist", QJsonArray()} } });
        QTest::newRow("too many items") << "items" << QJsonValue([] {
            QJsonArray a;
            for (int i = 0; i <= lists::kMaxTemplateItems; ++i) a.append(QJsonObject{ {"title", "x"}, {"column", 0}, {"label", -1}, {"checklist", QJsonArray()} });
            return a;
        }());
        QTest::newRow("empty subtask") << "items" << QJsonValue(QJsonArray{ QJsonObject{ {"title", "x"}, {"column", 0}, {"label", -1}, {"checklist", QJsonArray{ " " }} } });
        QTest::newRow("items not a list") << "items" << QJsonValue("x");
    }

    void malformedTemplatesAreRefused() {
        QFETCH(QString, field);
        QFETCH(QJsonValue, value);
        QJsonObject t = roadmap();
        t[field] = value;
        QVERIFY(!lists::templateFrom(t));
    }
};

QTEST_MAIN(TestListRepeats)
#include "tst_listrepeats.moc"
