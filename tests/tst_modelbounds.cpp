/**
 * @file tst_modelbounds.cpp
 * @brief Numbers a peer sends, checked in range before they are made into ints.
 *
 * Card.h and Scheduling.h are shared with the client, which reads what a
 * server sends through them as the server reads what a member sends: a
 * huge double, or counts that add up past int, must be refused, not cast.
 */

#include <QtTest>
#include "src/model/Card.h"
#include "src/model/Scheduling.h"

using namespace synapsys::model;

class TestModelBounds : public QObject {
    Q_OBJECT

private slots:
    void aResponseNamesOnlyQuestionsThereAre() {
        bool ok = false;
        const cards::FormSpec spec = cards::FormSpec::fromJson(QJsonObject{ {"questions", QJsonArray{
            QJsonObject{ {"type", "scale"}, {"required", false} } } } }, &ok);
        QVERIFY(ok);

        QString why;
        QVERIFY(cards::checkResponse(spec, QJsonArray{ QJsonObject{ {"q", 0}, {"scale", 3} } }, &why));

        // Far past int, negative, not whole, past the last: each refused as such.
        for (const double q : { 1e300, -1e300, 4294967296.0, -1.0, 0.5, 1.0 }) {
            QVERIFY2(!cards::checkResponse(spec, QJsonArray{ QJsonObject{ {"q", q}, {"scale", 3} } }, &why),
                     qPrintable(QString::number(q)));
            QCOMPARE(why, QStringLiteral("INVALID_FORMAT"));
        }
    }

    void runsMayNotWrapTheirTotal() {
        const qint64 start = 1800000000000ll;
        const QJsonArray fine{ QJsonObject{ {"start", start}, {"slots", 4} } };
        QCOMPARE(scheduling::runsFromJson(fine).size(), 1);

        // Two runs of int's largest count each: wrapped, their sum was back under the cap.
        const qint64 later = start + qint64(std::numeric_limits<int>::max()) * scheduling::kSlotMs;
        const QJsonArray wrapping{
            QJsonObject{ {"start", start}, {"slots", std::numeric_limits<int>::max()} },
            QJsonObject{ {"start", later}, {"slots", std::numeric_limits<int>::max()} },
        };
        QVERIFY(scheduling::runsFromJson(wrapping).isEmpty());

        // One run past the cap on its own, and a start so late its end would wrap.
        QVERIFY(scheduling::runsFromJson(QJsonArray{ QJsonObject{ {"start", start}, {"slots", scheduling::kMaxSlots + 1} } }).isEmpty());
        QVERIFY(scheduling::runsFromJson(QJsonArray{ QJsonObject{ {"start", std::numeric_limits<qint64>::max() - 10}, {"slots", 2} } }).isEmpty());
    }
};

QTEST_APPLESS_MAIN(TestModelBounds)
#include "tst_modelbounds.moc"
