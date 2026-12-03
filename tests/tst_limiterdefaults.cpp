// Holds RateLimiters under an empty .env to data/limiter-defaults.txt, which the limiters as the server built them before
// the table wrote: every row the same, and each built limiter behaving as its row says.

#include <QtTest>

#include "src/app/RateLimiters.h"

using synapsys::services::RateLimiter;
namespace app = synapsys::app;

namespace {

struct Row {
    QString name, kind, envKey;
    int number = 0, window = 0, lockout = 0, longest = 0, keys = 0;
};

QList<Row> rows() {
    QFile file(QFINDTESTDATA("data/limiter-defaults.txt"));
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) return {};
    QList<Row> out;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        const QStringList f = line.split(QLatin1Char(' '));
        if (f.size() != 8) return {};
        out.push_back({ f[0], f[1], f[2], f[3].toInt(), f[4].toInt(), f[5].toInt(), f[6].toInt(), f[7].toInt() });
    }
    return out;
}

}

class TestLimiterDefaults : public QObject {
    Q_OBJECT

private slots:
    void everyLimiterOnce();
    void theTableIsTheSnapshot();
    void eachRowMeansWhatItSays();
};

void TestLimiterDefaults::everyLimiterOnce() {
    const QList<Row> all = rows();
    QCOMPARE(all.size(), 20);
    QSet<QString> names;
    for (const Row& r : all) names.insert(r.name);
    QCOMPARE(names.size(), all.size());
}

void TestLimiterDefaults::theTableIsTheSnapshot() {
    const QList<Row> all = rows();
    const auto table = app::RateLimiters::rows();
    QCOMPARE(qsizetype(table.size()), all.size());
    for (qsizetype i = 0; i < all.size(); ++i) {
        const Row& r = all[i];
        const app::LimiterRow& t = table[size_t(i)];
        const bool budget = t.kind == app::LimiterKind::Budget;
        QCOMPARE(QString::fromLatin1(t.name), r.name);
        QCOMPARE(QString::fromLatin1(budget ? "budget" : "failures"), r.kind);
        QCOMPARE(QString::fromLatin1(t.envKey ? t.envKey : "-"), r.envKey);
        QCOMPARE(t.number, r.number);
        QCOMPARE(t.window, r.window);
        QCOMPARE(t.lockout, r.lockout);
        QCOMPARE(t.longest, r.longest);
        QCOMPARE(t.envMax, !t.envKey ? 0 : budget ? 1000000 : 1000);
    }
}

void TestLimiterDefaults::eachRowMeansWhatItSays() {
    app::RateLimiters built;
    const auto limiters = built.all();
    const QList<Row> all = rows();
    QCOMPARE(qsizetype(limiters.size()), all.size());

    const QString key = QStringLiteral("someone");
    for (qsizetype i = 0; i < all.size(); ++i) {
        const Row& r = all[i];
        QCOMPARE(QString::fromLatin1(limiters[size_t(i)].first), r.name);
        RateLimiter& limiter = *limiters[size_t(i)].second;
        QVERIFY2(r.number > 0 && r.window > 0 && r.keys == 50000, qPrintable(r.name));

        for (int n = 0; n < r.number; ++n) QVERIFY2(limiter.take(key), qPrintable(r.name));
        const int wait = limiter.secondsUntilUnlocked(key);
        QVERIFY2(!limiter.isAllowed(key), qPrintable(r.name));

        // An empty budget waits only for one request to come back; a failures row is locked out for its lockout.
        if (r.kind == QLatin1String("budget"))
            QVERIFY2(r.lockout == 0 && wait >= 1 && wait <= (r.window + r.number - 1) / r.number, qPrintable(r.name));
        else
            QVERIFY2(r.kind == QLatin1String("failures") && wait > r.lockout - 5 && wait <= r.lockout, qPrintable(r.name));
    }
}

QTEST_GUILESS_MAIN(TestLimiterDefaults)
#include "tst_limiterdefaults.moc"
