// Pins every server limiter's numbers under an empty .env, as data/limiter-defaults.txt holds them, and what each
// row means to RateLimiter: a failures row locks out after its number for its lockout, a budget row only refills.

#include <QtTest>

#include "src/services/RateLimiter.h"

using synapsys::services::RateLimiter;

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
    void eachRowMeansWhatItSays();
};

void TestLimiterDefaults::everyLimiterOnce() {
    const QList<Row> all = rows();
    QCOMPARE(all.size(), 20);
    QSet<QString> names;
    for (const Row& r : all) names.insert(r.name);
    QCOMPARE(names.size(), all.size());
}

void TestLimiterDefaults::eachRowMeansWhatItSays() {
    const QString key = QStringLiteral("someone");
    for (const Row& r : rows()) {
        QVERIFY2(r.number > 0 && r.window > 0 && r.keys == 50000, qPrintable(r.name));

        if (r.kind == QLatin1String("budget")) {
            QVERIFY2(r.envKey != QLatin1String("-") && r.lockout == 0 && r.longest == 0, qPrintable(r.name));
            RateLimiter budget = RateLimiter::refilling(r.number, r.window);
            for (int i = 0; i < r.number; ++i) {
                QVERIFY2(budget.isAllowed(key), qPrintable(r.name));
                budget.recordFailure(key);
            }
            // Empty, it waits only for one request to come back: its window over its number, never a lockout.
            const int wait = budget.secondsUntilUnlocked(key);
            QVERIFY2(!budget.isAllowed(key) && wait >= 1 && wait <= (r.window + r.number - 1) / r.number, qPrintable(r.name));
            continue;
        }

        QVERIFY2(r.kind == QLatin1String("failures") && r.lockout > 0 && r.longest >= r.lockout, qPrintable(r.name));
        RateLimiter failures(r.number, r.window, r.lockout);
        if (r.longest > r.lockout) failures.escalateUpTo(r.longest);
        for (int i = 0; i < r.number; ++i) {
            QVERIFY2(failures.isAllowed(key), qPrintable(r.name));
            failures.recordFailure(key);
        }
        const int wait = failures.secondsUntilUnlocked(key);
        QVERIFY2(!failures.isAllowed(key) && wait > r.lockout - 5 && wait <= r.lockout, qPrintable(r.name));
    }
}

QTEST_GUILESS_MAIN(TestLimiterDefaults)
#include "tst_limiterdefaults.moc"
