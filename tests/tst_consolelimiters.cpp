// Tests that the console's /lockouts and /unlock see every rate limiter the server holds.
// The headless console the protocol tests run takes no input, so this reads the two sources instead.

#include <QtTest>
#include <QRegularExpression>

class TestConsoleLimiters : public QObject {
    Q_OBJECT

private slots:
    void everyLimiterIsListed();

private:
    static QString source(const QString& path) {
        QFile file(QFINDTESTDATA(path));
        return file.open(QIODevice::ReadOnly | QIODevice::Text) ? QString::fromUtf8(file.readAll()) : QString();
    }
};

void TestConsoleLimiters::everyLimiterIsListed() {
    const QString services = source(QStringLiteral("../src/model/ServerServices.h"));
    const QString console = source(QStringLiteral("../src/console/ConsoleController.cpp"));
    QVERIFY(!services.isEmpty() && !console.isEmpty());

    // The members, and the rows of everyLimiter() up to the end of its body.
    QStringList members;
    for (const auto& m : QRegularExpression(QStringLiteral("RateLimiter&\\s+(\\w+);")).globalMatch(services)) members << m.captured(1);

    const qsizetype from = console.indexOf(QLatin1String("everyLimiter(model::ServerServices& s) {"));
    QVERIFY(from >= 0);
    const QString body = console.mid(from, console.indexOf(QLatin1String("\n    }\n"), from) - from);

    QStringList listed, names;
    for (const auto& m : QRegularExpression(QStringLiteral("\\{\\s*\"([^\"]+)\",\\s*&s\\.(\\w+)\\s*\\}")).globalMatch(body)) {
        names << m.captured(1);
        listed << m.captured(2);
    }

    members.sort();
    listed.sort();
    QVERIFY(members.size() >= 20);
    QCOMPARE(listed, members);
    QCOMPARE(QSet<QString>(names.cbegin(), names.cend()).size(), names.size());
}

QTEST_GUILESS_MAIN(TestConsoleLimiters)
#include "tst_consolelimiters.moc"
