// Which databases a server opens: a fresh one, a 1.0 ledger up to its newest, and the last ledger from before 1.0.

#include "src/store/sql/SchemaMigrations.h"

#include <QtTest>

using namespace synapsys::services;

class TestSchemaRule : public QObject {
    Q_OBJECT

private slots:
    void opens_data();
    void opens();
};

void TestSchemaRule::opens_data() {
    const int newest = schemaMigrations().back().version;
    QTest::addColumn<int>("version");
    QTest::addColumn<QString>("first");
    QTest::addColumn<bool>("opens");
    QTest::newRow("fresh") << 0 << QString() << true;
    QTest::newRow("1.0 baseline") << 1 << QString(kBaselineName) << true;
    QTest::newRow("1.0 newest") << newest << QString(kBaselineName) << true;
    QTest::newRow("1.0 newer") << newest + 1 << QString(kBaselineName) << false;
    QTest::newRow("before 1.0, last") << kLastBeforeOneZero << QStringLiteral("baseline schema") << true;
    QTest::newRow("before 1.0, folded install") << kLastBeforeOneZero << QString() << true;
    QTest::newRow("before 1.0, test week") << 32 << QStringLiteral("baseline schema") << false;
    QTest::newRow("before 1.0, newer") << kLastBeforeOneZero + 1 << QString() << false;
}

void TestSchemaRule::opens() {
    QFETCH(int, version);
    QFETCH(QString, first);
    QFETCH(bool, opens);
    QCOMPARE(schemaRefusal(version, first.toStdString()).empty(), opens);
}

QTEST_MAIN(TestSchemaRule)
#include "tst_schemarule.moc"
