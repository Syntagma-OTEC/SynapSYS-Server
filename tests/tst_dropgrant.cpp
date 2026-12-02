/**
 * @file tst_dropgrant.cpp
 * @brief Whether a line of SHOW GRANTS lets the server's database user drop its tables.
 *
 * Read at start while SECOND_APOPTOSIS_DROP is on, to warn the operator when
 * Second Apoptosis could not drop them. A grant by pattern (synapsys\_%) is a
 * grant, and a database whose name says "drop" grants nothing.
 */

#include <QtTest>

#include "src/security/StorageEraser.h"

using synapsys::services::storageeraser::grantAllowsDrop;

class TestDropGrant : public QObject {
    Q_OBJECT

private slots:
    void grants_data() {
        QTest::addColumn<QString>("grant");
        QTest::addColumn<QString>("schema");
        QTest::addColumn<bool>("drops");

        QTest::newRow("all, by name")     << "GRANT ALL PRIVILEGES ON `synapsys`.* TO `u`@`h`" << "synapsys" << true;
        QTest::newRow("all, everything")  << "GRANT ALL PRIVILEGES ON *.* TO `u`@`h`" << "anything" << true;
        QTest::newRow("drop, by name")    << "GRANT SELECT, INSERT, DROP ON `synapsys`.* TO `u`@`h`" << "synapsys" << true;
        QTest::newRow("unquoted")         << "GRANT DROP ON synapsys.* TO u@h" << "synapsys" << true;
        QTest::newRow("pattern")          << "GRANT ALL PRIVILEGES ON `synapsys\\_test\\_%`.* TO `u`@`h`" << "synapsys_test_123_4" << true;
        QTest::newRow("pattern, doubled") << "GRANT ALL PRIVILEGES ON `synapsys\\\\_test\\\\_%`.* TO `u`@`h`" << "synapsys_test_9" << true;
        QTest::newRow("case")             << "grant all privileges on `SynapSYS`.* to `u`@`h`" << "synapsys" << true;

        QTest::newRow("another database")   << "GRANT ALL PRIVILEGES ON `synapsys_dev`.* TO `u`@`h`" << "synapsys" << false;
        QTest::newRow("pattern, not this")  << "GRANT ALL PRIVILEGES ON `synapsys\\_test\\_%`.* TO `u`@`h`" << "synapsys" << false;
        QTest::newRow("literal underscore") << "GRANT ALL PRIVILEGES ON `syn\\_x`.* TO `u`@`h`" << "synXx" << false;
        QTest::newRow("no drop")            << "GRANT SELECT, INSERT ON `synapsys`.* TO `u`@`h`" << "synapsys" << false;
        QTest::newRow("usage only")         << "GRANT USAGE ON *.* TO `u`@`h` IDENTIFIED BY PASSWORD '*X'" << "synapsys" << false;
        QTest::newRow("drop in the name")   << "GRANT SELECT ON `dropbox`.* TO `u`@`h`" << "dropbox" << false;
        QTest::newRow("one table")          << "GRANT ALL PRIVILEGES ON `synapsys`.`users` TO `u`@`h`" << "synapsys" << false;
        QTest::newRow("not a grant")        << "REVOKE ALL PRIVILEGES ON *.* FROM `u`@`h`" << "synapsys" << false;
    }

    void grants() {
        QFETCH(QString, grant);
        QFETCH(QString, schema);
        QFETCH(bool, drops);
        QCOMPARE(grantAllowsDrop(grant, schema), drops);
    }
};

QTEST_APPLESS_MAIN(TestDropGrant)
#include "tst_dropgrant.moc"
