// Pins every audit action key, its order and its group: stored entries and the audit page's filters read them.

#include "src/model/AuditEntry.h"

#include <QtTest>

using namespace synapsys::model;

class TestAuditActions : public QObject {
    Q_OBJECT

private slots:
    void keysOrderAndGroupsAsListed();
};

void TestAuditActions::keysOrderAndGroupsAsListed() {
    QFile file(QFINDTESTDATA("data/audit-actions.txt"));
    QVERIFY(file.open(QIODevice::ReadOnly | QIODevice::Text));
    QStringList keys;
    QHash<QString, QStringList> groups;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        const QStringList parts = line.split(QLatin1Char(' '));
        QCOMPARE(parts.size(), 2);
        keys << parts[1];
        groups[parts[0]] << parts[1];
    }

    QCOMPARE(auditActions(), keys);
    for (int i = 0; i < keys.size(); ++i) QCOMPARE(auditKey(static_cast<AuditAction>(i)), keys[i]);
    QCOMPARE(QSet<QString>(auditGroups().cbegin(), auditGroups().cend()), QSet<QString>(groups.keyBegin(), groups.keyEnd()));
    for (const QString& group : auditGroups()) QCOMPARE(auditActionsIn(group), groups.value(group));

    QStringList shown = keys;
    shown.removeIf([](const QString& key) { return key.startsWith(QLatin1String("pick.")); });
    QCOMPARE(auditActionsShownByDefault(), shown);
}

QTEST_MAIN(TestAuditActions)
#include "tst_auditactions.moc"
