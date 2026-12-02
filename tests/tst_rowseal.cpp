/**
 * @file tst_rowseal.cpp
 * @brief The seal on a MariaDB row: what it covers, and that it is the server's alone.
 *
 * A row is sealed over its table and every sealed column by name and value,
 * so a change to any of them, a value moved to another column or table, or a
 * NULL written for an empty value, is a different seal; and under another
 * data key, or once Second Apoptosis wiped the key, nothing seals at all.
 */

#include <QtTest>
#include <QTimeZone>
#include <QSqlField>
#include <QSqlRecord>
#include <sodium.h>

#include "src/security/FieldCipher.h"
#include "src/security/integrity/RowSeal.h"

using namespace synapsys::services;

namespace {
    void installKey(char fill) {
        unsigned char key[FieldCipher::kKeyBytes];
        memset(key, fill, sizeof(key));
        FieldCipher::installDataKey(key);
    }

    QSqlRecord row(const QList<QPair<QString, QVariant>>& values) {
        QSqlRecord r;
        for (const auto& [name, value] : values) {
            QSqlField f(name, value.metaType());
            f.setValue(value);
            r.append(f);
        }
        return r;
    }

    const QStringList kCols{ "role_id", "name", "permissions" };

    QByteArray sealOf(const QString& table, const QSqlRecord& r, const QStringList& cols = kCols) {
        return rowseal::detail::mac(rowseal::detail::canonical(table, cols, r));
    }
}

class TestRowSeal : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); installKey('\x11'); }
    void cleanupTestCase() { FieldCipher::forgetDataKey(); }

    void aSealIsStableAndCoversEveryColumn() {
        const QSqlRecord base = row({ {"role_id", 7}, {"name", QStringLiteral("Moderator")}, {"permissions", 12345} });
        const QByteArray seal = sealOf("roles", base);
        QCOMPARE(seal.size(), int(crypto_generichash_BYTES));
        QCOMPARE(sealOf("roles", base), seal);

        QVERIFY(sealOf("roles", row({ {"role_id", 8}, {"name", QStringLiteral("Moderator")}, {"permissions", 12345} })) != seal);
        QVERIFY(sealOf("roles", row({ {"role_id", 7}, {"name", QStringLiteral("Moderatorx")}, {"permissions", 12345} })) != seal);
        // The owner's bits, say, written into another role.
        QVERIFY(sealOf("roles", row({ {"role_id", 7}, {"name", QStringLiteral("Moderator")}, {"permissions", 12346} })) != seal);
    }

    void aRowCannotMoveToAnotherTable() {
        const QSqlRecord r = row({ {"role_id", 7}, {"name", QStringLiteral("x")}, {"permissions", 1} });
        QVERIFY(sealOf("roles", r) != sealOf("voice_rooms", r));
    }

    void nullAndEmptyAndSplitsAreTold() {
        const QSqlRecord empty = row({ {"role_id", 7}, {"name", QString("")}, {"permissions", 1} });
        QSqlRecord null = empty;
        null.setNull("name");
        QVERIFY(sealOf("roles", empty) != sealOf("roles", null));

        // "ab" + "c" and "a" + "bc" in two columns are not the same bytes.
        const QStringList two{ "a", "b" };
        QVERIFY(sealOf("t", row({ {"a", QStringLiteral("ab")}, {"b", QStringLiteral("c")} }), two)
                != sealOf("t", row({ {"a", QStringLiteral("a")}, {"b", QStringLiteral("bc")} }), two));
    }

    // A DATETIME is sealed by what it says: the zone the driver labels it with,
    // which differs between the text and the prepared read paths, does not count.
    void aTimeIsSealedByItsWallClock() {
        using rowseal::detail::valueBytes;
        const QDate d(2026, 11, 11);
        const QTime t(9, 30, 5, 120);
        const QByteArray local = valueBytes(QDateTime(d, t));
        QCOMPARE(valueBytes(QDateTime(d, t, QTimeZone::UTC)), local);
        QCOMPARE(valueBytes(QDateTime(d, t, QTimeZone::fromSecondsAheadOfUtc(3600))), local);
        QCOMPARE(local, QByteArray("\x01" "2026-11-11T09:30:05.120"));
        QVERIFY(valueBytes(QDateTime(d, t.addMSecs(1))) != local);
        QCOMPARE(valueBytes(QVariant()), QByteArray(1, '\0'));
    }

    void anotherKeyOrAWipedOneSealsNothingAlike() {
        const QSqlRecord r = row({ {"role_id", 7}, {"name", QStringLiteral("x")}, {"permissions", 1} });
        const QByteArray seal = sealOf("roles", r);
        installKey('\x22');
        QVERIFY(sealOf("roles", r) != seal);
        installKey('\x11');
        QCOMPARE(sealOf("roles", r), seal);

        // Last, as it is for good.
        QVERIFY(rowseal::prepareKeys());
        FieldCipher::forgetDataKey();
        QCOMPARE(sealOf("roles", r), seal);
        rowseal::wipeKeys();
        QVERIFY(sealOf("roles", r).isEmpty());
    }

    void onlyTheTrustedTablesAreSealed() {
        QVERIFY(rowseal::isSealed("users"));
        QVERIFY(rowseal::isSealed("user_roles"));
        QVERIFY(rowseal::isSealed("resume_chains"));
        QVERIFY(!rowseal::isSealed("dm_message_mailbox"));
        QVERIFY(!rowseal::isSealed("dm_control_mailbox"));
        QVERIFY(!rowseal::isSealed("dm_one_time_prekeys"));
        // The device list and its bookkeeping rows, since protocol 54.
        QVERIFY(rowseal::isSealed("dm_device_lists"));
        QVERIFY(rowseal::isSealed("dm_devices"));
        // The sync log, its pins and its state, since protocol 56.
        QVERIFY(rowseal::isSealed("sync_log"));
        QVERIFY(rowseal::isSealed("sync_log_pins"));
        QVERIFY(rowseal::isSealed("sync_log_state"));
        // The codes' wraps, the keyring wrap and the admit tokens, since protocol 57.
        QVERIFY(rowseal::isSealed("dm_code_wraps"));
        QVERIFY(rowseal::isSealed("dm_keyring_wrap"));
        QVERIFY(rowseal::isSealed("dm_admit_tokens"));
        // The key log's leaves, subtrees and heads, since protocol 58.
        QVERIFY(rowseal::isSealed("keylog_leaves"));
        QVERIFY(rowseal::isSealed("keylog_nodes"));
        QVERIFY(rowseal::isSealed("keylog_heads"));
        // Plexus links, their queues and the blocked servers, since protocol 59.
        QVERIFY(rowseal::isSealed("plexus_links"));
        QVERIFY(rowseal::isSealed("plexus_queue"));
        QVERIFY(rowseal::isSealed("plexus_blocked_servers"));
        // Cross-server DMs: the conversations, the item ids taken, the linked servers' heads, since protocol 60.
        QVERIFY(rowseal::isSealed("dm_remote_sessions"));
        QVERIFY(rowseal::isSealed("plexus_dm_seen"));
        QVERIFY(rowseal::isSealed("plexus_peer_heads"));
        QVERIFY(rowseal::isSealed("plexus_dm_sent"));
        QVERIFY(rowseal::isSealed("plexus_member_blocks"));
        QVERIFY(rowseal::isSealed("plexus_blocked_users"));
        QVERIFY(rowseal::isSealed("plexus_remote_profiles"));
        QVERIFY(rowseal::isSealed("plexus_profile_sent"));
        // Plexus Hubs taken part in, and which members joined them, since protocol 64.
        QVERIFY(rowseal::isSealed("plexus_hubs"));
        QVERIFY(rowseal::isSealed("plexus_hub_members"));
        QCOMPARE(rowseal::sealedTables().size(), 53);
    }
};

QTEST_APPLESS_MAIN(TestRowSeal)
#include "tst_rowseal.moc"
