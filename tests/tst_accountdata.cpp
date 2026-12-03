// Holds the account-data registry to what the server keeps: every table of a migrated schema and every table the code
// creates, every column naming an account, the foreign keys to users and the sealed tables and collections.
// Needs MariaDB: the credentials come from the .env next to SYNAPSYS_SERVER_BIN, as for the protocol tests.

#include <QtTest>
#include <QDirIterator>
#include <QRegularExpression>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <sodium.h>

#include <memory>

#include "src/security/FieldCipher.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/sql/AccountData.h"
#include "src/store/sql/UserDatabase.h"

using synapsys::services::FieldCipher;
using synapsys::services::UserDatabase;
using synapsys::store::AccountRow;
using synapsys::store::kAccountData;
using synapsys::store::OnDelete;
using synapsys::store::Store;

namespace {

QSet<QString> namesIn(Store store) {
    QSet<QString> out;
    for (const AccountRow& r : kAccountData)
        if (r.store == store) out.insert(QString::fromLatin1(r.name));
    return out;
}

const AccountRow* rowOf(const QString& table, const QString& column) {
    for (const AccountRow& r : kAccountData)
        if (r.store == Store::Sql && table == QLatin1String(r.name) && r.account && column == QLatin1String(r.account)) return &r;
    return nullptr;
}

/** @brief Every source file's text, for the names the code gives tables and collections. */
QString sources() {
    QString all;
    QDirIterator it(QFINDTESTDATA("../src"), { QStringLiteral("*.cpp"), QStringLiteral("*.h") }, QDir::Files,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        QFile f(it.next());
        if (f.open(QIODevice::ReadOnly | QIODevice::Text)) all += QString::fromUtf8(f.readAll());
    }
    return all;
}

}

class TestAccountData : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void everyTableIsListed();
    void everyColumnNamingAnAccountIsListed();
    void foreignKeysToUsersAgree();
    void sealedAsRowSealAndDocSealSay();
    void wipeRowsAreErasedTablesOnce();
    void everyCollectionIsListed();

private:
    QSqlQuery admin(const QString& sql) {
        QSqlQuery q(QSqlDatabase::database(kAdmin));
        if (!q.exec(sql)) qWarning() << q.lastError().text();
        return q;
    }

    static constexpr const char* kAdmin = "tst_accountdata_admin";
    QTemporaryDir dir_;
    QString dbName_;
    std::unique_ptr<UserDatabase> pool_;
};

void TestAccountData::initTestCase() {
    QVERIFY(sodium_init() >= 0);

    const QByteArray server = qgetenv("SYNAPSYS_SERVER_BIN");
    QFile serverEnv(QFileInfo(QString::fromLocal8Bit(server)).absolutePath() + "/.env");
    if (server.isEmpty() || !serverEnv.open(QIODevice::ReadOnly | QIODevice::Text))
        QSKIP("needs MariaDB: set SYNAPSYS_SERVER_BIN to a server with a .env naming USR_DB_USER");

    // The server's database account, on a database of this test's own, as the protocol fixture makes them.
    QHash<QString, QString> values;
    QByteArray env;
    while (!serverEnv.atEnd()) {
        const QByteArray line = serverEnv.readLine();
        if (!line.startsWith("USR_DB_") || line.startsWith("USR_DB_NAME")) continue;
        env += line;
        const QString text = QString::fromUtf8(line).trimmed();
        values.insert(text.section(QLatin1Char('='), 0, 0), text.section(QLatin1Char('='), 1));
    }
    dbName_ = QStringLiteral("synapsys_test_%1_%2").arg(QCoreApplication::applicationPid()).arg(QDateTime::currentMSecsSinceEpoch());

    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QMYSQL"), kAdmin);
    db.setHostName(values.value(QStringLiteral("USR_DB_HOST"), QStringLiteral("127.0.0.1")));
    db.setPort(values.value(QStringLiteral("USR_DB_PORT"), QStringLiteral("3306")).toInt());
    db.setUserName(values.value(QStringLiteral("USR_DB_USER")));
    db.setPassword(values.value(QStringLiteral("USR_DB_PASS")));
    QVERIFY2(db.open(), qPrintable(db.lastError().text()));
    QVERIFY(admin(QStringLiteral("CREATE DATABASE `%1`").arg(dbName_)).isActive());
    QVERIFY(admin(QStringLiteral("USE `%1`").arg(dbName_)).isActive());

    env += "USR_DB_NAME=" + dbName_.toUtf8() + "\nDB_POOL_SIZE=2\n";
    QVERIFY(dir_.isValid());
    QFile file(dir_.filePath(".env"));
    QVERIFY(file.open(QIODevice::WriteOnly) && file.write(env) == env.size());
    file.close();
    QVERIFY(QDir::setCurrent(dir_.path()));

    unsigned char key[crypto_kdf_KEYBYTES];
    randombytes_buf(key, sizeof key);
    FieldCipher::installDataKey(key);
    sodium_memzero(key, sizeof key);

    // In the server's order: the anchor's journal before anything sealed is written.
    QString why;
    QVERIFY2(synapsys::services::anchor::open(&why), qPrintable(why));
    pool_ = std::make_unique<UserDatabase>();
    QVERIFY(pool_->initializeDatabase());
}

void TestAccountData::cleanupTestCase() {
    pool_.reset();
    if (!dbName_.isEmpty()) admin(QStringLiteral("DROP DATABASE IF EXISTS `%1`").arg(dbName_));
    QSqlDatabase::removeDatabase(kAdmin);
    FieldCipher::forgetDataKey();
}

void TestAccountData::everyTableIsListed() {
    QSet<QString> tables;
    for (QSqlQuery q = admin(QStringLiteral("SHOW TABLES")); q.next();) tables.insert(q.value(0).toString());
    QVERIFY(!tables.isEmpty());
    QCOMPARE(namesIn(Store::Sql), tables);

    // And every table the code makes, the relay's coturn tables among them.
    QSet<QString> created;
    const QString text = sources();
    for (const auto& m : QRegularExpression(QStringLiteral("CREATE TABLE (?:IF NOT EXISTS )?`?(\\w+)")).globalMatch(text))
        created.insert(m.captured(1));
    QCOMPARE(namesIn(Store::Sql) + namesIn(Store::Relay), created);
}

void TestAccountData::everyColumnNamingAnAccountIsListed() {
    // A column of the shapes that hold a member's id; ids of people on linked servers are not local accounts.
    const QRegularExpression account(QStringLiteral("(^|_)(user_id|user_lo|user_hi|actor_id|maker_id|blocker_id|blocked_id)$|_by$"));
    QSqlQuery q = admin(QStringLiteral("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = '%1'").arg(dbName_));
    QSet<QString> found;
    while (q.next()) {
        const QString table = q.value(0).toString(), column = q.value(1).toString();
        found.insert(table + QLatin1Char('.') + column);
        if (!account.match(column).hasMatch() || column.startsWith(QLatin1String("remote_"))) continue;
        if (table == QLatin1String("plexus_dm_sent") && column == QLatin1String("to_user_id")) continue;  // a remote person
        QVERIFY2(rowOf(table, column), qPrintable(table + QLatin1Char('.') + column));
    }

    // Each listed column is there.
    for (const AccountRow& r : kAccountData)
        if (r.store == Store::Sql && r.account)
            QVERIFY2(found.contains(QString::fromLatin1(r.name) + QLatin1Char('.') + QLatin1String(r.account)), r.name);
}

void TestAccountData::foreignKeysToUsersAgree() {
    QSqlQuery q = admin(QStringLiteral(
        "SELECT k.TABLE_NAME, k.COLUMN_NAME, r.DELETE_RULE FROM information_schema.KEY_COLUMN_USAGE k "
        "JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA "
        "AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME "
        "WHERE k.TABLE_SCHEMA = '%1' AND k.REFERENCED_TABLE_NAME = 'users'").arg(dbName_));
    int keys = 0;
    while (q.next()) {
        ++keys;
        const QString name = q.value(0).toString() + QLatin1Char('.') + q.value(1).toString();
        const AccountRow* row = rowOf(q.value(0).toString(), q.value(1).toString());
        QVERIFY2(row, qPrintable(name));
        const QString rule = q.value(2).toString();
        QVERIFY2(rule == QLatin1String("CASCADE") || rule == QLatin1String("SET NULL"), qPrintable(name));
        QVERIFY2(row->onDelete == (rule == QLatin1String("CASCADE") ? OnDelete::Erase : OnDelete::Anonymize), qPrintable(name));
    }
    QVERIFY(keys > 0);
}

void TestAccountData::sealedAsRowSealAndDocSealSay() {
    QSet<QString> sql, mongo;
    for (const AccountRow& r : kAccountData) {
        const QString name = QString::fromLatin1(r.name);
        if (r.store == Store::Sql) QVERIFY2(r.sealed == synapsys::services::rowseal::isSealed(name), r.name);
        if (r.store == Store::Mongo) QVERIFY2(r.sealed == synapsys::services::docseal::isSealed(r.name), r.name);
        if (r.store == Store::Relay) QVERIFY2(!r.sealed, r.name);
        if (r.sealed) (r.store == Store::Sql ? sql : mongo).insert(name);
    }
    const QStringList rows = synapsys::services::rowseal::sealedTables();
    QCOMPARE(sql, QSet<QString>(rows.cbegin(), rows.cend()));

    QSet<QString> docs;
    for (const std::string& c : synapsys::services::docseal::sealedCollections()) docs.insert(QString::fromStdString(c));
    QCOMPARE(mongo, docs);
}

void TestAccountData::wipeRowsAreErasedTablesOnce() {
    QSet<QString> wiped;
    for (const AccountRow& r : kAccountData) {
        if (!r.wipe) continue;
        QVERIFY2(r.store == Store::Sql && r.onDelete == OnDelete::Erase && r.account, r.name);
        QVERIFY2(!wiped.contains(QString::fromLatin1(r.name)), r.name);
        wiped.insert(QString::fromLatin1(r.name));
        QVERIFY2(QString::fromLatin1(r.wipe).contains(QLatin1String(r.account) + QLatin1String(" = :user_id")), r.name);
    }
    QCOMPARE(wiped.size(), 19);
}

void TestAccountData::everyCollectionIsListed() {
    // Mongo has no schema to ask: every name the code indexes a database with, the two DocSeal leaves out on purpose
    // unsealed, and a count, so a collection dropped from the registry or added to the code without a row fails.
    const QSet<QString> mongo = namesIn(Store::Mongo);
    for (const auto& m : QRegularExpression(QStringLiteral("\\bdb_?\\[\\s*\"(\\w+)\"\\s*\\]")).globalMatch(sources()))
        QVERIFY2(mongo.contains(m.captured(1)), qPrintable(m.captured(1)));

    QSet<QString> unsealed;
    for (const AccountRow& r : kAccountData)
        if (r.store == Store::Mongo && !r.sealed) unsealed.insert(QString::fromLatin1(r.name));
    QCOMPARE(unsealed, (QSet<QString>{ QStringLiteral("attachment_chunks"), QStringLiteral("post_reminders") }));
    QCOMPARE(mongo.size(), 53);
}

QTEST_GUILESS_MAIN(TestAccountData)
#include "tst_accountdata.moc"
