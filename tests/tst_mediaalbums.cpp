// Tests that a media channel's albums leave memory only once their rows have left the database.
// Needs MariaDB: the credentials come from the .env next to SYNAPSYS_SERVER_BIN, as for the protocol tests.

#include <QtTest>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <sodium.h>

#include <memory>

#include "src/security/FieldCipher.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/services/MediaAlbums.h"
#include "src/store/sql/UserDatabase.h"

using synapsys::services::FieldCipher;
using synapsys::services::MediaAlbums;
using synapsys::services::UserDatabase;

class TestMediaAlbums : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void aFailedDeleteKeepsTheAlbums();

private:
    bool admin(const QString& sql) {
        QSqlQuery q(QSqlDatabase::database(kAdmin));
        return q.exec(sql);
    }

    static constexpr const char* kAdmin = "tst_mediaalbums_admin";
    QTemporaryDir dir_;
    QString dbName_;
    std::unique_ptr<UserDatabase> pool_;
    std::unique_ptr<MediaAlbums> albums_;
};

void TestMediaAlbums::initTestCase() {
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
    QVERIFY(admin(QStringLiteral("CREATE DATABASE `%1`").arg(dbName_)) && admin(QStringLiteral("USE `%1`").arg(dbName_)));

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
    albums_ = std::make_unique<MediaAlbums>(*pool_);
}

void TestMediaAlbums::cleanupTestCase() {
    albums_.reset();
    pool_.reset();
    if (!dbName_.isEmpty()) admin(QStringLiteral("DROP DATABASE IF EXISTS `%1`").arg(dbName_));
    QSqlDatabase::removeDatabase(kAdmin);
    FieldCipher::forgetDataKey();
}

void TestMediaAlbums::aFailedDeleteKeepsTheAlbums() {
    uint64_t made = 0;
    QCOMPARE(albums_->create(5, QStringLiteral("Trip"), 1, {}, &made), QString());
    QVERIFY(made != 0);

    // The table away, so the delete fails: the album stays, in memory as in the database.
    QVERIFY(admin(QStringLiteral("RENAME TABLE media_albums TO media_albums_away")));
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("a gone channel's albums were not removed")));
    albums_->removeChannels({ 5 });
    QCOMPARE(albums_->albumIdsIn({ 5 }), std::vector<uint64_t>{ made });

    // Back: now both go.
    QVERIFY(admin(QStringLiteral("RENAME TABLE media_albums_away TO media_albums")));
    albums_->removeChannels({ 5 });
    QVERIFY(albums_->albumIdsIn({ 5 }).empty());

    QSqlQuery rows(QSqlDatabase::database(kAdmin));
    QVERIFY(rows.exec(QStringLiteral("SELECT COUNT(*) FROM media_albums WHERE channel_id = 5")) && rows.next());
    QCOMPARE(rows.value(0).toInt(), 0);
}

QTEST_GUILESS_MAIN(TestMediaAlbums)
#include "tst_mediaalbums.moc"
