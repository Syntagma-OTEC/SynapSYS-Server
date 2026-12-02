// Tests that a pooled connection goes back to the pool with nothing its borrower left behind.
// Needs MariaDB: the credentials come from the .env next to SYNAPSYS_SERVER_BIN, as for the protocol tests.

#include <QtTest>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <sodium.h>

#include <memory>

#include "src/security/FieldCipher.h"
#include "src/store/sql/UserDatabase.h"

using synapsys::services::FieldCipher;
using synapsys::services::UserDatabase;

class TestConnectionGuard : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void releaseEndsAnOpenTransaction();
    void closedConnectionIsOpenedAgain();

private:
    QTemporaryDir dir_;
    std::unique_ptr<UserDatabase> pool_;
};

void TestConnectionGuard::initTestCase() {
    QVERIFY(sodium_init() >= 0);

    const QByteArray server = qgetenv("SYNAPSYS_SERVER_BIN");
    QFile serverEnv(QFileInfo(QString::fromLocal8Bit(server)).absolutePath() + "/.env");
    if (server.isEmpty() || !serverEnv.open(QIODevice::ReadOnly | QIODevice::Text))
        QSKIP("needs MariaDB: set SYNAPSYS_SERVER_BIN to a server with a .env naming USR_DB_USER");

    // A pool of one on a database every account can open, so each acquire hands out the same connection.
    QByteArray env = "USR_DB_NAME=information_schema\nDB_POOL_SIZE=1\n";
    while (!serverEnv.atEnd()) {
        const QByteArray line = serverEnv.readLine();
        if (line.startsWith("USR_DB_") && !line.startsWith("USR_DB_NAME")) env += line;
    }

    QVERIFY(dir_.isValid());
    QFile file(dir_.filePath(".env"));
    QVERIFY(file.open(QIODevice::WriteOnly) && file.write(env) == env.size());
    file.close();
    QVERIFY(QDir::setCurrent(dir_.path()));

    unsigned char key[crypto_kdf_KEYBYTES];
    randombytes_buf(key, sizeof key);
    FieldCipher::installDataKey(key);
    sodium_memzero(key, sizeof key);

    pool_ = std::make_unique<UserDatabase>();
}

void TestConnectionGuard::cleanupTestCase() {
    pool_.reset();
    FieldCipher::forgetDataKey();
}

void TestConnectionGuard::releaseEndsAnOpenTransaction() {
    {
        auto guard = pool_->acquire();
        QVERIFY(guard.db().transaction());
    }

    auto guard = pool_->acquire();
    QSqlQuery query(guard.db());
    QVERIFY(query.exec("SELECT @@in_transaction") && query.next());
    QCOMPARE(query.value(0).toInt(), 0);
}

void TestConnectionGuard::closedConnectionIsOpenedAgain() {
    {
        auto guard = pool_->acquire();
        guard.db().close();
    }

    auto guard = pool_->acquire();
    QVERIFY(guard.db().isOpen());
    QSqlQuery query(guard.db());
    QVERIFY(query.exec("SELECT 1"));
}

QTEST_GUILESS_MAIN(TestConnectionGuard)
#include "tst_connectionguard.moc"
