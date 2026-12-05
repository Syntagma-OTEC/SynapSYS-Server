// Pins the seal flag files as today's readers take them: a file of the written shape is read and the start goes on to
// the database; anything else is "not one this server wrote". Writing them through the start needs a database, so only SealFlagFile::write is pinned.

#include <QtTest>
#include <QSqlDatabase>
#include <QTemporaryDir>

#include <unistd.h>

#include <mongocxx/client.hpp>
#include <mongocxx/uri.hpp>

#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/RowSeal.h"
#include "src/security/integrity/SealFlagFile.h"
#include "src/store/mongo/MongoInstance.h"
#include "src/utils/dotenv.h"

namespace docseal = synapsys::services::docseal;
namespace rowseal = synapsys::services::rowseal;

namespace {

const QByteArray kInstance = "0123456789abcdef0123456789abcdef";
const QString kRefused = QStringLiteral("is not one this server wrote");

}

class TestSealFiles : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void rowFlag_data();
    void rowFlag();
    void documentFlag_data();
    void documentFlag();
    void writeNeverGoesThroughAPlantedTemp();

private:
    void put(const char* name, const QByteArray& text);

    QTemporaryDir dir_;
};

void TestSealFiles::initTestCase() {
    QVERIFY(dir_.isValid());
    QFile env(dir_.filePath(".env"));
    QVERIFY(env.open(QIODevice::WriteOnly));
    env.write("SERVER_KEY_FILE=" + QFile::encodeName(dir_.path()) + "/server.key\n");
    env.close();
    QVERIFY(dotenv::config.load(env.fileName().toStdString()));
}

void TestSealFiles::put(const char* name, const QByteArray& text) {
    QFile f(dir_.filePath(QString::fromLatin1(name)));
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(f.write(text), text.size());
}

void TestSealFiles::rowFlag_data() {
    QTest::addColumn<QByteArray>("text");
    QTest::addColumn<bool>("read");
    const QByteArray head = "SynapSYS row seals v1\ninstance " + kInstance + "\n";
    QTest::newRow("written") << head + "roles role_id,name,permissions\nusers user_id,username\n" << true;
    QTest::newRow("no tables") << head << true;
    QTest::newRow("other header") << "SynapSYS row seals v2\ninstance " + kInstance + "\n" << false;
    QTest::newRow("short instance") << "SynapSYS row seals v1\ninstance " + kInstance.left(31) + "\n" << false;
    QTest::newRow("table without columns") << head + "roles\n" << false;
}

void TestSealFiles::rowFlag() {
    QFETCH(QByteArray, text);
    QFETCH(bool, read);
    put(rowseal::flagFileName(), text);

    // No server_settings line: the start compares instances without asking the database, and stops there.
    QSqlDatabase none;
    QString why;
    QVERIFY(!rowseal::startSeals(none, false, &why));
    QCOMPARE(why.contains(kRefused), !read);
    if (read) QVERIFY2(why.contains(QStringLiteral("is not the one this server sealed")), qPrintable(why));
}

void TestSealFiles::documentFlag_data() {
    QTest::addColumn<QByteArray>("text");
    QTest::addColumn<bool>("read");
    const QByteArray head = "SynapSYS document seals v1\ninstance " + kInstance + "\n";
    QTest::newRow("written") << head + "channels loose= hashed=name\nmessages loose=edited,pinned hashed=\n" << true;
    QTest::newRow("no collections") << head << true;
    QTest::newRow("other header") << "SynapSYS document seals v2\ninstance " + kInstance + "\n" << false;
    QTest::newRow("short instance") << "SynapSYS document seals v1\ninstance " + kInstance.left(31) + "\n" << false;
    QTest::newRow("no hashed list") << head + "channels loose=name\n" << false;
    QTest::newRow("unnamed list") << head + "channels name hashed=\n" << false;
}

void TestSealFiles::documentFlag() {
    QFETCH(QByteArray, text);
    QFETCH(bool, read);
    put(docseal::flagFileName(), text);

    // A server nobody answers at: a file that was read goes on to ask it, and that fails at once.
    synapsys::services::mongoInstance();
    mongocxx::client client{ mongocxx::uri{ "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=200&connectTimeoutMS=200" } };
    mongocxx::database db = client["synapsys_sealfiles"];
    QString why;
    QVERIFY(!docseal::startSeals(db, false, &why));
    QCOMPARE(why.contains(kRefused), !read);
    if (read) QVERIFY2(why.contains(QStringLiteral("MongoDB failed")), qPrintable(why));
}

void TestSealFiles::writeNeverGoesThroughAPlantedTemp() {
    // A hard link left at the temp name: the flag is written to a temp of its own, the linked file stays as it was.
    put("victim", "keep");
    const synapsys::security::SealFlagFile flag("probe.flag", "probe v1");
    QCOMPARE(::link(qPrintable(dir_.filePath("victim")), qPrintable(dir_.filePath("probe.flag.new"))), 0);
    QVERIFY(flag.write(kInstance.toStdString(), { "line" }));

    QFile victim(dir_.filePath("victim"));
    QVERIFY(victim.open(QIODevice::ReadOnly));
    QCOMPARE(victim.readAll(), QByteArray("keep"));
    std::string instance;
    std::vector<std::string> lines;
    bool found = false;
    QVERIFY(flag.read(&instance, &lines, &found) && found);
    QCOMPARE(lines, std::vector<std::string>{ "line" });
}

QTEST_GUILESS_MAIN(TestSealFiles)
#include "tst_sealfiles.moc"
