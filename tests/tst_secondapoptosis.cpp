/**
 * @file tst_secondapoptosis.cpp
 * @brief Second Apoptosis: only its code matches, and firing destroys the key file's bytes, not just its name.
 */

#include <QtTest>
#include <QTemporaryDir>
#include <QFile>
#include <sodium.h>

#include "src/security/SecondApoptosis.h"
#include "src/security/ServerKey.h"
#include "src/utils/SecretBuffer.h"
#include "src/utils/dotenv.h"

#include <sys/stat.h>
#include <unistd.h>

namespace serverkey = synapsys::services::serverkey;
namespace secondapoptosis = synapsys::services::secondapoptosis;
using serverkey::Result;
using synapsys::utils::SecretBuffer;

namespace {
bool isPrivate() { return serverkey::privatefile::isPrivate(secondapoptosis::path(), "the hash of a console code"); }
}

class TestSecondApoptosis : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void hashFileSitsBesideTheKeyFile();
    void onlyItsCodeMatches();
    void tooShortIsRefused();
    void aNewCodeReplacesTheOld();
    void damagedHashIsNotSet();
    void hashFileIsPrivate();
    void eraseOverwritesTheBytes();
    void fireRemovesKeyAndCodeAndRepeats();

private:
    static void fill(SecretBuffer& b, const char* text) {
        b.clear();
        for (const char* p = text; *p; ++p) QVERIFY(b.push(static_cast<unsigned char>(*p)));
    }
    static QByteArray read(const std::string& path) {
        QFile f(QString::fromStdString(path));
        return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
    }
    std::string keyPath() const { return (dir_.path() + "/server.key").toStdString(); }

    /** @brief A key file at keyPath() under @p passphrase. */
    void makeKeyFile(const SecretBuffer& passphrase) {
        SecretBuffer key(serverkey::kKeyBytes);
        randombytes_buf(key.data(), serverkey::kKeyBytes);
        key.setSize(serverkey::kKeyBytes);
        QCOMPARE(serverkey::create(keyPath(), passphrase, key), Result::Ok);
    }

    QTemporaryDir dir_;
};

void TestSecondApoptosis::initTestCase() {
    QVERIFY(sodium_init() >= 0);
    QVERIFY(dir_.isValid());

    // Only the key file's place: the code's file follows it.
    const QString env = dir_.path() + "/.env";
    QFile f(env);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("SERVER_KEY_FILE=" + QFile::encodeName(dir_.path()) + "/server.key\n");
    f.close();
    QVERIFY(dotenv::config.load(env.toStdString()));
}

void TestSecondApoptosis::init() {
    ::unlink(keyPath().c_str());
    ::unlink(secondapoptosis::path().c_str());
}

void TestSecondApoptosis::hashFileSitsBesideTheKeyFile() {
    QCOMPARE(QString::fromStdString(secondapoptosis::path()), dir_.path() + "/second-apoptosis");
}

void TestSecondApoptosis::onlyItsCodeMatches() {
    SecretBuffer code(64), wrong(64), empty(64);
    fill(code, "a code for the console");
    fill(wrong, "a code for the console!");

    QVERIFY(!secondapoptosis::isSet());
    QVERIFY(!secondapoptosis::matches(code));

    // A loose umask must not make it readable to anyone else.
    const mode_t previous = ::umask(000);
    QVERIFY(secondapoptosis::set(code));
    ::umask(previous);

    QVERIFY(secondapoptosis::isSet());
    QVERIFY(secondapoptosis::matches(code));
    QVERIFY(!secondapoptosis::matches(wrong));
    QVERIFY(!secondapoptosis::matches(empty));

    struct stat st{};
    QCOMPARE(::stat(secondapoptosis::path().c_str(), &st), 0);
    QCOMPARE(st.st_mode & 0777, 0600u);
    QVERIFY(!QFile::exists(QString::fromStdString(secondapoptosis::path() + ".new")));

    // Only the hash is on disk, never the code.
    QVERIFY(!read(secondapoptosis::path()).contains("a code for the console"));
}

void TestSecondApoptosis::tooShortIsRefused() {
    SecretBuffer code(64);
    fill(code, "elevenchars");
    QCOMPARE(code.size(), secondapoptosis::kMinCodeBytes - 1);
    QVERIFY(!secondapoptosis::set(code));
    QVERIFY(!secondapoptosis::isSet());
}

void TestSecondApoptosis::aNewCodeReplacesTheOld() {
    SecretBuffer first(64), second(64);
    fill(first, "the first console code");
    fill(second, "the second console code");

    QVERIFY(secondapoptosis::set(first));
    QVERIFY(secondapoptosis::set(second));
    QVERIFY(!secondapoptosis::matches(first));
    QVERIFY(secondapoptosis::matches(second));
}

void TestSecondApoptosis::damagedHashIsNotSet() {
    SecretBuffer code(64);
    fill(code, "a code for the console");

    QFile f(QString::fromStdString(secondapoptosis::path()));
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("not a hash at all");
    f.close();

    QVERIFY(!secondapoptosis::isSet());
    QVERIFY(!secondapoptosis::matches(code));

    // Too long to be one.
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(QByteArray(4096, '$'));
    f.close();
    QVERIFY(!secondapoptosis::isSet());
}

void TestSecondApoptosis::hashFileIsPrivate() {
    SecretBuffer code(64);
    fill(code, "a code for the console");
    QVERIFY(isPrivate());

    QVERIFY(secondapoptosis::set(code));
    QVERIFY(isPrivate());

    QCOMPARE(::chmod(secondapoptosis::path().c_str(), 0644), 0);
    QVERIFY(!isPrivate());

    QCOMPARE(::chmod(secondapoptosis::path().c_str(), 0600), 0);
    const std::string real = secondapoptosis::path() + ".real";
    QCOMPARE(::rename(secondapoptosis::path().c_str(), real.c_str()), 0);
    QCOMPARE(::symlink(real.c_str(), secondapoptosis::path().c_str()), 0);
    QVERIFY(!isPrivate());

    // A link is never followed.
    QVERIFY(!secondapoptosis::isSet());
    ::unlink(real.c_str());
}

void TestSecondApoptosis::eraseOverwritesTheBytes() {
    SecretBuffer pass(64), opened(serverkey::kKeyBytes);
    fill(pass, "the server passphrase");
    makeKeyFile(pass);
    const QByteArray before = read(keyPath());
    QCOMPARE(before.size(), 112);

    // A second name for the same bytes shows what is left of them once the first name is gone.
    const std::string kept = (dir_.path() + "/kept.key").toStdString();
    QCOMPARE(::link(keyPath().c_str(), kept.c_str()), 0);

    QCOMPARE(serverkey::erase(keyPath()), Result::Ok);
    QVERIFY(!QFile::exists(QString::fromStdString(keyPath())));

    const QByteArray after = read(kept);
    QCOMPARE(after.size(), 112);
    QVERIFY(after != before);
    QVERIFY(after.left(6) != QByteArray("SYNKEY"));
    QVERIFY(serverkey::unlock(kept, pass, opened) != Result::Ok);

    QCOMPARE(serverkey::erase(keyPath()), Result::Missing);
    ::unlink(kept.c_str());
}

void TestSecondApoptosis::fireRemovesKeyAndCodeAndRepeats() {
    SecretBuffer pass(64), code(64);
    fill(pass, "the server passphrase");
    fill(code, "a code for the console");
    makeKeyFile(pass);
    QVERIFY(secondapoptosis::set(code));
    const QString exports = dir_.path() + "/" + serverkey::kExportsFolder;
    QVERIFY(QDir().mkpath(exports));
    QFile left(exports + "/1-20261208-101010.zip");
    QVERIFY(left.open(QIODevice::WriteOnly) && left.write("members' data in the clear") > 0);
    left.close();

    QVERIFY(secondapoptosis::fire());
    QVERIFY(!QFileInfo::exists(exports));
    QVERIFY(!QFile::exists(QString::fromStdString(keyPath())));
    QVERIFY(!QFile::exists(QString::fromStdString(secondapoptosis::path())));
    QVERIFY(!secondapoptosis::isSet());

    // Again after a crash halfway: nothing left to do, and still done.
    QVERIFY(secondapoptosis::fire());
}

QTEST_GUILESS_MAIN(TestSecondApoptosis)
#include "tst_secondapoptosis.moc"
