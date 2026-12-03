/**
 * @file tst_serverkey.cpp
 * @brief The key file: the passphrase opens it, nothing else does, and no write is ever half done.
 */

#include <QtTest>
#include <QTemporaryDir>
#include <QFile>
#include <sodium.h>

#include "src/security/ServerKey.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/utils/SecretBuffer.h"

#include <sys/stat.h>
#include <unistd.h>

namespace serverkey = synapsys::services::serverkey;
using serverkey::Result;
using synapsys::utils::SecretBuffer;

class TestServerKey : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void opensWithItsPassphrase();
    void wrongPassphraseDoesNotOpen();
    void createNeverReplaces();
    void rewrapKeepsTheKey();
    void alteredFileDoesNotOpen();
    void wrongSizeIsDamaged();
    void missingAndLinkedFiles();
    void fileIsPrivateAndNoTempIsLeft();
    void freshWritesAreMode600();
    void secretBufferEditsWholeCharacters();
    void switchValues();

private:
    static void fill(SecretBuffer& b, const char* text) {
        b.clear();
        for (const char* p = text; *p; ++p) QVERIFY(b.push(static_cast<unsigned char>(*p)));
    }
    static void randomKey(SecretBuffer& key) {
        randombytes_buf(key.data(), serverkey::kKeyBytes);
        key.setSize(serverkey::kKeyBytes);
    }
    QString file(const char* name) const { return dir_.path() + "/" + name; }

    QTemporaryDir dir_;
};

void TestServerKey::initTestCase() {
    QVERIFY(sodium_init() >= 0);
    QVERIFY(dir_.isValid());
}

void TestServerKey::opensWithItsPassphrase() {
    SecretBuffer pass(64), key(32), opened(32);
    fill(pass, "correct horse battery");
    randomKey(key);

    const std::string path = file("a.key").toStdString();
    QCOMPARE(serverkey::create(path, pass, key), Result::Ok);
    QCOMPARE(serverkey::unlock(path, pass, opened), Result::Ok);
    QVERIFY(opened.sameAs(key));
}

void TestServerKey::wrongPassphraseDoesNotOpen() {
    SecretBuffer pass(64), wrong(64), key(32), opened(32);
    fill(pass, "correct horse battery");
    fill(wrong, "correct horse batterY");
    randomKey(key);

    const std::string path = file("b.key").toStdString();
    QCOMPARE(serverkey::create(path, pass, key), Result::Ok);
    QCOMPARE(serverkey::unlock(path, wrong, opened), Result::WrongPassphrase);
    QVERIFY(opened.empty());
}

void TestServerKey::createNeverReplaces() {
    SecretBuffer pass(64), other(64), key(32), second(32), opened(32);
    fill(pass, "first passphrase here");
    fill(other, "second passphrase here");
    randomKey(key);
    randomKey(second);

    const std::string path = file("c.key").toStdString();
    QCOMPARE(serverkey::create(path, pass, key), Result::Ok);
    QCOMPARE(serverkey::create(path, other, second), Result::Exists);
    QCOMPARE(serverkey::unlock(path, pass, opened), Result::Ok);
    QVERIFY(opened.sameAs(key));
}

void TestServerKey::rewrapKeepsTheKey() {
    SecretBuffer oldPass(64), newPass(64), key(32), opened(32);
    fill(oldPass, "the old passphrase");
    fill(newPass, "the new passphrase");
    randomKey(key);

    const std::string path = file("d.key").toStdString();
    QCOMPARE(serverkey::create(path, oldPass, key), Result::Ok);
    QCOMPARE(serverkey::rewrap(path, newPass, oldPass), Result::WrongPassphrase);
    QCOMPARE(serverkey::rewrap(path, oldPass, newPass), Result::Ok);
    QCOMPARE(serverkey::unlock(path, oldPass, opened), Result::WrongPassphrase);
    QCOMPARE(serverkey::unlock(path, newPass, opened), Result::Ok);
    QVERIFY(opened.sameAs(key));
}

void TestServerKey::alteredFileDoesNotOpen() {
    SecretBuffer pass(64), key(32), opened(32);
    fill(pass, "correct horse battery");
    randomKey(key);

    // Every region: the settings, the salt, the nonce and the sealed key.
    for (const int offset : { 9, 20, 30, 50, 80, 111 }) {
        const std::string path = file(qPrintable(QStringLiteral("e%1.key").arg(offset))).toStdString();
        QCOMPARE(serverkey::create(path, pass, key), Result::Ok);

        QFile f(QString::fromStdString(path));
        QVERIFY(f.open(QIODevice::ReadWrite));
        QByteArray bytes = f.readAll();
        bytes[offset] = static_cast<char>(bytes[offset] ^ 0x01);
        f.seek(0);
        f.write(bytes);
        f.close();

        const Result r = serverkey::unlock(path, pass, opened);
        QVERIFY2(r == Result::WrongPassphrase || r == Result::Damaged, qPrintable(QString::number(offset)));
        QVERIFY(opened.empty());
    }
}

void TestServerKey::wrongSizeIsDamaged() {
    SecretBuffer pass(64), opened(32);
    fill(pass, "correct horse battery");

    const QString path = file("f.key");
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(QByteArray(111, 'x'));
    f.close();
    QCOMPARE(serverkey::unlock(path.toStdString(), pass, opened), Result::Damaged);
}

void TestServerKey::missingAndLinkedFiles() {
    SecretBuffer pass(64), key(32), opened(32);
    fill(pass, "correct horse battery");
    randomKey(key);

    QCOMPARE(serverkey::unlock(file("none.key").toStdString(), pass, opened), Result::Missing);

    // A link is never followed, whatever it points to.
    const std::string real = file("g.key").toStdString();
    QCOMPARE(serverkey::create(real, pass, key), Result::Ok);
    const std::string link = file("link.key").toStdString();
    QCOMPARE(::symlink(real.c_str(), link.c_str()), 0);
    QCOMPARE(serverkey::unlock(link, pass, opened), Result::Unreadable);
}

void TestServerKey::fileIsPrivateAndNoTempIsLeft() {
    SecretBuffer pass(64), next(64), key(32);
    fill(pass, "correct horse battery");
    fill(next, "staple battery horse");
    randomKey(key);

    // A loose umask must not make it readable to anyone else.
    const mode_t previous = ::umask(000);
    const std::string path = file("h.key").toStdString();
    QCOMPARE(serverkey::create(path, pass, key), Result::Ok);
    QCOMPARE(serverkey::rewrap(path, pass, next), Result::Ok);
    ::umask(previous);

    struct stat st{};
    QCOMPARE(::stat(path.c_str(), &st), 0);
    QCOMPARE(st.st_mode & 0777, 0600u);
    QCOMPARE(st.st_size, 112);
    QVERIFY(!QFile::exists(QString::fromStdString(path + ".new")));
}

void TestServerKey::freshWritesAreMode600() {
    namespace pf = serverkey::privatefile;
    struct Umask { mode_t previous = ::umask(000); ~Umask() { ::umask(previous); } } loose;
    for (const auto& [mode, name] : { std::pair{ pf::Mode::Truncate, "truncate" }, std::pair{ pf::Mode::Replace, "replace" },
                                      std::pair{ pf::Mode::Create, "create" } }) {
        const std::string path = file(name).toStdString();
        QCOMPARE(pf::write(path, "secret", 6, mode), pf::Status::Ok);
        QCOMPARE(pf::write(path, "again", 5, mode), mode == pf::Mode::Create ? pf::Status::Exists : pf::Status::Ok);

        struct stat st{};
        QCOMPARE(::stat(path.c_str(), &st), 0);
        QCOMPARE(st.st_mode & 0777, 0600u);
        QVERIFY(!QFile::exists(QString::fromStdString(path + ".new")));

        // Bounded: a file larger than asked for is refused, a directory is no file.
        std::string text;
        QCOMPARE(pf::read(path, &text, 4), pf::Status::Damaged);
        QCOMPARE(pf::read(path, &text, 64), pf::Status::Ok);
        QCOMPARE(text, std::string(mode == pf::Mode::Create ? "secret" : "again"));
    }
    std::string text;
    QCOMPARE(pf::read(dir_.path().toStdString(), &text, 64), pf::Status::Damaged);
}

void TestServerKey::secretBufferEditsWholeCharacters() {
    SecretBuffer b(8);
    for (const unsigned char c : std::initializer_list<unsigned char>{ 'a', 0xC3, 0xA4, 'b' }) QVERIFY(b.push(c)); // a ä b
    QCOMPARE(b.characters(), std::size_t(3));
    b.popCharacter();
    b.popCharacter();
    QCOMPARE(b.size(), std::size_t(1));
    QCOMPARE(b.characters(), std::size_t(1));

    for (int i = 0; i < 7; ++i) QVERIFY(b.push('x'));
    QVERIFY(!b.push('y'));

    SecretBuffer other(8);
    QVERIFY(other.assign(b));
    QVERIFY(other.sameAs(b));
    other.clear();
    QVERIFY(!other.sameAs(b));
    QVERIFY(other.empty());
}

void TestServerKey::switchValues() {
    namespace apoptosis = synapsys::services::apoptosis;
    QCOMPARE(apoptosis::parse(""), std::optional<bool>(false));
    QCOMPARE(apoptosis::parse("off"), std::optional<bool>(false));
    QCOMPARE(apoptosis::parse("on"), std::optional<bool>(true));
    QCOMPARE(apoptosis::parse("1"), std::optional<bool>(true));
    QVERIFY(!apoptosis::parse("yes please").has_value());
    QVERIFY(!apoptosis::parse("ON").has_value());
}

QTEST_GUILESS_MAIN(TestServerKey)
#include "tst_serverkey.moc"
