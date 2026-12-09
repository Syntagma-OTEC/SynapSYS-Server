// A backup sealed to a public key: it opens with the secret key alone, whole, and refuses every change, cut or addition.
#include <QtTest>

#include "src/security/BackupSeal.h"

#include <sodium.h>

#include <QFile>
#include <QTemporaryDir>

#include <memory>

#include <fcntl.h>
#include <unistd.h>

namespace backupseal = synapsys::services::backupseal;
using synapsys::utils::SecretBuffer;

class TestBackupSeal : public QObject {
    Q_OBJECT

    QTemporaryDir dir_;
    unsigned char publicKey_[crypto_box_PUBLICKEYBYTES]{};
    std::unique_ptr<SecretBuffer> secret_;  // Made after sodium_init.
    int files_ = 0;

    QString write(const QByteArray& bytes) {
        const QString path = dir_.filePath(QString::number(++files_));
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly) || f.write(bytes) != bytes.size()) return {};
        return path;
    }

    // Runs @p step from a file holding @p in to a fresh file; @p out gets what it wrote.
    template <typename Step>
    bool through(const QByteArray& in, QByteArray& out, std::string* why, Step step) {
        const QString from = write(in);
        const QString to = dir_.filePath(QString::number(++files_));
        const int inFd = ::open(QFile::encodeName(from).constData(), O_RDONLY);
        const int outFd = ::open(QFile::encodeName(to).constData(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        const bool ok = step(inFd, outFd, why);
        ::close(inFd);
        ::close(outFd);
        QFile f(to);
        out = f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
        return ok;
    }

    QByteArray seal(const QByteArray& plain, const unsigned char* to) {
        QByteArray sealed;
        std::string why;
        through(plain, sealed, &why, [&](int in, int out, std::string* w) { return backupseal::seal(to, in, out, w); });
        return sealed;
    }

    bool open(const QByteArray& sealed, QByteArray& plain, std::string& why, const SecretBuffer& key) {
        return through(sealed, plain, &why, [&](int in, int out, std::string* w) { return backupseal::open(key, in, out, w); });
    }

    static QByteArray bytes(int size) {
        QByteArray b(size, Qt::Uninitialized);
        randombytes_buf(b.data(), std::size_t(b.size()));
        return b;
    }

private slots:
    void initTestCase() {
        QVERIFY(sodium_init() >= 0);
        QVERIFY(dir_.isValid());
        secret_ = std::make_unique<SecretBuffer>(crypto_box_SECRETKEYBYTES);
        crypto_box_keypair(publicKey_, secret_->data());
        QVERIFY(secret_->setSize(crypto_box_SECRETKEYBYTES));
    }

    void opensWholeAtEverySize_data() {
        QTest::addColumn<int>("size");
        const int record = int(backupseal::kRecordBytes);
        for (int size : { 0, 1, record - 1, record, record + 1, 3 * record + 5 }) QTest::addRow("%d", size) << size;
    }

    void opensWholeAtEverySize() {
        QFETCH(int, size);
        const QByteArray plain = bytes(size);
        const QByteArray sealed = seal(plain, publicKey_);
        QVERIFY(!sealed.isEmpty());
        if (size >= 16) QVERIFY(!sealed.contains(plain.left(16)));

        QByteArray opened;
        std::string why;
        QVERIFY2(open(sealed, opened, why, *secret_), why.c_str());
        QCOMPARE(opened, plain);
    }

    void anotherKeyOpensNothing() {
        SecretBuffer other(crypto_box_SECRETKEYBYTES);
        unsigned char otherPublic[crypto_box_PUBLICKEYBYTES];
        crypto_box_keypair(otherPublic, other.data());
        other.setSize(crypto_box_SECRETKEYBYTES);

        QByteArray opened;
        std::string why;
        QVERIFY(!open(seal(bytes(1000), publicKey_), opened, why, other));
        QCOMPARE(why, std::string("this key does not open this backup"));
        QVERIFY(opened.isEmpty());
    }

    void aChangedCutOrLengthenedBackupIsRefused() {
        const int record = int(backupseal::kRecordBytes);
        const QByteArray plain = bytes(2 * record + 100);
        const QByteArray sealed = seal(plain, publicKey_);
        QByteArray opened;
        std::string why;

        QByteArray changed = sealed;
        changed[sealed.size() / 2] = char(changed[sealed.size() / 2] ^ 1);
        QVERIFY(!open(changed, opened, why, *secret_));
        QCOMPARE(why, std::string("the backup was changed or is damaged"));

        // Cut after a whole record: what came before is real, but the end never came.
        const int head = 8 + int(crypto_box_SEALBYTES + crypto_secretstream_xchacha20poly1305_KEYBYTES)
                       + int(crypto_secretstream_xchacha20poly1305_HEADERBYTES);
        const int sealedRecord = record + int(crypto_secretstream_xchacha20poly1305_ABYTES);
        QVERIFY(!open(sealed.left(head + sealedRecord), opened, why, *secret_));
        QCOMPARE(why, std::string("the backup is cut short"));
        QVERIFY(!open(sealed.chopped(1), opened, why, *secret_));

        // Anything after the final record: inside a short last record it breaks that record, after a full one it is extra.
        QVERIFY(!open(sealed + "x", opened, why, *secret_));
        QVERIFY(!open(seal(bytes(record), publicKey_) + "x", opened, why, *secret_));
        QCOMPARE(why, std::string("the backup has data after its end"));

        // The sealed key of another backup in front of these records: they no longer belong to it.
        const QByteArray other = seal(plain, publicKey_);
        QVERIFY(!open(other.left(head) + sealed.mid(head), opened, why, *secret_));

        QVERIFY(!open(QByteArray("SYNKEY") + sealed.mid(6), opened, why, *secret_));
        QCOMPARE(why, std::string("not a sealed backup of this kind"));
    }
};

QTEST_GUILESS_MAIN(TestBackupSeal)
#include "tst_backupseal.moc"
