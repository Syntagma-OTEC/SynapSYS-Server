// Pins every key the server derives from its data key, one vector per purpose, as today's code derives them.
// The sealed values were made once by today's seals with their own random nonces; they must keep opening.

#include <QtTest>
#include <QTemporaryDir>

#include <sodium.h>
#include <sys/stat.h>

#include "src/security/ContentCipher.h"
#include "src/security/CredentialVerifier.h"
#include "src/security/FieldCipher.h"
#include "src/security/ServerKey.h"
#include "src/security/ServerKeyStartup.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/utils/SecretBuffer.h"
#include "src/utils/dotenv.h"

using synapsys::services::FieldCipher;
using synapsys::utils::SecretBuffer;
namespace anchor = synapsys::services::anchor;
namespace auth = synapsys::auth;
namespace content = synapsys::services::content;
namespace serverkey = synapsys::services::serverkey;

namespace {

const QByteArray kDataKey(32, '\x5a');
const content::Binding kBinding{ "messages", "i:7518956672006489616" };
const QByteArray kIdentityFile = QByteArray::fromHex(
    "53594e4944540001aba4ce52a03be12ae183ff9cd7b0cd9c139fb14e7e52c6bce51f739ab8b065c228474e527725bbada69d85a697c9829ebe15fd"
    "9329210e0ca99cff7e4b9e182ee29200e14375ecd6");

QByteArray bytesOf(const SecretBuffer& b) { return QByteArray(reinterpret_cast<const char*>(b.data()), int(b.size())); }

void install(const QByteArray& key) { FieldCipher::installDataKey(reinterpret_cast<const unsigned char*>(key.constData())); }

}

class TestKeyPurposes : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void usersKeys();
    void contentKey();
    void integrityKeys();
    void credentialKeys();
    void identityKey();

private:
    QTemporaryDir dir_;
};

void TestKeyPurposes::initTestCase() {
    QVERIFY(sodium_init() >= 0);
    install(kDataKey);
    content::install(reinterpret_cast<const unsigned char*>(kDataKey.constData()));
}

void TestKeyPurposes::cleanupTestCase() {
    content::forget();
    FieldCipher::forgetDataKey();
}

void TestKeyPurposes::usersKeys() {
    // "SynUsers" 1 seal, 2 index, 3 tag; the installed key and the key handed in derive the same.
    for (const FieldCipher& cipher : { FieldCipher(kDataKey), FieldCipher::fromServerKey() }) {
        QCOMPARE(cipher.open("EkLTv2dDzxtj1UTjxqvmSGP3hqSrTNnlZiHRM1dwT0LP1hLNTz+Ft4uBiAAr", "username", 7), std::optional<QString>("alice"));
        QCOMPARE(cipher.usernameIndex("Alice"), QStringLiteral("1a793a949b0b368534da1be0b466db18348b704a8a319e7e80211d6004ff752e"));
        QCOMPARE(cipher.tag("corpus", 32).toHex(), QByteArray("91aabfaeba5655c38c6d7c217b84921a29ef75f13c52901c770e1dd00e9e3e29"));
    }
}

void TestKeyPurposes::contentKey() {
    // "SynMongo" 1.
    const QByteArray sealed = QByteArray::fromHex("0212821d7ca32a7e991b309756dad911f5ab8aea680965f94314e6e31d6772b30f0b04e7b2885f19ac4c95f32e1f");
    QCOMPARE(content::open(kBinding, "content", reinterpret_cast<const std::uint8_t*>(sealed.constData()), size_t(sealed.size())),
             std::optional<std::string>("hello"));
}

void TestKeyPurposes::integrityKeys() {
    // "SynInteg" 1 rows, 2 documents, 3 the anchor.
    QCOMPARE(synapsys::services::rowseal::detail::mac("corpus").toHex(), QByteArray("094d8da2573b8b72fca4fb462839b2df95c3e8ca949457bb7a46b86318e5f0f2"));
    QCOMPARE(QByteArray::fromStdString(synapsys::services::docseal::detail::mac("corpus")).toHex(),
             QByteArray("760187ff33dd992502f6dd563c33bf0ee2af689fdd878a3f770b3d88d2724957"));

    uint64_t lanes[4];
    anchor::detail::element(anchor::Store::Sql, "corpus", lanes);
    QCOMPARE(QList<uint64_t>(lanes, lanes + 4), QList<uint64_t>({ 14194130854643090326ULL, 8695487485316741774ULL,
                                                                   3654467509503206574ULL, 16309903708232429307ULL }));
    anchor::detail::element(anchor::Store::Mongo, "corpus", lanes);
    QCOMPARE(QList<uint64_t>(lanes, lanes + 4), QList<uint64_t>({ 9132440264940085466ULL, 16017057196327598946ULL,
                                                                   13964064009935008848ULL, 5958528643756825477ULL }));
}

void TestKeyPurposes::credentialKeys() {
    // "SynCreds" 1 verifier, 2 known-device cookie.
    QCOMPARE(auth::keyedVerifier("00112233445566778899AABBCCDDEEFF", QString(64, 'a')),
             QStringLiteral("k1:8458243bda3a2c03d15c337c51307446104d6b96a02c69f71e36ef291bac4211"));
    QCOMPARE(auth::verifier_detail::cookieMac("corpus").toHex(), QByteArray("496cd757b9a95293ba5446b36e7d2c942086433b053eb5d3b5304f8cc6717d26"));
    QCOMPARE(auth::verifier_detail::epochOf("corpus").toHex(), QByteArray("a58c14a15d64051d"));
}

void TestKeyPurposes::identityKey() {
    // "SynIdent" 1: the identity file beside a key file in a directory of this test's own.
    QVERIFY(dir_.isValid());
    QFile env(dir_.filePath(".env"));
    QVERIFY(env.open(QIODevice::WriteOnly));
    env.write("SERVER_KEY_FILE=" + QFile::encodeName(dir_.path()) + "/server.key\n");
    env.close();
    QVERIFY(dotenv::config.load(env.fileName().toStdString()));
    const std::string path = serverkey::identityFilePath();

    QCOMPARE(serverkey::privatefile::write(path, kIdentityFile.constData(), size_t(kIdentityFile.size()), serverkey::privatefile::Mode::Create),
             serverkey::privatefile::Status::Ok);
    SecretBuffer seed(32);
    QVERIFY(serverkey::identitySeedAtStart(seed));
    QCOMPARE(bytesOf(seed).toHex(), QByteArray("5ee436bc76234d63285476d6b1a5cf452063cf6f1884875ce6c575c554a192c5"));

    // Under another data key it does not open.
    install(QByteArray(32, '\x5b'));
    SecretBuffer other(32);
    QVERIFY(!serverkey::identitySeedAtStart(other));
    install(kDataKey);

    // Made afresh when missing: 80 bytes, mode 0600, the same seed when read again.
    QVERIFY(QFile::remove(QString::fromStdString(path)));
    SecretBuffer made(32), again(32);
    QVERIFY(serverkey::identitySeedAtStart(made));
    struct stat st{};
    QCOMPARE(::stat(path.c_str(), &st), 0);
    QCOMPARE(st.st_size, off_t(80));
    QCOMPARE(st.st_mode & 0777, mode_t(0600));
    QVERIFY(serverkey::identitySeedAtStart(again));
    QCOMPARE(bytesOf(again), bytesOf(made));
}

QTEST_GUILESS_MAIN(TestKeyPurposes)
#include "tst_keypurposes.moc"
