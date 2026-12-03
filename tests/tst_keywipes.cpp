// Second Apoptosis through KeyRegistry: every holder refuses once the fire ran, in today's order, and one added
// afterwards is wiped at once. Wipes are for good, so this test has its binary to itself.

#include <QtTest>

#include <sodium.h>

#include <functional>

#include "src/security/ContentCipher.h"
#include "src/security/CredentialVerifier.h"
#include "src/security/DerivedKey.h"
#include "src/security/FieldCipher.h"
#include "src/security/KeyRegistry.h"
#include "src/security/ServerIdentity.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/utils/SecretBuffer.h"

using synapsys::security::KeyHolder;
using synapsys::security::KeyRegistry;
using synapsys::services::FieldCipher;
namespace anchor = synapsys::services::anchor;
namespace auth = synapsys::auth;
namespace content = synapsys::services::content;
namespace docseal = synapsys::services::docseal;
namespace rowseal = synapsys::services::rowseal;

namespace {

/** @brief One key holder and whether it still does its work. */
struct Holder {
    const char* name;
    std::function<bool()> works;
};

bool works(const std::function<bool()>& f) {
    try {
        return f();
    } catch (const std::exception&) {
        return false;
    }
}

/** @brief What the fake holders saw: each slot's name as its wipe ran. */
QStringList& wiped() { static QStringList w; return w; }

}

class TestKeyWipes : public QObject {
    Q_OBJECT

private slots:
    void theFireWipesEveryHolderInOrder();
};

void TestKeyWipes::theFireWipesEveryHolderInOrder() {
    QVERIFY(sodium_init() >= 0);

    // The start: the data key opens, each holder takes its key, the data key is forgotten.
    const QByteArray dataKey(32, '\x5a');
    const auto* key = reinterpret_cast<const unsigned char*>(dataKey.constData());
    FieldCipher::installDataKey(key);
    content::install(key);
    QVERIFY(auth::prepareKeys() && rowseal::prepareKeys() && docseal::prepareKeys() && anchor::prepareKeys());
    const FieldCipher cipher = FieldCipher::fromServerKey();
    synapsys::utils::SecretBuffer seed(32);
    randombytes_buf(seed.data(), 32);
    seed.setSize(32);
    synapsys::network::ServerIdentity identity(seed);
    FieldCipher::forgetDataKey();

    // A fake holder in every slot, added last slot first: the fire still takes today's order.
    const QStringList order = { "content", "fields", "credentials", "rows", "documents", "anchor", "reflexes" };
    std::vector<std::pair<KeyHolder, QString>> fakes = { { KeyHolder::Content, "content" }, { KeyHolder::Fields, "fields" },
        { KeyHolder::Credentials, "credentials" }, { KeyHolder::Rows, "rows" }, { KeyHolder::Documents, "documents" },
        { KeyHolder::Anchor, "anchor" }, { KeyHolder::Reflexes, "reflexes" } };
    std::vector<int> ids;
    for (auto it = fakes.rbegin(); it != fakes.rend(); ++it)
        ids.push_back(KeyRegistry::add(it->first, [](void* n) { wiped() << *static_cast<QString*>(n); }, &it->second));

    const std::vector<Holder> holders = {
        { "content", [] { return content::ready() && !content::seal({ "c", "i:1" }, "f", "x", 1).empty(); } },
        { "fields", [&cipher] { return cipher.usernameIndex("alice").size() == 64; } },
        { "credentials", [] { return !auth::keysWiped() && !auth::keyedVerifier(QString(32, '0'), QString(64, 'a')).isEmpty(); } },
        { "rows", [] { return rowseal::detail::mac("x").size() == 32; } },
        { "documents", [] { return docseal::detail::mac("x").size() == 32; } },
        { "anchor", [] {
              uint64_t lanes[4];
              anchor::detail::element(anchor::Store::Sql, "x", lanes);
              return (lanes[0] | lanes[1] | lanes[2] | lanes[3]) != 0;
          } },
    };
    for (const Holder& h : holders) QVERIFY2(works(h.works), h.name);

    // ConsoleController::fireSecondApoptosis: the registry, then the identity.
    KeyRegistry::wipeAll();
    identity.wipe();
    QVERIFY(KeyRegistry::fired());
    QCOMPARE(wiped(), order);
    for (const Holder& h : holders) QVERIFY2(!works(h.works), h.name);
    QVERIFY(identity.sign("x").isEmpty());

    // After the fire: a holder added is wiped at once, a key made is wiped from the start.
    QString late = QStringLiteral("late");
    ids.push_back(KeyRegistry::add(KeyHolder::Rows, [](void* n) { wiped() << *static_cast<QString*>(n); }, &late));
    QCOMPARE(wiped().last(), late);
    FieldCipher::installDataKey(key);
    synapsys::security::DerivedKey made(synapsys::security::KeyPurpose::Rows, KeyHolder::Rows);
    QVERIFY(made.wiped() && !made.prepare() && made.mac(QByteArray("x")).isEmpty());

    // The fakes point at this test's own values: gone with it.
    for (int id : ids) KeyRegistry::remove(id);
}

QTEST_GUILESS_MAIN(TestKeyWipes)
#include "tst_keywipes.moc"
