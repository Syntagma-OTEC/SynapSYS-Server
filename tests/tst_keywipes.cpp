// Second Apoptosis as today's console runs it: the holders wiped in its order, each refusing once wiped and the rest
// still working until their turn. Wipes are for good, so this test has its binary to itself.

#include <QtTest>

#include <sodium.h>

#include <functional>

#include "src/security/ContentCipher.h"
#include "src/security/CredentialVerifier.h"
#include "src/security/FieldCipher.h"
#include "src/security/ServerIdentity.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/utils/SecretBuffer.h"

using synapsys::services::FieldCipher;
namespace anchor = synapsys::services::anchor;
namespace auth = synapsys::auth;
namespace content = synapsys::services::content;
namespace docseal = synapsys::services::docseal;
namespace rowseal = synapsys::services::rowseal;

namespace {

/** @brief One key holder: how the fire wipes it, and whether it still does its work. */
struct Holder {
    const char* name;
    std::function<void()> wipe;
    std::function<bool()> works;
};

bool works(const std::function<bool()>& f) {
    try {
        return f();
    } catch (const std::exception&) {
        return false;
    }
}

}

class TestKeyWipes : public QObject {
    Q_OBJECT

private slots:
    void theFireWipesEachHolderInTurn();
};

void TestKeyWipes::theFireWipesEachHolderInTurn() {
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

    // ConsoleController::fireSecondApoptosis, in its order; the reflex engine's own random keys need the whole server.
    const std::vector<Holder> fire = {
        { "content", [] { content::forget(); }, [] { return content::ready() && !content::seal({ "c", "i:1" }, "f", "x", 1).empty(); } },
        { "fields", [] { FieldCipher::wipeAll(); }, [&cipher] { return cipher.usernameIndex("alice").size() == 64; } },
        { "credentials", [] { auth::wipeKeys(); }, [] { return !auth::keysWiped() && !auth::keyedVerifier(QString(32, '0'), QString(64, 'a')).isEmpty(); } },
        { "rows", [] { rowseal::wipeKeys(); }, [] { return rowseal::detail::mac("x").size() == 32; } },
        { "documents", [] { docseal::wipeKeys(); }, [] { return docseal::detail::mac("x").size() == 32; } },
        { "anchor", [] { anchor::wipeKeys(); }, [] {
              uint64_t lanes[4];
              anchor::detail::element(anchor::Store::Sql, "x", lanes);
              return (lanes[0] | lanes[1] | lanes[2] | lanes[3]) != 0;
          } },
        { "identity", [&identity] { identity.wipe(); }, [&identity] { return identity.sign("x").size() == crypto_sign_BYTES; } },
    };

    for (const Holder& h : fire) QVERIFY2(works(h.works), h.name);
    for (size_t i = 0; i < fire.size(); ++i) {
        fire[i].wipe();
        QVERIFY2(!works(fire[i].works), fire[i].name);
        for (size_t j = i + 1; j < fire.size(); ++j)
            QVERIFY2(works(fire[j].works), qPrintable(QStringLiteral("%1 after %2").arg(fire[j].name, fire[i].name)));
    }
}

QTEST_GUILESS_MAIN(TestKeyWipes)
#include "tst_keywipes.moc"
