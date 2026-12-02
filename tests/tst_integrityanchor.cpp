/**
 * @file tst_integrityanchor.cpp
 * @brief The anchor's settling and sums: which journaled writes took a key where it is, and what a seal adds.
 *
 * A checkpoint folds into the anchor only the writes that lead from the seal
 * it has for a key to the seal there now; one that lost to another, or was
 * rolled back, is left out. Each seal adds a keyed element, so the sums are
 * the server's alone, and a MariaDB key comes back typed as it went in.
 */

#include <QtTest>
#include <sodium.h>

#include "src/security/FieldCipher.h"
#include "src/security/integrity/IntegrityAnchor.h"

using namespace synapsys::services;

namespace {
    void installKey(char fill) {
        unsigned char key[FieldCipher::kKeyBytes];
        memset(key, fill, sizeof(key));
        FieldCipher::installDataKey(key);
    }

    using Chain = std::vector<std::pair<std::string, std::string>>;

    std::vector<size_t> pathOf(const std::string& from, const std::string& to, const Chain& chain, bool* found) {
        return anchor::detail::path(from, to, chain, found);
    }
}

class TestIntegrityAnchor : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); installKey('\x44'); }
    void cleanupTestCase() { FieldCipher::forgetDataKey(); }

    void writesThatLedHereAreFolded() {
        bool found = false;
        // a -> b -> c, and the key holds c.
        QCOMPARE(pathOf("a", "c", { { "a", "b" }, { "b", "c" } }, &found), (std::vector<size_t>{ 0, 1 }));
        QVERIFY(found);
        // Nothing committed yet: the key is still where the anchor has it.
        QVERIFY(pathOf("a", "a", { { "a", "b" } }, &found).empty());
        QVERIFY(found);
        // One write lost to another on the same version: only the one that took counts.
        QCOMPARE(pathOf("a", "y", { { "a", "x" }, { "a", "y" } }, &found), (std::vector<size_t>{ 1 }));
        QVERIFY(found);
        // An insert, then a delete: from none to none, through both.
        QCOMPARE(pathOf("", "", { { "", "n" }, { "n", "" } }, &found), (std::vector<size_t>{ 0, 1 }));
        QVERIFY(found);
    }

    void aSealTheServerNeverWroteHasNoPath() {
        bool found = true;
        QVERIFY(pathOf("a", "forged", { { "a", "b" } }, &found).empty());
        QVERIFY(!found);
    }

    void aBusyKeyIsFollowedStraightThrough() {
        Chain chain;
        for (int i = 0; i < 40; ++i) chain.emplace_back(std::to_string(i), std::to_string(i + 1));
        bool found = false;
        QCOMPARE(pathOf("0", "40", chain, &found).size(), size_t{ 40 });
        QVERIFY(found);
    }

    void aKeyComesBackTypedAsItWent() {
        const std::vector<std::pair<char, std::string>> typed{ { 'u', "18446744073709551615" }, { 'i', "-5" }, { 's', "na,me" },
                                                               { 'b', std::string("\0\1x", 3) } };
        QCOMPARE(anchor::decodeSqlKey(anchor::encodeSqlKey(typed)), typed);
    }

    // Last: the wipe is for good.
    void elementsAreKeyedAndTheServersAlone() {
        uint64_t a[4], b[4], c[4];
        anchor::detail::element(anchor::Store::Sql, "seal-one", a);
        anchor::detail::element(anchor::Store::Sql, "seal-one", b);
        QVERIFY(std::equal(a, a + 4, b));
        anchor::detail::element(anchor::Store::Mongo, "seal-one", c);
        QVERIFY(!std::equal(a, a + 4, c));  // The same bytes in the other database are another element.

        installKey('\x45');
        anchor::detail::element(anchor::Store::Sql, "seal-one", c);
        QVERIFY(!std::equal(a, a + 4, c));
        installKey('\x44');

        anchor::wipeKeys();
        anchor::detail::element(anchor::Store::Sql, "seal-one", c);
        QVERIFY(c[0] == 0 && c[1] == 0 && c[2] == 0 && c[3] == 0);
    }
};

QTEST_MAIN(TestIntegrityAnchor)
#include "tst_integrityanchor.moc"
