/**
 * @file tst_reflexcontrol.cpp
 * @brief What decides what a stored reflex may do is sealed beside it: a changed plain field no longer matches.
 */

#include <QtTest>
#include <sodium.h>

#include "src/services/ReflexControl.h"

namespace rc = synapsys::services::reflexcontrol;
namespace content = synapsys::services::content;

class TestReflexControl : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void aReflexsStateRoundTrips();
    void anyChangedFieldIsNoLongerThatState();
    void aNoteOpensOnlyForItsOwnDocument();
    void aRowsNoteBindsOwnerDefinitionAndShape();
    void aNoteThatIsNotOneIsNotRead();
};

void TestReflexControl::initTestCase() {
    QVERIFY(sodium_init() >= 0);
    unsigned char key[32];
    randombytes_buf(key, sizeof(key));
    content::install(key);
    sodium_memzero(key, sizeof(key));
}

void TestReflexControl::aReflexsStateRoundTrips() {
    const std::string text = rc::ofReflex(true, 7518956672006489616ULL, false);
    const auto bytes = rc::seal("reflexes", 42, text);
    const auto opened = rc::open("reflexes", 42, bytes.data(), bytes.size());
    QVERIFY(opened.has_value());
    QCOMPARE(*opened, text);

    const auto state = rc::readReflex(*opened);
    QVERIFY(state.has_value());
    QVERIFY(state->enabled);
    QVERIFY(!state->deleted);
    QCOMPARE(state->saver, 7518956672006489616ULL);
}

void TestReflexControl::anyChangedFieldIsNoLongerThatState() {
    // What the database says after someone switches a reflex on, hands it to the owner, or brings it back.
    const std::string sealedAs = rc::ofReflex(false, 1000, true);
    QVERIFY(sealedAs != rc::ofReflex(true, 1000, true));
    QVERIFY(sealedAs != rc::ofReflex(false, 1, true));
    QVERIFY(sealedAs != rc::ofReflex(false, 1000, false));
    QCOMPARE(sealedAs, rc::ofReflex(false, 1000, true));
}

void TestReflexControl::aNoteOpensOnlyForItsOwnDocument() {
    const auto bytes = rc::seal("reflexes", 42, rc::ofReflex(true, 5, false));
    QVERIFY(rc::open("reflexes", 42, bytes.data(), bytes.size()).has_value());

    // Copied to another reflex, another collection, or altered: it does not open.
    QVERIFY(!rc::open("reflexes", 43, bytes.data(), bytes.size()).has_value());
    QVERIFY(!rc::open("reflex_posts", 42, bytes.data(), bytes.size()).has_value());
    auto altered = bytes;
    altered.back() ^= 1;
    QVERIFY(!rc::open("reflexes", 42, altered.data(), altered.size()).has_value());

    // Sealed under the name of another field (the definition's own), it is not a note either.
    const std::string text = rc::ofReflex(true, 5, false);
    const auto other = content::seal(rc::bindingOf("reflexes", 42), "sealed", text.data(), text.size());
    QVERIFY(!rc::open("reflexes", 42, other.data(), other.size()).has_value());
}

void TestReflexControl::aRowsNoteBindsOwnerDefinitionAndShape() {
    const std::string text = rc::ofRow(11, 22, 2);
    const auto bytes = rc::seal("reflex_posts", 9, text);
    const auto opened = rc::open("reflex_posts", 9, bytes.data(), bytes.size());
    QVERIFY(opened.has_value());
    QCOMPARE(*opened, text);

    // Re-owned, given another definition, or read as another shape: not what was sealed.
    QVERIFY(*opened != rc::ofRow(12, 22, 2));
    QVERIFY(*opened != rc::ofRow(11, 23, 2));
    QVERIFY(*opened != rc::ofRow(11, 22, 0));
}

void TestReflexControl::aNoteThatIsNotOneIsNotRead() {
    QVERIFY(!rc::readReflex("").has_value());
    QVERIFY(!rc::readReflex("row;o=1;d=0;v=0").has_value());
    QVERIFY(!rc::readReflex("reflex;e=2;s=5;d=0").has_value());
    QVERIFY(!rc::readReflex("reflex;e=1;s=;d=0").has_value());
    QVERIFY(!rc::readReflex("reflex;e=1;s=5x;d=0").has_value());
    QVERIFY(!rc::readReflex("reflex;e=1;s=99999999999999999999;d=0").has_value());
    QVERIFY(!rc::readReflex("reflex;e=1;s=5;d=0;extra=1").has_value());
    QVERIFY(!rc::readReflex("reflex;e=1;s=5").has_value());
    QVERIFY(rc::readReflex("reflex;e=1;s=5;d=1").has_value());
}

QTEST_MAIN(TestReflexControl)
#include "tst_reflexcontrol.moc"
