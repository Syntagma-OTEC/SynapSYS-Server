/**
 * @file tst_contentcipher.cpp
 * @brief Sealing what people write for MongoDB: it opens only in the collection, field and document it was sealed for.
 */

#include <QtTest>
#include <sodium.h>

#include "src/security/ContentCipher.h"

namespace content = synapsys::services::content;

class TestContentCipher : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void nothingIsSealedWithoutTheKey();
    void roundTrips();
    void sealsDifferentlyEachTime();
    void opensOnlyWhereItWasSealed();
    void needsADocument();
    void alteredValueDoesNotOpen();
    void shortOrForeignBytesAreNotSealed();
    void lastFormatOpensUntilRefused();
    void forgetEndsSealingAndOpening();

private:
    const content::Binding message_{ "messages", "i:7518956672006489616" };
};

void TestContentCipher::initTestCase() {
    QVERIFY(sodium_init() >= 0);
}

void TestContentCipher::nothingIsSealedWithoutTheKey() {
    // Before install(), as in a server whose key file did not open.
    QVERIFY(!content::ready());
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, content::seal(message_, "content", "x", 1));

    unsigned char key[32];
    randombytes_buf(key, sizeof(key));
    content::install(key);
    sodium_memzero(key, sizeof(key));
    QVERIFY(content::ready());
}

void TestContentCipher::roundTrips() {
    const std::string text = "words people wrote, with ünïcödé";
    const auto sealed = content::seal(message_, "content", text.data(), text.size());
    QCOMPARE(content::versionOf(sealed.data(), sealed.size()), content::kVersion);
    QCOMPARE(sealed.size(), text.size() + 1 + 24 + 16);

    const auto opened = content::open(message_, "content", sealed.data(), sealed.size());
    QVERIFY(opened.has_value());
    QCOMPARE(*opened, text);
}

void TestContentCipher::sealsDifferentlyEachTime() {
    const auto a = content::seal(message_, "title", "same", 4);
    const auto b = content::seal(message_, "title", "same", 4);
    QVERIFY(a != b);
}

void TestContentCipher::opensOnlyWhereItWasSealed() {
    const auto sealed = content::seal(message_, "content", "moved", 5);

    // Another document, another field, another collection: none opens it.
    QVERIFY(!content::open({ "messages", "i:7518956672006489617" }, "content", sealed.data(), sealed.size()));
    QVERIFY(!content::open(message_, "invocation.args", sealed.data(), sealed.size()));
    QVERIFY(!content::open({ "doc_pages", message_.identity }, "content", sealed.data(), sealed.size()));
    QVERIFY(!content::open({ "messages", "s:7518956672006489616" }, "content", sealed.data(), sealed.size()));
    QVERIFY(content::open(message_, "content", sealed.data(), sealed.size()));

    // Keyed documents: every part of the key counts.
    const content::Binding rsvp{ "event_rsvps", "k:eventId=1;occurrence=2;userId=3" };
    const auto answer = content::seal(rsvp, "answers", "[]", 2);
    QVERIFY(!content::open({ "event_rsvps", "k:eventId=1;occurrence=2;userId=4" }, "answers", answer.data(), answer.size()));
    QVERIFY(content::open(rsvp, "answers", answer.data(), answer.size()));
}

void TestContentCipher::needsADocument() {
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, content::seal({ "messages", "" }, "content", "x", 1));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, content::seal({ "", "i:1" }, "content", "x", 1));

    const auto sealed = content::seal(message_, "content", "x", 1);
    QVERIFY(!content::open({ "messages", "" }, "content", sealed.data(), sealed.size()));
}

void TestContentCipher::alteredValueDoesNotOpen() {
    const auto sealed = content::seal(message_, "content", "untouched", 9);
    for (std::size_t at = 1; at < sealed.size(); at += 7) {
        auto copy = sealed;
        copy[at] ^= 0x01;
        QVERIFY2(!content::open(message_, "content", copy.data(), copy.size()).has_value(), qPrintable(QString::number(at)));
    }
}

void TestContentCipher::shortOrForeignBytesAreNotSealed() {
    const std::uint8_t tooShort[] = { content::kVersion, 1, 2, 3 };
    QVERIFY(!content::looksSealed(tooShort, sizeof(tooShort)));
    QVERIFY(!content::open(message_, "content", tooShort, sizeof(tooShort)).has_value());

    auto otherVersion = content::seal(message_, "content", "x", 1);
    otherVersion[0] = 0x03;
    QVERIFY(!content::looksSealed(otherVersion.data(), otherVersion.size()));
    QCOMPARE(content::versionOf(otherVersion.data(), otherVersion.size()), std::uint8_t(0));
    QVERIFY(!content::open(message_, "content", nullptr, 0).has_value());
}

void TestContentCipher::lastFormatOpensUntilRefused() {
    // Format 0x01 bound only the field, so any document opens it while it is still read.
    const auto old = content::legacy::seal("content", "from 13a", 8);
    QCOMPARE(content::versionOf(old.data(), old.size()), content::kLegacyVersion);
    QVERIFY(!content::legacyRefused());
    QVERIFY(content::open(content::Binding{}, "content", old.data(), old.size()));
    QVERIFY(!content::open(content::Binding{}, "title", old.data(), old.size()));

    // Once every value is bound, never again.
    content::refuseLegacy();
    QVERIFY(content::legacyRefused());
    QVERIFY(!content::open(content::Binding{}, "content", old.data(), old.size()));
    QVERIFY(!content::open(message_, "content", old.data(), old.size()));

    const auto current = content::seal(message_, "content", "x", 1);
    QVERIFY(content::open(message_, "content", current.data(), current.size()));
}

void TestContentCipher::forgetEndsSealingAndOpening() {
    // Last: Second Apoptosis forgets the key while the server still runs.
    const auto sealed = content::seal(message_, "content", "kept", 4);
    content::forget();

    QVERIFY(!content::ready());
    QVERIFY(!content::open(message_, "content", sealed.data(), sealed.size()));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, content::seal(message_, "content", "x", 1));
    content::forget();   // twice is harmless
}

QTEST_GUILESS_MAIN(TestContentCipher)
#include "tst_contentcipher.moc"
