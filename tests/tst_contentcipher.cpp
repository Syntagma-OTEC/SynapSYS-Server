/**
 * @file tst_contentcipher.cpp
 * @brief Sealing what people write for MongoDB: it opens only as the field it was sealed for, under its key.
 */

#include <QtTest>
#include <sodium.h>

#include "src/services/ContentCipher.h"

namespace content = synapsys::services::content;

class TestContentCipher : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void nothingIsSealedWithoutTheKey();
    void roundTrips();
    void sealsDifferentlyEachTime();
    void opensOnlyAsItsOwnField();
    void alteredValueDoesNotOpen();
    void shortOrForeignBytesAreNotSealed();
};

void TestContentCipher::initTestCase() {
    QVERIFY(sodium_init() >= 0);
}

void TestContentCipher::nothingIsSealedWithoutTheKey() {
    // Before install(), as in a server whose key file did not open.
    QVERIFY(!content::ready());
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, content::seal("content", "x", 1));

    unsigned char key[32];
    randombytes_buf(key, sizeof(key));
    content::install(key);
    sodium_memzero(key, sizeof(key));
    QVERIFY(content::ready());
}

void TestContentCipher::roundTrips() {
    const std::string text = "Grüße aus dem Kanal, with a newline\nand more";
    const auto sealed = content::seal("content", text.data(), text.size());
    QVERIFY(content::looksSealed(sealed.data(), sealed.size()));
    QCOMPARE(sealed.size(), text.size() + 1 + 24 + 16);

    const auto opened = content::open("content", sealed.data(), sealed.size());
    QVERIFY(opened.has_value());
    QCOMPARE(*opened, text);
}

void TestContentCipher::sealsDifferentlyEachTime() {
    const auto a = content::seal("title", "same", 4);
    const auto b = content::seal("title", "same", 4);
    QVERIFY(a != b);
}

void TestContentCipher::opensOnlyAsItsOwnField() {
    const auto sealed = content::seal("title", "secret", 6);
    QVERIFY(!content::open("content", sealed.data(), sealed.size()).has_value());
    QVERIFY(content::open("title", sealed.data(), sealed.size()).has_value());
}

void TestContentCipher::alteredValueDoesNotOpen() {
    const auto sealed = content::seal("content", "secret words", 12);
    for (std::size_t at : { std::size_t(1), std::size_t(10), std::size_t(30), sealed.size() - 1 }) {
        auto copy = sealed;
        copy[at] ^= 0x01;
        QVERIFY2(!content::open("content", copy.data(), copy.size()).has_value(), qPrintable(QString::number(at)));
    }
}

void TestContentCipher::shortOrForeignBytesAreNotSealed() {
    const std::uint8_t tooShort[40] = { content::kVersion };
    QVERIFY(!content::looksSealed(tooShort, sizeof(tooShort)));
    QVERIFY(!content::open("content", tooShort, sizeof(tooShort)).has_value());

    std::vector<std::uint8_t> otherVersion = content::seal("content", "x", 1);
    otherVersion[0] = 0x02;
    QVERIFY(!content::looksSealed(otherVersion.data(), otherVersion.size()));
    QVERIFY(!content::open("content", nullptr, 0).has_value());
}

QTEST_GUILESS_MAIN(TestContentCipher)
#include "tst_contentcipher.moc"
