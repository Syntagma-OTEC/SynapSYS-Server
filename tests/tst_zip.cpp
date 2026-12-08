/** @file tst_zip.cpp @brief The shared zip writer: the CRC, entries read back, streamed entries, and the ZIP64 end records. */

#include <QBuffer>
#include <QtTest>

#include "src/shared/Zip.h"

using namespace synapsys::zip;

class TestZip : public QObject {
    Q_OBJECT

private slots:
    void crcMatchesTheCheckValue();
    void entriesReadBack();
    void streamedEntryEqualsOneAdd();
    void manyEntriesUseTheZip64End();
    void refusesWhatItDidNotWrite();
};

namespace {
    QByteArray bytesAt(QBuffer& in, const ZipEntry& e) {
        in.seek(qint64(e.dataOffset));
        return in.read(qint64(e.size));
    }
}

void TestZip::crcMatchesTheCheckValue() {
    const QByteArray check("123456789");
    QCOMPARE(crc32(check.constData(), check.size()), 0xCBF43926u);
    QCOMPARE(crc32(check.constData() + 4, 5, crc32(check.constData(), 4)), 0xCBF43926u);
}

void TestZip::entriesReadBack() {
    QBuffer out;
    out.open(QIODevice::ReadWrite);
    ZipWriter zip(out, QDateTime(QDate(2026, 12, 8), QTime(10, 30, 4)));
    QVERIFY(zip.add(QStringLiteral("README.html"), "<p>hello</p>"));
    QVERIFY(zip.add(QStringLiteral("data/ä.json"), QByteArray()));
    QVERIFY(zip.add(QStringLiteral("data/b.json"), QByteArray(70000, 'x')));
    QVERIFY(zip.finish());

    const auto entries = zipEntries(out);
    QVERIFY(entries);
    QCOMPARE(entries->size(), 3);
    QCOMPARE(entries->at(0).name, QStringLiteral("README.html"));
    QCOMPARE(entries->at(1).name, QStringLiteral("data/ä.json"));
    QCOMPARE(bytesAt(out, entries->at(0)), QByteArray("<p>hello</p>"));
    QCOMPARE(entries->at(1).size, quint64(0));
    QCOMPARE(bytesAt(out, entries->at(2)), QByteArray(70000, 'x'));
    QCOMPARE(entries->at(2).crc, crc32(QByteArray(70000, 'x').constData(), 70000));
}

void TestZip::streamedEntryEqualsOneAdd() {
    const QDateTime when(QDate(2026, 1, 2), QTime(3, 4, 6));
    QBuffer a, b;
    a.open(QIODevice::ReadWrite);
    b.open(QIODevice::ReadWrite);
    ZipWriter one(a, when), parts(b, when);
    QVERIFY(one.add(QStringLiteral("x.json"), "[1,2,3]"));
    QVERIFY(one.finish());
    QVERIFY(parts.begin(QStringLiteral("x.json")));
    QVERIFY(!parts.begin(QStringLiteral("y.json")));
    QVERIFY(parts.write("[1,") && parts.write("2,") && parts.write("3]"));
    QVERIFY(!parts.finish());
    QVERIFY(parts.end());
    QVERIFY(parts.finish());
    QCOMPARE(b.data(), a.data());
}

void TestZip::manyEntriesUseTheZip64End() {
    QBuffer out;
    out.open(QIODevice::ReadWrite);
    ZipWriter zip(out);
    const int count = 0x10000;
    for (int i = 0; i < count; ++i) QVERIFY(zip.add(QString::number(i), QByteArray::number(i)));
    QVERIFY(zip.finish());

    const QByteArray& all = out.data();
    QVERIFY(all.contains(QByteArray::fromHex("504b0606")));
    const auto entries = zipEntries(out);
    QVERIFY(entries);
    QCOMPARE(entries->size(), count);
    QCOMPARE(bytesAt(out, entries->last()), QByteArray::number(count - 1));
}

void TestZip::refusesWhatItDidNotWrite() {
    QBuffer junk;
    junk.setData(QByteArray(100, 'z'));
    junk.open(QIODevice::ReadOnly);
    QVERIFY(!zipEntries(junk));

    QBuffer out;
    out.open(QIODevice::ReadWrite);
    ZipWriter zip(out);
    QVERIFY(zip.add(QStringLiteral("a"), "abc"));
    QVERIFY(zip.finish());
    QByteArray cut = out.data();
    cut[cut.size() - 22 + 16] = '\x7f';   // the directory's start pointed past the end
    QBuffer broken(&cut);
    broken.open(QIODevice::ReadOnly);
    QVERIFY(!zipEntries(broken));
}

QTEST_GUILESS_MAIN(TestZip)
#include "tst_zip.moc"
