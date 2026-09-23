/**
 * @file tst_framing.cpp
 * @brief Frame reassembly across arbitrary read boundaries.
 *
 * ClientController no longer owns the read loop: bytes arrive in whatever
 * sized pieces the driver happened to get, and everything downstream depends
 * on deserializeAt() putting them back together identically. This drives the
 * same extraction loop consumeFrames() runs, over every pathological chunking
 * worth worrying about.
 */

#include <QtTest>
#include "src/network/SecureProtocol.h"

using synapsys::network::SecureRequest;

namespace {
    struct Frame {
        quint32    magic;
        QByteArray body;
    };

    QByteArray serialiseAll(const QVector<Frame>& frames) {
        QByteArray wire;
        for (const Frame& f : frames) {
            SecureRequest req;
            req.header.magic  = f.magic;
            req.header.status = 0;
            req.header.flags  = LAYER_AEAD;
            for (int i = 0; i < AEAD_NONCE_SIZE; ++i)
                req.header.nonce[i] = static_cast<unsigned char>(i + f.magic);
            req.body = f.body;
            wire += req.serialize();
        }
        return wire;
    }

    /** @brief The extraction loop from consumeFrames, over an incrementally fed buffer. */
    QVector<Frame> feed(const QByteArray& wire, const QVector<int>& chunkSizes) {
        QVector<Frame> out;
        QByteArray dataBuffer;

        int pos = 0;
        int chunk = 0;
        while (pos < wire.size()) {
            const int take = qMin(chunkSizes[chunk++ % chunkSizes.size()], wire.size() - pos);
            dataBuffer.append(wire.constData() + pos, take);
            pos += take;

            SecureRequest req;
            int offset = 0, consumed = 0;
            while (SecureRequest::deserializeAt(dataBuffer, offset, req, consumed)) {
                offset += consumed;
                out.append({ req.header.magic, req.body });
            }
            if (offset > 0) dataBuffer.remove(0, offset);
        }

        // Nothing may be left over: a whole number of frames went in.
        if (!dataBuffer.isEmpty()) out.append({ 0xDEADBEEF, dataBuffer });
        return out;
    }

    QVector<Frame> sampleFrames() {
        QVector<Frame> frames;
        frames << Frame{ 0x00010001, QByteArrayLiteral("short") };
        frames << Frame{ 0x10040001, QByteArray() };                       // empty body
        frames << Frame{ 0x00EE0008, QByteArray(1, '\x00') };              // one NUL
        frames << Frame{ 0x00CC0003, QByteArray(4096, 'x') };
        frames << Frame{ 0x10FA0001, QByteArray(65535, 'y') };             // spans many reads
        frames << Frame{ 0x00DD0001, QByteArrayLiteral("\xff\xfe\x00\x01 binary") };
        return frames;
    }
}

class TestFraming : public QObject {
    Q_OBJECT

private slots:
    void allAtOnce();
    void oneByteAtATime();
    void awkwardChunkSizes_data();
    void awkwardChunkSizes();
    void randomSplits();
    void aPartialFrameYieldsNothingYet();
    void headerSplitAcrossReads();
};

void TestFraming::allAtOnce() {
    const auto expected = sampleFrames();
    const auto got = feed(serialiseAll(expected), { 1 << 30 });

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::oneByteAtATime() {
    const auto expected = sampleFrames();
    const auto got = feed(serialiseAll(expected), { 1 });

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::awkwardChunkSizes_data() {
    QTest::addColumn<int>("chunk");
    // Around the 10-byte header, the 24-byte nonce, and their sum.
    for (int n : { 2, 3, 9, 10, 11, 23, 24, 25, 33, 34, 35, 64, 127, 1000 })
        QTest::newRow(qPrintable(QString::number(n))) << n;
}

void TestFraming::awkwardChunkSizes() {
    QFETCH(int, chunk);

    const auto expected = sampleFrames();
    const auto got = feed(serialiseAll(expected), { chunk });

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::randomSplits() {
    const auto expected = sampleFrames();
    const QByteArray wire = serialiseAll(expected);

    // Deterministic, so a failure is reproducible.
    QRandomGenerator rng(0x57A9E1u);
    for (int trial = 0; trial < 200; ++trial) {
        QVector<int> sizes;
        for (int i = 0; i < 32; ++i) sizes << 1 + static_cast<int>(rng.bounded(700));

        const auto got = feed(wire, sizes);
        QCOMPARE(got.size(), expected.size());
        for (int i = 0; i < got.size(); ++i) {
            QCOMPARE(got[i].magic, expected[i].magic);
            QCOMPARE(got[i].body,  expected[i].body);
        }
    }
}

void TestFraming::aPartialFrameYieldsNothingYet() {
    QVector<Frame> one;
    one << Frame{ 0x00010001, QByteArray(500, 'z') };
    const QByteArray wire = serialiseAll(one);

    // Every prefix short of the whole frame must produce nothing at all,
    // rather than a half-read frame with a truncated body.
    for (int cut = 0; cut < wire.size(); ++cut) {
        QByteArray partial = wire.left(cut);
        SecureRequest req;
        int consumed = 0;
        QVERIFY2(!SecureRequest::deserializeAt(partial, 0, req, consumed),
                 qPrintable(QStringLiteral("parsed a frame from only %1 of %2 bytes")
                                .arg(cut).arg(wire.size())));
    }

    SecureRequest req;
    int consumed = 0;
    QVERIFY(SecureRequest::deserializeAt(wire, 0, req, consumed));
    QCOMPARE(consumed, wire.size());
    QCOMPARE(req.body, one[0].body);
}

void TestFraming::headerSplitAcrossReads() {
    // Two frames where the split lands inside the second one's header, the
    // case that breaks a parser which assumes a read starts on a boundary.
    QVector<Frame> two;
    two << Frame{ 0x00010001, QByteArrayLiteral("first") };
    two << Frame{ 0x00020001, QByteArrayLiteral("second") };

    const QByteArray wire = serialiseAll(two);
    const int firstLen = wire.size() - (10 + AEAD_NONCE_SIZE + 6);

    for (int into = 1; into < 10 + AEAD_NONCE_SIZE; ++into) {
        const auto got = feed(wire, { firstLen + into, static_cast<int>(wire.size()) });
        QCOMPARE(got.size(), 2);
        QCOMPARE(got[0].body, two[0].body);
        QCOMPARE(got[1].body, two[1].body);
    }
}

QTEST_APPLESS_MAIN(TestFraming)
#include "tst_framing.moc"
