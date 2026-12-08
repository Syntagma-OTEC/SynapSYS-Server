/**
 * @file tst_framing.cpp
 * @brief Frame reassembly across arbitrary read boundaries.
 *
 * ClientConnection no longer owns the read loop: bytes arrive in whatever
 * sized pieces the driver happened to get, and everything downstream depends
 * on deserializeAt() putting them back together identically. This drives the
 * same extraction loop consumeFrames() runs, over every pathological chunking
 * worth worrying about. The frames are sealed and opened for real: what a
 * frame is, is only known once it is open.
 */

#include <QtTest>
#include "src/shared/SecureLayer.h"
#include "src/shared/SecureProtocol.h"

using synapsys::network::SecureLayer;
using synapsys::network::SecureRequest;

namespace {
    struct Frame {
        Magic    magic;
        QByteArray body;
    };

    /** @brief One session's two ends, as a client and a server agree them. */
    struct Pair {
        Pair() : client(secret(), SecureLayer::Role::Client), server(secret(), SecureLayer::Role::Server) {}
        static QByteArray secret() { return QByteArray(32, '\x5a'); }
        SecureLayer client;
        SecureLayer server;
    };

    QByteArray serialiseAll(const QVector<Frame>& frames, SecureLayer& sender) {
        QByteArray wire;
        for (const Frame& f : frames) wire += sender.sealFrame(f.magic, 0, f.body);
        return wire;
    }

    /** @brief The extraction loop from consumeFrames, over an incrementally fed buffer. */
    QVector<Frame> feed(const QByteArray& wire, const QVector<int>& chunkSizes, SecureLayer& receiver) {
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
                const QByteArray body = receiver.openFrame(req);
                out.append({ req.header.magic, body });
            }
            if (offset > 0) dataBuffer.remove(0, offset);
        }

        // Nothing may be left over: a whole number of frames went in.
        if (!dataBuffer.isEmpty()) out.append({ Magic{0xDEADBEEF}, dataBuffer });
        return out;
    }

    QVector<Frame> sampleFrames() {
        QVector<Frame> frames;
        frames << Frame{ Magic{0x00010001}, QByteArrayLiteral("short") };
        frames << Frame{ Magic{0x10040001}, QByteArray() };                       // empty body
        frames << Frame{ Magic{0x00EE0008}, QByteArray(1, '\x00') };              // one NUL
        frames << Frame{ Magic{0x00CC0003}, QByteArray(4096, 'x') };
        frames << Frame{ Magic{0x10FA0001}, QByteArray(65535, 'y') };             // spans many reads
        frames << Frame{ Magic{0x00DD0001}, QByteArrayLiteral("\xff\xfe\x00\x01 binary") };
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
    void paddingHidesHowLongABodyIs();
    void whatAFrameIsIsOnlyKnownInside();
};

void TestFraming::allAtOnce() {
    const auto expected = sampleFrames();
    Pair pair;
    const auto got = feed(serialiseAll(expected, pair.client), { 1 << 30 }, pair.server);

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::oneByteAtATime() {
    const auto expected = sampleFrames();
    Pair pair;
    const auto got = feed(serialiseAll(expected, pair.client), { 1 }, pair.server);

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::awkwardChunkSizes_data() {
    QTest::addColumn<int>("chunk");
    // Around the 4-byte header, the 24-byte nonce, their sum, and the smallest padded frame.
    for (int n : { 2, 3, 4, 5, 23, 24, 25, 27, 28, 29, 64, 127, 299, 300, 301, 1000 })
        QTest::newRow(qPrintable(QString::number(n))) << n;
}

void TestFraming::awkwardChunkSizes() {
    QFETCH(int, chunk);

    const auto expected = sampleFrames();
    Pair pair;
    const auto got = feed(serialiseAll(expected, pair.client), { chunk }, pair.server);

    QCOMPARE(got.size(), expected.size());
    for (int i = 0; i < got.size(); ++i) {
        QCOMPARE(got[i].magic, expected[i].magic);
        QCOMPARE(got[i].body,  expected[i].body);
    }
}

void TestFraming::randomSplits() {
    const auto expected = sampleFrames();
    Pair pair;
    const QByteArray wire = serialiseAll(expected, pair.client);

    // Deterministic, so a failure is reproducible.
    QRandomGenerator rng(0x57A9E1u);
    for (int trial = 0; trial < 200; ++trial) {
        QVector<int> sizes;
        for (int i = 0; i < 32; ++i) sizes << 1 + static_cast<int>(rng.bounded(700));

        // A fresh receiver each time: it expects the sequence from the start.
        SecureLayer receiver(Pair::secret(), SecureLayer::Role::Server);
        const auto got = feed(wire, sizes, receiver);

        QCOMPARE(got.size(), expected.size());
        for (int i = 0; i < got.size(); ++i) {
            QCOMPARE(got[i].magic, expected[i].magic);
            QCOMPARE(got[i].body,  expected[i].body);
        }
    }
}

void TestFraming::aPartialFrameYieldsNothingYet() {
    QVector<Frame> one;
    one << Frame{ Magic{0x00010001}, QByteArray(500, 'z') };
    Pair pair;
    const QByteArray wire = serialiseAll(one, pair.client);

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
    QCOMPARE(pair.server.openFrame(req), one[0].body);
    QCOMPARE(req.header.magic, one[0].magic);
}

void TestFraming::headerSplitAcrossReads() {
    // Two frames where the split lands inside the second one's header, the
    // case that breaks a parser which assumes a read starts on a boundary.
    Pair pair;
    const QByteArray first  = pair.client.sealFrame(Magic{0x00010001}, 0, QByteArrayLiteral("first"));
    const QByteArray second = pair.client.sealFrame(Magic{0x00020001}, 0, QByteArrayLiteral("second"));
    const QByteArray wire = first + second;

    for (int into = 1; into < SecureRequest::kHeaderSize + AEAD_NONCE_SIZE; ++into) {
        SecureLayer receiver(Pair::secret(), SecureLayer::Role::Server);
        const auto got = feed(wire, { static_cast<int>(first.size()) + into, static_cast<int>(wire.size()) }, receiver);
        QCOMPARE(got.size(), 2);
        QCOMPARE(got[0].body, QByteArrayLiteral("first"));
        QCOMPARE(got[1].body, QByteArrayLiteral("second"));
        QCOMPARE(got[1].magic, Magic{0x00020001});
    }
}

void TestFraming::paddingHidesHowLongABodyIs() {
    Pair pair;
    // Every body up to the smallest bucket comes out the same length.
    const int smallest = pair.client.sealFrame(Magic{0x00070001}, 0, QByteArray()).size();
    QCOMPARE(smallest, SecureRequest::kHeaderSize + AEAD_NONCE_SIZE + 256 + 16);
    for (int n : { 1, 17, 100, 239 })
        QCOMPARE(pair.client.sealFrame(Magic{0x00070001}, 0, QByteArray(n, 'a')).size(), smallest);

    // Then powers of two, then multiples of 64 KiB.
    using synapsys::network::frame::paddedLength;
    QCOMPARE(paddedLength(0), quint64(256));
    QCOMPARE(paddedLength(256), quint64(256));
    QCOMPARE(paddedLength(257), quint64(512));
    QCOMPARE(paddedLength(65536), quint64(65536));
    QCOMPARE(paddedLength(65537), quint64(131072));
    QCOMPARE(paddedLength(200000), quint64(4 * 65536));
}

void TestFraming::whatAFrameIsIsOnlyKnownInside() {
    Pair pair;
    QByteArray wire = pair.client.sealFrame(Magic{0x00040001}, 7, QByteArrayLiteral("{\"content\":\"hi\"}"));
    SecureRequest req;
    int consumed = 0;
    QVERIFY(SecureRequest::deserializeAt(wire, 0, req, consumed));

    // Nothing of it before opening...
    QCOMPARE(req.header.magic, Magic::None);
    QCOMPARE(req.header.status, quint8(0));
    // ...and all of it after.
    QCOMPARE(pair.server.openFrame(req), QByteArrayLiteral("{\"content\":\"hi\"}"));
    QCOMPARE(req.header.magic, Magic{0x00040001});
    QCOMPARE(req.header.status, quint8(7));

    // Out of sequence: the same frame again does not open.
    SecureRequest again;
    QVERIFY(SecureRequest::deserializeAt(wire, 0, again, consumed));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, pair.server.openFrame(again));

    // A changed bit anywhere after the length does not open either.
    SecureLayer fresh(Pair::secret(), SecureLayer::Role::Server);
    wire[wire.size() - 1] = static_cast<char>(wire[wire.size() - 1] ^ 0x01);
    QVERIFY(SecureRequest::deserializeAt(wire, 0, again, consumed));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, fresh.openFrame(again));
}

QTEST_APPLESS_MAIN(TestFraming)
#include "tst_framing.moc"
