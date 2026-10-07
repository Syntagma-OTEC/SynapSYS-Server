/**
 * @file tst_gifsanitizer.cpp
 * @brief GifSanitizer: what it keeps, what it drops, and that nothing it is fed gets past it.
 *
 * Every GIF a user uploads as an avatar or a banner goes through this
 * before anyone else's client sees it, and nothing decodes it here. So the
 * walker is fed what a hostile upload would be: truncations at every byte,
 * frames outside the screen, bad code sizes, mutated files. None may be
 * accepted that is not whole, and none may read past the end.
 */

#include <QtTest>
#include <QBuffer>
#include <QImageReader>
#include <QRandomGenerator>

#include "src/utils/GifSanitizer.h"

using synapsys::gif::sanitize;

namespace {
    QByteArray le16(int v) {
        QByteArray b(2, '\0');
        b[0] = char(v & 0xFF);
        b[1] = char((v >> 8) & 0xFF);
        return b;
    }

    /** @brief Header, logical screen and a two-colour global table. */
    QByteArray header(int w, int h) {
        QByteArray d("GIF89a");
        d += le16(w) + le16(h);
        d += char(0x80);                 // a global table of two colours
        d += '\0'; d += '\0';
        d += QByteArray("\xFF\xFF\xFF\x00\x00\x00", 6);
        return d;
    }

    QByteArray gce() { return QByteArray("\x21\xF9\x04\x01\x0A\x00\x00\x00", 8); }

    /** @brief A 1x1 frame at (x, y), with its real LZW data. */
    QByteArray frame(int x = 0, int y = 0, int w = 1, int h = 1, char minCode = 2) {
        QByteArray d(1, '\x2C');
        d += le16(x) + le16(y) + le16(w) + le16(h);
        d += '\0';
        d += minCode;
        d += QByteArray("\x02\x44\x01\x00", 4);
        return d;
    }

    QByteArray loop(int count) { return QByteArray("\x21\xFF\x0BNETSCAPE2.0\x03\x01", 16) + le16(count) + QByteArray(1, '\0'); }

    QByteArray trailer() { return QByteArray(1, '\x3B'); }

    QImage decode(const QByteArray& gif) {
        QByteArray copy = gif;
        QBuffer buffer(&copy);
        buffer.open(QIODevice::ReadOnly);
        QImageReader reader(&buffer, "gif");
        reader.setAutoDetectImageFormat(false);
        return reader.read();
    }
}

class TestGifSanitizer : public QObject {
    Q_OBJECT
private slots:
    void aWholeGifPassesAndStillDecodes() {
        const QByteArray in = header(1, 1) + gce() + frame() + trailer();
        QByteArray out;
        QVERIFY(sanitize(in, 256, 256, out));
        QCOMPARE(out, in);
        QCOMPARE(decode(out).size(), QSize(1, 1));
    }

    void anOlderGifComesOutAsTheCurrentKind() {
        QByteArray in = header(1, 1) + frame() + trailer();
        in.replace(0, 6, "GIF87a");
        QByteArray out;
        QVERIFY(sanitize(in, 256, 256, out));
        QVERIFY(out.startsWith("GIF89a"));
    }

    void commentsOtherBlocksAndTrailingBytesAreLeftBehind() {
        const QByteArray comment = QByteArray("\x21\xFE", 2) + char(11) + "hello there" + QByteArray(1, '\0');
        const QByteArray other = QByteArray("\x21\xFF\x0B", 3) + "XMP DataXMP" + char(5) + "track" + QByteArray(1, '\0');
        const QByteArray text = QByteArray("\x21\x01", 2) + char(12) + QByteArray(12, 'a') + char(3) + "abc" + QByteArray(1, '\0');
        const QByteArray in = header(4, 4) + comment + other + gce() + text + frame(1, 1) + comment + trailer() + "junk after the end";
        QByteArray out;

        QVERIFY(sanitize(in, 256, 256, out));
        QVERIFY(!out.contains("hello there"));
        QVERIFY(!out.contains("XMP"));
        QVERIFY(!out.contains("track"));
        QVERIFY(!out.contains("junk"));
        QCOMPARE(out, header(4, 4) + gce() + frame(1, 1) + trailer());
        QVERIFY(!decode(out).isNull());
    }

    void theLoopCountIsKeptOnce() {
        const QByteArray in = header(1, 1) + loop(3) + loop(7) + gce() + frame() + gce() + frame() + trailer();
        QByteArray out;
        QVERIFY(sanitize(in, 256, 256, out));
        QCOMPARE(out.count("NETSCAPE2.0"), 1);
        QVERIFY(out.contains(loop(3)));

        QByteArray copy = out;
        QBuffer buffer(&copy);
        buffer.open(QIODevice::ReadOnly);
        QImageReader reader(&buffer, "gif");
        QCOMPARE(reader.imageCount(), 2);
    }

    void aScreenPastTheLimitIsRefused() {
        QByteArray out;
        QVERIFY(!sanitize(header(257, 10) + frame() + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(10, 257) + frame() + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(0, 10) + frame() + trailer(), 256, 256, out));
        QVERIFY(sanitize(header(600, 240) + frame() + trailer(), 600, 240, out));
    }

    void aFrameOutsideTheScreenIsRefused() {
        QByteArray out;
        QVERIFY(!sanitize(header(4, 4) + frame(4, 0) + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(4, 4) + frame(0, 3, 1, 2) + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(4, 4) + frame(0, 0, 0, 1) + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(4, 4) + frame(65535, 65535, 1, 1) + trailer(), 256, 256, out));
        QVERIFY(sanitize(header(4, 4) + frame(3, 3) + trailer(), 256, 256, out));
    }

    void anImpossibleCodeSizeIsRefused() {
        QByteArray out;
        QVERIFY(!sanitize(header(1, 1) + frame(0, 0, 1, 1, 1) + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(1, 1) + frame(0, 0, 1, 1, 9) + trailer(), 256, 256, out));
    }

    void noFramesOrAStrayByteIsRefused() {
        QByteArray out;
        QVERIFY(!sanitize(header(1, 1) + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(1, 1) + frame() + "\x99" + trailer(), 256, 256, out));
        QVERIFY(!sanitize(QByteArray("\x89PNG\r\n\x1a\n") + QByteArray(64, 'x'), 256, 256, out));
        QVERIFY(!sanitize(QByteArray(), 256, 256, out));
    }

    void framesPastTheLimitAreRefused() {
        QByteArray body;
        for (int i = 0; i < synapsys::gif::kMaxFrames; ++i) body += gce() + frame();
        QByteArray out;
        QVERIFY(sanitize(header(1, 1) + body + trailer(), 256, 256, out));
        QVERIFY(!sanitize(header(1, 1) + body + gce() + frame() + trailer(), 256, 256, out));
    }

    void everyTruncationIsRefused() {
        const QByteArray whole = header(2, 2) + loop(0) + gce() + frame() + gce() + frame(1, 1) + trailer();
        for (qsizetype n = 0; n < whole.size(); ++n) {
            QByteArray out("untouched");
            QVERIFY2(!sanitize(whole.left(n), 256, 256, out), qPrintable(QString::number(n)));
            QCOMPARE(out, QByteArray("untouched"));
        }
    }

    void mutatedFilesNeverReadPastTheEndOrGrow() {
        const QByteArray whole = header(3, 3) + loop(0) + gce() + frame() + gce() + frame(2, 2) + trailer();
        QRandomGenerator rng(20261005);

        for (int round = 0; round < 20000; ++round) {
            QByteArray in = whole;
            const int edits = 1 + rng.bounded(4);
            for (int e = 0; e < edits; ++e) {
                const int kind = rng.bounded(3);
                const int at = rng.bounded(int(in.size()));
                if (kind == 0) in[at] = char(rng.bounded(256));
                else if (kind == 1) in.remove(at, 1 + rng.bounded(3));
                else in.insert(at, char(rng.bounded(256)));
                if (in.size() < 2) in = whole;
            }

            QByteArray out;
            if (sanitize(in, 256, 256, out)) {
                QVERIFY(out.size() <= in.size());
                QVERIFY(out.startsWith("GIF89a"));
                QVERIFY(out.endsWith('\x3B'));
            }
        }
    }
};

QTEST_MAIN(TestGifSanitizer)
#include "tst_gifsanitizer.moc"
