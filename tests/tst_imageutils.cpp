/**
 * @file tst_imageutils.cpp
 * @brief ImageUtils: every PNG comes back as one of the server's own, shrunk as it was, and nothing else gets in.
 *
 * Every still avatar, banner, emoji and sticker a user uploads is decoded
 * here before anyone else's client sees it. So it is fed PNGs of every kind,
 * sizes on each side of the limits, other formats, and damaged and mutated
 * files; what it writes is read back with Qt's decoder, which shares no code
 * with it.
 */

#include <QtTest>
#include <QBuffer>
#include <QImage>
#include <QImageReader>
#include <QRandomGenerator>
#include <QTemporaryDir>

#include "src/utils/ImageUtils.h"

namespace {
    QByteArray encode(const QImage& image, const char* format = "PNG") {
        QByteArray bytes;
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::WriteOnly);
        image.save(&buffer, format);
        return bytes;
    }

    QString base64Png(const QImage& image) { return QString::fromLatin1(encode(image).toBase64()); }

    /** @brief What the server wrote, read back by Qt; null if it is not a PNG. */
    QImage decode(const QString& base64) {
        QByteArray bytes = QByteArray::fromBase64(base64.toLatin1());
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::ReadOnly);
        QImageReader reader(&buffer, "png");
        reader.setAutoDetectImageFormat(false);
        return reader.read().convertToFormat(QImage::Format_ARGB32);
    }

    QImage filled(int w, int h, QImage::Format format, QRgb colour) {
        QImage image(w, h, QImage::Format_ARGB32);
        image.fill(colour);
        return image.convertToFormat(format);
    }

    /** @brief A picture with something in every pixel, for checking nothing is lost. */
    QImage pattern(int w, int h) {
        QImage image(w, h, QImage::Format_ARGB32);
        for (int y = 0; y < h; ++y)
            for (int x = 0; x < w; ++x)
                image.setPixel(x, y, qRgba((x * 37) & 0xFF, (y * 53) & 0xFF, ((x + y) * 11) & 0xFF, 0xFF));
        return image;
    }
}

class TestImageUtils : public QObject {
    Q_OBJECT
private slots:
    void aPngOfEveryKindComesBackAsTheSamePicture_data() {
        QTest::addColumn<int>("format");
        QTest::newRow("rgb") << int(QImage::Format_RGB32);
        QTest::newRow("rgba") << int(QImage::Format_ARGB32);
        QTest::newRow("gray") << int(QImage::Format_Grayscale8);
        QTest::newRow("palette") << int(QImage::Format_Indexed8);
        QTest::newRow("rgba 16-bit") << int(QImage::Format_RGBA64);
        QTest::newRow("gray 16-bit") << int(QImage::Format_Grayscale16);
        QTest::newRow("mono") << int(QImage::Format_Mono);
    }

    void aPngOfEveryKindComesBackAsTheSamePicture() {
        QFETCH(int, format);

        const QImage source = filled(40, 30, QImage::Format(format), qRgba(0, 0, 0, 255));
        QString out;
        QVERIFY(normalizeAvatarBase64(base64Png(source), out));

        const QImage back = decode(out);
        QVERIFY(!back.isNull());
        QCOMPARE(back.size(), QSize(40, 30));
        QCOMPARE(back.pixel(7, 11), source.convertToFormat(QImage::Format_ARGB32).pixel(7, 11));
    }

    void aSmallPictureKeepsEveryPixel() {
        const QImage source = pattern(64, 48);
        QString out;
        QVERIFY(normalizeAvatarBase64(base64Png(source), out));
        const QImage back = decode(out);
        QCOMPARE(back.size(), source.size());
        for (int y = 0; y < source.height(); ++y)
            for (int x = 0; x < source.width(); ++x)
                QVERIFY2(back.pixel(x, y) == source.pixel(x, y),
                         qPrintable(QStringLiteral("(%1,%2) %3 != %4").arg(x).arg(y)
                                        .arg(back.pixel(x, y), 8, 16).arg(source.pixel(x, y), 8, 16)));
    }

    void transparencyIsKept() {
        QImage source(2, 1, QImage::Format_ARGB32);
        source.setPixel(0, 0, qRgba(255, 0, 0, 255));
        source.setPixel(1, 0, qRgba(0, 0, 255, 0));
        QString out;
        QVERIFY(normalizeExpressionBase64(base64Png(source), 64, out));

        const QImage back = decode(out);
        QCOMPARE(qAlpha(back.pixel(0, 0)), 255);
        QCOMPARE(qAlpha(back.pixel(1, 0)), 0);
    }

    void aLargePictureIsShrunkToFitKeepingItsShape_data() {
        QTest::addColumn<int>("kind");
        QTest::addColumn<QSize>("in");
        QTest::addColumn<QSize>("out");
        QTest::newRow("avatar, wide") << 0 << QSize(1000, 500) << QSize(256, 128);
        QTest::newRow("avatar, tall") << 0 << QSize(300, 2048) << QSize(37, 256);
        QTest::newRow("avatar, square") << 0 << QSize(2048, 2048) << QSize(256, 256);
        QTest::newRow("banner, wide") << 1 << QSize(1200, 300) << QSize(600, 150);
        QTest::newRow("banner, its shape") << 1 << QSize(1500, 600) << QSize(600, 240);
        QTest::newRow("banner, tall") << 1 << QSize(500, 1000) << QSize(120, 240);
        QTest::newRow("emoji") << 2 << QSize(512, 300) << QSize(128, 75);
        QTest::newRow("a line") << 0 << QSize(2000, 1) << QSize(256, 1);
    }

    void aLargePictureIsShrunkToFitKeepingItsShape() {
        QFETCH(int, kind);
        QFETCH(QSize, in);
        QFETCH(QSize, out);

        const QString upload = base64Png(filled(in.width(), in.height(), QImage::Format_RGB32, qRgb(10, 200, 30)));
        QString stored;
        const bool ok = kind == 0 ? normalizeAvatarBase64(upload, stored)
                      : kind == 1 ? normalizeBannerBase64(upload, stored)
                                  : normalizeExpressionBase64(upload, 128, stored);
        QVERIFY(ok);

        const QImage back = decode(stored);
        QCOMPARE(back.size(), out);
        QCOMPARE(back.pixel(back.width() / 2, back.height() / 2), qRgb(10, 200, 30));
    }

    void sizesAreRoundedAsBefore() {
        // The sizes Qt's own scaling gave, so pictures stored before and after look alike.
        QRandomGenerator rng(20261030);
        for (int i = 0; i < 120; ++i) {
            const QSize in(rng.bounded(257, 2049), rng.bounded(1, 2049));
            const QSize expected = in.scaled(256, 256, Qt::KeepAspectRatio).expandedTo(QSize(1, 1));

            QString stored;
            QVERIFY(normalizeAvatarBase64(base64Png(filled(in.width(), in.height(), QImage::Format_RGB32, 0xFF000000)), stored));
            QCOMPARE(decode(stored).size(), expected);
        }
    }

    void shrinkingAverages() {
        QImage source(4, 2, QImage::Format_ARGB32);
        source.fill(qRgb(0, 0, 0));
        for (int y = 0; y < 2; ++y)
            for (int x = 0; x < 2; ++x) source.setPixel(x, y, qRgb(200, 100, 0));

        // Blown up to 400x200 (left half orange, right half black), then shrunk to 2x1.
        QString stored;
        QVERIFY(normalizeExpressionBase64(base64Png(source.scaled(400, 200)), 2, stored));
        const QImage back = decode(stored);
        QCOMPARE(back.size(), QSize(2, 1));
        QCOMPARE(back.pixel(0, 0), qRgb(200, 100, 0));
        QCOMPARE(back.pixel(1, 0), qRgb(0, 0, 0));
    }

    void anInvisibleColourDoesNotBleed() {
        // Left half opaque red, right half fully transparent green: one pixel of half-transparent red.
        QImage source(2, 1, QImage::Format_ARGB32);
        source.setPixel(0, 0, qRgba(255, 0, 0, 255));
        source.setPixel(1, 0, qRgba(0, 255, 0, 0));

        QString stored;
        QVERIFY(normalizeExpressionBase64(base64Png(source), 1, stored));
        const QRgb pixel = decode(stored).pixel(0, 0);
        QCOMPARE(qRed(pixel), 255);
        QCOMPARE(qGreen(pixel), 0);
        QVERIFY(qAbs(qAlpha(pixel) - 128) <= 1);
    }

    void tooLargeIsRefused() {
        QString stored;
        QVERIFY(!normalizeAvatarBase64(base64Png(filled(2049, 1, QImage::Format_RGB32, 0xFF000000)), stored));
        QVERIFY(!normalizeAvatarBase64(base64Png(filled(1, 2049, QImage::Format_RGB32, 0xFF000000)), stored));
        QVERIFY(!normalizeBannerBase64(base64Png(filled(4000, 100, QImage::Format_RGB32, 0xFF000000)), stored));
        QVERIFY(stored.isEmpty());
    }

    void otherFormatsAreRefused() {
        const QImage picture = pattern(16, 16);
        QString stored;
        QVERIFY(!normalizeAvatarBase64(QString::fromLatin1(encode(picture, "JPEG").toBase64()), stored));
        QVERIFY(!normalizeAvatarBase64(QString::fromLatin1(encode(picture, "BMP").toBase64()), stored));
        QVERIFY(!normalizeAvatarBase64(QString::fromLatin1(encode(picture, "GIF").toBase64()), stored));
        QVERIFY(!normalizeAvatarBase64(QString(), stored));
        QVERIFY(!normalizeAvatarBase64(QStringLiteral("not base64 at all!"), stored));
        QVERIFY(!normalizeAvatarBase64(QString::fromLatin1(QByteArray("\x89PNG\r\n\x1a\n", 8).toBase64()), stored));
        QVERIFY(!normalizeExpressionBase64(base64Png(picture), 0, stored));
        QVERIFY(stored.isEmpty());
    }

    void aDamagedPngIsRefused() {
        const QByteArray png = encode(pattern(50, 50));

        // Cut short anywhere.
        for (int cut = 0; cut < png.size() - 12; cut += 7) {
            QString stored;
            QVERIFY2(!normalizeAvatarBase64(QString::fromLatin1(png.left(cut).toBase64()), stored),
                     qPrintable(QString::number(cut)));
        }

        // A wrong checksum on the header chunk.
        QByteArray badCrc = png;
        badCrc[29] = char(badCrc[29] ^ 0x5A);
        QString stored;
        QVERIFY(!normalizeAvatarBase64(QString::fromLatin1(badCrc.toBase64()), stored));
    }

    void mutatedFilesNeverGetPastIt() {
        // Whatever it accepts must be a whole PNG of its own, in bounds.
        const QByteArray png = encode(pattern(40, 40));
        QRandomGenerator rng(1644);
        for (int round = 0; round < 3000; ++round) {
            QByteArray bytes = png;
            const int flips = 1 + int(rng.bounded(8));
            for (int f = 0; f < flips; ++f)
                bytes[int(rng.bounded(bytes.size()))] = char(rng.bounded(256));

            QString stored;
            if (normalizeAvatarBase64(QString::fromLatin1(bytes.toBase64()), stored)) {
                const QImage back = decode(stored);
                QVERIFY(!back.isNull());
                QVERIFY(back.width() <= kAvatarStoredEdge && back.height() <= kAvatarStoredEdge);
            }
        }
    }

    void theOwnerPictureIsACrownOnRed() {
        const QImage owner = decode(ownerAvatarBase64());
        QCOMPARE(owner.size(), QSize(kAvatarStoredEdge, kAvatarStoredEdge));

        // Red at the corners, opaque; white on the crown's middle point and on its band.
        const QColor corner = owner.pixelColor(2, 2);
        QVERIFY(corner.red() > 120 && corner.green() < 60 && corner.blue() < 60);
        QCOMPARE(corner.alpha(), 255);
        QCOMPARE(owner.pixelColor(128, 100), QColor(Qt::white));
        QCOMPARE(owner.pixelColor(128, 190), QColor(Qt::white));
    }

    void onlyTheFormerDefaultIsTakenForIt() {
        QVERIFY(!isFormerDefaultAvatar(ownerAvatarBase64()));
        QVERIFY(!isFormerDefaultAvatar(QString()));

        QByteArray bytes;
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::WriteOnly);
        QVERIFY(pattern(256, 256).save(&buffer, "PNG"));
        QVERIFY(!isFormerDefaultAvatar(QString::fromLatin1(bytes.toBase64())));
        QCOMPARE(pictureFingerprint(QString::fromLatin1(bytes.toBase64())).size(), 256);
    }
};

QTEST_GUILESS_MAIN(TestImageUtils)
#include "tst_imageutils.moc"
