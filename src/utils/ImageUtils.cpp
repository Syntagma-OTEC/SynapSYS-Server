/**
 * @file ImageUtils.cpp
 * @brief PNG in, PNG out: libpng's simplified API and an area-averaging shrink.
 * @author SashexSRB
 */

#include "src/utils/ImageUtils.h"

#include <png.h>

#include <QByteArray>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iterator>
#include <vector>

namespace {
    /** @brief A decoded picture: 8-bit RGBA, not premultiplied, rows packed. */
    struct Picture {
        int width = 0;
        int height = 0;
        std::vector<unsigned char> rgba;
    };

    /**
     * @brief Decodes a PNG, refusing it before its pixels are allocated if it is too large.
     *
     * Every PNG colour type and depth comes out as 8-bit RGBA; a damaged
     * critical chunk, a bad CRC or truncated data fails the whole read.
     */
    bool decodePng(const QByteArray& bytes, int maxEdge, Picture& out) {
        png_image image{};
        image.version = PNG_IMAGE_VERSION;

        if (!png_image_begin_read_from_memory(&image, bytes.constData(), static_cast<size_t>(bytes.size())))
            return false;

        if (image.width == 0 || image.height == 0
            || image.width > static_cast<png_uint_32>(maxEdge) || image.height > static_cast<png_uint_32>(maxEdge)) {
            png_image_free(&image);
            return false;
        }

        image.format = PNG_FORMAT_RGBA;
        out.width = static_cast<int>(image.width);
        out.height = static_cast<int>(image.height);
        out.rgba.assign(PNG_IMAGE_SIZE(image), 0);

        // Frees the image's state, whether it succeeds or not.
        const bool read = png_image_finish_read(&image, nullptr, out.rgba.data(), 0, nullptr) != 0;
        png_image_free(&image);
        return read && (image.warning_or_error & PNG_IMAGE_ERROR) == 0;
    }

    /** @brief Encodes 8-bit RGBA as a PNG of this server's own making. */
    bool encodePng(const Picture& picture, QByteArray& out) {
        png_image image{};
        image.version = PNG_IMAGE_VERSION;
        image.width = static_cast<png_uint_32>(picture.width);
        image.height = static_cast<png_uint_32>(picture.height);
        image.format = PNG_FORMAT_RGBA;

        png_alloc_size_t size = 0;
        if (!png_image_write_get_memory_size(image, size, 0, picture.rgba.data(), 0, nullptr))
            return false;

        out.resize(static_cast<qsizetype>(size));
        const bool written = png_image_write_to_memory(&image, out.data(), &size, 0,
                                                       picture.rgba.data(), 0, nullptr) != 0;
        png_image_free(&image);
        if (!written) return false;

        out.resize(static_cast<qsizetype>(size));
        return true;
    }

    /** @brief One source pixel's share of a destination pixel. */
    struct Tap {
        int source;
        float weight;
    };

    /**
     * @brief For each of @p outSize destination pixels, the source pixels it covers and how much.
     *
     * Area averaging: a destination pixel is the mean of the stretch of source
     * it stands for, edge pixels counted by the part of them inside it.
     */
    std::vector<std::vector<Tap>> tapsFor(int inSize, int outSize) {
        std::vector<std::vector<Tap>> taps(static_cast<size_t>(outSize));
        const double scale = static_cast<double>(inSize) / outSize;

        for (int o = 0; o < outSize; ++o) {
            const double begin = o * scale;
            const double end = std::min((o + 1) * scale, static_cast<double>(inSize));

            for (int i = static_cast<int>(std::floor(begin)); i < inSize && i < end; ++i) {
                const double covered = std::min(end, i + 1.0) - std::max(begin, static_cast<double>(i));
                if (covered > 0.0) taps[static_cast<size_t>(o)].push_back({ i, static_cast<float>(covered / scale) });
            }
        }

        return taps;
    }

    /**
     * @brief The size @p width by @p height takes to fit @p boxWidth by @p boxHeight, keeping its shape.
     *
     * Rounded as Qt's QSize::scaled(Qt::KeepAspectRatio) rounds, so stored
     * pictures keep the sizes they had before.
     */
    void fitInto(int width, int height, int boxWidth, int boxHeight, int& outWidth, int& outHeight) {
        const qint64 byHeight = static_cast<qint64>(boxHeight) * width / height;

        if (byHeight <= boxWidth) {
            outWidth = static_cast<int>(byHeight);
            outHeight = boxHeight;
        } else {
            outWidth = boxWidth;
            outHeight = static_cast<int>(static_cast<qint64>(boxWidth) * height / width);
        }

        outWidth = std::max(outWidth, 1);
        outHeight = std::max(outHeight, 1);
    }

    /**
     * @brief Shrinks @p in to fit @p boxWidth by @p boxHeight; one that already fits is left as it is.
     *
     * Averages with colour weighted by alpha, so a transparent pixel's colour,
     * which nobody sees, does not bleed into the visible ones beside it.
     */
    Picture shrinkToFit(Picture in, int boxWidth, int boxHeight) {
        if (in.width <= boxWidth && in.height <= boxHeight) return in;

        int outWidth = 0;
        int outHeight = 0;
        fitInto(in.width, in.height, boxWidth, boxHeight, outWidth, outHeight);

        const auto across = tapsFor(in.width, outWidth);
        const auto down = tapsFor(in.height, outHeight);

        // Across each source row first, alpha-weighted.
        std::vector<float> rows(static_cast<size_t>(in.height) * outWidth * 4, 0.0f);
        for (int y = 0; y < in.height; ++y) {
            const unsigned char* src = in.rgba.data() + static_cast<size_t>(y) * in.width * 4;
            float* dst = rows.data() + static_cast<size_t>(y) * outWidth * 4;

            for (int x = 0; x < outWidth; ++x) {
                float r = 0, g = 0, b = 0, a = 0;
                for (const Tap& tap : across[static_cast<size_t>(x)]) {
                    const unsigned char* p = src + static_cast<size_t>(tap.source) * 4;
                    const float alpha = p[3] * tap.weight;
                    r += p[0] * alpha;
                    g += p[1] * alpha;
                    b += p[2] * alpha;
                    a += alpha;
                }
                dst[x * 4 + 0] = r;
                dst[x * 4 + 1] = g;
                dst[x * 4 + 2] = b;
                dst[x * 4 + 3] = a;
            }
        }

        // Then down each column, and the colour taken back out of the alpha.
        Picture out;
        out.width = outWidth;
        out.height = outHeight;
        out.rgba.assign(static_cast<size_t>(outWidth) * outHeight * 4, 0);

        for (int y = 0; y < outHeight; ++y) {
            unsigned char* dst = out.rgba.data() + static_cast<size_t>(y) * outWidth * 4;

            for (int x = 0; x < outWidth; ++x) {
                float r = 0, g = 0, b = 0, a = 0;
                for (const Tap& tap : down[static_cast<size_t>(y)]) {
                    const float* p = rows.data() + (static_cast<size_t>(tap.source) * outWidth + x) * 4;
                    r += p[0] * tap.weight;
                    g += p[1] * tap.weight;
                    b += p[2] * tap.weight;
                    a += p[3] * tap.weight;
                }

                const auto clamp = [](float v) {
                    return static_cast<unsigned char>(std::clamp(std::lround(v), 0L, 255L));
                };
                if (a > 0.0f) {
                    dst[x * 4 + 0] = clamp(r / a);
                    dst[x * 4 + 1] = clamp(g / a);
                    dst[x * 4 + 2] = clamp(b / a);
                }
                dst[x * 4 + 3] = clamp(a);
            }
        }

        return out;
    }

    /** @brief Decodes @p bytes, shrinks it into the box, and encodes it again as base64. */
    bool normalizePng(const QByteArray& bytes, int maxSourceEdge, int boxWidth, int boxHeight, QString& base64Out) {
        if (bytes.isEmpty()) return false;

        Picture picture;
        if (!decodePng(bytes, maxSourceEdge, picture)) return false;

        QByteArray encoded;
        if (!encodePng(shrinkToFit(std::move(picture), boxWidth, boxHeight), encoded)) return false;

        base64Out = QString::fromLatin1(encoded.toBase64());
        return true;
    }
}

bool normalizeAvatarBase64(const QString& base64In, QString& base64Out) {
    return normalizePng(QByteArray::fromBase64(base64In.toLatin1()), kMaxAvatarSourceEdge,
                        kAvatarStoredEdge, kAvatarStoredEdge, base64Out);
}

bool normalizeBannerBase64(const QString& base64In, QString& base64Out) {
    return normalizePng(QByteArray::fromBase64(base64In.toLatin1()), kMaxAvatarSourceEdge,
                        kBannerStoredWidth, kBannerStoredHeight, base64Out);
}

bool normalizeExpressionBase64(const QString& base64In, int edge, QString& base64Out) {
    if (edge <= 0) return false;

    return normalizePng(QByteArray::fromBase64(base64In.toLatin1()), kMaxAvatarSourceEdge,
                        edge, edge, base64Out);
}

namespace {
    /** @brief A point of the owner's crown, on a 256-pixel square. */
    struct Point {
        float x;
        float y;
    };

    /** @brief The crown's body: a band's top edge, three points between two dips. */
    constexpr Point kCrown[] = {
        { 66, 170 }, { 54, 98 }, { 98, 132 }, { 128, 82 }, { 158, 132 }, { 202, 98 }, { 190, 170 },
    };

    /** @brief Its three points' balls: their centres, and how round. */
    constexpr Point kBalls[] = { { 54, 90 }, { 128, 72 }, { 202, 90 } };
    constexpr float kBallRadius = 11;

    /** @brief The band under it: left, top, right, bottom, and its corners. */
    constexpr float kBand[] = { 66, 180, 190, 202 };
    constexpr float kBandCorner = 5;

    /** @return Whether @p p lies in the polygon of @p n points, by the even-odd rule. */
    bool inside(const Point* poly, int n, float x, float y) {
        bool in = false;
        for (int i = 0, j = n - 1; i < n; j = i++) {
            if ((poly[i].y > y) != (poly[j].y > y)
                && x < (poly[j].x - poly[i].x) * (y - poly[i].y) / (poly[j].y - poly[i].y) + poly[i].x)
                in = !in;
        }
        return in;
    }

    /** @return Whether (@p x, @p y) is on the crown, its balls or its band, all on a 256-pixel square. */
    bool onCrown(float x, float y) {
        if (inside(kCrown, static_cast<int>(std::size(kCrown)), x, y)) return true;

        for (const Point& b : kBalls)
            if ((x - b.x) * (x - b.x) + (y - b.y) * (y - b.y) <= kBallRadius * kBallRadius) return true;

        // The band, its corners rounded.
        const float cx = std::clamp(x, kBand[0] + kBandCorner, kBand[2] - kBandCorner);
        const float cy = std::clamp(y, kBand[1] + kBandCorner, kBand[3] - kBandCorner);
        return x >= kBand[0] && x <= kBand[2] && y >= kBand[1] && y <= kBand[3]
            && (x - cx) * (x - cx) + (y - cy) * (y - cy) <= kBandCorner * kBandCorner;
    }

    /** @brief How finely each pixel is sampled, across and down, for the crown's edges. */
    constexpr int kSamples = 4;

    /**
     * @brief The picture every account was once given, as eight by eight: grey and alpha, each two hex digits.
     *        Made from the old assets/user.png through this file's own shrinking, so a copy stored at any size
     *        and compressed by any libpng comes to nearly the same.
     */
    constexpr const char* kFormerDefault =
        "18ff1bff28ff28ff29ff29ff1bff18ff1aff29ff1cff24ff24ff1cff2aff1aff26ff1cff29ffe0ffdfff28ff1cff27ff27ff1cff2effeaffe9ff2cff1cff"
        "27ff27ff1cff38ffa3ffa2ff37ff1cff27ff27ff1effd6fff1fff1ffd4ff1dff27ff1bff2effbcfff1fff1ffbaff2dff1bff18ff1bff27ff38ff37ff27ff1bff18ff";

    /** @brief How far, on average over every grey and alpha, a picture may be from it and still be it. */
    constexpr int kFormerDefaultSlack = 6;
}

QString ownerAvatarBase64() {
    // The client theme's accent, a little lighter at the top: the colour of the owner's role.
    constexpr int kTop[] = { 0xa3, 0x18, 0x1d };
    constexpr int kBottom[] = { 0x8c, 0x14, 0x18 };

    Picture picture;
    picture.width = kAvatarStoredEdge;
    picture.height = kAvatarStoredEdge;
    picture.rgba.assign(static_cast<size_t>(kAvatarStoredEdge) * kAvatarStoredEdge * 4, 0);

    const float scale = 256.0f / static_cast<float>(kAvatarStoredEdge);
    for (int y = 0; y < kAvatarStoredEdge; ++y) {
        const float t = static_cast<float>(y) / static_cast<float>(kAvatarStoredEdge - 1);
        float red[3];
        for (int c = 0; c < 3; ++c) red[c] = kTop[c] + (kBottom[c] - kTop[c]) * t;

        for (int x = 0; x < kAvatarStoredEdge; ++x) {
            // How much of the pixel the crown covers, sampled on a grid within it.
            int covered = 0;
            for (int sy = 0; sy < kSamples; ++sy)
                for (int sx = 0; sx < kSamples; ++sx)
                    covered += onCrown((x + (sx + 0.5f) / kSamples) * scale, (y + (sy + 0.5f) / kSamples) * scale) ? 1 : 0;
            const float white = static_cast<float>(covered) / (kSamples * kSamples);

            unsigned char* p = picture.rgba.data() + (static_cast<size_t>(y) * kAvatarStoredEdge + x) * 4;
            for (int c = 0; c < 3; ++c) p[c] = static_cast<unsigned char>(std::lround(red[c] + (255.0f - red[c]) * white));
            p[3] = 255;
        }
    }

    QByteArray encoded;
    return encodePng(picture, encoded) ? QString::fromLatin1(encoded.toBase64()) : QString();
}

QString pictureFingerprint(const QString& base64) {
    Picture picture;
    if (!decodePng(QByteArray::fromBase64(base64.toLatin1()), kMaxAvatarSourceEdge, picture)) return {};

    const Picture small = shrinkToFit(std::move(picture), 8, 8);
    if (small.width != 8 || small.height != 8) return {};

    QByteArray out;
    for (int i = 0; i < 64; ++i) {
        const unsigned char* p = small.rgba.data() + static_cast<size_t>(i) * 4;
        out.append(static_cast<char>((p[0] * 299 + p[1] * 587 + p[2] * 114) / 1000));
        out.append(static_cast<char>(p[3]));
    }
    return QString::fromLatin1(out.toHex());
}

bool isFormerDefaultAvatar(const QString& base64) {
    const QByteArray seen = QByteArray::fromHex(pictureFingerprint(base64).toLatin1());
    const QByteArray known = QByteArray::fromHex(QByteArray(kFormerDefault));
    if (seen.size() != known.size() || known.isEmpty()) return false;

    int apart = 0;
    for (qsizetype i = 0; i < seen.size(); ++i)
        apart += std::abs(static_cast<unsigned char>(seen[i]) - static_cast<unsigned char>(known[i]));
    return apart <= kFormerDefaultSlack * seen.size();
}
