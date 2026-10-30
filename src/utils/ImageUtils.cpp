/**
 * @file ImageUtils.cpp
 * @brief PNG in, PNG out: libpng's simplified API and an area-averaging shrink.
 * @author SashexSRB
 */

#include "ImageUtils.h"

#include <png.h>

#include <QByteArray>
#include <QFile>

#include <algorithm>
#include <cmath>
#include <vector>

namespace {
    /** @brief Longest edge the operator's own default avatar may have. */
    constexpr int kMaxAssetEdge = 4096;

    /** @brief Largest default avatar file read from disk. */
    constexpr qint64 kMaxAssetBytes = 32 * 1024 * 1024;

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

QString defaultAvatarBase64(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > kMaxAssetBytes) return {};

    QString base64;
    return normalizePng(file.readAll(), kMaxAssetEdge, kAvatarStoredEdge, kAvatarStoredEdge, base64)
        ? base64 : QString();
}
