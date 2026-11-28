/**
 * @file UploadedPicture.h
 * @brief What an uploaded picture is replaced with before it is stored: avatars, banners, the server's own.
 * @author SashexSRB
 */

#pragma once

#include "../../utils/GifSanitizer.h"
#include "../../utils/ImageUtils.h"

#include <QByteArray>
#include <QString>

namespace synapsys::controller::picture {

    /** @brief What became of an uploaded picture. */
    enum class Result { Ok, TooLarge, Invalid };

    /** @brief The bounds one kind of picture is held to. */
    struct Limits {
        qsizetype maxStillBase64;
        qsizetype maxAnimatedBytes;
        int       maxWidth;
        int       maxHeight;
        bool (*normalizeStill)(const QString&, QString&);
    };

    /**
     * @brief Replaces an upload with what may be stored in its place.
     *
     * A still picture becomes a PNG this server produced; an animated one,
     * a GIF it put back together without decoding a frame (see
     * GifSanitizer.h). Either way, never the bytes as they came.
     *
     * @param base64 The upload; replaced on success.
     * @param limits Which kind of picture it is.
     * @param animated Set to whether it is a GIF, when given.
     * @return Ok, or why it was refused.
     */
    inline Result normalize(QString& base64, const Limits& limits, bool* animated = nullptr) {
        // The larger of the two bounds first, before anything is decoded.
        if (base64.size() > base64Size(limits.maxAnimatedBytes)) return Result::TooLarge;
        const auto result = QByteArray::fromBase64Encoding(base64.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        const QByteArray& decoded = result.decoded;
        if (!result || decoded.isEmpty()) return Result::Invalid;

        if (synapsys::gif::looksLikeGif(decoded)) {
            if (decoded.size() > limits.maxAnimatedBytes) return Result::TooLarge;
            QByteArray rebuilt;
            if (!synapsys::gif::sanitize(decoded, limits.maxWidth, limits.maxHeight, rebuilt)) return Result::Invalid;
            base64 = QString::fromLatin1(rebuilt.toBase64());
            if (animated) *animated = true;
            return Result::Ok;
        }

        if (base64.size() > limits.maxStillBase64) return Result::TooLarge;
        QString normalized;
        if (!limits.normalizeStill(base64, normalized)) return Result::Invalid;
        base64 = normalized;
        if (animated) *animated = false;
        return Result::Ok;
    }

    /** @return The bounds of an avatar: a still PNG of 256 KB base64, or a GIF of 1 MB, at most 256 by 256. */
    inline const Limits& avatar() {
        static const Limits limits{ kMaxStillAvatarBase64, kMaxAnimatedAvatarBytes, kAvatarStoredEdge, kAvatarStoredEdge,
                                    &normalizeAvatarBase64 };
        return limits;
    }

    /** @return The bounds of a banner: a still PNG of 768 KB base64, or a GIF of 2 MB, at its stored size. */
    inline const Limits& banner() {
        static const Limits limits{ kMaxStillBannerBase64, kMaxAnimatedBannerBytes, kBannerStoredWidth, kBannerStoredHeight,
                                    &normalizeBannerBase64 };
        return limits;
    }

    /** @return A picture from another server as this one would keep it under @p limits; empty when it is none or not one (or a GIF, @p stillOnly). */
    inline QString rebuilt(const QString& sent, const Limits& limits = avatar(), bool stillOnly = false) {
        QString picture = sent;
        bool animated = false;
        if (sent.isEmpty() || normalize(picture, limits, &animated) != Result::Ok || (stillOnly && animated)) return {};
        return picture;
    }
}
