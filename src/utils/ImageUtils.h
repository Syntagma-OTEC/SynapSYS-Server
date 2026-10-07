/**
 * @file ImageUtils.h
 * @brief Provides utilities for converting between QImage and Base64-encoded data.
 * @author SashexSRB
 */

#pragma once

#include <QImage>
#include <QImageReader>
#include <QByteArray>
#include <QString>
#include <QBuffer>
#include <QFileInfo>

/**
 * @brief Converts a QImage to a Base64-encoded QByteArray
 * @param image The QImage to encode.
 * @param format Optional image format for encoding ("PNG" by default)
 * @return A QByteArray containing the Base64-encoded image data.
 */
inline QByteArray imageToBase64(const QImage& image, const char* format = "PNG") {
    QByteArray byteArray;
    QBuffer buffer(&byteArray);
    buffer.open(QIODevice::WriteOnly);
    image.save(&buffer, format);
    return byteArray.toBase64();
}

/**
 * @brief Decodes a Base64-encoded QByteArray into a QImage.
 * @param base64Data The Base64-encoded image data.
 * @return The decoded QImage. If decoding fails, the returned image is null.
 */
inline QImage base64ToImage(const QByteArray& base64Data) {
    QByteArray imageData = QByteArray::fromBase64(base64Data);
    QImage image;
    image.loadFromData(imageData);
    return image;
}

/**
 * @brief Loads an image from a file and converts it to Base64.
 * @param filePath Path to the image file.
 * @param format Optional image format for encoding (inferred from file extension if null)
 * @return Base64-encoded QByteArray of the image. Returns an empty QByteArray if loading fails.
 */
inline QByteArray imageFileToBase64(const QString& filePath, const char* format = nullptr) {
    QImage image(filePath);
    if (image.isNull()) {
        return QByteArray();
    }

    const char* inferredFormat = format;
    if (!inferredFormat) {
        QString ext = QFileInfo(filePath).suffix().toLower();
        if (ext == "jpg" || ext == "jpeg") inferredFormat = "JPEG";
        else if (ext == "png") inferredFormat = "PNG";
        else if (ext == "webp") inferredFormat = "WEBP";
        else inferredFormat = "PNG"; // fallback
    }

    return imageToBase64(image, inferredFormat);
}

/**
 * @brief Saves a Base64-encoded image to a file.
 * @param base64Data The Base64-encoded image data.
 * @param outputPath Path where the image file will be saved.
 * @param format Optional image format for saving (inferred from file extension if null).
 * @retval true Image was saved successfully.
 * @retval false Image saving failed.
 */
inline bool base64ToImageFile(const QByteArray& base64Data, const QString& outputPath, const char* format = nullptr) {
    QImage image = base64ToImage(base64Data);
    if (image.isNull()) return false;

    // Infer format from output extension if not explicitly set
    const char* inferredFormat = format;
    if (!inferredFormat) {
        QString ext = QFileInfo(outputPath).suffix().toLower();
        if (ext == "jpg" || ext == "jpeg") inferredFormat = "JPEG";
        else if (ext == "png") inferredFormat = "PNG";
        else if (ext == "webp") inferredFormat = "WEBP";
        else inferredFormat = "PNG"; // fallback
    }

    return image.save(outputPath, inferredFormat);
}

/** @brief Longest edge an uploaded avatar may have before it is refused outright. */
inline constexpr int kMaxAvatarSourceEdge = 2048;

/** @brief Edge every stored avatar is scaled down to. */
inline constexpr int kAvatarStoredEdge = 256;

/** @brief Width every stored banner is scaled to fit. */
inline constexpr int kBannerStoredWidth = 600;

/** @brief Height every stored banner is scaled to fit. */
inline constexpr int kBannerStoredHeight = 240;

/** @brief Most a still avatar may be as uploaded, base64: ample for the 256x256 PNG the client sends. */
inline constexpr qsizetype kMaxStillAvatarBase64 = 256 * 1024;

/** @brief Most a still banner may be as uploaded, base64. */
inline constexpr qsizetype kMaxStillBannerBase64 = 768 * 1024;

/** @brief Most an animated avatar may be, in bytes of GIF. */
inline constexpr qsizetype kMaxAnimatedAvatarBytes = 1024 * 1024;

/** @brief Most an animated banner may be, in bytes of GIF. */
inline constexpr qsizetype kMaxAnimatedBannerBytes = 2 * 1024 * 1024;

/** @brief Base64 of @p bytes bytes, the size it travels and is stored at. */
constexpr qsizetype base64Size(qsizetype bytes) { return (bytes + 2) / 3 * 4; }

/**
 * @brief Decodes an uploaded avatar under strict limits and re-encodes it.
 *
 * Only PNG is accepted, with format sniffing off and an allocation ceiling,
 * so the server is never the first thing to run an unknown codec over bytes a
 * user chose. What comes out is a PNG the server itself produced, at a
 * bounded size, and that is what every other client is handed.
 *
 * @param base64In The upload, base64.
 * @param base64Out Receives the normalised PNG, base64, on success.
 * @return false if the bytes are not a PNG within limits.
 */
inline bool normalizeAvatarBase64(const QString& base64In, QString& base64Out) {
    QByteArray bytes = QByteArray::fromBase64(base64In.toLatin1());
    if (bytes.isEmpty()) return false;

    QImageReader::setAllocationLimit(64);

    QBuffer buffer(&bytes);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer);
    reader.setAutoDetectImageFormat(false);
    reader.setFormat("png");
    reader.setAutoTransform(false);

    const QSize size = reader.size();
    if (!size.isValid() || size.width() <= 0 || size.height() <= 0) return false;
    if (size.width() > kMaxAvatarSourceEdge || size.height() > kMaxAvatarSourceEdge) return false;

    QImage image = reader.read();
    if (image.isNull()) return false;

    if (image.width() > kAvatarStoredEdge || image.height() > kAvatarStoredEdge)
        image = image.scaled(kAvatarStoredEdge, kAvatarStoredEdge, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    image = image.convertToFormat(QImage::Format_ARGB32);

    const QByteArray encoded = imageToBase64(image, "PNG");
    if (encoded.isEmpty()) return false;

    base64Out = QString::fromLatin1(encoded);
    return true;
}

/**
 * @brief Decodes an uploaded banner under the same limits as an avatar and re-encodes it.
 *
 * The client crops to the banner's shape; here it is only bounded, so
 * whatever arrives fits kBannerStoredWidth by kBannerStoredHeight.
 *
 * @param base64In The upload, base64.
 * @param base64Out Receives the normalised PNG, base64, on success.
 * @return false if the bytes are not a PNG within limits.
 */
/**
 * @brief The picture an account starts with, made like any upload.
 *
 * Read from the server's asset and put through normalizeAvatarBase64(), so
 * it is the same bounded PNG every other avatar is, whatever size the file
 * on disk happens to be.
 *
 * @param path The image file.
 * @return The avatar, base64; empty if the file is missing or will not do.
 */
inline QString defaultAvatarBase64(const QString& path) {
    QImageReader reader(path);
    reader.setAutoTransform(false);
    const QImage image = reader.read();
    if (image.isNull()) return {};

    // Handed to the same check as an upload, as PNG.
    const QByteArray png = imageToBase64(image.width() > kMaxAvatarSourceEdge || image.height() > kMaxAvatarSourceEdge
                                             ? image.scaled(kAvatarStoredEdge, kAvatarStoredEdge, Qt::KeepAspectRatio, Qt::SmoothTransformation)
                                             : image,
                                         "PNG");

    QString normalized;
    return normalizeAvatarBase64(QString::fromLatin1(png), normalized) ? normalized : QString();
}

/**
 * @brief Decodes an uploaded emoji or sticker under the avatar's limits and re-encodes it.
 *
 * PNG only, with sniffing off and an allocation ceiling, as for an avatar;
 * what is stored is a PNG this server made, no larger than @p edge either way.
 *
 * @param base64In The upload, base64.
 * @param edge The largest it may be, in pixels, either way.
 * @param base64Out Receives the PNG, base64, on success.
 * @return false if the bytes are not a PNG within limits.
 */
inline bool normalizeExpressionBase64(const QString& base64In, int edge, QString& base64Out) {
    QByteArray bytes = QByteArray::fromBase64(base64In.toLatin1());
    if (bytes.isEmpty()) return false;

    QImageReader::setAllocationLimit(64);

    QBuffer buffer(&bytes);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer);
    reader.setAutoDetectImageFormat(false);
    reader.setFormat("png");
    reader.setAutoTransform(false);

    const QSize size = reader.size();
    if (!size.isValid() || size.width() <= 0 || size.height() <= 0) return false;
    if (size.width() > kMaxAvatarSourceEdge || size.height() > kMaxAvatarSourceEdge) return false;

    QImage image = reader.read();
    if (image.isNull()) return false;

    if (image.width() > edge || image.height() > edge)
        image = image.scaled(edge, edge, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    image = image.convertToFormat(QImage::Format_ARGB32);

    const QByteArray encoded = imageToBase64(image, "PNG");
    if (encoded.isEmpty()) return false;

    base64Out = QString::fromLatin1(encoded);
    return true;
}

inline bool normalizeBannerBase64(const QString& base64In, QString& base64Out) {
    QByteArray bytes = QByteArray::fromBase64(base64In.toLatin1());
    if (bytes.isEmpty()) return false;

    QImageReader::setAllocationLimit(64);

    QBuffer buffer(&bytes);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer);
    reader.setAutoDetectImageFormat(false);
    reader.setFormat("png");
    reader.setAutoTransform(false);

    const QSize size = reader.size();
    if (!size.isValid() || size.width() <= 0 || size.height() <= 0) return false;
    if (size.width() > kMaxAvatarSourceEdge || size.height() > kMaxAvatarSourceEdge) return false;

    QImage image = reader.read();
    if (image.isNull()) return false;

    if (image.width() > kBannerStoredWidth || image.height() > kBannerStoredHeight)
        image = image.scaled(kBannerStoredWidth, kBannerStoredHeight, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    image = image.convertToFormat(QImage::Format_ARGB32);

    const QByteArray encoded = imageToBase64(image, "PNG");
    if (encoded.isEmpty()) return false;

    base64Out = QString::fromLatin1(encoded);
    return true;
}
