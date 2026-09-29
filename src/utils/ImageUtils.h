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
