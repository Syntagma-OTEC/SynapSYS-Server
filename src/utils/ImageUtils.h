/**
 * @file ImageUtils.h
 * @brief Provides utilities for converting between QImage and Base64-encoded data.
 * @author SashexSRB
 */

#pragma once

#include <QImage>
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

