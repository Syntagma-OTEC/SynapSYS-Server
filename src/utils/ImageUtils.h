/**
 * @file ImageUtils.h
 * @brief Re-encodes the still pictures members upload, under strict limits.
 * @author SashexSRB
 */

#pragma once

#include <QString>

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
 * Only PNG is accepted, read by libpng with no other codec ever tried, and
 * refused before its pixels are allocated if either edge is over
 * kMaxAvatarSourceEdge. What comes out is a PNG the server itself produced,
 * at most kAvatarStoredEdge either way, and that is what every other client
 * is handed.
 *
 * @param base64In The upload, base64.
 * @param base64Out Receives the normalised PNG, base64, on success.
 * @return false if the bytes are not a PNG within limits.
 */
bool normalizeAvatarBase64(const QString& base64In, QString& base64Out);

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
bool normalizeBannerBase64(const QString& base64In, QString& base64Out);

/**
 * @brief Decodes an uploaded emoji or sticker under the avatar's limits and re-encodes it.
 *
 * PNG only, as for an avatar; what is stored is a PNG this server made, no
 * larger than @p edge either way.
 *
 * @param base64In The upload, base64.
 * @param edge The largest it may be, in pixels, either way.
 * @param base64Out Receives the PNG, base64, on success.
 * @return false if the bytes are not a PNG within limits.
 */
bool normalizeExpressionBase64(const QString& base64In, int edge, QString& base64Out);

/**
 * @brief The picture an account starts with, made like any upload.
 *
 * Read from the server's asset, a PNG, and re-encoded as every avatar is,
 * whatever size the file on disk happens to be (up to 4096 pixels either way).
 *
 * @param path The image file.
 * @return The avatar, base64; empty if the file is missing or will not do.
 */
QString defaultAvatarBase64(const QString& path);
