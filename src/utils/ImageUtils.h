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
 * @brief The owner's picture, made when the owner's account is: the client's accent red, a white crown on it.
 *
 * Drawn here, pixel by pixel, and encoded as every avatar is: no asset, no
 * graphics library. Nobody else is given a picture; the client makes one
 * of their initial.
 *
 * @return The picture, base64 PNG, kAvatarStoredEdge square; empty if it could not be encoded.
 */
QString ownerAvatarBase64();

/**
 * @brief A picture as eight by eight: its grey and alpha, as hex.
 * @return Empty for one that is not a square PNG within the avatar's limits.
 */
QString pictureFingerprint(const QString& base64);

/**
 * @brief Whether @p base64 is the picture every account was once given, at whatever size it was stored.
 *
 * Read by its pixels, not its bytes: the same picture compressed by another
 * libpng is still it.
 */
bool isFormerDefaultAvatar(const QString& base64);
