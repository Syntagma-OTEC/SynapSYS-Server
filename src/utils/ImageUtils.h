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
 * PNG only, read by libpng with no other codec tried, and refused before its pixels are allocated if an
 * edge is over kMaxAvatarSourceEdge. Other clients get only the PNG this server made, at most
 * kAvatarStoredEdge either way. @return false if the bytes are not a PNG within limits.
 */
bool normalizeAvatarBase64(const QString& base64In, QString& base64Out);

/**
 * @brief Decodes an uploaded banner under the same limits as an avatar and re-encodes it.
 *
 * The client crops it to shape; here it is only bounded to kBannerStoredWidth by kBannerStoredHeight.
 */
bool normalizeBannerBase64(const QString& base64In, QString& base64Out);

/** @brief Re-encodes an uploaded emoji or sticker as an avatar is (PNG only, refused over kMaxAvatarSourceEdge), at most @p edge either way. */
bool normalizeExpressionBase64(const QString& base64In, int edge, QString& base64Out);

/**
 * @brief The owner's picture, made when the owner's account is: the client's accent red, a white crown on it.
 *
 * Drawn pixel by pixel, no asset or graphics library. Nobody else gets one; the client draws their initial.
 * @return Base64 PNG, kAvatarStoredEdge square; empty if it could not be encoded.
 */
QString ownerAvatarBase64();

/** @brief A picture as eight by eight: its grey and alpha, as hex; empty unless a square PNG within the avatar's limits. */
QString pictureFingerprint(const QString& base64);

/** @brief Whether @p base64 is the picture every account was once given, at any square size; compared by pixels within kFormerDefaultSlack, not by bytes. */
bool isFormerDefaultAvatar(const QString& base64);
