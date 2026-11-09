/**
 * @file Media.h
 * @brief Media channels: their items, and how one is kept in a message.
 * @author SashexSRB
 *
 * An item is a message of kind "media" in a media channel, posted by whoever
 * may create posts there. What it is, a picture, a video, a sound or a link,
 * is the message's target: the one thing about it the server knows, so the gallery
 * can be filtered without anything being opened. Its content, sealed under
 * the channel's key like any message's, is a title and a body of message
 * markup: the picture's token; the video's and its poster's; the sound's and
 * its cover's; or the link's preview, and the picture that preview shows. Its
 * comments are a thread started from it.
 *
 * An album is a named list of a channel's items, in an order its maker
 * chooses; an item may be in several. Its name is sealed like an item's
 * title; what it holds, by id, is the server's to keep.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonObject>
#include <QString>

#include <optional>
#include <utility>

namespace synapsys::model::media {

    inline const QString kMedia = QStringLiteral("media");

    /** @brief The longest an item's title may be, in characters. */
    inline constexpr int kMaxTitleChars = 150;

    /** @brief How many items one page of the gallery holds. */
    inline constexpr int kPageSize = 40;

    /** @brief Most albums a channel has. */
    inline constexpr int kMaxAlbums = 100;

    /** @brief Most items an album holds. */
    inline constexpr int kMaxAlbumItems = 200;

    /** @brief The longest an album's name may be, in characters, before it is sealed. */
    inline constexpr int kMaxAlbumNameChars = 64;

    /** @brief The longest a sealed album name may be, as the server takes it. */
    inline constexpr int kMaxSealedAlbumName = 1024;
    /** @brief An album's own cover: a picture's token, sealed, in UTF-16 units. */
    inline constexpr int kMaxSealedAlbumCover = 2048;

    /** @brief What an item is. */
    enum class Kind {
        Picture,
        Video,
        Audio,
        Link
    };

    /** @return How a kind is written: the message's target, and the gallery's filter. */
    inline QString kindKey(Kind kind) {
        switch (kind) {
            case Kind::Video: return QStringLiteral("video");
            case Kind::Audio: return QStringLiteral("audio");
            case Kind::Link:  return QStringLiteral("link");
            case Kind::Picture: break;
        }
        return QStringLiteral("picture");
    }

    /** @return The kind written as @p key; nothing for anything else. */
    inline std::optional<Kind> kindFromKey(const QString& key) {
        if (key == QLatin1String("picture")) return Kind::Picture;
        if (key == QLatin1String("video"))   return Kind::Video;
        if (key == QLatin1String("audio"))   return Kind::Audio;
        if (key == QLatin1String("link"))    return Kind::Link;
        return std::nullopt;
    }

    /**
     * @return How many files an item of @p kind may carry, at least and at most:
     *         a picture is one; a video is itself and its poster, if it has one;
     *         a sound is itself and its cover, if it has one; a link carries
     *         the picture of its preview, if that has one.
     */
    inline std::pair<int, int> fileCount(Kind kind) {
        switch (kind) {
            case Kind::Video:
            case Kind::Audio: return { 1, 2 };
            case Kind::Link:  return { 0, 1 };
            case Kind::Picture: break;
        }
        return { 1, 1 };
    }

    /** @brief An item's words, as the content seals them. */
    struct MediaText {
        QString title;
        QString body;   ///< Message markup: the item's tokens.

        QJsonObject toJson() const { return QJsonObject{ {"title", title}, {"body", body} }; }

        /** @brief Read leniently: an item shows what it can of words that do not fit. */
        static MediaText fromJson(const QJsonObject& o) {
            MediaText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.body = o["body"].toString();
            return t;
        }
    };
}
