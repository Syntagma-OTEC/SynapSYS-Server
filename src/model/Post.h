/**
 * @file Post.h
 * @brief Announcement posts: what they say, and how it is kept in a message.
 * @author SashexSRB
 *
 * A post is a message of kind "post" in an announcements channel, written by
 * whoever may create posts there. Its content, sealed under the channel's key
 * like any message's, is a title and a body: the body is message markup, its
 * cover picture the one image it carries, laid out beside, above or below
 * the words as its author chose. Its comments are a thread started from it.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonObject>
#include <QString>

namespace synapsys::model::posts {

    inline const QString kPost = QStringLiteral("post");

    /** @brief The longest a post's title may be, in characters. */
    inline constexpr int kMaxTitleChars = 150;

    /** @brief Where a post's cover goes, against its words. */
    enum class Layout {
        Banner,       ///< Across the card, the words under it.
        ImageRight,   ///< Beside the words, on the right.
        ImageLeft,    ///< Beside the words, on the left.
        ImageLast     ///< Across the card, under the words.
    };

    /** @return How a layout is written in a post's content. */
    inline QString layoutKey(Layout layout) {
        switch (layout) {
            case Layout::ImageRight: return QStringLiteral("right");
            case Layout::ImageLeft:  return QStringLiteral("left");
            case Layout::ImageLast:  return QStringLiteral("last");
            case Layout::Banner:     break;
        }
        return QStringLiteral("banner");
    }

    /** @return The layout written as @p key; a banner for anything else. */
    inline Layout layoutFromKey(const QString& key) {
        if (key == QLatin1String("right")) return Layout::ImageRight;
        if (key == QLatin1String("left"))  return Layout::ImageLeft;
        if (key == QLatin1String("last"))  return Layout::ImageLast;
        return Layout::Banner;
    }

    /** @brief A post's words, as the content seals them. */
    struct PostText {
        QString title;
        QString body;   ///< Message markup: text, mentions, and the cover picture's token.
        Layout  layout = Layout::Banner;

        /** @brief A banner, which every post was before there were others, is not written. */
        QJsonObject toJson() const {
            QJsonObject o{ {"title", title}, {"body", body} };
            if (layout != Layout::Banner) o["layout"] = layoutKey(layout);
            return o;
        }

        /** @brief Read leniently: a post shows what it can of words that do not fit. */
        static PostText fromJson(const QJsonObject& o) {
            PostText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.body = o["body"].toString();
            t.layout = layoutFromKey(o["layout"].toString());
            return t;
        }
    };
}
