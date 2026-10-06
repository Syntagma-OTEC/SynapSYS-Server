/**
 * @file Post.h
 * @brief Announcement posts: what they say, and how it is kept in a message.
 * @author SashexSRB
 *
 * A post is a message of kind "post" in an announcements channel, written by
 * whoever may create posts there. Its content, sealed under the channel's key
 * like any message's, is a title and a body: the body is message markup, its
 * cover picture the one image it carries. Its comments are a thread started
 * from it.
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

    /** @brief A post's words, as the content seals them. */
    struct PostText {
        QString title;
        QString body;   ///< Message markup: text, mentions, and the cover picture's token.

        QJsonObject toJson() const { return QJsonObject{ {"title", title}, {"body", body} }; }

        /** @brief Read leniently: a post shows what it can of words that do not fit. */
        static PostText fromJson(const QJsonObject& o) {
            PostText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.body = o["body"].toString();
            return t;
        }
    };
}
