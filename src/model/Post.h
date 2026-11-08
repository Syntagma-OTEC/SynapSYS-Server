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

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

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
        bool    confirm = false;   ///< It asks its readers to press Got it; the server keeps who did.

        /** @brief A banner, which every post was before there were others, is not written. */
        QJsonObject toJson() const {
            QJsonObject o{ {"title", title}, {"body", body} };
            if (layout != Layout::Banner) o["layout"] = layoutKey(layout);
            if (confirm) o["confirm"] = true;
            return o;
        }

        /** @brief Read leniently: a post shows what it can of words that do not fit. */
        static PostText fromJson(const QJsonObject& o) {
            PostText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.body = o["body"].toString();
            t.layout = layoutFromKey(o["layout"].toString());
            t.confirm = o["confirm"].toBool();
            return t;
        }
    };

    /** @brief How many posts one channel may have waiting to go out, and other channels one may also go to. */
    inline constexpr int kMaxScheduledPerChannel = 20;
    inline constexpr int kMaxAlsoPostIn = 5;

    /** @brief How soon and how late a post may be set to go out, from when it is set. */
    inline constexpr qint64 kMinScheduleAheadMs = 60LL * 1000;
    inline constexpr qint64 kMaxScheduleAheadMs = 366LL * 24 * 60 * 60 * 1000;

    /** @brief How often those who have not pressed Got it may be reminded of one post, and how long a reminder lasts. */
    inline constexpr qint64 kRemindEveryMs = 12LL * 60 * 60 * 1000;
    inline constexpr qint64 kReminderKeptMs = 30LL * 24 * 60 * 60 * 1000;

    /**
     * @brief A post waiting to go out: sealed as it will be sent, with the files it names, at a time.
     *
     * Copies of one post going to several channels share a group, edited and
     * cancelled together; each is sealed under its own channel's key.
     */
    struct ScheduledPost {
        quint64 id = 0;
        quint64 groupId = 0;
        quint64 channelId = 0;
        quint64 authorId = 0;
        qint64 publishAtMs = 0;
        QString content;              ///< Sealed PostText.
        QStringList attachments;      ///< The cover, uploaded already and held for it.
        QVector<quint64> mentionRoles;
        bool confirm = false;         ///< Asks its readers to press Got it, from when it goes out.

        QJsonObject toJson() const {
            QJsonArray roles;
            for (quint64 r : mentionRoles) roles.append(QString::number(r));
            return QJsonObject{ {"id", QString::number(id)}, {"groupId", QString::number(groupId)}, {"channelId", QString::number(channelId)},
                                {"authorId", QString::number(authorId)}, {"publishAt", publishAtMs}, {"content", content},
                                {"attachments", QJsonArray::fromStringList(attachments)}, {"mentionRoles", roles}, {"confirm", confirm} };
        }

        static ScheduledPost fromJson(const QJsonObject& o) {
            ScheduledPost s;
            s.id = o["id"].toString().toULongLong();
            s.groupId = o["groupId"].toString().toULongLong();
            s.channelId = o["channelId"].toString().toULongLong();
            s.authorId = o["authorId"].toString().toULongLong();
            s.publishAtMs = o["publishAt"].toInteger();
            s.content = o["content"].toString();
            for (const QJsonValue& v : o["attachments"].toArray())
                if (s.attachments.size() < 10) s.attachments << v.toString().left(64);
            for (const QJsonValue& v : o["mentionRoles"].toArray())
                if (s.mentionRoles.size() < 20) s.mentionRoles << v.toString().toULongLong();
            s.confirm = o["confirm"].toBool();
            return s;
        }
    };
}
