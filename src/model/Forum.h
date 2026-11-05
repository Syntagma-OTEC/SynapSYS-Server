/**
 * @file Forum.h
 * @brief Forum channels: their posts, tags, solutions and guidelines.
 * @author SashexSRB
 *
 * A forum post is a message of kind "forum" at the top of a forum channel.
 * Its words are a title and a body, sealed like an announcement's
 * (model/Post.h); its replies are the thread it starts with. The server keeps
 * beside it what the forum's list sorts and filters by: its tags, the reply
 * that solved it, how many replies it has and when it last had one, and
 * whether it is pinned, locked or closed as a duplicate. That reaches
 * clients as the message's state, the way a card's does.
 *
 * A forum may be in question and answer mode: its replies are answers,
 * voted up by readers, the accepted one (the solution) first. Whether it is
 * is the server's to know, for it counts the votes; so it is kept beside the
 * sealed settings, not in them.
 *
 * A forum's guidelines and the names of its tags are sealed under its key;
 * the server knows its tags only by their ids, which are what posts carry.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <optional>

namespace synapsys::model::forum {

    inline const QString kForum = QStringLiteral("forum");

    /** @brief The most tags a forum offers, and a post carries. */
    inline constexpr int kMaxTags = 20;
    inline constexpr int kMaxTagsPerPost = 5;
    inline constexpr int kMaxTagIdChars = 16;
    inline constexpr int kMaxTagNameChars = 24;
    inline constexpr int kMaxGuidelinesChars = 2000;
    /** @brief The sealed guidelines and tag names, in UTF-16 units: room for all of them at their longest. */
    inline constexpr int kMaxSettingsContentChars = 16 * 1024;
    /** @brief Posts in a page of a forum's list. */
    inline constexpr int kPageSize = 50;
    /** @brief The most posts a search of a forum looks among, newest first. */
    inline constexpr int kMaxSearchHits = 500;
    /** @brief The most people a post's "in this post" names. */
    inline constexpr int kMaxParticipants = 20;
    /** @brief The most replies a post may have to be merged into another. */
    inline constexpr int kMaxMergeReplies = 1000;
    /** @brief The shortest title, trimmed, that similar questions are looked for by. */
    inline constexpr int kSimilarMinChars = 8;
    /** @brief The longest title similar questions are looked for by. */
    inline constexpr int kSimilarMaxChars = 200;
    /** @brief The most similar questions said. */
    inline constexpr int kMaxSimilar = 5;
    /** @brief The most replies of a question and answer post a client loads to put them in order. */
    inline constexpr int kMaxOrderedAnswers = 1000;

    /** @brief How a forum's list is ordered. Pinned posts come first in each. */
    enum class Sort {
        Activity,    ///< Most recently replied to, or posted, first.
        Newest,      ///< Most recently posted first.
        Unanswered   ///< Only those without a reply, most recently posted first.
    };

    inline QString sortKey(Sort s) {
        switch (s) {
            case Sort::Newest:     return QStringLiteral("newest");
            case Sort::Unanswered: return QStringLiteral("unanswered");
            case Sort::Activity:   break;
        }
        return QStringLiteral("activity");
    }

    /** @return The order @p key names; latest activity for anything else. */
    inline Sort sortFromKey(const QString& key) {
        if (key == QLatin1String("newest"))     return Sort::Newest;
        if (key == QLatin1String("unanswered")) return Sort::Unanswered;
        return Sort::Activity;
    }

    /** @return Whether @p id is a tag's id: lower-case letters and digits, short. */
    inline bool isTagId(const QString& id) {
        if (id.isEmpty() || id.size() > kMaxTagIdChars) return false;
        for (const QChar c : id)
            if (!((c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))))
                return false;
        return true;
    }

    /**
     * @return The tag ids in @p value, if it is a list of distinct ones, at most @p max;
     *         nothing for anything else.
     */
    inline std::optional<QStringList> tagIdsFrom(const QJsonValue& value, int max) {
        if (!value.isArray()) return std::nullopt;
        const QJsonArray list = value.toArray();
        if (list.size() > max) return std::nullopt;

        QStringList ids;
        for (const QJsonValue& v : list) {
            const QString id = v.toString();
            if (!v.isString() || !isTagId(id) || ids.contains(id)) return std::nullopt;
            ids << id;
        }
        return ids;
    }

    /** @brief A forum's guidelines and the names of its tags, as the content seals them. */
    struct SettingsText {
        struct Tag {
            QString id;
            QString name;
        };
        QString guidelines;
        QVector<Tag> tags;

        QJsonObject toJson() const {
            QJsonArray list;
            for (const Tag& t : tags) list.append(QJsonObject{ {"id", t.id}, {"name", t.name} });
            return QJsonObject{ {"guidelines", guidelines}, {"tags", list} };
        }

        /** @brief Read leniently: what does not fit is cut or left out. */
        static SettingsText fromJson(const QJsonObject& o) {
            SettingsText s;
            s.guidelines = o["guidelines"].toString().left(kMaxGuidelinesChars);

            QSet<QString> seen;
            for (const QJsonValue& v : o["tags"].toArray()) {
                if (s.tags.size() >= kMaxTags) break;
                const QJsonObject t = v.toObject();
                const QString id = t["id"].toString();
                const QString name = t["name"].toString().simplified().left(kMaxTagNameChars);
                if (!isTagId(id) || name.isEmpty() || seen.contains(id)) continue;
                seen.insert(id);
                s.tags.append({ id, name });
            }
            return s;
        }

        /** @return The name of the tag with @p id; empty for one the forum does not have. */
        QString nameOf(const QString& id) const {
            for (const Tag& t : tags)
                if (t.id == id) return t.name;
            return {};
        }
    };

    /** @brief What the server keeps beside a forum post, as its message's state carries it. */
    struct PostState {
        QStringList tags;            ///< Its tags' ids.
        quint64 threadId = 0;        ///< The thread its replies are in.
        quint64 solutionId = 0;      ///< The reply that solved it, or the accepted answer; 0 while open.
        quint64 solvedBy = 0;        ///< That reply's author.
        int replies = 0;             ///< How many replies it has.
        qint64 lastActivityMs = 0;   ///< When it was posted or last replied to.
        bool pinned = false;
        bool locked = false;         ///< No new replies, but from whoever manages the forum's posts.
        quint64 duplicateOf = 0;     ///< Closed as a duplicate of this post of the same forum; 0 for none.

        QJsonObject toJson() const {
            QJsonObject o{ {"tags", QJsonArray::fromStringList(tags)}, {"replies", replies},
                           {"lastActivity", QString::number(lastActivityMs)}, {"pinned", pinned} };
            if (threadId != 0) o["threadId"] = QString::number(threadId);
            if (solutionId != 0) {
                o["solutionId"] = QString::number(solutionId);
                o["solvedBy"] = QString::number(solvedBy);
            }
            if (locked) o["locked"] = true;
            if (duplicateOf != 0) o["duplicateOf"] = QString::number(duplicateOf);
            return o;
        }

        static PostState fromJson(const QJsonObject& o) {
            PostState s;
            for (const QJsonValue& v : o["tags"].toArray())
                if (isTagId(v.toString()) && s.tags.size() < kMaxTagsPerPost) s.tags << v.toString();

            s.threadId = o["threadId"].toString().toULongLong();
            s.solutionId = o["solutionId"].toString().toULongLong();
            s.solvedBy = s.solutionId != 0 ? o["solvedBy"].toString().toULongLong() : 0;
            s.replies = std::max(0, o["replies"].toInt());
            s.lastActivityMs = o["lastActivity"].toString().toLongLong();
            s.pinned = o["pinned"].toBool();
            s.locked = o["locked"].toBool();
            s.duplicateOf = o["duplicateOf"].toString().toULongLong();
            return s;
        }
    };
}
