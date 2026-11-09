/**
 * @file Thread.h
 * @brief A thread: a conversation branching off a text channel.
 * @author SashexSRB
 *
 * A thread belongs to the channel it was started in, and is seen, read and
 * written in by whoever may do so there; it has no permissions of its own.
 * A private one is further seen only by its starter, the people and roles
 * put in it, and whoever manages private threads there.
 * Its messages are ordinary messages whose channel is the thread, sealed
 * under the channel's key. It may start from a message of the channel, which
 * then carries the thread's id, or from nothing.
 *
 * Those who started it, wrote in it or chose to follow it follow it. The
 * channel list shows a thread under its channel while it is active, and for
 * as long as one follows it.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <algorithm>

namespace synapsys::model {

    /** @brief The longest a thread's name may be, in characters. */
    inline constexpr int kThreadNameMax = 100;

    /** @brief How long a thread is shown under its channel after its last message, to those who do not follow it. */
    inline constexpr qint64 kThreadActiveSeconds = 3 * 24 * 60 * 60;

    /** @brief The most threads one channel may have: a ceiling on what one channel can be made to hold. */
    inline constexpr int kMaxThreadsPerChannel = 10000;

    /** @brief Threads to a page of a channel's list. */
    inline constexpr int kThreadPageSize = 50;

    /** @brief The most threads the channel list shows one account, the most recently active first. */
    inline constexpr int kMaxShownThreads = 200;

    /** @brief The most roles a private thread lets in. */
    inline constexpr int kMaxPrivateThreadRoles = 5;

    /** @brief The most people put in a private thread by name. */
    inline constexpr int kMaxPrivateThreadMembers = 100;

    /** @brief One thread, as it is stored and sent. */
    struct Thread {
        quint64          id = 0;
        quint64          channelId = 0;      ///< The channel it belongs to.
        QString          name;
        quint64          starterMessageId = 0; ///< The message it started from; 0 for none.
        quint64          createdBy = 0;
        QDateTime        createdAt;
        QDateTime        lastActivity;       ///< Its newest message, or when it was started.
        int              messageCount = 0;
        QVector<quint64> followers;
        bool             locked = false;             ///< Only Manage public threads may still write in it.
        bool             lockedByManager = false;    ///< Locked by one who manages threads, not its starter: theirs to undo.
        bool             archived = false;           ///< Nobody writes in it; out of the channel list, under Archived in the threads list.
        bool             archivedByManager = false;
        quint64          movedToChannel = 0;         ///< Turned into a forum post: the forum, and the post.
        quint64          movedToPost = 0;
        bool             isPrivate = false;          ///< Seen only by its starter, its people and roles, and who manages private threads.
        QVector<quint64> roles;                      ///< A private thread's roles.
        QVector<quint64> members;                    ///< A private thread's people, put in by name.
        bool             hidden = false;             ///< Read from hiddenJson(): only known to be there, private.

        /** @return Whether the channel list shows it to @p userId at @p now. */
        bool shownTo(quint64 userId, const QDateTime& now) const {
            if (archived) return false;
            return followers.contains(userId)
                || (lastActivity.isValid() && lastActivity.secsTo(now) <= kThreadActiveSeconds);
        }

        /** @return Whether @p userId, holding @p held, is in it: always for a thread that is not private. Not who manages them. */
        bool lets(quint64 userId, const QVector<quint64>& held) const {
            if (!isPrivate || userId == createdBy || members.contains(userId)) return true;
            return std::any_of(roles.cbegin(), roles.cend(), [&held](quint64 role) { return held.contains(role); });
        }

        /** @return What one who is not in a private thread is told of it: that it is there, and nothing of what it is. */
        QJsonObject hiddenJson() const {
            QJsonObject o{ {"id", QString::number(id)}, {"channelId", QString::number(channelId)}, {"private", true}, {"hidden", true} };
            if (starterMessageId != 0) o["starterMessageId"] = QString::number(starterMessageId);
            return o;
        }

        QJsonObject toJson() const {
            QJsonArray follow;
            for (quint64 f : followers) follow.append(QString::number(f));

            QJsonObject o{
                {"id", QString::number(id)},
                {"channelId", QString::number(channelId)},
                {"name", name},
                {"createdBy", QString::number(createdBy)},
                {"createdAt", createdAt.toUTC().toString(Qt::ISODateWithMs)},
                {"lastActivity", lastActivity.toUTC().toString(Qt::ISODateWithMs)},
                {"messageCount", messageCount},
                {"followers", follow},
            };

            if (starterMessageId != 0) o["starterMessageId"] = QString::number(starterMessageId);
            if (locked) o["locked"] = lockedByManager ? QStringLiteral("manager") : QStringLiteral("starter");
            if (archived) o["archived"] = archivedByManager ? QStringLiteral("manager") : QStringLiteral("starter");
            if (movedToPost != 0)
                o["movedTo"] = QJsonObject{ {"channelId", QString::number(movedToChannel)}, {"postId", QString::number(movedToPost)} };
            if (isPrivate) {
                QJsonArray inRoles, inMembers;
                for (quint64 r : roles) inRoles.append(QString::number(r));
                for (quint64 m : members) inMembers.append(QString::number(m));
                o["private"] = true;
                o["roles"] = inRoles;
                o["members"] = inMembers;
            }
            return o;
        }

        static Thread fromJson(const QJsonObject& o) {
            Thread t;
            t.id = o["id"].toString().toULongLong();
            t.channelId = o["channelId"].toString().toULongLong();
            t.name = o["name"].toString().left(kThreadNameMax);
            t.starterMessageId = o["starterMessageId"].toString().toULongLong();
            t.createdBy = o["createdBy"].toString().toULongLong();
            t.createdAt = QDateTime::fromString(o["createdAt"].toString(), Qt::ISODateWithMs);
            t.lastActivity = QDateTime::fromString(o["lastActivity"].toString(), Qt::ISODateWithMs);
            t.messageCount = std::max(0, o["messageCount"].toInt());
            t.locked = o.contains("locked");
            t.lockedByManager = o["locked"].toString() == QLatin1String("manager");
            t.archived = o.contains("archived");
            t.archivedByManager = o["archived"].toString() == QLatin1String("manager");
            const QJsonObject moved = o["movedTo"].toObject();
            t.movedToChannel = moved["channelId"].toString().toULongLong();
            t.movedToPost = t.movedToChannel != 0 ? moved["postId"].toString().toULongLong() : 0;

            for (const QJsonValue& v : o["followers"].toArray())
                if (const quint64 f = v.toString().toULongLong(); f != 0 && !t.followers.contains(f)) t.followers.append(f);
            t.isPrivate = o["private"].toBool();
            t.hidden = t.isPrivate && o["hidden"].toBool();
            for (const QJsonValue& v : o["roles"].toArray())
                if (const quint64 r = v.toString().toULongLong(); r != 0 && !t.roles.contains(r) && t.roles.size() < kMaxPrivateThreadRoles)
                    t.roles.append(r);
            for (const QJsonValue& v : o["members"].toArray())
                if (const quint64 m = v.toString().toULongLong(); m != 0 && !t.members.contains(m) && t.members.size() < kMaxPrivateThreadMembers)
                    t.members.append(m);
            return t;
        }
    };
}
