/**
 * @file Docs.h
 * @brief Docs channels: pages in a tree, each with its versions.
 * @author SashexSRB
 *
 * A docs channel holds pages, nested up to kMaxDepth deep and kept in the
 * order their writers give them. A page's title and its words are sealed
 * under the channel's key, apart: the tree needs every title and only the
 * open page's words. Every save is a new version, and the versions before it
 * stay to be read, compared and brought back.
 *
 * A page's words are Markdown. Its pictures, videos and files are the same
 * tokens a message carries (utils/MessageMarkup.h), listed beside the words,
 * and placed among them as `![caption](media:key)`, where the key is the start
 * of the attachment's id.
 *
 * One writer at a time: whoever edits a page holds it, for kLockSeconds at a
 * time, renewed while the editor is open and let go when it closes or their
 * connection does.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <algorithm>

namespace synapsys::model::docs {

    /** @brief The most pages a channel holds. */
    inline constexpr int kMaxPages = 500;
    /** @brief How deep pages nest: a page at the top is at depth 1. */
    inline constexpr int kMaxDepth = 4;
    inline constexpr int kMaxTitleChars = 120;
    inline constexpr int kMaxBodyChars = 60000;
    /** @brief The most pictures, videos and files a page carries, posters included. */
    inline constexpr int kMaxMedia = 60;
    /** @brief A sealed title and sealed words, in UTF-16 units: room for them at their longest. */
    inline constexpr int kMaxSealedTitleChars = 512;
    inline constexpr int kMaxSealedContentChars = 320 * 1024;
    /** @brief The most new files one save brings. */
    inline constexpr int kMaxNewAttachments = 20;
    /** @brief How long a hold on a page lasts unless renewed, and how often an editor renews it. */
    inline constexpr int kLockSeconds = 120;
    inline constexpr int kLockRenewSeconds = 45;
    /** @brief The most pages one connection holds at once: one is being edited, the rest are a writer shutting others out. */
    inline constexpr int kMaxHeldPages = 3;
    /** @brief Versions in a page of a page's history. */
    inline constexpr int kHistoryPageSize = 50;
    /** @brief The most versions a page keeps; the oldest go past it. */
    inline constexpr int kMaxVersions = 200;
    /** @brief The shortest key a page's words name one of its files by. */
    inline constexpr int kMediaKeyChars = 8;

    /** @brief The scheme a page's words place its files with. */
    inline const QString kMediaScheme = QStringLiteral("media:");
    /** @brief The scheme a link to another page of the channel carries, followed by its id. */
    inline const QString kPageScheme = QStringLiteral("page:");

    /** @return Whether @p key could name one of a page's files: lower-case hex, kMediaKeyChars to 32 long. */
    inline bool isMediaKey(const QString& key) {
        if (key.size() < kMediaKeyChars || key.size() > 32) return false;
        for (const QChar c : key)
            if (!((c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('a') && c <= QLatin1Char('f'))))
                return false;
        return true;
    }

    /** @brief A page's words as they are sealed: Markdown, and the tokens of its files. */
    struct PageText {
        QString body;
        QStringList media;

        QJsonObject toJson() const {
            return QJsonObject{ {"body", body}, {"media", QJsonArray::fromStringList(media)} };
        }

        /** @brief Read leniently: what does not fit is cut or left out. */
        static PageText fromJson(const QJsonObject& o) {
            PageText t;
            t.body = o["body"].toString().left(kMaxBodyChars);
            for (const QJsonValue& v : o["media"].toArray()) {
                if (t.media.size() >= kMaxMedia) break;
                if (v.isString() && !v.toString().isEmpty()) t.media << v.toString();
            }
            return t;
        }
    };

    /** @brief What the tree knows of a page, as the server sends it. */
    struct PageInfo {
        quint64 id = 0;
        quint64 parentId = 0;      ///< 0 at the top.
        int position = 0;          ///< Among its siblings, from 0.
        QString title;             ///< Sealed.
        int version = 0;
        quint64 createdBy = 0;
        quint64 editedBy = 0;
        qint64 editedAtMs = 0;
        quint64 lockedBy = 0;      ///< Who is editing it; 0 for nobody.

        QJsonObject toJson() const {
            QJsonObject o{ {"id", QString::number(id)}, {"parentId", QString::number(parentId)}, {"position", position},
                           {"title", title}, {"version", version}, {"createdBy", QString::number(createdBy)},
                           {"editedBy", QString::number(editedBy)}, {"editedAt", QString::number(editedAtMs)} };
            if (lockedBy != 0) o["lockedBy"] = QString::number(lockedBy);
            return o;
        }

        static PageInfo fromJson(const QJsonObject& o) {
            PageInfo p;
            p.id = o["id"].toString().toULongLong();
            p.parentId = o["parentId"].toString().toULongLong();
            p.position = std::max(0, o["position"].toInt());
            p.title = o["title"].toString().left(kMaxSealedTitleChars);
            p.version = std::max(0, o["version"].toInt());
            p.createdBy = o["createdBy"].toString().toULongLong();
            p.editedBy = o["editedBy"].toString().toULongLong();
            p.editedAtMs = o["editedAt"].toString().toLongLong();
            p.lockedBy = o["lockedBy"].toString().toULongLong();
            return p;
        }
    };

    /** @brief One version of a page, without its words. */
    struct VersionInfo {
        int version = 0;
        quint64 editedBy = 0;
        qint64 editedAtMs = 0;
        int restoredFrom = 0;      ///< The version it brought back; 0 for an edit.

        QJsonObject toJson() const {
            QJsonObject o{ {"version", version}, {"editedBy", QString::number(editedBy)},
                           {"editedAt", QString::number(editedAtMs)} };
            if (restoredFrom > 0) o["restoredFrom"] = restoredFrom;
            return o;
        }

        static VersionInfo fromJson(const QJsonObject& o) {
            VersionInfo v;
            v.version = std::max(0, o["version"].toInt());
            v.editedBy = o["editedBy"].toString().toULongLong();
            v.editedAtMs = o["editedAt"].toString().toLongLong();
            v.restoredFrom = std::max(0, o["restoredFrom"].toInt());
            return v;
        }
    };
}
