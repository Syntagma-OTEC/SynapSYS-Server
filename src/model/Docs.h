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

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QSet>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <functional>
#include <optional>
#include <vector>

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

    /** @brief Most role rows one page's access names. */
    inline constexpr int kMaxAccessRows = 25;

    /** @brief Most other pages one page links to that the server keeps, for backlinks. */
    inline constexpr int kMaxLinks = 200;

    /** @brief Most templates a channel keeps beside the built-in ones. */
    inline constexpr int kMaxTemplates = 20;

    /** @brief Threads on a page still open, and the resolved ones kept after them (the oldest go). */
    inline constexpr int kMaxOpenThreads = 100;
    inline constexpr int kMaxResolvedThreads = 100;
    /** @brief Replies under one thread. */
    inline constexpr int kMaxReplies = 50;
    /** @brief A comment's words, the text it quotes, and a suggestion's new text, in characters, before sealing. */
    inline constexpr int kMaxCommentChars = 2000;
    inline constexpr int kMaxQuoteChars = 500;
    /** @brief A comment as sealed: its words, quote and new text, in any script, with room to spare. */
    inline constexpr int kMaxSealedCommentChars = 12 * 1024;
    /** @brief All the sealed comment text one page keeps, in characters: a page's comments always fit one answer's pages. */
    inline constexpr int kMaxCommentBytesPerPage = 2 * 1024 * 1024;

    /** @brief What a page's row says of one role: what the page above says, or yes, or no. */
    enum class Grant : int { Inherit = 0, Yes = 1, No = 2 };

    /** @return The grant @p v names; Inherit for anything else. */
    inline Grant grantFrom(const QJsonValue& v) {
        const int n = v.toInt(-1);
        return n == 1 ? Grant::Yes : n == 2 ? Grant::No : Grant::Inherit;
    }

    /** @brief One role's row in a page's access: whether it may read the page, and edit it. */
    struct AccessRow {
        quint64 roleId = 0;
        Grant read = Grant::Inherit;
        Grant edit = Grant::Inherit;

        QJsonObject toJson() const {
            return QJsonObject{ {"roleId", QString::number(roleId)}, {"read", static_cast<int>(read)}, {"edit", static_cast<int>(edit)} };
        }

        static AccessRow fromJson(const QJsonObject& o) {
            return AccessRow{ o["roleId"].toString().toULongLong(), grantFrom(o["read"]), grantFrom(o["edit"]) };
        }
    };

    /**
     * @return A page's rows as sent: distinct roles, at most kMaxAccessRows, the ones that say nothing left out;
     *         nothing for anything malformed.
     */
    inline std::optional<QVector<AccessRow>> accessFrom(const QJsonValue& v) {
        if (!v.isArray() || v.toArray().size() > kMaxAccessRows) return std::nullopt;

        QVector<AccessRow> rows;
        QSet<quint64> seen;
        for (const QJsonValue& item : v.toArray()) {
            if (!item.isObject()) return std::nullopt;
            const AccessRow row = AccessRow::fromJson(item.toObject());
            if (row.roleId == 0 || seen.contains(row.roleId)) return std::nullopt;
            seen.insert(row.roleId);
            if (row.read != Grant::Inherit || row.edit != Grant::Inherit) rows.append(row);
        }
        return rows;
    }

    /** @brief What one member may do with one page. */
    struct Rights {
        bool read = false;
        bool edit = false;
    };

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
        bool readOnly = false;     ///< Whoever it is sent to may read it, not edit it.

        // Kept by the server, never sent with the page.
        QVector<AccessRow> access; ///< Its own rows; pages below follow them.
        QVector<quint64> links;    ///< The pages it links to.

        QJsonObject toJson() const {
            QJsonObject o{ {"id", QString::number(id)}, {"parentId", QString::number(parentId)}, {"position", position},
                           {"title", title}, {"version", version}, {"createdBy", QString::number(createdBy)},
                           {"editedBy", QString::number(editedBy)}, {"editedAt", QString::number(editedAtMs)} };
            if (lockedBy != 0) o["lockedBy"] = QString::number(lockedBy);
            if (readOnly) o["readOnly"] = true;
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
            p.readOnly = o["readOnly"].toBool(false);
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

    /**
     * @brief Whether a page's own rows let someone holding @p held through, for reading or for editing.
     *
     * A role that says yes wins over one that says no; a role, either way, over
     * the row for everyone; nothing said, it lets through. Through here is not
     * enough: the page above, and the channel, must let them through too.
     */
    inline bool letsThrough(const QVector<AccessRow>& rows, const QSet<quint64>& held, quint64 everyoneId, bool forEdit) {
        bool yes = false;
        bool no = false;
        Grant everyone = Grant::Inherit;
        for (const AccessRow& row : rows) {
            const Grant g = forEdit ? row.edit : row.read;
            if (row.roleId == everyoneId) everyone = g;
            else if (held.contains(row.roleId)) {
                yes = yes || g == Grant::Yes;
                no = no || g == Grant::No;
            }
        }
        if (yes) return true;
        if (no) return false;
        return everyone != Grant::No;
    }

    /**
     * @brief What a member may do with each page of a channel: never more than the channel lets them,
     *        nor than the page above; a page's rows only take away.
     * @param held The roles they hold, @p everyoneId among them.
     * @param channelRead Whether the channel lets them read its pages.
     * @param channelEdit Whether it lets them write pages.
     * @param manager Whether they manage the channel: every page as the channel lets them, rows aside.
     */
    inline QHash<quint64, Rights> rightsFor(const std::vector<PageInfo>& pages, const QSet<quint64>& held, quint64 everyoneId,
                                            bool channelRead, bool channelEdit, bool manager) {
        QHash<quint64, const PageInfo*> byId;
        for (const PageInfo& p : pages) byId.insert(p.id, &p);

        QHash<quint64, Rights> rights;
        // Each page from the one above it; a chain that does not reach the top is no way in.
        std::function<Rights(quint64, int)> of = [&](quint64 id, int depth) -> Rights {
            if (const auto known = rights.constFind(id); known != rights.constEnd()) return *known;
            const PageInfo* page = byId.value(id);
            if (!page || depth > kMaxDepth + 1) return Rights{};

            const Rights above = page->parentId == 0 ? Rights{ channelRead, channelRead && channelEdit } : of(page->parentId, depth + 1);
            Rights here = above;
            if (!manager) {
                here.read = above.read && letsThrough(page->access, held, everyoneId, false);
                here.edit = here.read && above.edit && letsThrough(page->access, held, everyoneId, true);
            }
            rights.insert(id, here);
            return here;
        };

        for (const PageInfo& p : pages) of(p.id, 0);
        return rights;
    }

    /** @brief A page kept to start new ones from: sealed like a page, the channel's own. */
    struct Template {
        quint64 id = 0;
        QString title;             ///< Sealed.
        QString content;           ///< Sealed, as a page's.
        quint64 createdBy = 0;

        QJsonObject toJson() const {
            return QJsonObject{ {"id", QString::number(id)}, {"title", title}, {"content", content}, {"createdBy", QString::number(createdBy)} };
        }

        static Template fromJson(const QJsonObject& o) {
            Template t;
            t.id = o["id"].toString().toULongLong();
            t.title = o["title"].toString().left(kMaxSealedTitleChars);
            t.content = o["content"].toString().left(kMaxSealedContentChars);
            t.createdBy = o["createdBy"].toString().toULongLong();
            return t;
        }
    };

    /**
     * @brief A comment on a page, a reply to one, or a suggested change.
     *
     * What it says is sealed under the channel's key: its words, and for the
     * first of a thread the text it is about (block, where, and the quote) and
     * a suggestion's new text. The server keeps who, when and how it stands.
     */
    struct Comment {
        enum Kind { Note = 0, Suggestion = 1 };
        enum State { Open = 0, Accepted = 1, Rejected = 2 };

        quint64 id = 0;
        quint64 pageId = 0;
        quint64 threadId = 0;      ///< The thread's first comment; its own id for that one.
        quint64 authorId = 0;
        int kind = Note;
        int state = Open;          ///< A suggestion's; a note stays Open.
        QString content;           ///< Sealed.
        qint64 createdAtMs = 0;
        bool resolved = false;
        quint64 resolvedBy = 0;

        bool isThread() const { return threadId == id; }

        QJsonObject toJson() const {
            return QJsonObject{ {"id", QString::number(id)}, {"pageId", QString::number(pageId)},
                                {"threadId", QString::number(threadId)}, {"authorId", QString::number(authorId)},
                                {"kind", kind}, {"state", state}, {"content", content},
                                {"createdAt", createdAtMs}, {"resolved", resolved}, {"resolvedBy", QString::number(resolvedBy)} };
        }

        static Comment fromJson(const QJsonObject& o) {
            Comment c;
            c.id = o["id"].toString().toULongLong();
            c.pageId = o["pageId"].toString().toULongLong();
            c.threadId = o["threadId"].toString().toULongLong();
            c.authorId = o["authorId"].toString().toULongLong();
            c.kind = o["kind"].toInt() == Suggestion ? Suggestion : Note;
            c.state = std::clamp(o["state"].toInt(), int(Open), int(Rejected));
            c.content = o["content"].toString().left(kMaxSealedCommentChars);
            c.createdAtMs = o["createdAt"].toInteger();
            c.resolved = o["resolved"].toBool();
            c.resolvedBy = o["resolvedBy"].toString().toULongLong();
            return c;
        }
    };
}
