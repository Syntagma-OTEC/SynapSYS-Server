/**
 * @file Forward.h
 * @brief A forwarded message: the header saying where it came from, and what makes it a true copy.
 * @author SashexSRB
 *
 * A forward is a message of its own, by whoever forwarded it, whose text is a
 * copy of another message. The copy starts with a header where a reply's
 * would be:
 *
 *     <fwd:c:channelId:messageId:authorId:sentMs:name>   from a channel or a thread
 *     <fwd:d:sentMs:name>                                from a direct message
 *
 * then the source's images, files, videos and link preview, each under a new
 * id and key (the forwarder's client seals them again and uploads them under
 * the usual limits), then the source's words exactly as they were. A reply's
 * header is left behind: what it pointed at is somewhere else. The name is the
 * author's as the forwarder saw it, for when the reader cannot look them up.
 *
 * In a channel the server checks a forward before it keeps it: the forwarder
 * can see the source, and the copy is the source, word for word and file for
 * file (isCopyOf()). It then stamps the message with where it came from
 * (stamp()), which is what readers trust; a header in a message without a
 * stamp is drawn as nothing. A forward of a forward keeps the first header.
 * A direct message's source cannot be checked by anyone but the two people
 * in it, so one is only ever said to come "from a direct message", unlinked.
 *
 * A forward pings nobody: the mentions in a copy were someone else's.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include "SearchText.h"

#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QPair>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>
#include <algorithm>
#include <optional>

namespace synapsys::model::forward {

    /** @brief Most channels and people one message is forwarded to at once. */
    inline constexpr int kMaxTargets = 5;

    /** @brief Longest author name a header keeps, in characters. */
    inline constexpr int kNameMax = 100;

    /** @brief Longest a header is, encoded: what a forward may run past the usual length by. */
    inline constexpr int kHeaderMax = 400;

    /**
     * @struct Header
     * @brief Where a forward came from.
     */
    struct Header {
        bool    dm = false;      ///< From a direct message; nothing else in it can be checked.
        quint64 channelId = 0;   ///< The channel or thread it was in; 0 for a direct message.
        quint64 messageId = 0;   ///< The source message; 0 for a direct message.
        quint64 authorId = 0;    ///< Who wrote it; 0 for a direct message.
        qint64  sentMs = 0;      ///< When it was sent.
        QString name;            ///< Its author's name, as the forwarder saw it.

        bool operator==(const Header& o) const {
            return dm == o.dm && channelId == o.channelId && messageId == o.messageId && authorId == o.authorId
                && sentMs == o.sentMs && name == o.name;
        }
    };

    /**
     * @brief A name encoded for a header: cut until it fits, never mid-character.
     * @param name The name as shown.
     */
    inline QString encodedName(const QString& name) {
        QString cut = name.left(kNameMax);
        for (;;) {
            const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(cut));
            if (encoded.size() <= 300) return encoded;

            cut.chop(1);
            if (!cut.isEmpty() && cut.back().isHighSurrogate()) cut.chop(1);
        }
    }

    /**
     * @brief The header a content starts with.
     * @param content The text, markup and all.
     * @param length Set to the header's length in characters; 0 when there is none.
     * @return It, or nothing when the content does not start with one.
     */
    inline std::optional<Header> header(const QString& content, int* length = nullptr) {
        if (length) *length = 0;

        const QRegularExpressionMatch m = search::detail::forwardHeader().match(content);
        if (!m.hasMatch()) return std::nullopt;

        Header h;
        h.dm = m.capturedLength(4) > 0;
        h.channelId = m.captured(1).toULongLong();
        h.messageId = m.captured(2).toULongLong();
        h.authorId  = m.captured(3).toULongLong();
        h.sentMs    = m.captured(5).toLongLong();
        h.name      = QUrl::fromPercentEncoding(m.captured(6).toLatin1()).left(kNameMax);

        // A channel's source names all three, none of them 0.
        if (!h.dm && (h.channelId == 0 || h.messageId == 0 || h.authorId == 0)) return std::nullopt;

        if (length) *length = static_cast<int>(m.capturedEnd(0));
        return h;
    }

    /**
     * @brief The header written out, to put at the front of a copy.
     * @param h Where it came from.
     */
    inline QString token(const Header& h) {
        const QString when = QString::number(std::max<qint64>(0, h.sentMs));
        if (h.dm) return QStringLiteral("<fwd:d:") + when + QLatin1Char(':') + encodedName(h.name) + QLatin1Char('>');

        return QStringLiteral("<fwd:c:%1:%2:%3:").arg(h.channelId).arg(h.messageId).arg(h.authorId)
             + when + QLatin1Char(':') + encodedName(h.name) + QLatin1Char('>');
    }

    /**
     * @brief The server's stamp on a forward it checked, as the message carries it.
     * @param h Where it came from; its name is not part of the stamp.
     */
    inline QJsonObject stamp(const Header& h) {
        if (h.dm) return QJsonObject{ {"dm", true} };
        return QJsonObject{ {"channelId", QString::number(h.channelId)}, {"messageId", QString::number(h.messageId)},
                            {"authorId", QString::number(h.authorId)}, {"sentMs", QString::number(h.sentMs)} };
    }

    /**
     * @brief A stamp read back.
     * @param v The message's "forward".
     * @return It, or nothing for a message that is not a forward, or a stamp that does not parse.
     */
    inline std::optional<Header> fromStamp(const QJsonValue& v) {
        if (!v.isObject()) return std::nullopt;

        const QJsonObject o = v.toObject();
        Header h;
        if (o.value("dm").toBool(false)) {
            h.dm = true;
            return h;
        }

        h.channelId = o.value("channelId").toString().toULongLong();
        h.messageId = o.value("messageId").toString().toULongLong();
        h.authorId  = o.value("authorId").toString().toULongLong();
        h.sentMs    = o.value("sentMs").toString().toLongLong();
        if (h.channelId == 0 || h.messageId == 0 || h.authorId == 0 || h.sentMs <= 0) return std::nullopt;
        return h;
    }

    /**
     * @brief Whether a stamp and the header in the text agree, all but the name.
     */
    inline bool agree(const Header& stamped, const Header& written) {
        if (stamped.dm || written.dm) return stamped.dm == written.dm;
        return stamped.channelId == written.channelId && stamped.messageId == written.messageId
            && stamped.authorId == written.authorId && stamped.sentMs == written.sentMs;
    }

    /**
     * @struct Parts
     * @brief A content taken apart, the way MessageMarkup reads it.
     */
    struct Parts {
        QString header;              ///< The reply header or the forward header, as written; empty for none.
        bool    forwarded = false;   ///< Whether header is a forward's.
        QVector<QStringList> images; ///< Each image token's fields, captures 0 to 7.
        QVector<QStringList> files;  ///< Each file's or video's: "file" or "video", then captures 0 to 8.
        QStringList link;            ///< The link preview's, captures 0 to 5; empty for none.
        QString body;                ///< The words.
    };

    /** @return @p content taken apart. */
    inline Parts parts(const QString& content) {
        using namespace search::detail;
        Parts out;
        int pos = 0;

        const auto all = [](const QRegularExpressionMatch& m) {
            QStringList fields;
            for (int i = 0; i <= m.lastCapturedIndex(); ++i) fields << m.captured(i);
            return fields;
        };

        int length = 0;
        if (header(content, &length)) {
            out.forwarded = true;
            out.header = content.left(length);
            pos = length;
        } else if (const auto m = replyHeader().match(content); m.hasMatch()) {
            out.header = m.captured(0);
            pos = static_cast<int>(m.capturedEnd(0));
        }

        for (auto m = at(imageToken(), content, pos); m.hasMatch(); m = at(imageToken(), content, pos)) {
            out.images << all(m);
            pos = static_cast<int>(m.capturedEnd(0));
        }

        for (;;) {
            if (const auto m = at(fileToken(), content, pos); m.hasMatch()) {
                out.files << (QStringList{ QStringLiteral("file") } + all(m));
                pos = static_cast<int>(m.capturedEnd(0));
            } else if (const auto v = at(videoToken(), content, pos); v.hasMatch()) {
                out.files << (QStringList{ QStringLiteral("video") } + all(v));
                pos = static_cast<int>(v.capturedEnd(0));
            } else {
                break;
            }
        }

        if (const auto m = at(linkToken(), content, pos); m.hasMatch()) {
            out.link = all(m);
            pos = static_cast<int>(m.capturedEnd(0));
        }

        out.body = content.mid(pos);
        return out;
    }

    /**
     * @brief Whether @p copy is a forward of @p source: its header, then the same files under new ids, then the same words.
     *
     * What the header says is checked by the caller against the source; here only
     * that a forward of a forward keeps the header it had.
     *
     * @param copy The forward's text, opened.
     * @param source The source's text, opened.
     * @param ids Set to the copy's files' ids, images first, as the message must name them.
     */
    inline bool isCopyOf(const QString& copy, const QString& source, QStringList* ids = nullptr) {
        const Parts c = parts(copy);
        const Parts s = parts(source);
        if (ids) ids->clear();

        if (!c.forwarded || (s.forwarded && c.header != s.header)) return false;
        if (c.body != s.body || c.images.size() != s.images.size() || c.files.size() != s.files.size()
            || c.link.isEmpty() != s.link.isEmpty())
            return false;

        // The source's ids to the copy's, for what names an image: a video's poster, a preview's picture.
        QHash<QString, QString> renamed;
        QSet<QString> seen;
        QStringList named;
        const auto take = [&](const QString& id) {
            if (seen.contains(id)) return false;
            seen.insert(id);
            named << id;
            return true;
        };
        const auto same = [](const QStringList& a, const QStringList& b, std::initializer_list<int> fields) {
            for (int f : fields)
                if (a.value(f) != b.value(f)) return false;
            return true;
        };
        const auto mapped = [&renamed](const QString& from, const QString& to) {
            return from.isEmpty() ? to.isEmpty() : (!to.isEmpty() && renamed.value(from) == to);
        };

        // An image: type, size in pixels, bytes and name.
        for (int i = 0; i < c.images.size(); ++i) {
            const QStringList& ci = c.images.at(i);
            const QStringList& si = s.images.at(i);
            if (!same(ci, si, { 3, 4, 5, 6, 7 }) || !take(ci.value(1))) return false;
            renamed.insert(si.value(1), ci.value(1));
        }

        // A file: bytes and name. A video: size, length, bytes, name, and the same poster.
        for (int i = 0; i < c.files.size(); ++i) {
            const QStringList& cf = c.files.at(i);
            const QStringList& sf = s.files.at(i);
            if (cf.value(0) != sf.value(0) || !take(cf.value(2))) return false;

            const bool video = cf.value(0) == QLatin1String("video");
            if (!video && !same(cf, sf, { 4, 5 })) return false;
            if (video && (!same(cf, sf, { 4, 5, 6, 7, 9 }) || !mapped(sf.value(8), cf.value(8)))) return false;
        }

        // A preview: link, site, title and words, and the same picture.
        if (!c.link.isEmpty() && (!same(c.link, s.link, { 1, 2, 3, 4 }) || !mapped(s.link.value(5), c.link.value(5))))
            return false;

        if (ids) *ids = named;
        return true;
    }

    /**
     * @brief A copy of @p source as a forward, with its files renamed.
     *
     * The words are kept exactly; a reply's header is left behind; a forward's
     * header stays, so a forward of a forward still says where it first came from.
     *
     * @param source The source's text, opened.
     * @param h The header to give it, unless the source has one.
     * @param renamed For each of the source's files and images, its new id and its new key's text.
     * @return The copy; empty when a file has no new name.
     */
    inline QString copyOf(const QString& source, const Header& h, const QHash<QString, QPair<QString, QString>>& renamed) {
        const Parts s = parts(source);
        QString out = s.forwarded ? s.header : token(h);

        // A token with its id and key swapped: fields 1 and 2 of every kind.
        const auto rewrite = [&renamed](const QStringList& fields, int idField, int keyField, bool* ok) {
            const auto it = renamed.constFind(fields.value(idField));
            if (it == renamed.constEnd()) {
                *ok = false;
                return QString();
            }

            QString token = fields.value(0);
            const QString key = fields.value(keyField);
            const QString id = fields.value(idField);
            const int keyAt = static_cast<int>(token.indexOf(QLatin1Char(':') + key + QLatin1Char(':')));
            const int idAt = static_cast<int>(token.indexOf(QLatin1Char(':') + id + QLatin1Char(':')));
            if (keyAt < 0 || idAt < 0) {
                *ok = false;
                return QString();
            }
            token.replace(keyAt + 1, key.size(), it->second);
            token.replace(idAt + 1, id.size(), it->first);
            return token;
        };
        const auto renameRef = [&renamed](QString token, const QString& ref, bool* ok) {
            if (ref.isEmpty()) return token;
            const auto it = renamed.constFind(ref);
            if (it == renamed.constEnd()) {
                *ok = false;
                return token;
            }
            const int at = static_cast<int>(token.lastIndexOf(ref));
            return at < 0 ? token : token.replace(at, ref.size(), it->first);
        };

        bool ok = true;
        for (const QStringList& image : s.images) out += rewrite(image, 1, 2, &ok);

        for (const QStringList& file : s.files) {
            QStringList fields = file.mid(1);
            QString token = rewrite(fields, 1, 2, &ok);
            if (file.value(0) == QLatin1String("video")) {
                // The poster sits after the length; swap it where it is, not elsewhere.
                const QString poster = fields.value(7);
                if (!poster.isEmpty()) {
                    const auto it = renamed.constFind(poster);
                    const int at = static_cast<int>(token.indexOf(QLatin1Char(':') + poster + QLatin1Char(':')));
                    if (it == renamed.constEnd() || at < 0) ok = false;
                    else token.replace(at + 1, poster.size(), it->first);
                }
            }
            out += token;
        }

        if (!s.link.isEmpty()) out += renameRef(s.link.value(0), s.link.value(5), &ok);

        if (!ok) return QString();
        return out + s.body;
    }

}
