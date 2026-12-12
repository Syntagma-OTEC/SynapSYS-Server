/**
 * @file SearchText.h
 * @brief What counts as a word to search, in a message and in a query.
 * @author SashexSRB
 *
 * A word is a run of letters and digits, or one character of a script written without spaces, folded (decomposed,
 * no accents, case-folded) before comparing. Query words must begin a message word, quoted ones match whole, all
 * in any order. Markup is not text: attachments count by file name, a preview by site and title, server emoji by
 * name; reply and forward headers and mentions by nothing. Tokens carry blob keys, so they are taken apart here,
 * never searched as text; the patterns follow the client's MessageMarkup. The server indexes channels with this and
 * the client searches what only it can read; kept byte-identical between the two so both agree on what matched.
 */

#pragma once

#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>
#include <cstdint>

namespace synapsys::model::search {

    /** @brief The longest query looked at, in characters. */
    inline constexpr int kMaxQueryChars = 300;

    /** @brief The most words a query is taken to have. */
    inline constexpr int kMaxTerms = 10;

    /** @brief Words are compared up to this many characters. */
    inline constexpr int kMaxWordChars = 64;

    /** @brief Results to a page. */
    inline constexpr int kPageSize = 25;

    /** @brief The most roles a message is found by, as many as the server lets one ping. */
    inline constexpr int kMaxRoleWords = 20;

    /** @brief How far back the inbox looks, in days. */
    inline constexpr int kInboxDays = 30;

    /** @brief The most places an inbox query may leave out (muted channels and categories). */
    inline constexpr int kInboxMaxSkipped = 500;

    /** @brief What the inbox lists. Bits, as the protocol sends them. */
    enum Pings : int {
        PingYou      = 1, ///< Mentions of the asker, and replies to them that ping.
        PingRoles    = 2, ///< Mentions of the asker's roles that the server let ping.
        PingEveryone = 4, ///< @everyone and @here from someone allowed to use them.
        PingAll      = PingYou | PingRoles | PingEveryone
    };

    /** @brief What a message holds besides its text. Bits, as the protocol sends them. */
    enum Has : std::uint8_t {
        HasLink  = 1 << 0, ///< A link, in its text or as a preview.
        HasImage = 1 << 1, ///< An image.
        HasFile  = 1 << 2, ///< A file.
        HasVideo = 1 << 3, ///< A video.
    };

    /** @brief Whether a character is a word of its own: a script written without spaces. */
    inline bool standsAlone(char32_t c) {
        return (c >= 0x3040 && c <= 0x30FF)     // Hiragana, Katakana
            || (c >= 0x3400 && c <= 0x4DBF)     // CJK extension A
            || (c >= 0x4E00 && c <= 0x9FFF)     // CJK unified ideographs
            || (c >= 0xF900 && c <= 0xFAFF)     // CJK compatibility ideographs
            || (c >= 0x20000 && c <= 0x3134F);  // CJK extensions B and on
    }

    /** @brief Calls @p f(start, length) for every word of @p text, in order; positions are into the text as written, for marking. */
    template <typename F>
    inline void eachWord(const QString& text, F&& f) {
        const int n = static_cast<int>(text.size());
        int start = -1;

        for (int i = 0; i < n;) {
            char32_t c = text.at(i).unicode();
            int width = 1;
            if (QChar::isHighSurrogate(c) && i + 1 < n && text.at(i + 1).isLowSurrogate()) {
                c = QChar::surrogateToUcs4(text.at(i), text.at(i + 1));
                width = 2;
            }

            const QChar::Category cat = QChar::category(c);
            const bool mark = cat == QChar::Mark_NonSpacing || cat == QChar::Mark_SpacingCombining
                           || cat == QChar::Mark_Enclosing;

            if (standsAlone(c)) {
                if (start >= 0) { f(start, i - start); start = -1; }
                f(i, width);
            } else if (QChar::isLetterOrNumber(c) || (mark && start >= 0)) {
                if (start < 0) start = i;
            } else if (start >= 0) {
                f(start, i - start);
                start = -1;
            }
            i += width;
        }

        if (start >= 0) f(start, n - start);
    }

    /** @brief A word, as eachWord() finds it, as it is compared: decomposed, without accents, case-folded, cut short. */
    inline QString fold(const QString& word) {
        const QString decomposed = word.normalized(QString::NormalizationForm_KD);
        QString out;
        out.reserve(decomposed.size());

        for (const QChar c : decomposed) {
            const QChar::Category cat = c.category();
            if (cat == QChar::Mark_NonSpacing || cat == QChar::Mark_SpacingCombining || cat == QChar::Mark_Enclosing)
                continue;
            out.append(c);
        }
        return out.toCaseFolded().left(kMaxWordChars);
    }

    /** @brief The folded words of @p text, each once. */
    inline QSet<QString> words(const QString& text) {
        QSet<QString> out;
        eachWord(text, [&](int start, int length) {
            const QString w = fold(text.mid(start, length));
            if (!w.isEmpty()) out.insert(w);
        });
        return out;
    }

    /** @brief One word of a query. */
    struct Term {
        QString word;          ///< Folded.
        bool    exact = false; ///< Quoted, or one byte long: the whole word, not its start.
        bool operator==(const Term& o) const { return word == o.word && exact == o.exact; }
    };

    /** @brief The words of a query, quoted ones whole: at most kMaxTerms, each once. @p query: filters already taken out. */
    inline QVector<Term> terms(const QString& query) {
        QVector<Term> out;
        const QString q = query.left(kMaxQueryChars);

        // Odd pieces are inside quotes; an unclosed quote runs to the end.
        const QStringList pieces = q.split(QLatin1Char('"'));
        for (int p = 0; p < pieces.size(); ++p) {
            const QString& piece = pieces.at(p);
            eachWord(piece, [&](int start, int length) {
                if (out.size() >= kMaxTerms) return;
                // One byte (a Latin letter or digit) is a whole word: as a start it would be the start of nearly every message.
                const QString word = fold(piece.mid(start, length));
                const Term t{ word, p % 2 == 1 || word.toUtf8().size() == 1 };
                if (!t.word.isEmpty() && !out.contains(t)) out.append(t);
            });
        }
        return out;
    }

    /** @brief Whether a folded word of a message is one a term asks for. */
    inline bool matches(const QString& word, const Term& term) {
        return term.exact ? word == term.word : word.startsWith(term.word);
    }

    /** @brief A message taken apart for searching. */
    struct Searchable {
        QString          text;     ///< What can be found by its words.
        std::uint8_t     has = 0;  ///< Has bits.
        QVector<quint64> mentions; ///< The accounts it mentions, each once.
        QVector<quint64> roles;    ///< The roles it names, each once; whether they ping is the server's say.
        bool             everyone = false; ///< Whether it says @everyone or @here; the same.
        quint64          replyTo = 0;      ///< Whom it replies to with a ping, if anyone.
    };

    namespace detail {
        inline QString decoded(const QString& field) {
            return QUrl::fromPercentEncoding(field.toLatin1());
        }
        inline const QRegularExpression& replyHeader() {
            static const QRegularExpression re(QStringLiteral("\\A<reply:([0-9]{1,20})(?:@([0-9]{1,20}))?>"));
            return re;
        }
        inline const QRegularExpression& forwardHeader() {
            static const QRegularExpression re(QStringLiteral(
                "\\A<fwd:(?:c:([0-9]{1,20}):([0-9]{1,20}):([0-9]{1,20})|(d)):([0-9]{1,15}):([A-Za-z0-9%._~-]{0,300})>"));
            return re;
        }
        inline const QRegularExpression& imageToken() {
            static const QRegularExpression re(QStringLiteral(
                "<img:([0-9a-f]{32}):([A-Za-z0-9_-]{43}):(png|jpeg|webp|gif):([0-9]{1,5})x([0-9]{1,5}):([0-9]{1,9}):([A-Za-z0-9%._~-]{0,300})>"));
            return re;
        }
        inline const QRegularExpression& fileToken() {
            static const QRegularExpression re(QStringLiteral(
                "<file:([0-9a-f]{32}):([A-Za-z0-9_-]{43}):([0-9]{1,13}):([A-Za-z0-9%._~-]{0,1600})>"));
            return re;
        }
        inline const QRegularExpression& videoToken() {
            static const QRegularExpression re(QStringLiteral(
                "<video:([0-9a-f]{32}):([A-Za-z0-9_-]{43}):([0-9]{1,5})x([0-9]{1,5}):([0-9]{1,10}):([0-9]{1,13}):"
                "([0-9a-f]{32})?:([A-Za-z0-9%._~-]{0,1600})>"));
            return re;
        }
        inline const QRegularExpression& linkToken() {
            static const QRegularExpression re(QStringLiteral(
                "<link:([A-Za-z0-9%._~-]{1,6200}):([A-Za-z0-9%._~-]{0,300}):([A-Za-z0-9%._~-]{0,1800}):"
                "([A-Za-z0-9%._~-]{0,2700}):([0-9a-f]{32})?>"));
            return re;
        }
        inline const QRegularExpression& inlineToken() {
            static const QRegularExpression re(QStringLiteral("<@([0-9]{1,20}|everyone|here)>|<#([0-9]{1,20})>|<@&([0-9]{1,20})>"));
            return re;
        }
        inline const QRegularExpression& expressionToken() {
            static const QRegularExpression re(QStringLiteral("<(?:emoji|sticker):[0-9]{1,20}:([A-Za-z0-9_]{2,32})>"));
            return re;
        }
        inline const QRegularExpression& webAddress() {
            static const QRegularExpression re(QStringLiteral("https?://\\S"), QRegularExpression::CaseInsensitiveOption);
            return re;
        }
        inline QRegularExpressionMatch at(const QRegularExpression& re, const QString& text, int pos) {
            return re.match(text, pos, QRegularExpression::NormalMatch, QRegularExpression::AnchorAtOffsetMatchOption);
        }
    }

    /** @brief The searchable side of a message's plain text. @p content: as written, markup and all. */
    inline Searchable searchable(const QString& content) {
        using namespace detail;
        Searchable out;
        QStringList parts;
        int pos = 0;
        bool forwarded = false;
        if (const auto m = forwardHeader().match(content); m.hasMatch()) {
            forwarded = true;
            pos = static_cast<int>(m.capturedEnd(0));
        } else if (const auto r = replyHeader().match(content); r.hasMatch()) {
            out.replyTo = r.captured(2).toULongLong();
            pos = static_cast<int>(r.capturedEnd(0));
        }

        for (auto m = at(imageToken(), content, pos); m.hasMatch(); m = at(imageToken(), content, pos)) {
            out.has |= HasImage;
            parts << decoded(m.captured(7));
            pos = static_cast<int>(m.capturedEnd(0));
        }

        for (;;) {
            if (const auto m = at(fileToken(), content, pos); m.hasMatch()) {
                out.has |= HasFile;
                parts << decoded(m.captured(4));
                pos = static_cast<int>(m.capturedEnd(0));
            } else if (const auto v = at(videoToken(), content, pos); v.hasMatch()) {
                out.has |= HasVideo;
                parts << decoded(v.captured(8));
                pos = static_cast<int>(v.capturedEnd(0));
            } else {
                break;
            }
        }

        if (const auto m = at(linkToken(), content, pos); m.hasMatch()) {
            out.has |= HasLink;
            parts << decoded(m.captured(2)) << decoded(m.captured(3));
            pos = static_cast<int>(m.capturedEnd(0));
        }

        QString body = content.mid(pos);
        if (webAddress().match(body).hasMatch()) out.has |= HasLink;

        // The server's emoji and stickers are found by their names.
        body.replace(expressionToken(), QStringLiteral(" \\1 "));

        // Mentions name accounts by number; the number is nobody's word.
        QString text;
        int last = 0;
        for (auto it = inlineToken().globalMatch(body); it.hasNext();) {
            const auto m = it.next();
            text += QStringView(body).mid(last, m.capturedStart(0) - last);
            text += QLatin1Char(' ');
            last = static_cast<int>(m.capturedEnd(0));

            bool ok = false;
            const quint64 user = m.captured(1).toULongLong(&ok);
            if (ok && user != 0 && !out.mentions.contains(user)) out.mentions.append(user);
            if (!ok && m.capturedLength(1) > 0) out.everyone = true;

            const quint64 role = m.captured(3).toULongLong(&ok);
            if (ok && role != 0 && !out.roles.contains(role) && out.roles.size() < kMaxRoleWords) out.roles.append(role);
        }

        text += QStringView(body).mid(last);
        parts << text;
        out.text = parts.join(QLatin1Char(' '));

        // A forward's mentions were someone else's, in another place: they ping nobody here.
        if (forwarded) {
            out.mentions.clear();
            out.roles.clear();
            out.everyone = false;
        }
        return out;
    }
}
