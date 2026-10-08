/**
 * @file UsernamePolicy.h
 * @brief The one definition of what a username may look like.
 * @author SashexSRB
 *
 * Applied at registration and at rename. Without it a name can be any length
 * and any characters, which is how a member registers a name that is also
 * someone's account id, or one that renders exactly like a moderator's.
 */

#pragma once

#include <QHash>
#include <QRegularExpression>
#include <QString>

namespace synapsys::utils {

    /** @brief Shortest name accepted. */
    inline constexpr int kUsernameMinLength = 3;

    /** @brief Longest name accepted. */
    inline constexpr int kUsernameMaxLength = 32;

    /**
     * @brief Whether a username is acceptable.
     *
     * ASCII letters, digits, dot, underscore and hyphen; starts and ends with
     * a letter or digit; three to thirty-two characters. Never thirty-two hex
     * digits, because that is the shape of an account id and recovery must
     * be able to tell the two apart.
     *
     * @param username The name to check, already trimmed.
     * @return true if it may be used.
     */
    inline bool isValidUsername(const QString& username) {
        if (username.size() < kUsernameMinLength || username.size() > kUsernameMaxLength)
            return false;

        static const QRegularExpression shape(
            QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]\\z"));
        if (!shape.match(username).hasMatch())
            return false;

        static const QRegularExpression accountIdShape(QStringLiteral("\\A[0-9A-Fa-f]{32}\\z"));
        return !accountIdShape.match(username).hasMatch();
    }

    /**
     * @brief What a username looks like at a glance, for telling look-alikes apart.
     *
     * Lower-cased, with the letters and digits that pass for one another in
     * most fonts folded together: 0 and o; 1, i and l; rn and m; vv and w.
     * Two names with the same skeleton can be told apart only by looking
     * closely, so only one of them may exist.
     *
     * @param username A valid username.
     * @return Its skeleton.
     */
    inline QString usernameSkeleton(const QString& username) {
        QString s = username.toLower();
        s.replace(QLatin1Char('0'), QLatin1Char('o'));
        s.replace(QLatin1Char('1'), QLatin1Char('l'));
        s.replace(QLatin1Char('i'), QLatin1Char('l'));
        s.replace(QStringLiteral("rn"), QStringLiteral("m"));
        s.replace(QStringLiteral("vv"), QStringLiteral("w"));
        return s;
    }

    /**
     * @brief The Latin letter another script's letter passes for, if any.
     *
     * Cyrillic and Greek letters drawn the same as Latin ones in most fonts.
     * Lower case only: callers lower the case first.
     *
     * @param c A lower-case character.
     * @return Its Latin look-alike, or @p c itself.
     */
    inline QChar latinLookAlike(QChar c) {
        static const QHash<char16_t, char16_t> table = {
            // Cyrillic
            { 0x0430, 'a' }, { 0x0432, 'b' }, { 0x0435, 'e' }, { 0x043A, 'k' }, { 0x043C, 'm' }, { 0x043D, 'h' },
            { 0x043E, 'o' }, { 0x0440, 'p' }, { 0x0441, 'c' }, { 0x0442, 't' }, { 0x0443, 'y' }, { 0x0445, 'x' },
            { 0x044C, 'b' }, { 0x0456, 'i' }, { 0x0458, 'j' }, { 0x0455, 's' }, { 0x0501, 'd' }, { 0x04CF, 'l' },
            { 0x051B, 'q' }, { 0x051D, 'w' }, { 0x04BB, 'h' }, { 0x0491, 'r' },
            // Greek
            { 0x03B1, 'a' }, { 0x03B2, 'b' }, { 0x03B5, 'e' }, { 0x03B9, 'i' }, { 0x03BA, 'k' }, { 0x03BD, 'v' },
            { 0x03BF, 'o' }, { 0x03C1, 'p' }, { 0x03C4, 't' }, { 0x03C5, 'u' }, { 0x03C7, 'x' }, { 0x03C9, 'w' },
            { 0x03B7, 'n' }, { 0x03BC, 'u' },
        };
        const auto it = table.constFind(c.unicode());
        return it == table.constEnd() ? c : QChar(*it);
    }

    /**
     * @brief What any name looks like at a glance, whatever script and marks it is written in.
     *
     * For display names, which may be anything, against usernames, which
     * are plain ASCII: compatibility forms unfolded (full-width, bold
     * mathematical letters), accents dropped, case lowered, other scripts'
     * look-alikes made Latin, and everything that is not a letter or digit
     * left out, spaces and dots included. Then usernameSkeleton(). Two
     * names with the same key pass for each other on screen.
     *
     * @param name Any name.
     * @return Its key.
     */
    inline QString lookAlikeKey(const QString& name) {
        const QString unfolded = name.normalized(QString::NormalizationForm_KD);

        QString out;
        out.reserve(unfolded.size());
        for (const QChar c : unfolded) {
            if (c.isMark() || !c.isLetterOrNumber()) continue;
            out += latinLookAlike(c.toLower());
        }

        return usernameSkeleton(out);
    }

}
