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
#include <QVector>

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
     * @brief The Latin letter another letter passes for, if any.
     *
     * Cyrillic, Greek and Armenian letters drawn the same as Latin ones in
     * most fonts; Latin's own variants that look like plain letters, such as
     * the dotless i and the small capitals; and the strokes that pass for an
     * l. Lower case only: callers lower the case first.
     *
     * Kept byte-identical in the client, which compares names it is told
     * against the ones it has pinned.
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
            // Armenian
            { 0x0585, 'o' }, { 0x057D, 'u' }, { 0x0570, 'h' }, { 0x0578, 'n' }, { 0x0581, 'g' }, { 0x0566, 'q' },
            // Latin variants: alpha, dotless i and j, script g, iota, long s
            { 0x0251, 'a' }, { 0x0131, 'i' }, { 0x0237, 'j' }, { 0x0261, 'g' }, { 0x0269, 'i' }, { 0x017F, 'f' },
            // Small capitals
            { 0x1D00, 'a' }, { 0x0299, 'b' }, { 0x1D04, 'c' }, { 0x1D05, 'd' }, { 0x1D07, 'e' }, { 0xA730, 'f' },
            { 0x0262, 'g' }, { 0x029C, 'h' }, { 0x026A, 'i' }, { 0x1D0A, 'j' }, { 0x1D0B, 'k' }, { 0x029F, 'l' },
            { 0x1D0D, 'm' }, { 0x0274, 'n' }, { 0x1D0F, 'o' }, { 0x1D18, 'p' }, { 0x0280, 'r' }, { 0xA731, 's' },
            { 0x1D1B, 't' }, { 0x1D1C, 'u' }, { 0x1D20, 'v' }, { 0x1D21, 'w' }, { 0x028F, 'y' }, { 0x1D22, 'z' },
            // Strokes that pass for an l
            { '|', 'l' }, { 0x2223, 'l' }, { 0x01C0, 'l' }, { 0xFFE8, 'l' }, { 0x05C0, 'l' },
        };
        const auto it = table.constFind(c.unicode());
        return it == table.constEnd() ? c : QChar(*it);
    }

    /**
     * @brief The Latin letter a capital of another script passes for, if any.
     *
     * Asked before the case is lowered: some capitals look Latin while their
     * small letters look like a different Latin letter, or none (Greek Mu,
     * Eta, Nu and Upsilon lower to letters drawn as u, n, v and u; Zeta to
     * one drawn as nothing Latin). Cherokee is all capitals to the eye, its
     * small letters included, and none of it lowers to Latin.
     *
     * Kept byte-identical in the client, like latinLookAlike().
     *
     * @param c Any character.
     * @return Its Latin look-alike in lower case, or @p c itself.
     */
    inline QChar capitalLookAlike(QChar c) {
        static const QHash<char16_t, char16_t> table = {
            // Greek capitals
            { 0x0391, 'a' }, { 0x0392, 'b' }, { 0x0395, 'e' }, { 0x0396, 'z' }, { 0x0397, 'h' }, { 0x0399, 'i' },
            { 0x039A, 'k' }, { 0x039C, 'm' }, { 0x039D, 'n' }, { 0x039F, 'o' }, { 0x03A1, 'p' }, { 0x03A4, 't' },
            { 0x03A5, 'y' }, { 0x03A7, 'x' }, { 0x03F9, 'c' }, { 0x037F, 'j' },
            // Cyrillic capitals
            { 0x0410, 'a' }, { 0x0412, 'b' }, { 0x0415, 'e' }, { 0x041A, 'k' }, { 0x041C, 'm' }, { 0x041D, 'h' },
            { 0x041E, 'o' }, { 0x0420, 'p' }, { 0x0421, 'c' }, { 0x0422, 't' }, { 0x0423, 'y' }, { 0x0425, 'x' },
            { 0x0405, 's' }, { 0x0406, 'i' }, { 0x0408, 'j' }, { 0x04AE, 'y' }, { 0x04AF, 'y' }, { 0x051A, 'q' },
            { 0x051C, 'w' }, { 0x04BA, 'h' }, { 0x04C0, 'l' }, { 0x0500, 'd' },
            // Armenian capitals
            { 0x054D, 'u' }, { 0x0555, 'o' }, { 0x053C, 'l' },
            // Cherokee
            { 0x13A0, 'd' }, { 0x13A1, 'r' }, { 0x13A2, 't' }, { 0x13A9, 'y' }, { 0x13AA, 'a' }, { 0x13AB, 'j' },
            { 0x13AC, 'e' }, { 0x13B3, 'w' }, { 0x13B7, 'm' }, { 0x13BB, 'h' }, { 0x13C0, 'g' }, { 0x13C3, 'z' },
            { 0x13CF, 'b' }, { 0x13D2, 'r' }, { 0x13D4, 'w' }, { 0x13D5, 's' }, { 0x13D9, 'v' }, { 0x13DA, 's' },
            { 0x13DE, 'l' }, { 0x13DF, 'c' }, { 0x13E2, 'p' }, { 0x13E6, 'k' }, { 0x13F4, 'b' },
        };

        // Cherokee's small letters are its capitals drawn smaller.
        char16_t u = c.unicode();
        if (u >= 0xAB70 && u <= 0xABBF) u = static_cast<char16_t>(u - 0xAB70 + 0x13A0);
        else if (u >= 0x13F8 && u <= 0x13FD) u = static_cast<char16_t>(u - 8);

        const auto it = table.constFind(u);
        return it == table.constEnd() ? c : QChar(*it);
    }

    /**
     * @brief Whether a name mixes Latin letters with letters of a script that has Latin look-alikes.
     *
     * A name written in one script is a name; one that puts a Cyrillic,
     * Greek, Armenian or Cherokee letter among Latin ones is nearly always
     * pretending to be a Latin name it is not.
     *
     * @param name Any name.
     * @return true if it mixes them.
     */
    inline bool mixesLookAlikeScripts(const QString& name) {
        bool latin = false, other = false;
        const QVector<uint> points = name.toUcs4();
        for (const uint c : points) {
            switch (QChar::script(c)) {
                case QChar::Script_Latin:    latin = true; break;
                case QChar::Script_Cyrillic:
                case QChar::Script_Greek:
                case QChar::Script_Armenian:
                case QChar::Script_Cherokee: other = true; break;
                default: break;
            }
        }
        return latin && other;
    }

    /**
     * @brief What any name looks like at a glance, whatever script and marks it is written in.
     *
     * For display names, which may be anything, against usernames, which
     * are plain ASCII: compatibility forms unfolded (full-width, bold
     * mathematical letters), accents dropped, other scripts' look-alike
     * capitals made Latin before the case is lowered and their small letters
     * after, and everything that is not a letter or digit left out, spaces
     * and dots included. Then usernameSkeleton(). Two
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
            const QChar capital = capitalLookAlike(c);
            const QChar folded = capital != c ? capital : latinLookAlike(c.toLower());
            if (folded.isMark() || !folded.isLetterOrNumber()) continue;
            out += folded;
        }

        return usernameSkeleton(out);
    }

}
