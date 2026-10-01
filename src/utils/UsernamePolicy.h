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

}
