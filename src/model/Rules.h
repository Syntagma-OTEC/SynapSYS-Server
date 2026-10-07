/**
 * @file Rules.h
 * @brief The server's rules: what they say, and agreeing to them.
 * @author SashexSRB
 *
 * A server has one rules channel at most. Its rules are a title, an
 * introduction and numbered rules, each a title and an explanation; their
 * words are sealed under the channel's key like a message's. Each save is a
 * new version. A version may ask everyone to agree again: until a member has
 * agreed to it, they read but do not write, anywhere, unless they own the
 * server or manage its channels.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

namespace synapsys::model::rules {

    inline constexpr int kMaxRules = 50;
    inline constexpr int kMaxTitleChars = 150;      ///< The rules' title, and each rule's.
    inline constexpr int kMaxIntroChars = 2000;
    inline constexpr int kMaxRuleChars = 1000;      ///< A rule's explanation.
    /** @brief The sealed words, in UTF-16 units: room for every rule at its longest. */
    inline constexpr int kMaxContentChars = 96 * 1024;
    /** @brief How many versions the history keeps. */
    inline constexpr int kMaxHistory = 100;

    /** @brief The rules' words, as the content seals them. */
    struct RulesText {
        struct Rule {
            QString title;
            QString text;
        };
        QString title;
        QString intro;
        QVector<Rule> rules;

        QJsonObject toJson() const {
            QJsonArray list;
            for (const Rule& r : rules) list.append(QJsonObject{ {"title", r.title}, {"text", r.text} });
            return QJsonObject{ {"title", title}, {"intro", intro}, {"rules", list} };
        }

        /** @brief Read leniently, each part cut to its longest. */
        static RulesText fromJson(const QJsonObject& o) {
            RulesText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.intro = o["intro"].toString().left(kMaxIntroChars);

            for (const QJsonValue& v : o["rules"].toArray()) {
                if (t.rules.size() >= kMaxRules) break;
                t.rules.append({ v.toObject()["title"].toString().left(kMaxTitleChars),
                                 v.toObject()["text"].toString().left(kMaxRuleChars) });
            }

            return t;
        }
    };
}
