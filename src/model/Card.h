/**
 * @file Card.h
 * @brief Polls and forms: messages that carry a card people answer on.
 * @author SashexSRB
 *
 * A poll or a form is a message of kind "poll" or "form". Its words, the
 * question and the options, or the title, description and questions, are its
 * content, sealed under the channel's key like any message's. What the server
 * needs to count votes and check answers is sent beside them in the clear:
 * how many options a poll has and how it is answered, each question's type,
 * whether it must be answered and how many choices it offers. That shape is
 * the Spec; the server keeps it, with the votes or the answers, and sends
 * the card's state with the message.
 *
 * A vote picks options by their place. An answer to a question says what
 * was given, by the question's place: written answers sealed like the
 * content, choices by their places, a number, a date or a point on the scale
 * as themselves.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QDate>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <cmath>

namespace synapsys::model::cards {

    inline const QString kPoll = QStringLiteral("poll");
    inline const QString kForm = QStringLiteral("form");

    /** @return Whether a message kind is a card. */
    inline bool isCardKind(const QString& kind) { return kind == kPoll || kind == kForm; }

    // --- Limits, the same on both sides ---------------------------------------

    inline constexpr int kMinPollOptions = 2;
    inline constexpr int kMaxPollOptions = 10;
    inline constexpr int kMaxQuestionChars = 300;   ///< A poll's question, a form question's label.
    inline constexpr int kMaxOptionChars = 100;     ///< A poll option, a choice.
    inline constexpr int kMaxTitleChars = 150;      ///< A form's title.
    inline constexpr int kMaxDescriptionChars = 1000;
    inline constexpr int kMaxFormQuestions = 20;
    inline constexpr int kMinChoices = 2;
    inline constexpr int kMaxChoices = 10;
    inline constexpr int kMaxShortAnswerChars = 300;
    inline constexpr int kMaxParagraphChars = 2000;
    inline constexpr int kScaleMin = 1;
    inline constexpr int kScaleMax = 5;
    /** @brief The largest number a number question takes, either way. */
    inline constexpr double kMaxNumber = 1e12;
    /** @brief Written answers sealed: the transform adds two code points to the text. */
    inline constexpr int kMaxSealedAnswerChars = kMaxParagraphChars + 16;
    /** @brief How many voters of each option a card names; the count says how many there are. */
    inline constexpr int kMaxVotersShown = 100;

    /** @brief The closing times a card may be given, in seconds; 0 for never. */
    inline const QVector<qint64>& closingChoices() {
        static const QVector<qint64> choices{ 0, 60 * 60, 24 * 60 * 60, 3 * 24 * 60 * 60, 7 * 24 * 60 * 60 };
        return choices;
    }

    // --- Forms --------------------------------------------------------------------

    /** @brief What a form question asks for. */
    enum class QuestionType { Short, Paragraph, One, Several, Number, Date, Scale };

    inline QString questionTypeKey(QuestionType t) {
        switch (t) {
            case QuestionType::Short:     return QStringLiteral("short");
            case QuestionType::Paragraph: return QStringLiteral("paragraph");
            case QuestionType::One:       return QStringLiteral("one");
            case QuestionType::Several:   return QStringLiteral("several");
            case QuestionType::Number:    return QStringLiteral("number");
            case QuestionType::Date:      return QStringLiteral("date");
            case QuestionType::Scale:     return QStringLiteral("scale");
        }
        return QStringLiteral("short");
    }

    /** @return The type a key names; false in @p ok for none. */
    inline QuestionType questionTypeFrom(const QString& key, bool* ok) {
        static const QVector<QuestionType> all{ QuestionType::Short, QuestionType::Paragraph, QuestionType::One,
                                                QuestionType::Several, QuestionType::Number, QuestionType::Date,
                                                QuestionType::Scale };
        for (QuestionType t : all)
            if (questionTypeKey(t) == key) { if (ok) *ok = true; return t; }
        if (ok) *ok = false;
        return QuestionType::Short;
    }

    /** @return Whether a question of this type offers choices. */
    inline bool hasChoices(QuestionType t) { return t == QuestionType::One || t == QuestionType::Several; }

    /** @brief One question's shape. */
    struct Question {
        QuestionType type = QuestionType::Short;
        bool         required = false;
        int          choices = 0;   ///< For one or several; 0 otherwise.

        QJsonObject toJson() const {
            QJsonObject o{ {"type", questionTypeKey(type)}, {"required", required} };
            if (hasChoices(type)) o["choices"] = choices;
            return o;
        }
    };

    // --- Specs ---------------------------------------------------------------------

    /** @brief A poll's shape. */
    struct PollSpec {
        int  options = 0;
        bool multiple = false;     ///< Several options may be picked.
        bool showVoters = false;   ///< Who picked what is shown.

        QJsonObject toJson() const {
            return QJsonObject{ {"options", options}, {"multiple", multiple}, {"showVoters", showVoters} };
        }

        /** @return The spec in @p o; false in @p ok when it is not one. */
        static PollSpec fromJson(const QJsonObject& o, bool* ok) {
            PollSpec s;
            const bool shaped = o["options"].isDouble() && o["multiple"].isBool() && o["showVoters"].isBool();
            const double n = o["options"].toDouble();
            // In range before it is made an int: a huge number does not fit one.
            s.options = shaped && n == std::floor(n) && n >= kMinPollOptions && n <= kMaxPollOptions ? static_cast<int>(n) : 0;
            s.multiple = o["multiple"].toBool();
            s.showVoters = o["showVoters"].toBool();

            if (ok) *ok = shaped && s.options >= kMinPollOptions && s.options <= kMaxPollOptions;
            return s;
        }
    };

    /** @brief A form's shape. */
    struct FormSpec {
        QVector<Question> questions;

        QJsonObject toJson() const {
            QJsonArray qs;
            for (const Question& q : questions) qs.append(q.toJson());
            return QJsonObject{ {"questions", qs} };
        }

        /** @return The spec in @p o; false in @p ok when it is not one. */
        static FormSpec fromJson(const QJsonObject& o, bool* ok) {
            FormSpec s;
            bool good = o["questions"].isArray();
            const QJsonArray qs = o["questions"].toArray();
            good = good && !qs.isEmpty() && qs.size() <= kMaxFormQuestions;

            for (const QJsonValue& v : qs) {
                if (!good) break;
                const QJsonObject q = v.toObject();
                Question question;
                bool known = false;
                question.type = questionTypeFrom(q["type"].toString(), &known);
                good = known && v.isObject() && q["required"].isBool();
                question.required = q["required"].toBool();

                if (hasChoices(question.type)) {
                    const double n = q["choices"].toDouble();
                    good = good && q["choices"].isDouble() && n == std::floor(n) && n >= kMinChoices && n <= kMaxChoices;
                    question.choices = good ? static_cast<int>(n) : 0;
                }
                s.questions.append(question);
            }

            if (ok) *ok = good;
            return s;
        }
    };

    // --- What is sealed in the content -------------------------------------------

    /** @brief A poll's words, as the content seals them. */
    struct PollText {
        QString question;
        QStringList options;

        QJsonObject toJson() const {
            return QJsonObject{ {"question", question}, {"options", QJsonArray::fromStringList(options)} };
        }

        /** @brief Read leniently: a card shows what it can of words that do not fit its shape. */
        static PollText fromJson(const QJsonObject& o) {
            PollText t;
            t.question = o["question"].toString().left(kMaxQuestionChars);
            for (const QJsonValue& v : o["options"].toArray()) {
                if (t.options.size() >= kMaxPollOptions) break;
                t.options.append(v.toString().left(kMaxOptionChars));
            }
            return t;
        }
    };

    /** @brief A form's words, as the content seals them. */
    struct FormText {
        struct Item {
            QString label;
            QStringList choices;
        };
        QString title;
        QString description;
        QVector<Item> questions;

        QJsonObject toJson() const {
            QJsonArray qs;
            for (const Item& i : questions)
                qs.append(QJsonObject{ {"label", i.label}, {"choices", QJsonArray::fromStringList(i.choices)} });
            return QJsonObject{ {"title", title}, {"description", description}, {"questions", qs} };
        }

        static FormText fromJson(const QJsonObject& o) {
            FormText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.description = o["description"].toString().left(kMaxDescriptionChars);

            for (const QJsonValue& v : o["questions"].toArray()) {
                if (t.questions.size() >= kMaxFormQuestions) break;
                Item i;
                i.label = v.toObject()["label"].toString().left(kMaxQuestionChars);
                for (const QJsonValue& c : v.toObject()["choices"].toArray()) {
                    if (i.choices.size() >= kMaxChoices) break;
                    i.choices.append(c.toString().left(kMaxOptionChars));
                }
                t.questions.append(i);
            }
            return t;
        }
    };

    // --- Votes and answers ---------------------------------------------------------

    /**
     * @brief Checks a vote against a poll: places that exist, each once, one at most unless several may be picked.
     * @param picks The options picked; empty to take a vote back.
     * @return The places, sorted, or nothing in @p ok when the vote does not fit.
     */
    inline QVector<int> checkVote(const PollSpec& spec, const QJsonArray& picks, bool* ok) {
        QVector<int> out;
        bool good = picks.size() <= spec.options && (spec.multiple || picks.size() <= 1);
        for (const QJsonValue& v : picks) {
            if (!good) break;
            const double d = v.toDouble(-1);
            const bool inRange = v.isDouble() && d == std::floor(d) && d >= 0 && d < spec.options;
            const int i = inRange ? static_cast<int>(d) : -1;
            good = inRange && !out.contains(i);
            out.append(i);
        }

        std::sort(out.begin(), out.end());
        if (ok) *ok = good;
        return good ? out : QVector<int>{};
    }

    /** @return The length of a sealed written answer, in code points: what the transform keeps. */
    inline int codePoints(const QString& s) { return static_cast<int>(s.toUcs4().size()); }

    /**
     * @brief Checks a response against a form.
     *
     * One entry per question answered, in any order, each at most once; every
     * required question answered; each answer of the kind its question asks
     * for. Written answers are sealed and are checked for length only.
     *
     * @param answers As sent: [{q, text | picks | number | date | scale}].
     * @param error Set to why, when it does not fit.
     * @return Whether it fits.
     */
    inline bool checkResponse(const FormSpec& spec, const QJsonArray& answers, QString* error) {
        auto fail = [error](const char* why) { if (error) *error = QString::fromLatin1(why); return false; };
        if (answers.size() > spec.questions.size()) return fail("TOO_MANY_ANSWERS");

        QSet<int> seen;
        for (const QJsonValue& v : answers) {
            if (!v.isObject()) return fail("INVALID_FORMAT");

            const QJsonObject a = v.toObject();
            // In range before it is made an int: a double past int's range has no int.
            const double qd = a["q"].toDouble(-1);
            if (!a["q"].isDouble() || qd != std::floor(qd) || qd < 0 || qd >= spec.questions.size())
                return fail("INVALID_FORMAT");
            const int q = static_cast<int>(qd);
            if (seen.contains(q)) return fail("INVALID_FORMAT");
            seen.insert(q);

            const Question& question = spec.questions[q];
            switch (question.type) {
                case QuestionType::Short:
                case QuestionType::Paragraph: {
                    if (!a["text"].isString() || a.size() != 2) return fail("INVALID_FORMAT");

                    const int max = (question.type == QuestionType::Short ? kMaxShortAnswerChars : kMaxParagraphChars) + 16;
                    const int n = codePoints(a["text"].toString());
                    // The transform keeps two code points of its own; anything shorter is not sealed text.
                    if (n < 3 || n > max) return fail("ANSWER_TOO_LONG");
                    break;
                }

                case QuestionType::One:
                case QuestionType::Several: {
                    if (!a["picks"].isArray() || a.size() != 2) return fail("INVALID_FORMAT");
                    const QJsonArray picks = a["picks"].toArray();
                    if (picks.isEmpty() || picks.size() > question.choices) return fail("INVALID_FORMAT");
                    if (question.type == QuestionType::One && picks.size() != 1) return fail("INVALID_FORMAT");

                    QSet<int> chosen;
                    for (const QJsonValue& p : picks) {
                        const double d = p.toDouble(-1);
                        if (!p.isDouble() || d != std::floor(d) || d < 0 || d >= question.choices) return fail("INVALID_FORMAT");
                        const int i = static_cast<int>(d);
                        if (chosen.contains(i)) return fail("INVALID_FORMAT");
                        chosen.insert(i);
                    }
                    break;
                }

                case QuestionType::Number: {
                    const double n = a["number"].toDouble(std::nan(""));
                    if (!a["number"].isDouble() || a.size() != 2 || !std::isfinite(n) || std::fabs(n) > kMaxNumber)
                        return fail("INVALID_FORMAT");
                    break;
                }

                case QuestionType::Date: {
                    const QString s = a["date"].toString();
                    const QDate d = QDate::fromString(s, Qt::ISODate);
                    if (!a["date"].isString() || a.size() != 2 || s.size() != 10 || !d.isValid()
                        || d.year() < 1900 || d.year() > 2200)
                        return fail("INVALID_FORMAT");
                    break;
                }

                case QuestionType::Scale: {
                    const double d = a["scale"].toDouble(-1);
                    if (!a["scale"].isDouble() || a.size() != 2 || d != std::floor(d) || d < kScaleMin || d > kScaleMax)
                        return fail("INVALID_FORMAT");
                    break;
                }
            }
        }

        for (int q = 0; q < spec.questions.size(); ++q)
            if (spec.questions[q].required && !seen.contains(q)) return fail("ANSWER_REQUIRED");
        return true;
    }

    // --- A card's state, as sent with its message --------------------------------

    /**
     * @return Whether a card no longer takes votes or answers: closed by hand, or past its closing time.
     * @param card The card as sent.
     * @param now The time now.
     */
    inline bool isClosed(const QJsonObject& card, const QDateTime& now) {
        if (card["closed"].toBool()) return true;
        const QDateTime at = QDateTime::fromString(card["closesAt"].toString(), Qt::ISODateWithMs);
        return at.isValid() && now >= at;
    }
}
