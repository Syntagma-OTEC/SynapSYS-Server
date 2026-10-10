/**
 * @file Reflex.h
 * @brief A reflex: what sets it off, and the steps it then takes, with the checks its shape must pass.
 * @author SashexSRB
 *
 * A reflex arrives from a client as JSON and is untrusted until parse() has
 * read every part of it: known kinds only, every count, length and nesting
 * within its limit, every id well-formed, every value a message names one
 * its trigger has. What parse() cannot know (that a role or a channel exists,
 * that the saver may do each step) the engine checks against the server when
 * it is saved and again whenever it runs.
 *
 * Message text is a template: literal words with values in braces, such as
 * `{member.mention}` or `{server.members|ordinal}`, filled in when it runs.
 * Doubled braces are literal ones.
 */
#pragma once

#include <QDate>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <functional>
#include <optional>
#include <vector>

namespace synapsys::model::reflex {

    /** @brief Reflexes one server may have, and how many of them may be commands. */
    inline constexpr int kMaxReflexes = 50;
    inline constexpr int kMaxCommands = 25;

    /** @brief Steps one reflex may have, nested ones counted, and how deep an If may nest. */
    inline constexpr int kMaxSteps = 40;
    inline constexpr int kMaxDepth = 3;

    /** @brief Longest reflex name, and the name it posts under, in characters. */
    inline constexpr int kMaxNameLength = 64;
    inline constexpr int kMinPersonaLength = 2;
    inline constexpr int kMaxPersonaLength = 32;

    /** @brief Longest message text as written, and once its values are filled in, in characters. */
    inline constexpr int kMaxTextLength = 2000;
    inline constexpr int kMaxRenderedLength = 4000;

    /** @brief Texts one step may pick from at random. */
    inline constexpr int kMaxChoices = 100;

    /** @brief A command's name, description and options; an action's label. */
    inline constexpr int kMaxCommandName = 32;
    inline constexpr int kMaxDescription = 100;
    inline constexpr int kMaxOptions = 10;
    inline constexpr int kMaxOptionChoices = 25;
    inline constexpr int kMaxOptionChoiceLength = 100;
    inline constexpr int kMaxOptionText = 500;
    inline constexpr int kDefaultOptionText = 200;
    inline constexpr qint64 kMaxOptionNumber = 1000000000;
    inline constexpr int kMaxLabel = 40;

    /** @brief Roles and channels one trigger or condition may name. */
    inline constexpr int kMaxListed = 25;

    /** @brief Conditions one reflex may have, and the longest text one compares with. */
    inline constexpr int kMaxConditions = 10;
    inline constexpr int kMaxOperand = 200;

    /** @brief Shortest and longest cooldown, and longest a given role may last, in seconds. */
    inline constexpr int kMinCooldownSeconds = 5;
    inline constexpr int kMaxCooldownSeconds = 30 * 24 * 3600;
    inline constexpr int kMinRoleSeconds = 60;
    inline constexpr int kMaxRoleSeconds = 30 * 24 * 3600;

    /** @brief Longest account age a condition may ask about, in seconds. */
    inline constexpr int kMaxAgeSeconds = 10 * 365 * 24 * 3600;

    /** @brief Runs one reflex may make in a minute before it pauses, and for how long, in seconds. */
    inline constexpr int kRunsPerMinute = 30;
    inline constexpr int kRatePauseSeconds = 10 * 60;

    /** @brief Failed runs in a row that pause a reflex. */
    inline constexpr int kFailuresToPause = 3;

    /** @brief How much of a message a value quotes, in characters. */
    inline constexpr int kMaxQuote = 300;

    /** @brief A reflex's notes for other admins, in characters. */
    inline constexpr int kMaxNotes = 500;

    /** @brief Saved values one server may have; lines one list may hold, and their length. */
    inline constexpr int kMaxSavedValues = 20;
    inline constexpr int kMaxLines = 1000;
    inline constexpr int kMaxLineLength = 500;

    /** @brief Words a message trigger listens for, and their length. */
    inline constexpr int kMaxWords = 25;
    inline constexpr int kMaxWordLength = 100;

    /** @brief Reactions a reaction trigger listens for, and the longest key one has. */
    inline constexpr int kMaxEmoji = 25;
    inline constexpr int kMaxEmojiKey = 64;

    /** @brief Shortest and longest wait, and the longest time-out a step gives, in seconds. */
    inline constexpr int kMinWaitSeconds = 60;
    inline constexpr int kMaxWaitSeconds = 30 * 24 * 3600;
    inline constexpr int kMinTimeoutSeconds = 60;
    inline constexpr int kMaxTimeoutSeconds = 28 * 24 * 3600;

    /** @brief Runs of one reflex waiting at once. */
    inline constexpr int kMaxWaitingRuns = 100;

    /** @brief Versions kept per reflex; runs kept in its history. */
    inline constexpr int kMaxVersions = 20;
    inline constexpr int kMaxHistory = 50;

    /** @brief Most members a top list shows, and how many it shows unless told. */
    inline constexpr int kMaxTop = 25;
    inline constexpr int kDefaultTop = 10;

    /** @brief What sets a reflex off. */
    enum class Trigger { MemberJoin, MemberLeave, RoleGiven, RoleTaken, Command, MessageAction, MemberAction,
                         Schedule, Message, Reaction };

    /** @brief What one step does. */
    enum class StepKind { Post, GiveRole, TakeRole, Reply, If, Wait, ChangeValue, AddLine, Timeout };

    /** @brief Whose runs a cooldown spaces out. */
    enum class Cooldown { None, PerMember, Overall };

    /** @brief What an option of a command takes. */
    enum class OptionType { Text, Number, Member, Role, Channel, Choice, YesNo };

    /** @brief What a condition asks. */
    enum class ConditionKind { HasRole, LacksRole, AccountAge, InChannel, Compare };

    /** @brief How a condition compares. */
    enum class Op { Is, IsNot, Contains, AtLeast, AtMost };

    /**
     * @brief A saved value, as reflexes name it: a whole number or a list of lines, per member or for the server.
     *
     * Kept by the engine; reading a reflex needs only what values there are, to check what it names.
     */
    struct SavedValue {
        QString key;                 ///< As templates name it: lower case letters, digits, - and _.
        bool number = true;          ///< A whole number; else a list of lines.
        bool perMember = true;       ///< One per member; else one for the server.
        qint64 min = 0;
        qint64 max = kMaxOptionNumber;
        qint64 start = 0;
    };

    /** @brief The saved values there are, by key. */
    using Catalog = QHash<QString, SavedValue>;

    /** @brief When a schedule runs. */
    struct Schedule {
        QString every = QStringLiteral("day");   ///< day, weekdays, month or once.
        int minute = 9 * 60;                     ///< Minutes after midnight, in its time zone.
        QVector<int> weekdays;                   ///< weekdays: 1 Monday … 7 Sunday.
        int day = 1;                             ///< month: the day of the month; a shorter month runs on its last.
        QString date;                            ///< once: yyyy-MM-dd.
        QString zone = QStringLiteral("UTC");    ///< An IANA time zone name.
    };

    /** @brief One option a command takes. */
    struct Option {
        QString name;
        OptionType type = OptionType::Text;
        bool required = false;
        int maxLength = kDefaultOptionText;   ///< Text.
        std::optional<qint64> min, max;       ///< Number.
        bool notSelf = false;                 ///< Member: not whoever uses it.
        QStringList choices;                  ///< Choice.
    };

    /**
     * @brief One condition: of an ONLY IF, or of an If step.
     *
     * A subject is "member" (whoever set it off, or an action's member or
     * message author), "user" (whoever used a command or an action), or
     * "option.<name>" (a member option of a command).
     */
    struct Condition {
        ConditionKind kind = ConditionKind::HasRole;
        QString subject = QStringLiteral("member");
        quint64 role = 0;
        Op op = Op::AtLeast;
        int seconds = 0;
        QVector<quint64> channels;
        QString value;      ///< Compare: the value's key, as a template names it.
        QString operand;    ///< Compare: what it is compared with.
    };

    /** @brief One step, with only the fields its kind uses set. */
    struct Step {
        StepKind kind = StepKind::Post;
        quint64 channel = 0;            ///< Post: where.
        QString text;                   ///< Post, Reply: the template.
        QStringList choices;            ///< Post, Reply: templates to pick one of at random, in place of text.
        bool pingMember = true;         ///< Post, Reply: whether mentions ping, or only name.
        bool toUser = true;             ///< Reply: only to whoever used it, or in the channel it was used in.
        quint64 role = 0;               ///< Give or take a role: which.
        QString target = QStringLiteral("member");  ///< Give or take a role: whose, as a condition's subject.
        int seconds = 0;                ///< Give a role: how long, 0 until taken back. Wait, time out: how long.
        QString option;                 ///< Wait: a number option of the command saying how long, in place of seconds.
        int unit = 60;                  ///< Wait: what the option counts, in seconds (minutes, hours or days).
        QString value;                  ///< Change a value, add a line: the saved value's key.
        bool setTo = false;             ///< Change a value: set it, rather than add to it.
        qint64 amount = 0;              ///< Change a value: what is added, or what it is set to.
        Condition condition;            ///< If.
        std::vector<Step> then;         ///< If: when it holds.
        std::vector<Step> otherwise;    ///< If: when it does not.
    };

    /** @brief A reflex as defined; who saved it, and its state, live beside it. */
    struct Definition {
        QString name;
        QString persona;
        Trigger trigger = Trigger::MemberJoin;
        quint64 triggerRole = 0;        ///< Role given or taken: which.
        Cooldown cooldown = Cooldown::None;
        int cooldownSeconds = 0;

        QString command;                ///< Command: its name, lower case.
        QString description;            ///< Command: what the list says it does.
        QVector<Option> options;        ///< Command.
        QString label;                  ///< Action: what the menu says.
        QVector<quint64> roles;         ///< Command, action: who may use it.
        QVector<quint64> channels;      ///< Command, message, reaction: where; empty for everywhere.

        Schedule schedule;              ///< Schedule.
        QStringList words;              ///< Message: what it listens for; empty for any message.
        bool wholeWord = false;         ///< Message: whole words only, rather than anywhere in a word.
        QStringList emoji;              ///< Reaction: which; empty for any.

        QString notes;                  ///< For other admins: what it is for, what to keep in mind.

        QVector<Condition> conditions;  ///< ONLY IF, all of them.
        std::vector<Step> steps;
    };

    /** @return Whether a trigger is something a person uses: a command or an action. */
    inline bool isUsed(Trigger t) {
        return t == Trigger::Command || t == Trigger::MessageAction || t == Trigger::MemberAction;
    }

    /** @return Whether someone did what set it off, and can be named and answered as the user: all but the events of membership. */
    inline bool hasUser(Trigger t) {
        return isUsed(t) || t == Trigger::Message || t == Trigger::Reaction;
    }

    /** @return Whether a run is about a member; a schedule is about nobody. */
    inline bool hasMember(Trigger t) {
        return t != Trigger::Schedule;
    }

    /** @return Whether it happened in a channel, which a reply goes to and a condition can ask about. */
    inline bool hasPlace(Trigger t) {
        return t == Trigger::Command || t == Trigger::MessageAction || t == Trigger::Message || t == Trigger::Reaction;
    }

    /** @return Whether a message is what it is about: its words, author and channel are values. */
    inline bool hasMessage(Trigger t) {
        return t == Trigger::MessageAction || t == Trigger::Message || t == Trigger::Reaction;
    }

    // --- Keys, as JSON names them ---

    inline QString triggerKey(Trigger t) {
        switch (t) {
            case Trigger::MemberJoin:    return QStringLiteral("member_join");
            case Trigger::MemberLeave:   return QStringLiteral("member_leave");
            case Trigger::RoleGiven:     return QStringLiteral("role_given");
            case Trigger::RoleTaken:     return QStringLiteral("role_taken");
            case Trigger::Command:       return QStringLiteral("command");
            case Trigger::MessageAction: return QStringLiteral("message_action");
            case Trigger::MemberAction:  return QStringLiteral("member_action");
            case Trigger::Schedule:      return QStringLiteral("schedule");
            case Trigger::Message:       return QStringLiteral("message");
            case Trigger::Reaction:      return QStringLiteral("reaction");
        }
        return {};
    }

    inline std::optional<Trigger> triggerFromKey(const QString& key) {
        for (Trigger t : { Trigger::MemberJoin, Trigger::MemberLeave, Trigger::RoleGiven, Trigger::RoleTaken,
                           Trigger::Command, Trigger::MessageAction, Trigger::MemberAction, Trigger::Schedule,
                           Trigger::Message, Trigger::Reaction })
            if (triggerKey(t) == key) return t;
        return std::nullopt;
    }

    inline QString stepKey(StepKind k) {
        switch (k) {
            case StepKind::Post:     return QStringLiteral("post");
            case StepKind::GiveRole: return QStringLiteral("give_role");
            case StepKind::TakeRole: return QStringLiteral("take_role");
            case StepKind::Reply:    return QStringLiteral("reply");
            case StepKind::If:       return QStringLiteral("if");
            case StepKind::Wait:        return QStringLiteral("wait");
            case StepKind::ChangeValue: return QStringLiteral("change_value");
            case StepKind::AddLine:     return QStringLiteral("add_line");
            case StepKind::Timeout:     return QStringLiteral("timeout");
        }
        return {};
    }

    inline std::optional<StepKind> stepFromKey(const QString& key) {
        for (StepKind k : { StepKind::Post, StepKind::GiveRole, StepKind::TakeRole, StepKind::Reply, StepKind::If,
                            StepKind::Wait, StepKind::ChangeValue, StepKind::AddLine, StepKind::Timeout })
            if (stepKey(k) == key) return k;
        return std::nullopt;
    }

    inline QString cooldownKey(Cooldown c) {
        switch (c) {
            case Cooldown::None:      return QStringLiteral("none");
            case Cooldown::PerMember: return QStringLiteral("member");
            case Cooldown::Overall:   return QStringLiteral("all");
        }
        return {};
    }

    inline std::optional<Cooldown> cooldownFromKey(const QString& key) {
        for (Cooldown c : { Cooldown::None, Cooldown::PerMember, Cooldown::Overall })
            if (cooldownKey(c) == key) return c;
        return std::nullopt;
    }

    inline QString optionTypeKey(OptionType t) {
        switch (t) {
            case OptionType::Text:    return QStringLiteral("text");
            case OptionType::Number:  return QStringLiteral("number");
            case OptionType::Member:  return QStringLiteral("member");
            case OptionType::Role:    return QStringLiteral("role");
            case OptionType::Channel: return QStringLiteral("channel");
            case OptionType::Choice:  return QStringLiteral("choice");
            case OptionType::YesNo:   return QStringLiteral("yesno");
        }
        return {};
    }

    inline std::optional<OptionType> optionTypeFromKey(const QString& key) {
        for (OptionType t : { OptionType::Text, OptionType::Number, OptionType::Member, OptionType::Role,
                              OptionType::Channel, OptionType::Choice, OptionType::YesNo })
            if (optionTypeKey(t) == key) return t;
        return std::nullopt;
    }

    inline QString conditionKey(ConditionKind k) {
        switch (k) {
            case ConditionKind::HasRole:    return QStringLiteral("has_role");
            case ConditionKind::LacksRole:  return QStringLiteral("lacks_role");
            case ConditionKind::AccountAge: return QStringLiteral("account_age");
            case ConditionKind::InChannel:  return QStringLiteral("in_channel");
            case ConditionKind::Compare:    return QStringLiteral("compare");
        }
        return {};
    }

    inline std::optional<ConditionKind> conditionFromKey(const QString& key) {
        for (ConditionKind k : { ConditionKind::HasRole, ConditionKind::LacksRole, ConditionKind::AccountAge,
                                 ConditionKind::InChannel, ConditionKind::Compare })
            if (conditionKey(k) == key) return k;
        return std::nullopt;
    }

    inline QString opKey(Op o) {
        switch (o) {
            case Op::Is:       return QStringLiteral("is");
            case Op::IsNot:    return QStringLiteral("is_not");
            case Op::Contains: return QStringLiteral("contains");
            case Op::AtLeast:  return QStringLiteral("at_least");
            case Op::AtMost:   return QStringLiteral("at_most");
        }
        return {};
    }

    inline std::optional<Op> opFromKey(const QString& key) {
        for (Op o : { Op::Is, Op::IsNot, Op::Contains, Op::AtLeast, Op::AtMost })
            if (opKey(o) == key) return o;
        return std::nullopt;
    }

    /** @return Whether a name is a command's or an option's: lower case letters, digits, - and _. */
    inline bool isCommandName(const QString& name) {
        static const QRegularExpression re(QStringLiteral("\\A[a-z0-9][a-z0-9_-]{0,31}\\z"));
        return re.match(name).hasMatch();
    }

    // --- Templates ---

    /** @brief One piece of a template: literal text, or a value to fill in. */
    struct Part {
        bool value = false;
        QString text;               ///< Literal: the words. Value: its key, such as "member.mention".
        quint64 channel = 0;        ///< Value "channel": which.
        QString format;             ///< Value: how it is shown; empty for as it is.
    };

    /** @return The subjects a reflex has, which values and steps can be about: member, user, member options. */
    inline QStringList subjectsOf(const Definition& d) {
        QStringList out;
        if (hasMember(d.trigger) && d.trigger != Trigger::Command) out << QStringLiteral("member");
        if (hasUser(d.trigger)) out << QStringLiteral("user");
        if (d.trigger == Trigger::Command) {
            out << QStringLiteral("member");
            for (const Option& o : d.options)
                if (o.type == OptionType::Member) out << QStringLiteral("option.") + o.name;
        }
        return out;
    }

    /**
     * @brief The values a reflex can name in its messages, by its trigger, options and the saved values there are.
     *
     * Channel links, `{channel:<id>}`, are always there besides.
     */
    inline QSet<QString> valueKeysFor(const Definition& d, const Catalog* catalog = nullptr) {
        QSet<QString> keys = { QStringLiteral("server.name"), QStringLiteral("server.members"), QStringLiteral("date") };
        if (hasMember(d.trigger))
            keys << QStringLiteral("member.mention") << QStringLiteral("member.name") << QStringLiteral("member.username");
        if (hasUser(d.trigger))
            keys << QStringLiteral("user.mention") << QStringLiteral("user.name") << QStringLiteral("user.username");
        if (hasPlace(d.trigger)) keys << QStringLiteral("here");
        if (hasMessage(d.trigger))
            keys << QStringLiteral("message.text") << QStringLiteral("message.author") << QStringLiteral("message.channel");
        if (d.trigger == Trigger::Command) {
            for (const Option& o : d.options) {
                const QString key = QStringLiteral("option.") + o.name;
                keys << key;
                if (o.type == OptionType::Member)
                    keys << key + QStringLiteral(".name") << key + QStringLiteral(".username") << key + QStringLiteral(".mention");
                if (o.type == OptionType::Role || o.type == OptionType::Channel) keys << key + QStringLiteral(".name");
            }
        }

        // Saved values: a member's of each subject the reflex has, the server's, and a number's ranks.
        if (catalog) {
            const QStringList subjects = subjectsOf(d);
            for (const SavedValue& v : *catalog) {
                if (!v.perMember) {
                    keys << QStringLiteral("server.value.") + v.key;
                    continue;
                }
                for (const QString& subject : subjects) {
                    keys << subject + QStringLiteral(".value.") + v.key;
                    if (v.number) keys << subject + QStringLiteral(".rank.") + v.key;
                }
                if (v.number) keys << QStringLiteral("top.") + v.key << QStringLiteral("count.") + v.key;
            }
        }
        return keys;
    }

    /** @return Whether a format is one there is: upper, lower, thousands, ordinal or plural:<one>:<many>. */
    inline bool isFormat(const QString& format) {
        if (format == QLatin1String("upper") || format == QLatin1String("lower") || format == QLatin1String("thousands")
            || format == QLatin1String("ordinal"))
            return true;

        // How many a top list shows.
        bool ok = false;
        const int count = format.toInt(&ok);
        if (ok && count >= 1 && count <= kMaxTop && format == QString::number(count)) return true;
        static const QRegularExpression plural(QStringLiteral("\\Aplural:[A-Za-z0-9 ]{1,20}:[A-Za-z0-9 ]{1,20}\\z"));
        return plural.match(format).hasMatch();
    }

    /**
     * @brief Splits a template into literal text and values.
     *
     * Literal text may hold mentions and channel links (`<@id>`, `<@&id>`,
     * `<#id>`): what its author could type in the composer. Any other token
     * of the message markup (a reply, an attachment, an emoji) is refused, as
     * it would name things the template has no business naming.
     *
     * @param text The template.
     * @param error Set to a reason when it is refused.
     * @param allowed The values it may name; null for any well-formed key (for tests).
     * @return The parts; nullopt when refused.
     */
    inline std::optional<QVector<Part>> parseTemplate(const QString& text, QString& error,
                                                      const QSet<QString>* allowed = nullptr) {
        static const QRegularExpression otherMarkup(QStringLiteral("<[A-Za-z]+:"));
        static const QRegularExpression channelKey(QStringLiteral("\\Achannel:([0-9]{1,20})\\z"));
        static const QRegularExpression keyShape(QStringLiteral("\\A[a-z]+(\\.[a-z0-9_-]+){0,3}\\z"));

        QVector<Part> parts;
        QString literal;
        const auto flush = [&] {
            if (literal.isEmpty()) return;
            parts.append(Part{ false, literal, 0, QString() });
            literal.clear();
        };

        for (int i = 0; i < text.size(); ++i) {
            const QChar c = text.at(i);
            if (c == QLatin1Char('{') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('{')) {
                literal += QLatin1Char('{');
                ++i;
                continue;
            }
            if (c == QLatin1Char('}') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('}')) {
                literal += QLatin1Char('}');
                ++i;
                continue;
            }
            if (c == QLatin1Char('}')) {
                error = QStringLiteral("TEMPLATE_BRACE");
                return std::nullopt;
            }
            if (c != QLatin1Char('{')) {
                literal += c;
                continue;
            }

            // A value: its key and format up to the closing brace, short and known.
            const int close = text.indexOf(QLatin1Char('}'), i + 1);
            if (close < 0 || close - i - 1 > 100) {
                error = QStringLiteral("TEMPLATE_BRACE");
                return std::nullopt;
            }
            const QString inside = text.mid(i + 1, close - i - 1);
            const int bar = inside.indexOf(QLatin1Char('|'));
            const QString key = bar < 0 ? inside : inside.left(bar);
            const QString format = bar < 0 ? QString() : inside.mid(bar + 1);
            if (bar >= 0 && !isFormat(format)) {
                error = QStringLiteral("TEMPLATE_FORMAT");
                return std::nullopt;
            }

            if (const auto m = channelKey.match(key); m.hasMatch()) {
                const quint64 channel = m.captured(1).toULongLong();
                if (channel == 0 || !format.isEmpty()) {
                    error = QStringLiteral("TEMPLATE_VALUE");
                    return std::nullopt;
                }
                flush();
                parts.append(Part{ true, QStringLiteral("channel"), channel, QString() });
            } else if (keyShape.match(key).hasMatch() && (!allowed || allowed->contains(key))) {
                flush();
                parts.append(Part{ true, key, 0, format });
            } else {
                error = QStringLiteral("TEMPLATE_VALUE");
                return std::nullopt;
            }
            i = close;
        }
        flush();

        for (const Part& p : parts) {
            if (!p.value && otherMarkup.match(p.text).hasMatch()) {
                error = QStringLiteral("TEMPLATE_MARKUP");
                return std::nullopt;
            }
        }
        return parts;
    }

    /**
     * @brief Makes a value safe to put in a message: one line, and no markup or formatting of its own.
     *
     * Every ASCII punctuation character gets a backslash, which markdown
     * turns back into the character and which also stops `<@…>` and the
     * like from being read as markup.
     */
    inline QString escapeValue(const QString& value) {
        QString out;
        out.reserve(value.size() * 2);
        for (const QChar c : value) {
            if (c == QLatin1Char('\n') || c == QLatin1Char('\r') || c == QLatin1Char('\t')) {
                out += QLatin1Char(' ');
                continue;
            }
            if (c.category() == QChar::Other_Control) continue;
            const ushort u = c.unicode();
            const bool punctuation = (u >= 0x21 && u <= 0x2F) || (u >= 0x3A && u <= 0x40)
                                  || (u >= 0x5B && u <= 0x60) || (u >= 0x7B && u <= 0x7E);
            if (punctuation) out += QLatin1Char('\\');
            out += c;
        }
        return out;
    }

    /**
     * @brief One value a run fills in.
     *
     * Words are kept as they are and escaped when they go into a message. A
     * mention pings when the step lets it and is otherwise only named; a
     * token (a channel link, a role) always goes in as it is.
     */
    struct Value {
        QString text;                   ///< The words: a name, an option's text, a number written out.
        QString mention;                ///< `<@id>`, used when the step pings; empty for none.
        QString token;                  ///< Markup that always stands for it, such as `<#id>`; empty for none.
        std::optional<qint64> number;   ///< For formats that count.
        QStringList lines = {};         ///< A top list: lines already safe, one per member; a count format shows the first so many.
    };

    using Values = QHash<QString, Value>;

    /** @return A whole number with a comma between each three digits. */
    inline QString thousands(qint64 n) {
        QString digits = QString::number(n < 0 ? -n : n);
        for (int i = static_cast<int>(digits.size()) - 3; i > 0; i -= 3) digits.insert(i, QLatin1Char(','));
        return n < 0 ? QLatin1Char('-') + digits : digits;
    }

    /** @return A whole number as an English ordinal: 1st, 2nd, 3rd, 11th. */
    inline QString ordinal(qint64 n) {
        const qint64 a = n < 0 ? -n : n;
        const char* suffix = (a % 100 >= 11 && a % 100 <= 13) ? "th"
                           : a % 10 == 1 ? "st" : a % 10 == 2 ? "nd" : a % 10 == 3 ? "rd" : "th";
        return QString::number(n) + QLatin1String(suffix);
    }

    /** @return A value as one of its formats shows it, before it is escaped. */
    inline QString formatted(const Value& v, const QString& format) {
        if (format == QLatin1String("upper")) return v.text.toUpper();
        if (format == QLatin1String("lower")) return v.text.toLower();
        const std::optional<qint64> n = v.number ? v.number : std::nullopt;
        if (format == QLatin1String("thousands")) return n ? thousands(*n) : v.text;
        if (format == QLatin1String("ordinal")) return n ? ordinal(*n) : v.text;
        if (format.startsWith(QLatin1String("plural:"))) {
            const QStringList words = format.split(QLatin1Char(':'));
            if (!n || words.size() != 3) return v.text;
            return QString::number(*n) + QLatin1Char(' ') + (*n == 1 ? words[1] : words[2]);
        }
        return v.text;
    }

    /**
     * @brief Fills a template in.
     * @param parts From parseTemplate().
     * @param values What the run has.
     * @param ping Whether mentions ping, or only name.
     * @return The message text.
     */
    inline QString render(const QVector<Part>& parts, const Values& values, bool ping) {
        QString out;
        for (const Part& p : parts) {
            if (!p.value) {
                out += p.text;
                continue;
            }
            if (p.text == QLatin1String("channel")) {
                out += QStringLiteral("<#%1>").arg(p.channel);
                continue;
            }
            const auto it = values.constFind(p.text);
            if (it == values.constEnd()) continue;
            const Value& v = *it;

            // A top list: its lines were made safe when they were written; a count says how many show.
            if (!v.lines.isEmpty()) {
                bool counted = false;
                const int count = p.format.toInt(&counted);
                out += v.lines.mid(0, counted ? count : kDefaultTop).join(QLatin1Char('\n'));
                continue;
            }

            if (!p.format.isEmpty()) out += escapeValue(formatted(v, p.format));
            else if (!v.mention.isEmpty()) out += ping ? v.mention : escapeValue(QLatin1Char('@') + v.text);
            else if (!v.token.isEmpty()) out += v.token;
            else out += escapeValue(v.text);
        }
        return out;
    }

    /** @return The channels a template links, so they can be checked. */
    inline QVector<quint64> linkedChannels(const QVector<Part>& parts) {
        QVector<quint64> out;
        for (const Part& p : parts)
            if (p.value && p.text == QLatin1String("channel") && !out.contains(p.channel)) out.append(p.channel);
        return out;
    }

    // --- Reading a reflex ---

    namespace detail {
        /** @return Whether an object has only the keys allowed. */
        inline bool onlyKeys(const QJsonObject& o, const QStringList& allowed) {
            for (auto it = o.begin(); it != o.end(); ++it)
                if (!allowed.contains(it.key())) return false;
            return true;
        }

        /** @return A positive id written as a decimal string, or 0. */
        inline quint64 idOf(const QJsonValue& v) {
            if (!v.isString()) return 0;
            static const QRegularExpression digits(QStringLiteral("\\A[0-9]{1,20}\\z"));
            const QString s = v.toString();
            if (!digits.match(s).hasMatch()) return 0;
            bool ok = false;
            const quint64 id = s.toULongLong(&ok);
            return ok ? id : 0;
        }

        /** @return A whole number in range, or nullopt. */
        inline std::optional<qint64> intIn(const QJsonValue& v, qint64 lo, qint64 hi) {
            if (!v.isDouble()) return std::nullopt;
            const double d = v.toDouble();
            if (d != static_cast<double>(static_cast<qint64>(d)) || d < static_cast<double>(lo) || d > static_cast<double>(hi))
                return std::nullopt;
            return static_cast<qint64>(d);
        }

        /** @return A list of ids, each once, at most @p max; nullopt when it is not one. */
        inline std::optional<QVector<quint64>> idsOf(const QJsonValue& v, int max) {
            if (!v.isArray() || v.toArray().size() > max) return std::nullopt;
            QVector<quint64> out;
            for (const QJsonValue& e : v.toArray()) {
                const quint64 id = idOf(e);
                if (id == 0) return std::nullopt;
                if (!out.contains(id)) out.append(id);
            }
            return out;
        }

        /** @brief Where parse() is, and what it has found wrong. */
        struct Reader {
            QString error;
            QString where;
            int steps = 0;
            const Catalog* catalog = nullptr;   ///< The saved values there are; null knows of none.

            bool refuse(const char* why, const QString& at) {
                error = QString::fromLatin1(why);
                where = at;
                return false;
            }
        };

        /** @return Whether a subject is one this reflex has: member, user for what a person uses, or a member option. */
        inline bool isSubject(const QString& subject, const Definition& d) {
            return subjectsOf(d).contains(subject);
        }

        inline bool readCondition(const QJsonValue& value, const Definition& d, Condition& c, Reader& r, const QString& at) {
            if (!value.isObject()) return r.refuse("INVALID_CONDITION", at);
            const QJsonObject o = value.toObject();
            const auto kind = conditionFromKey(o["kind"].toString());
            if (!kind) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".kind"));
            c.kind = *kind;

            switch (c.kind) {
                case ConditionKind::HasRole:
                case ConditionKind::LacksRole:
                    if (!onlyKeys(o, { "kind", "subject", "role" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.subject = o["subject"].toString(QStringLiteral("member"));
                    if (!isSubject(c.subject, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".subject"));
                    c.role = idOf(o["role"]);
                    if (c.role == 0) return r.refuse("INVALID_ROLE", at + QStringLiteral(".role"));
                    return true;

                case ConditionKind::AccountAge: {
                    if (!onlyKeys(o, { "kind", "subject", "op", "seconds" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.subject = o["subject"].toString(QStringLiteral("member"));
                    if (!isSubject(c.subject, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".subject"));
                    const auto op = opFromKey(o["op"].toString());
                    if (!op || (*op != Op::AtLeast && *op != Op::AtMost)) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".op"));
                    c.op = *op;
                    const auto seconds = intIn(o["seconds"], 0, kMaxAgeSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    c.seconds = static_cast<int>(*seconds);
                    return true;
                }

                case ConditionKind::InChannel: {
                    if (!onlyKeys(o, { "kind", "channels" })) return r.refuse("UNKNOWN_FIELD", at);
                    // Only what happened in a channel: a command, a message action, a message, a reaction.
                    if (!hasPlace(d.trigger)) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".kind"));
                    const auto channels = idsOf(o["channels"], kMaxListed);
                    if (!channels || channels->isEmpty()) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channels"));
                    c.channels = *channels;
                    return true;
                }

                case ConditionKind::Compare: {
                    if (!onlyKeys(o, { "kind", "value", "op", "operand" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.value = o["value"].toString();
                    if (!valueKeysFor(d, r.catalog).contains(c.value)) return r.refuse("TEMPLATE_VALUE", at + QStringLiteral(".value"));
                    const auto op = opFromKey(o["op"].toString());
                    if (!op) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".op"));
                    c.op = *op;
                    if (!o["operand"].isString() || o["operand"].toString().size() > kMaxOperand)
                        return r.refuse("INVALID_CONDITION", at + QStringLiteral(".operand"));
                    c.operand = o["operand"].toString();
                    return true;
                }
            }
            return r.refuse("INVALID_CONDITION", at);
        }

        /** @brief A post's or a reply's words: one text, or several to pick one of. */
        inline bool readWords(const QJsonObject& s, const Definition& d, Step& step, Reader& r, const QString& at) {
            const QSet<QString> allowed = valueKeysFor(d, r.catalog);
            QString why;
            if (s.contains("choices")) {
                if (s.contains("text") || !s["choices"].isArray()) return r.refuse("INVALID_TEXT", at + QStringLiteral(".choices"));
                const QJsonArray choices = s["choices"].toArray();
                if (choices.isEmpty() || choices.size() > kMaxChoices) return r.refuse("INVALID_TEXT", at + QStringLiteral(".choices"));
                for (int i = 0; i < choices.size(); ++i) {
                    const QString text = choices[i].toString();
                    const QString here = at + QStringLiteral(".choices.%1").arg(i);
                    if (!choices[i].isString() || text.trimmed().isEmpty() || text.size() > kMaxTextLength)
                        return r.refuse("INVALID_TEXT", here);
                    if (!parseTemplate(text, why, &allowed)) return r.refuse(why.toLatin1().constData(), here);
                    step.choices.append(text);
                }
            } else {
                if (!s["text"].isString()) return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                step.text = s["text"].toString();
                if (step.text.trimmed().isEmpty() || step.text.size() > kMaxTextLength)
                    return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                if (!parseTemplate(step.text, why, &allowed)) return r.refuse(why.toLatin1().constData(), at + QStringLiteral(".text"));
            }
            const QString pings = s["pings"].toString(QStringLiteral("member"));
            if (pings != QLatin1String("member") && pings != QLatin1String("none"))
                return r.refuse("INVALID_PINGS", at + QStringLiteral(".pings"));
            step.pingMember = pings == QLatin1String("member");
            return true;
        }

        bool readSteps(const QJsonValue& value, const Definition& d, std::vector<Step>& out, Reader& r, const QString& at,
                       int depth, bool mayBeEmpty);

        inline bool readStep(const QJsonValue& value, const Definition& d, Step& step, Reader& r, const QString& at, int depth) {
            if (!value.isObject()) return r.refuse("INVALID_STEP", at);
            const QJsonObject s = value.toObject();
            const auto kind = stepFromKey(s["kind"].toString());
            if (!kind) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
            step.kind = *kind;
            if (++r.steps > kMaxSteps) return r.refuse("TOO_MANY_STEPS", at);

            switch (step.kind) {
                case StepKind::Post:
                    if (!onlyKeys(s, { "kind", "channel", "text", "choices", "pings" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    return readWords(s, d, step, r, at);

                case StepKind::Reply: {
                    if (!onlyKeys(s, { "kind", "to", "text", "choices", "pings" })) return r.refuse("UNKNOWN_FIELD", at);
                    // Only to what someone did: there is someone to answer, and for the channel somewhere.
                    if (!hasUser(d.trigger)) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    const QString to = s["to"].toString(QStringLiteral("user"));
                    if (to != QLatin1String("user") && to != QLatin1String("channel")) return r.refuse("INVALID_STEP", at + QStringLiteral(".to"));
                    step.toUser = to == QLatin1String("user");
                    if (!step.toUser && !hasPlace(d.trigger)) return r.refuse("INVALID_STEP", at + QStringLiteral(".to"));
                    return readWords(s, d, step, r, at);
                }

                case StepKind::GiveRole:
                case StepKind::TakeRole: {
                    const bool give = step.kind == StepKind::GiveRole;
                    if (!onlyKeys(s, give ? QStringList{ "kind", "role", "seconds", "target" } : QStringList{ "kind", "role", "target" }))
                        return r.refuse("UNKNOWN_FIELD", at);
                    step.role = idOf(s["role"]);
                    if (step.role == 0) return r.refuse("INVALID_ROLE", at + QStringLiteral(".role"));
                    step.target = s["target"].toString(QStringLiteral("member"));
                    if (!isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    if (give && s.contains("seconds") && s["seconds"].toDouble(-1) != 0) {
                        const auto seconds = intIn(s["seconds"], kMinRoleSeconds, kMaxRoleSeconds);
                        if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                        step.seconds = static_cast<int>(*seconds);
                    }
                    return true;
                }

                case StepKind::If:
                    if (!onlyKeys(s, { "kind", "condition", "then", "else" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (depth >= kMaxDepth) return r.refuse("TOO_DEEP", at);
                    if (!readCondition(s["condition"], d, step.condition, r, at + QStringLiteral(".condition"))) return false;
                    if (!readSteps(s["then"], d, step.then, r, at + QStringLiteral(".then"), depth + 1, true)) return false;
                    if (s.contains("else") && !readSteps(s["else"], d, step.otherwise, r, at + QStringLiteral(".else"), depth + 1, true))
                        return false;
                    return true;

                case StepKind::Wait: {
                    // A while, or as long as an option of the command says, in minutes, hours or days.
                    if (!onlyKeys(s, { "kind", "seconds", "option", "unit" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (s.contains("option")) {
                        if (s.contains("seconds")) return r.refuse("UNKNOWN_FIELD", at);
                        step.option = s["option"].toString();
                        bool number = false;
                        for (const Option& o : d.options) number |= o.name == step.option && o.type == OptionType::Number;
                        if (!number || d.trigger != Trigger::Command) return r.refuse("INVALID_OPTION", at + QStringLiteral(".option"));
                        const QString unit = s["unit"].toString(QStringLiteral("minutes"));
                        step.unit = unit == QLatin1String("minutes") ? 60 : unit == QLatin1String("hours") ? 3600
                                  : unit == QLatin1String("days") ? 86400 : 0;
                        if (step.unit == 0) return r.refuse("INVALID_DURATION", at + QStringLiteral(".unit"));
                        return true;
                    }
                    if (s.contains("unit")) return r.refuse("UNKNOWN_FIELD", at);
                    const auto seconds = intIn(s["seconds"], kMinWaitSeconds, kMaxWaitSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    step.seconds = static_cast<int>(*seconds);
                    return true;
                }

                case StepKind::ChangeValue:
                case StepKind::AddLine: {
                    const bool change = step.kind == StepKind::ChangeValue;
                    if (!onlyKeys(s, change ? QStringList{ "kind", "value", "target", "op", "amount" }
                                            : QStringList{ "kind", "value", "target", "text" }))
                        return r.refuse("UNKNOWN_FIELD", at);

                    // A value there is, of the kind the step changes; a member's needs whose.
                    step.value = s["value"].toString();
                    const auto known = r.catalog ? r.catalog->constFind(step.value) : Catalog::const_iterator();
                    if (!r.catalog || known == r.catalog->constEnd() || known->number != change)
                        return r.refuse("VALUE_NOT_FOUND", at + QStringLiteral(".value"));
                    if (known->perMember) {
                        step.target = s["target"].toString(QStringLiteral("member"));
                        if (!isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    } else {
                        if (s.contains("target")) return r.refuse("UNKNOWN_FIELD", at);
                        step.target.clear();
                    }

                    if (change) {
                        const QString op = s["op"].toString(QStringLiteral("add"));
                        if (op != QLatin1String("add") && op != QLatin1String("set")) return r.refuse("INVALID_STEP", at + QStringLiteral(".op"));
                        step.setTo = op == QLatin1String("set");
                        const auto amount = intIn(s["amount"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!amount) return r.refuse("INVALID_AMOUNT", at + QStringLiteral(".amount"));
                        step.amount = *amount;
                        return true;
                    }

                    // A line is words with values, as a message is.
                    QString why;
                    const QSet<QString> allowed = valueKeysFor(d, r.catalog);
                    step.text = s["text"].toString();
                    if (!s["text"].isString() || step.text.trimmed().isEmpty() || step.text.size() > kMaxTextLength)
                        return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                    if (!parseTemplate(step.text, why, &allowed)) return r.refuse(why.toLatin1().constData(), at + QStringLiteral(".text"));
                    return true;
                }

                case StepKind::Timeout: {
                    if (!onlyKeys(s, { "kind", "target", "seconds" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.target = s["target"].toString(QStringLiteral("member"));
                    if (!isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    const auto seconds = intIn(s["seconds"], kMinTimeoutSeconds, kMaxTimeoutSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    step.seconds = static_cast<int>(*seconds);
                    return true;
                }
            }
            return r.refuse("INVALID_STEP", at);
        }

        inline bool readSteps(const QJsonValue& value, const Definition& d, std::vector<Step>& out, Reader& r, const QString& at,
                              int depth, bool mayBeEmpty) {
            if (!value.isArray()) return r.refuse("INVALID_STEPS", at);
            const QJsonArray steps = value.toArray();
            if ((!mayBeEmpty && steps.isEmpty()) || steps.size() > kMaxSteps) return r.refuse("TOO_MANY_STEPS", at);
            for (int i = 0; i < steps.size(); ++i) {
                Step step;
                if (!readStep(steps[i], d, step, r, at + QStringLiteral(".%1").arg(i), depth)) return false;
                out.push_back(std::move(step));
            }
            return true;
        }

        inline bool readOption(const QJsonValue& value, Option& o, Reader& r, const QString& at) {
            if (!value.isObject()) return r.refuse("INVALID_OPTION", at);
            const QJsonObject j = value.toObject();
            if (!onlyKeys(j, { "name", "type", "required", "maxLength", "min", "max", "notSelf", "choices" }))
                return r.refuse("UNKNOWN_FIELD", at);
            o.name = j["name"].toString();
            if (!isCommandName(o.name)) return r.refuse("INVALID_OPTION", at + QStringLiteral(".name"));
            const auto type = optionTypeFromKey(j["type"].toString());
            if (!type) return r.refuse("INVALID_OPTION", at + QStringLiteral(".type"));
            o.type = *type;
            if (j.contains("required") && !j["required"].isBool()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".required"));
            o.required = j["required"].toBool(false);

            // Only the rules its type has.
            const auto only = [&](std::initializer_list<const char*> keys) {
                for (const char* k : { "maxLength", "min", "max", "notSelf", "choices" }) {
                    bool mine = false;
                    for (const char* m : keys) mine |= qstrcmp(k, m) == 0;
                    if (!mine && j.contains(QLatin1String(k))) return false;
                }
                return true;
            };
            switch (o.type) {
                case OptionType::Text: {
                    if (!only({ "maxLength" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("maxLength")) {
                        const auto max = intIn(j["maxLength"], 1, kMaxOptionText);
                        if (!max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".maxLength"));
                        o.maxLength = static_cast<int>(*max);
                    }
                    break;
                }
                case OptionType::Number: {
                    if (!only({ "min", "max" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("min")) {
                        o.min = intIn(j["min"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!o.min) return r.refuse("INVALID_OPTION", at + QStringLiteral(".min"));
                    }
                    if (j.contains("max")) {
                        o.max = intIn(j["max"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!o.max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".max"));
                    }
                    if (o.min && o.max && *o.min > *o.max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".max"));
                    break;
                }
                case OptionType::Member:
                    if (!only({ "notSelf" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("notSelf") && !j["notSelf"].isBool()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".notSelf"));
                    o.notSelf = j["notSelf"].toBool(false);
                    break;
                case OptionType::Choice: {
                    if (!only({ "choices" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!j["choices"].isArray()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                    const QJsonArray choices = j["choices"].toArray();
                    if (choices.isEmpty() || choices.size() > kMaxOptionChoices) return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                    for (const QJsonValue& c : choices) {
                        const QString choice = c.toString();
                        if (!c.isString() || choice.trimmed().isEmpty() || choice.size() > kMaxOptionChoiceLength
                            || o.choices.contains(choice))
                            return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                        o.choices.append(choice);
                    }
                    break;
                }
                case OptionType::Role:
                case OptionType::Channel:
                case OptionType::YesNo:
                    if (!only({})) return r.refuse("UNKNOWN_FIELD", at);
                    break;
            }
            return true;
        }

        inline bool readCooldown(const QJsonObject& t, Definition& d, Reader& r) {
            if (!t.contains("cooldown")) return true;
            if (!t["cooldown"].isObject()) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown"));
            const QJsonObject c = t["cooldown"].toObject();
            if (!onlyKeys(c, { "per", "seconds" })) return r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger.cooldown"));
            const auto per = cooldownFromKey(c["per"].toString());
            if (!per) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.per"));
            d.cooldown = *per;
            if (d.cooldown != Cooldown::None) {
                const auto seconds = intIn(c["seconds"], kMinCooldownSeconds, kMaxCooldownSeconds);
                if (!seconds) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.seconds"));
                d.cooldownSeconds = static_cast<int>(*seconds);
            }
            return true;
        }
    }

    /**
     * @brief Reads a reflex's definition, refusing anything not exactly as expected.
     *
     * Names are taken as given here: the caller cleans and checks them
     * (cleanName, the look-alike check) before calling, so this stays free
     * of the server's services.
     *
     * @param o The definition as JSON.
     * @param error Set to a reason when refused.
     * @param where Set to where in it, such as "steps.3.text".
     * @param catalog The saved values there are, which its steps and messages may name; null for none.
     * @return The definition; nullopt when refused.
     */
    inline std::optional<Definition> parse(const QJsonObject& o, QString& error, QString& where, const Catalog* catalog = nullptr) {
        using namespace detail;
        Reader r;
        r.catalog = catalog;
        const auto fail = [&]() -> std::optional<Definition> {
            error = r.error;
            where = r.where;
            return std::nullopt;
        };

        if (!onlyKeys(o, { "name", "persona", "trigger", "conditions", "steps", "notes" })) {
            r.refuse("UNKNOWN_FIELD", QString());
            return fail();
        }

        Definition d;
        d.name = o["name"].toString();
        if (!o["name"].isString() || d.name.isEmpty() || d.name.size() > kMaxNameLength) {
            r.refuse("INVALID_NAME", QStringLiteral("name"));
            return fail();
        }
        d.persona = o["persona"].toString();
        if (!o["persona"].isString() || d.persona.size() < kMinPersonaLength || d.persona.size() > kMaxPersonaLength) {
            r.refuse("INVALID_PERSONA", QStringLiteral("persona"));
            return fail();
        }
        if (o.contains("notes") && (!o["notes"].isString() || o["notes"].toString().size() > kMaxNotes)) {
            r.refuse("INVALID_NOTES", QStringLiteral("notes"));
            return fail();
        }
        d.notes = o["notes"].toString();

        // What sets it off.
        if (!o["trigger"].isObject()) {
            r.refuse("INVALID_TRIGGER", QStringLiteral("trigger"));
            return fail();
        }
        const QJsonObject t = o["trigger"].toObject();
        const auto trigger = triggerFromKey(t["kind"].toString());
        if (!trigger) {
            r.refuse("INVALID_TRIGGER", QStringLiteral("trigger.kind"));
            return fail();
        }
        d.trigger = *trigger;

        switch (d.trigger) {
            case Trigger::MemberJoin:
            case Trigger::MemberLeave:
                if (!onlyKeys(t, { "kind", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                break;

            case Trigger::RoleGiven:
            case Trigger::RoleTaken:
                if (!onlyKeys(t, { "kind", "role", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                d.triggerRole = idOf(t["role"]);
                if (d.triggerRole == 0) { r.refuse("INVALID_ROLE", QStringLiteral("trigger.role")); return fail(); }
                break;

            case Trigger::Schedule: {
                // When, and in which time zone: no cooldown, it runs when it is time.
                if (!onlyKeys(t, { "kind", "every", "time", "days", "day", "date", "zone" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                Schedule& sc = d.schedule;
                sc.every = t["every"].toString();
                static const QRegularExpression time(QStringLiteral("\\A([01][0-9]|2[0-3]):([0-5][0-9])\\z"));
                static const QRegularExpression zone(QStringLiteral("\\A[A-Za-z0-9_+\\-]+(/[A-Za-z0-9_+\\-]+){0,2}\\z"));
                const auto m = time.match(t["time"].toString());
                if (!m.hasMatch()) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.time")); return fail(); }
                sc.minute = m.captured(1).toInt() * 60 + m.captured(2).toInt();
                sc.zone = t["zone"].toString(QStringLiteral("UTC"));
                if (sc.zone.size() > 64 || !zone.match(sc.zone).hasMatch()) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.zone")); return fail(); }

                const auto refuseOthers = [&](std::initializer_list<const char*> keys) {
                    for (const char* k : keys)
                        if (t.contains(QLatin1String(k))) return true;
                    return false;
                };
                if (sc.every == QLatin1String("day")) {
                    if (refuseOthers({ "days", "day", "date" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                } else if (sc.every == QLatin1String("weekdays")) {
                    if (refuseOthers({ "day", "date" }) || !t["days"].isArray() || t["days"].toArray().isEmpty()
                        || t["days"].toArray().size() > 7) {
                        r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.days"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["days"].toArray()) {
                        const auto day = intIn(v, 1, 7);
                        if (!day) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.days")); return fail(); }
                        if (!sc.weekdays.contains(static_cast<int>(*day))) sc.weekdays.append(static_cast<int>(*day));
                    }
                    std::sort(sc.weekdays.begin(), sc.weekdays.end());
                } else if (sc.every == QLatin1String("month")) {
                    const auto day = intIn(t["day"], 1, 31);
                    if (refuseOthers({ "days", "date" }) || !day) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.day")); return fail(); }
                    sc.day = static_cast<int>(*day);
                } else if (sc.every == QLatin1String("once")) {
                    static const QRegularExpression date(QStringLiteral("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}\\z"));
                    sc.date = t["date"].toString();
                    if (refuseOthers({ "days", "day" }) || !date.match(sc.date).hasMatch()
                        || !QDate::fromString(sc.date, Qt::ISODate).isValid()) {
                        r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.date"));
                        return fail();
                    }
                } else {
                    r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.every"));
                    return fail();
                }
                break;
            }

            case Trigger::Message: {
                // Where, and the words it listens for: plain words, never patterns.
                if (!onlyKeys(t, { "kind", "channels", "words", "match", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                if (t.contains("words")) {
                    if (!t["words"].isArray() || t["words"].toArray().size() > kMaxWords) {
                        r.refuse("INVALID_WORDS", QStringLiteral("trigger.words"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["words"].toArray()) {
                        const QString w = v.toString().simplified();
                        if (!v.isString() || w.isEmpty() || w.size() > kMaxWordLength) {
                            r.refuse("INVALID_WORDS", QStringLiteral("trigger.words"));
                            return fail();
                        }
                        if (!d.words.contains(w, Qt::CaseInsensitive)) d.words.append(w);
                    }
                }
                const QString match = t["match"].toString(QStringLiteral("contains"));
                if (match != QLatin1String("contains") && match != QLatin1String("word")) {
                    r.refuse("INVALID_WORDS", QStringLiteral("trigger.match"));
                    return fail();
                }
                d.wholeWord = match == QLatin1String("word");
                break;
            }

            case Trigger::Reaction: {
                if (!onlyKeys(t, { "kind", "channels", "emoji", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                if (t.contains("emoji")) {
                    if (!t["emoji"].isArray() || t["emoji"].toArray().size() > kMaxEmoji) {
                        r.refuse("INVALID_EMOJI", QStringLiteral("trigger.emoji"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["emoji"].toArray()) {
                        const QString key = v.toString();
                        if (!v.isString() || key.isEmpty() || key.size() > kMaxEmojiKey || key.contains(QLatin1Char('\n'))) {
                            r.refuse("INVALID_EMOJI", QStringLiteral("trigger.emoji"));
                            return fail();
                        }
                        if (!d.emoji.contains(key)) d.emoji.append(key);
                    }
                }
                break;
            }

            case Trigger::Command: {
                if (!onlyKeys(t, { "kind", "name", "description", "options", "roles", "channels", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                d.command = t["name"].toString();
                if (!isCommandName(d.command)) { r.refuse("INVALID_COMMAND", QStringLiteral("trigger.name")); return fail(); }
                d.description = t["description"].toString();
                if (!t["description"].isString() || d.description.size() > kMaxDescription) {
                    r.refuse("INVALID_DESCRIPTION", QStringLiteral("trigger.description"));
                    return fail();
                }
                const QJsonValue options = t["options"];
                if (!options.isUndefined()) {
                    if (!options.isArray() || options.toArray().size() > kMaxOptions) {
                        r.refuse("INVALID_OPTION", QStringLiteral("trigger.options"));
                        return fail();
                    }
                    QSet<QString> names;
                    for (int i = 0; i < options.toArray().size(); ++i) {
                        Option option;
                        if (!readOption(options.toArray()[i], option, r, QStringLiteral("trigger.options.%1").arg(i))) return fail();
                        if (names.contains(option.name)) {
                            r.refuse("INVALID_OPTION", QStringLiteral("trigger.options.%1.name").arg(i));
                            return fail();
                        }
                        names.insert(option.name);
                        d.options.append(option);
                    }
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                [[fallthrough]];
            }

            case Trigger::MessageAction:
            case Trigger::MemberAction: {
                if (d.trigger != Trigger::Command) {
                    if (!onlyKeys(t, { "kind", "label", "roles", "cooldown" })) {
                        r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                        return fail();
                    }
                    d.label = t["label"].toString();
                    if (!t["label"].isString() || d.label.trimmed().isEmpty() || d.label.size() > kMaxLabel) {
                        r.refuse("INVALID_LABEL", QStringLiteral("trigger.label"));
                        return fail();
                    }
                }

                // Who may use it: one role at least, @everyone for anyone.
                const auto roles = idsOf(t["roles"], kMaxListed);
                if (!roles || roles->isEmpty()) { r.refuse("INVALID_ROLE", QStringLiteral("trigger.roles")); return fail(); }
                d.roles = *roles;
                break;
            }
        }
        if (!readCooldown(t, d, r)) return fail();

        // Only if, every one of them.
        if (o.contains("conditions")) {
            if (!o["conditions"].isArray() || o["conditions"].toArray().size() > kMaxConditions) {
                r.refuse("INVALID_CONDITION", QStringLiteral("conditions"));
                return fail();
            }
            const QJsonArray conditions = o["conditions"].toArray();
            for (int i = 0; i < conditions.size(); ++i) {
                Condition c;
                if (!readCondition(conditions[i], d, c, r, QStringLiteral("conditions.%1").arg(i))) return fail();
                d.conditions.append(c);
            }
        }

        // The steps, in order.
        if (!readSteps(o["steps"], d, d.steps, r, QStringLiteral("steps"), 0, false)) return fail();
        return d;
    }

    // --- Writing it back ---

    inline QJsonObject toJson(const Condition& c) {
        QJsonObject o{ {"kind", conditionKey(c.kind)} };
        switch (c.kind) {
            case ConditionKind::HasRole:
            case ConditionKind::LacksRole:
                o["subject"] = c.subject;
                o["role"] = QString::number(c.role);
                break;
            case ConditionKind::AccountAge:
                o["subject"] = c.subject;
                o["op"] = opKey(c.op);
                o["seconds"] = c.seconds;
                break;
            case ConditionKind::InChannel: {
                QJsonArray channels;
                for (quint64 id : c.channels) channels.append(QString::number(id));
                o["channels"] = channels;
                break;
            }
            case ConditionKind::Compare:
                o["value"] = c.value;
                o["op"] = opKey(c.op);
                o["operand"] = c.operand;
                break;
        }
        return o;
    }

    inline QJsonArray toJson(const std::vector<Step>& steps);

    inline QJsonObject toJson(const Step& s) {
        QJsonObject o{ {"kind", stepKey(s.kind)} };
        const auto words = [&] {
            if (!s.choices.isEmpty()) o["choices"] = QJsonArray::fromStringList(s.choices);
            else o["text"] = s.text;
            o["pings"] = s.pingMember ? QStringLiteral("member") : QStringLiteral("none");
        };
        switch (s.kind) {
            case StepKind::Post:
                o["channel"] = QString::number(s.channel);
                words();
                break;
            case StepKind::Reply:
                o["to"] = s.toUser ? QStringLiteral("user") : QStringLiteral("channel");
                words();
                break;
            case StepKind::GiveRole:
                o["role"] = QString::number(s.role);
                o["seconds"] = s.seconds;
                o["target"] = s.target;
                break;
            case StepKind::TakeRole:
                o["role"] = QString::number(s.role);
                o["target"] = s.target;
                break;
            case StepKind::If:
                o["condition"] = toJson(s.condition);
                o["then"] = toJson(s.then);
                o["else"] = toJson(s.otherwise);
                break;
            case StepKind::Wait:
                if (!s.option.isEmpty()) {
                    o["option"] = s.option;
                    o["unit"] = s.unit == 3600 ? QStringLiteral("hours") : s.unit == 86400 ? QStringLiteral("days") : QStringLiteral("minutes");
                } else {
                    o["seconds"] = s.seconds;
                }
                break;
            case StepKind::ChangeValue:
                o["value"] = s.value;
                if (!s.target.isEmpty()) o["target"] = s.target;
                o["op"] = s.setTo ? QStringLiteral("set") : QStringLiteral("add");
                o["amount"] = static_cast<double>(s.amount);
                break;
            case StepKind::AddLine:
                o["value"] = s.value;
                if (!s.target.isEmpty()) o["target"] = s.target;
                o["text"] = s.text;
                break;
            case StepKind::Timeout:
                o["target"] = s.target;
                o["seconds"] = s.seconds;
                break;
        }
        return o;
    }

    inline QJsonArray toJson(const std::vector<Step>& steps) {
        QJsonArray out;
        for (const Step& s : steps) out.append(toJson(s));
        return out;
    }

    inline QJsonObject toJson(const Option& o) {
        QJsonObject j{ {"name", o.name}, {"type", optionTypeKey(o.type)}, {"required", o.required} };
        switch (o.type) {
            case OptionType::Text:   j["maxLength"] = o.maxLength; break;
            case OptionType::Number:
                if (o.min) j["min"] = static_cast<double>(*o.min);
                if (o.max) j["max"] = static_cast<double>(*o.max);
                break;
            case OptionType::Member: j["notSelf"] = o.notSelf; break;
            case OptionType::Choice: j["choices"] = QJsonArray::fromStringList(o.choices); break;
            default: break;
        }
        return j;
    }

    /** @brief The definition as JSON, the inverse of parse(). */
    inline QJsonObject toJson(const Definition& d) {
        const auto ids = [](const QVector<quint64>& list) {
            QJsonArray out;
            for (quint64 id : list) out.append(QString::number(id));
            return out;
        };

        QJsonObject trigger{ {"kind", triggerKey(d.trigger)} };
        if (d.triggerRole != 0) trigger["role"] = QString::number(d.triggerRole);
        if (d.trigger == Trigger::Command) {
            trigger["name"] = d.command;
            trigger["description"] = d.description;
            QJsonArray options;
            for (const Option& o : d.options) options.append(toJson(o));
            trigger["options"] = options;
            trigger["channels"] = ids(d.channels);
        }
        if (d.trigger == Trigger::MessageAction || d.trigger == Trigger::MemberAction) trigger["label"] = d.label;
        if (d.trigger == Trigger::Schedule) {
            const Schedule& sc = d.schedule;
            trigger["every"] = sc.every;
            trigger["time"] = QStringLiteral("%1:%2").arg(sc.minute / 60, 2, 10, QLatin1Char('0')).arg(sc.minute % 60, 2, 10, QLatin1Char('0'));
            trigger["zone"] = sc.zone;
            if (sc.every == QLatin1String("weekdays")) {
                QJsonArray days;
                for (int day : sc.weekdays) days.append(day);
                trigger["days"] = days;
            }
            if (sc.every == QLatin1String("month")) trigger["day"] = sc.day;
            if (sc.every == QLatin1String("once")) trigger["date"] = sc.date;
        }
        if (d.trigger == Trigger::Message) {
            trigger["channels"] = ids(d.channels);
            trigger["words"] = QJsonArray::fromStringList(d.words);
            trigger["match"] = d.wholeWord ? QStringLiteral("word") : QStringLiteral("contains");
        }
        if (d.trigger == Trigger::Reaction) {
            trigger["channels"] = ids(d.channels);
            trigger["emoji"] = QJsonArray::fromStringList(d.emoji);
        }
        if (isUsed(d.trigger)) trigger["roles"] = ids(d.roles);
        if (d.cooldown != Cooldown::None)
            trigger["cooldown"] = QJsonObject{ {"per", cooldownKey(d.cooldown)}, {"seconds", d.cooldownSeconds} };

        QJsonObject out{ {"name", d.name}, {"persona", d.persona}, {"trigger", trigger}, {"steps", toJson(d.steps)} };
        if (!d.notes.isEmpty()) out["notes"] = d.notes;
        if (!d.conditions.isEmpty()) {
            QJsonArray conditions;
            for (const Condition& c : d.conditions) conditions.append(toJson(c));
            out["conditions"] = conditions;
        }
        return out;
    }

    /** @brief Every step, those inside an If too, depth first. */
    inline void forEachStep(const std::vector<Step>& steps, const std::function<void(const Step&)>& visit) {
        for (const Step& s : steps) {
            visit(s);
            forEachStep(s.then, visit);
            forEachStep(s.otherwise, visit);
        }
    }

    /** @return Every template a reflex holds, with where it is, for the checks made against the server. */
    inline QStringList templatesOf(const Step& s) {
        if (s.kind != StepKind::Post && s.kind != StepKind::Reply && s.kind != StepKind::AddLine) return {};
        return s.choices.isEmpty() ? QStringList{ s.text } : s.choices;
    }

    /** @return The saved value a value key names: "member.value.points", "top.points" → "points"; empty for none. */
    inline QString savedValueOf(const QString& key) {
        const QStringList parts = key.split(QLatin1Char('.'));
        if (parts.size() == 2 && (parts[0] == QLatin1String("top") || parts[0] == QLatin1String("count"))) return parts[1];
        if (parts.size() >= 3 && (parts[parts.size() - 2] == QLatin1String("value") || parts[parts.size() - 2] == QLatin1String("rank")))
            return parts.last();
        return {};
    }

    /** @return The saved values a reflex changes or names, by key: so one in use is not deleted. */
    inline QSet<QString> valuesUsedBy(const Definition& d) {
        QSet<QString> out;
        const auto named = [&](const QString& key) {
            if (const QString value = savedValueOf(key); !value.isEmpty()) out.insert(value);
        };
        const auto inText = [&](const QString& text) {
            QString why;
            if (const auto parts = parseTemplate(text, why))
                for (const Part& p : *parts)
                    if (p.value) named(p.text);
        };
        forEachStep(d.steps, [&](const Step& s) {
            if (!s.value.isEmpty()) out.insert(s.value);
            for (const QString& t : templatesOf(s)) inText(t);
            if (s.kind == StepKind::If) named(s.condition.value);
        });
        for (const Condition& c : d.conditions) named(c.value);
        return out;
    }
}
