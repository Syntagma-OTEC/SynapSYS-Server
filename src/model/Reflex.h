/**
 * @file Reflex.h
 * @brief A reflex: what sets it off, and the steps it then takes, with the checks its shape must pass.
 * @author SashexSRB
 *
 * A reflex arrives from a client as JSON and is untrusted until parse() has
 * read every part of it: known kinds only, every count and length within its
 * limit, every id well-formed. What parse() cannot know (that a role or a
 * channel exists, that the saver may do each step) the engine checks against
 * the server when it is saved and again whenever it runs.
 *
 * Message text is a template: literal words with values in braces, such as
 * `{member.mention}`, filled in when it runs. Doubled braces are literal ones.
 */
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace synapsys::model::reflex {

    /** @brief Reflexes one server may have. */
    inline constexpr int kMaxReflexes = 50;

    /** @brief Steps one reflex may have. */
    inline constexpr int kMaxSteps = 40;

    /** @brief Longest reflex name, in characters. */
    inline constexpr int kMaxNameLength = 64;

    /** @brief Shortest and longest name it posts under, in characters. */
    inline constexpr int kMinPersonaLength = 2;
    inline constexpr int kMaxPersonaLength = 32;

    /** @brief Longest message text as written, in characters. */
    inline constexpr int kMaxTextLength = 2000;

    /** @brief Longest message once its values are filled in, in characters. */
    inline constexpr int kMaxRenderedLength = 4000;

    /** @brief Shortest and longest cooldown, and longest a given role may last, in seconds. */
    inline constexpr int kMinCooldownSeconds = 60;
    inline constexpr int kMaxCooldownSeconds = 30 * 24 * 3600;
    inline constexpr int kMinRoleSeconds = 60;
    inline constexpr int kMaxRoleSeconds = 30 * 24 * 3600;

    /** @brief Runs one reflex may make in a minute before it pauses. */
    inline constexpr int kRunsPerMinute = 30;

    /** @brief How long a reflex that ran too often stays paused, in seconds. */
    inline constexpr int kRatePauseSeconds = 10 * 60;

    /** @brief Failed runs in a row that pause a reflex. */
    inline constexpr int kFailuresToPause = 3;

    /** @brief What sets a reflex off. */
    enum class Trigger { MemberJoin, MemberLeave, RoleGiven, RoleTaken };

    /** @brief What one step does. */
    enum class StepKind { Post, GiveRole, TakeRole };

    /** @brief Whose runs a cooldown spaces out. */
    enum class Cooldown { None, PerMember, Overall };

    /** @brief One step, with only the fields its kind uses set. */
    struct Step {
        StepKind kind = StepKind::Post;
        quint64 channel = 0;        ///< Post: where.
        QString text;               ///< Post: the template.
        bool pingMember = true;     ///< Post: whether {member.mention} pings, or only names them.
        quint64 role = 0;           ///< Give or take a role: which.
        int seconds = 0;            ///< Give a role: how long; 0 until taken back.
    };

    /** @brief A reflex as defined; who saved it, and its state, live beside it. */
    struct Definition {
        QString name;
        QString persona;
        Trigger trigger = Trigger::MemberJoin;
        quint64 triggerRole = 0;    ///< Role given or taken: which.
        Cooldown cooldown = Cooldown::None;
        int cooldownSeconds = 0;
        QVector<Step> steps;
    };

    inline QString triggerKey(Trigger t) {
        switch (t) {
            case Trigger::MemberJoin:  return QStringLiteral("member_join");
            case Trigger::MemberLeave: return QStringLiteral("member_leave");
            case Trigger::RoleGiven:   return QStringLiteral("role_given");
            case Trigger::RoleTaken:   return QStringLiteral("role_taken");
        }
        return {};
    }

    inline std::optional<Trigger> triggerFromKey(const QString& key) {
        for (Trigger t : { Trigger::MemberJoin, Trigger::MemberLeave, Trigger::RoleGiven, Trigger::RoleTaken })
            if (triggerKey(t) == key) return t;
        return std::nullopt;
    }

    inline QString stepKey(StepKind k) {
        switch (k) {
            case StepKind::Post:     return QStringLiteral("post");
            case StepKind::GiveRole: return QStringLiteral("give_role");
            case StepKind::TakeRole: return QStringLiteral("take_role");
        }
        return {};
    }

    inline std::optional<StepKind> stepFromKey(const QString& key) {
        for (StepKind k : { StepKind::Post, StepKind::GiveRole, StepKind::TakeRole })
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

    /** @brief One piece of a template: literal text, or a value to fill in. */
    struct Part {
        bool value = false;
        QString text;               ///< Literal: the words. Value: its key, such as "member.mention".
        quint64 channel = 0;        ///< Value "channel": which.
    };

    /** @brief The values a template may name, besides {channel:<id>}. */
    inline const QStringList& valueKeys() {
        static const QStringList keys = { QStringLiteral("member.mention"), QStringLiteral("member.name"),
                                          QStringLiteral("member.username"), QStringLiteral("server.name"),
                                          QStringLiteral("server.members"), QStringLiteral("date") };
        return keys;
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
     * @return The parts; nullopt when refused.
     */
    inline std::optional<QVector<Part>> parseTemplate(const QString& text, QString& error) {
        static const QRegularExpression otherMarkup(QStringLiteral("<[A-Za-z]+:"));
        static const QRegularExpression channelKey(QStringLiteral("\\Achannel:([0-9]{1,20})\\z"));

        QVector<Part> parts;
        QString literal;
        const auto flush = [&] {
            if (literal.isEmpty()) return;
            parts.append(Part{ false, literal, 0 });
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

            // A value: its key up to the closing brace, short and known.
            const int close = text.indexOf(QLatin1Char('}'), i + 1);
            if (close < 0 || close - i - 1 > 40) {
                error = QStringLiteral("TEMPLATE_BRACE");
                return std::nullopt;
            }
            const QString key = text.mid(i + 1, close - i - 1);
            if (const auto m = channelKey.match(key); m.hasMatch()) {
                const quint64 channel = m.captured(1).toULongLong();
                if (channel == 0) {
                    error = QStringLiteral("TEMPLATE_VALUE");
                    return std::nullopt;
                }
                flush();
                parts.append(Part{ true, QStringLiteral("channel"), channel });
            } else if (valueKeys().contains(key)) {
                flush();
                parts.append(Part{ true, key, 0 });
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

    /** @brief What a run fills a template's values with. */
    struct Values {
        quint64 memberId = 0;
        QString memberName;         ///< Display name, or the username without one.
        QString memberUsername;
        QString serverName;
        int memberCount = 0;
        QString date;               ///< yyyy-MM-dd.
    };

    /**
     * @brief Fills a template in.
     * @param parts From parseTemplate().
     * @param v The values.
     * @param pingMember Whether {member.mention} pings, or only names them.
     * @return The message text.
     */
    inline QString render(const QVector<Part>& parts, const Values& v, bool pingMember) {
        QString out;
        for (const Part& p : parts) {
            if (!p.value) {
                out += p.text;
            } else if (p.text == QLatin1String("member.mention")) {
                out += pingMember && v.memberId != 0 ? QStringLiteral("<@%1>").arg(v.memberId)
                                                     : escapeValue(QLatin1Char('@') + v.memberName);
            } else if (p.text == QLatin1String("member.name")) {
                out += escapeValue(v.memberName);
            } else if (p.text == QLatin1String("member.username")) {
                out += escapeValue(v.memberUsername);
            } else if (p.text == QLatin1String("server.name")) {
                out += escapeValue(v.serverName);
            } else if (p.text == QLatin1String("server.members")) {
                out += QString::number(v.memberCount);
            } else if (p.text == QLatin1String("date")) {
                out += escapeValue(v.date);
            } else if (p.text == QLatin1String("channel")) {
                out += QStringLiteral("<#%1>").arg(p.channel);
            }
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
        inline std::optional<int> intIn(const QJsonValue& v, int lo, int hi) {
            if (!v.isDouble()) return std::nullopt;
            const double d = v.toDouble();
            if (d != static_cast<double>(static_cast<qint64>(d)) || d < lo || d > hi) return std::nullopt;
            return static_cast<int>(d);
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
     * @return The definition; nullopt when refused.
     */
    inline std::optional<Definition> parse(const QJsonObject& o, QString& error, QString& where) {
        using namespace detail;
        const auto refuse = [&](const char* why, const QString& at) {
            error = QString::fromLatin1(why);
            where = at;
            return std::nullopt;
        };

        if (!onlyKeys(o, { "name", "persona", "trigger", "steps" })) return refuse("UNKNOWN_FIELD", QString());

        Definition d;
        if (!o["name"].isString()) return refuse("INVALID_NAME", QStringLiteral("name"));
        d.name = o["name"].toString();
        if (d.name.isEmpty() || d.name.size() > kMaxNameLength) return refuse("INVALID_NAME", QStringLiteral("name"));
        if (!o["persona"].isString()) return refuse("INVALID_PERSONA", QStringLiteral("persona"));
        d.persona = o["persona"].toString();
        if (d.persona.size() < kMinPersonaLength || d.persona.size() > kMaxPersonaLength)
            return refuse("INVALID_PERSONA", QStringLiteral("persona"));

        // What sets it off.
        if (!o["trigger"].isObject()) return refuse("INVALID_TRIGGER", QStringLiteral("trigger"));
        const QJsonObject t = o["trigger"].toObject();
        if (!onlyKeys(t, { "kind", "role", "cooldown" })) return refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
        const auto trigger = triggerFromKey(t["kind"].toString());
        if (!trigger) return refuse("INVALID_TRIGGER", QStringLiteral("trigger.kind"));
        d.trigger = *trigger;

        const bool roleTrigger = d.trigger == Trigger::RoleGiven || d.trigger == Trigger::RoleTaken;
        if (roleTrigger) {
            d.triggerRole = idOf(t["role"]);
            if (d.triggerRole == 0) return refuse("INVALID_ROLE", QStringLiteral("trigger.role"));
        } else if (t.contains("role")) {
            return refuse("UNKNOWN_FIELD", QStringLiteral("trigger.role"));
        }

        if (t.contains("cooldown")) {
            if (!t["cooldown"].isObject()) return refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown"));
            const QJsonObject c = t["cooldown"].toObject();
            if (!onlyKeys(c, { "per", "seconds" })) return refuse("UNKNOWN_FIELD", QStringLiteral("trigger.cooldown"));
            const auto per = cooldownFromKey(c["per"].toString());
            if (!per) return refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.per"));
            d.cooldown = *per;
            if (d.cooldown != Cooldown::None) {
                const auto seconds = intIn(c["seconds"], kMinCooldownSeconds, kMaxCooldownSeconds);
                if (!seconds) return refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.seconds"));
                d.cooldownSeconds = *seconds;
            }
        }

        // The steps, in order.
        if (!o["steps"].isArray()) return refuse("INVALID_STEPS", QStringLiteral("steps"));
        const QJsonArray steps = o["steps"].toArray();
        if (steps.isEmpty() || steps.size() > kMaxSteps) return refuse("TOO_MANY_STEPS", QStringLiteral("steps"));

        for (int i = 0; i < steps.size(); ++i) {
            const QString at = QStringLiteral("steps.%1").arg(i);
            if (!steps[i].isObject()) return refuse("INVALID_STEP", at);
            const QJsonObject s = steps[i].toObject();
            const auto kind = stepFromKey(s["kind"].toString());
            if (!kind) return refuse("INVALID_STEP", at + QStringLiteral(".kind"));

            Step step;
            step.kind = *kind;
            switch (step.kind) {
                case StepKind::Post: {
                    if (!onlyKeys(s, { "kind", "channel", "text", "pings" })) return refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    if (!s["text"].isString()) return refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                    step.text = s["text"].toString();
                    if (step.text.trimmed().isEmpty() || step.text.size() > kMaxTextLength)
                        return refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                    QString why;
                    if (!parseTemplate(step.text, why)) return refuse(why.toLatin1().constData(), at + QStringLiteral(".text"));
                    const QString pings = s["pings"].toString(QStringLiteral("member"));
                    if (pings != QLatin1String("member") && pings != QLatin1String("none"))
                        return refuse("INVALID_PINGS", at + QStringLiteral(".pings"));
                    step.pingMember = pings == QLatin1String("member");
                    break;
                }
                case StepKind::GiveRole:
                case StepKind::TakeRole: {
                    const bool give = step.kind == StepKind::GiveRole;
                    if (!onlyKeys(s, give ? QStringList{ "kind", "role", "seconds" } : QStringList{ "kind", "role" }))
                        return refuse("UNKNOWN_FIELD", at);
                    step.role = idOf(s["role"]);
                    if (step.role == 0) return refuse("INVALID_ROLE", at + QStringLiteral(".role"));
                    if (give && s.contains("seconds") && s["seconds"].toDouble(-1) != 0) {
                        const auto seconds = intIn(s["seconds"], kMinRoleSeconds, kMaxRoleSeconds);
                        if (!seconds) return refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                        step.seconds = *seconds;
                    }
                    break;
                }
            }
            d.steps.append(step);
        }
        return d;
    }

    /** @brief The definition as JSON, the inverse of parse(). */
    inline QJsonObject toJson(const Definition& d) {
        QJsonObject trigger{ {"kind", triggerKey(d.trigger)} };
        if (d.triggerRole != 0) trigger["role"] = QString::number(d.triggerRole);
        if (d.cooldown != Cooldown::None)
            trigger["cooldown"] = QJsonObject{ {"per", cooldownKey(d.cooldown)}, {"seconds", d.cooldownSeconds} };

        QJsonArray steps;
        for (const Step& s : d.steps) {
            QJsonObject o{ {"kind", stepKey(s.kind)} };
            switch (s.kind) {
                case StepKind::Post:
                    o["channel"] = QString::number(s.channel);
                    o["text"] = s.text;
                    o["pings"] = s.pingMember ? QStringLiteral("member") : QStringLiteral("none");
                    break;
                case StepKind::GiveRole:
                    o["role"] = QString::number(s.role);
                    o["seconds"] = s.seconds;
                    break;
                case StepKind::TakeRole:
                    o["role"] = QString::number(s.role);
                    break;
            }
            steps.append(o);
        }
        return QJsonObject{ {"name", d.name}, {"persona", d.persona}, {"trigger", trigger}, {"steps", steps} };
    }
}
