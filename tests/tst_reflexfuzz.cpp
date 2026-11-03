/**
 * @file tst_reflexfuzz.cpp
 * @brief Reflexes, templates and listened-for words made at random.
 *
 * A reflex is written by a client and read by the server, so anything may
 * arrive. Valid reflexes are taken apart and put back together wrongly,
 * and templates and words are made of the characters that matter to them.
 * Whatever comes in, reading it must not crash or take long, and what is
 * accepted must keep to the limits and read back the same.
 *
 * SYNAPSYS_FUZZ_ROUNDS sets how many of each are made (default 20000) and
 * SYNAPSYS_FUZZ_SEED where the random numbers start, so a failure repeats.
 */

#include <QtTest>
#include <QElapsedTimer>
#include <QRandomGenerator>
#include "src/model/Reflex.h"
#include "src/controller/reflexes/ReflexMatcher.h"

using namespace synapsys::model::reflex;

namespace {
    /** @brief The longest one document may take to read; real ones take microseconds. */
    constexpr qint64 kMaxReadMs = 250;

    int rounds() {
        bool ok = false;
        const int n = qEnvironmentVariableIntValue("SYNAPSYS_FUZZ_ROUNDS", &ok);
        return ok && n > 0 ? n : 20000;
    }

    quint32 seed() {
        bool ok = false;
        const int n = qEnvironmentVariableIntValue("SYNAPSYS_FUZZ_SEED", &ok);
        return ok ? quint32(n) : 20261010u;
    }

    /** @brief A valid reflex of every trigger and step the tests know, to take apart. */
    QVector<QJsonObject> seeds() {
        const QJsonObject welcome{
            {"name", "Welcome message"}, {"persona", "Welcome"},
            {"trigger", QJsonObject{ {"kind", "member_join"} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "post"}, {"channel", "42"}, {"text", "Welcome {member.mention} to {server.name}!"}, {"pings", "member"} },
                QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"seconds", 3600} } }},
        };
        const QJsonObject hug{
            {"name", "Hug"}, {"persona", "Hugger"},
            {"trigger", QJsonObject{
                {"kind", "command"}, {"name", "hug"}, {"description", "Hug someone"},
                {"roles", QJsonArray{ "1" }}, {"channels", QJsonArray{ "42" }},
                {"cooldown", QJsonObject{ {"per", "member"}, {"seconds", 5} }},
                {"options", QJsonArray{
                    QJsonObject{ {"name", "who"}, {"type", "member"}, {"required", true}, {"notSelf", true} },
                    QJsonObject{ {"name", "times"}, {"type", "number"}, {"min", 1}, {"max", 10} },
                    QJsonObject{ {"name", "how"}, {"type", "choice"}, {"choices", QJsonArray{ "gently", "tightly" }} } }} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "reply"}, {"to", "channel"}, {"text", "{user.mention} hugs {option.who.mention} {option.times|plural:time:times} {option.how}"} },
                QJsonObject{ {"kind", "if"}, {"condition", QJsonObject{ {"kind", "compare"}, {"value", "option.times"}, {"op", "at_least"}, {"operand", "5"} }},
                             {"then", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"to", "user"}, {"text", "That is a lot."} } }},
                             {"else", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"to", "channel"}, {"text", "Only {option.times}."} } }} } }},
        };
        const QJsonObject warn{
            {"name", "Warn"}, {"persona", "Warnings"}, {"notes", "Three warnings, then an hour out."},
            {"trigger", QJsonObject{ {"kind", "command"}, {"name", "warn"}, {"description", "Warn someone"}, {"roles", QJsonArray{ "5" }},
                                     {"options", QJsonArray{ QJsonObject{ {"name", "who"}, {"type", "member"}, {"required", true} },
                                                             QJsonObject{ {"name", "minutes"}, {"type", "number"} } }} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "change_value"}, {"value", "warnings"}, {"target", "option.who"}, {"op", "add"}, {"amount", 1} },
                QJsonObject{ {"kind", "reply"}, {"to", "channel"}, {"text", "{option.who.mention} has {option.who.value.warnings|plural:warning:warnings}, {option.who.rank.warnings|ordinal} most. {top.warnings|5}"} },
                QJsonObject{ {"kind", "add_line"}, {"value", "quotes"}, {"text", "{user.name} warned {option.who.name}"} },
                QJsonObject{ {"kind", "wait"}, {"option", "minutes"}, {"unit", "minutes"} },
                QJsonObject{ {"kind", "if"}, {"condition", QJsonObject{ {"kind", "compare"}, {"value", "option.who.value.warnings"}, {"op", "at_least"}, {"operand", "3"} }},
                             {"then", QJsonArray{ QJsonObject{ {"kind", "timeout"}, {"target", "option.who"}, {"seconds", 3600} },
                                                  QJsonObject{ {"kind", "change_value"}, {"value", "warnings"}, {"target", "option.who"}, {"op", "set"}, {"amount", 0} } }} } }},
        };
        const QJsonObject weekly{
            {"name", "Weekly"}, {"persona", "Reminder"},
            {"trigger", QJsonObject{ {"kind", "schedule"}, {"every", "weekdays"}, {"days", QJsonArray{ 1, 5 }}, {"time", "09:30"}, {"zone", "Europe/Berlin"} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Stand-up, {server.value.quotes}"} } }},
        };
        const QJsonObject apply{
            {"name", "Applications"}, {"persona", "Applications"},
            {"trigger", QJsonObject{ {"kind", "command"}, {"name", "apply"}, {"description", "Apply"}, {"roles", QJsonArray{ "1" }} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "ask_form"}, {"title", "Staff application"}, {"description", "Only staff see this."},
                             {"questions", QJsonArray{
                                 QJsonObject{ {"label", "Why?"}, {"type", "paragraph"}, {"required", true} },
                                 QJsonObject{ {"label", "Time zone"}, {"type", "one"}, {"choices", QJsonArray{ "Europe", "Elsewhere" }} } }} },
                QJsonObject{ {"kind", "post"}, {"channel", "42"}, {"style", "card"}, {"title", "{user.name} applied"}, {"text", ""},
                             {"fields", QJsonArray{ QJsonObject{ {"name", "Why"}, {"value", "{form.1}"} } }}, {"color", "teal"},
                             {"buttons", QJsonArray{
                                 QJsonObject{ {"label", "Accept"}, {"style", "primary"}, {"roles", QJsonArray{ "9" }},
                                              {"steps", QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "9"}, {"target", "member"} },
                                                                    QJsonObject{ {"kind", "mark"}, {"text", "Accepted by {user.name}"} } }} },
                                 QJsonObject{ {"label", "Reject"}, {"style", "danger"}, {"roles", QJsonArray{ "9" }},
                                              {"steps", QJsonArray{ QJsonObject{ {"kind", "mark"}, {"text", "Rejected"} } }} } }} } }},
        };
        const QJsonObject raid{
            {"name", "Raid alarm"}, {"persona", "Alarm"},
            {"trigger", QJsonObject{ {"kind", "join_wave"}, {"count", 12}, {"seconds", 10},
                                     {"cooldown", QJsonObject{ {"per", "all"}, {"seconds", 1800} }} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "slow_mode"}, {"seconds", 30}, {"channels", QJsonArray()}, {"minutes", 15} },
                QJsonObject{ {"kind", "lock"}, {"locked", true}, {"channels", QJsonArray{ "42" }}, {"minutes", 15}, {"roles", QJsonArray{ "9" }} },
                QJsonObject{ {"kind", "pause_invites"}, {"minutes", 15} },
                QJsonObject{ {"kind", "post"}, {"channel", "43"}, {"text", "{trigger.count} joined: {trigger.joined}"},
                             {"buttons", QJsonArray{ QJsonObject{ {"label", "End it now"}, {"roles", QJsonArray{ "9" }},
                                 {"steps", QJsonArray{ QJsonObject{ {"kind", "slow_mode"}, {"seconds", 0}, {"channels", QJsonArray()} },
                                                       QJsonObject{ {"kind", "lock"}, {"locked", false}, {"channels", QJsonArray{ "42" }} },
                                                       QJsonObject{ {"kind", "pause_invites"}, {"minutes", 0} } }} } }} } }},
        };
        const QJsonObject flood{
            {"name", "Flood"}, {"persona", "Guard"},
            {"trigger", QJsonObject{ {"kind", "flood"}, {"count", 5}, {"seconds", 10}, {"scope", "channel"} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "delete"}, {"what", "recent"}, {"target", "member"}, {"count", 10} },
                                  QJsonObject{ {"kind", "timeout"}, {"target", "member"}, {"seconds", 600} } }},
        };
        const QJsonObject soon{
            {"name", "Countdown"}, {"persona", "Calendar"},
            {"trigger", QJsonObject{ {"kind", "event_soon"}, {"channels", QJsonArray{ "50" }}, {"minutes", 60} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "{event.title} at {event.start}: {event.going}"} },
                QJsonObject{ {"kind", "create_poll"}, {"channel", "4"}, {"title", "Coming?"}, {"choices", QJsonArray{ "Yes", "No" }},
                             {"multiple", false}, {"closesIn", 3600} },
                QJsonObject{ {"kind", "create_thread"}, {"channel", "4"}, {"title", "{event.title}"} },
                QJsonObject{ {"kind", "create_event"}, {"channel", "50"}, {"title", "Next one"}, {"minutes", 10080}, {"duration", 60} },
                QJsonObject{ {"kind", "create_list_item"}, {"channel", "51"}, {"title", "Plan {event.title}"} },
                QJsonObject{ {"kind", "create_forum_post"}, {"channel", "52"}, {"title", "{event.title}"}, {"text", "Talk here."} } }},
        };
        const QJsonObject listen{
            {"name", "Listen"}, {"persona", "Ears"},
            {"trigger", QJsonObject{ {"kind", "message"}, {"channels", QJsonArray{ "4", "5" }}, {"words", QJsonArray{ "hello there", "café" }},
                                     {"match", "word"}, {"cooldown", QJsonObject{ {"per", "member"}, {"seconds", 60} }} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"to", "channel"}, {"choices", QJsonArray{ "Hi {user.mention}", "Hey {user.name}" }}, {"pings", "none"} } }},
        };
        const QJsonObject reacted{
            {"name", "Reacted"}, {"persona", "Eyes"},
            {"trigger", QJsonObject{ {"kind", "reaction"}, {"emoji", QJsonArray{ "star", "heart" }} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "{user.name} liked it"} } }},
        };
        const QJsonObject regions{
            {"name", "Regions"}, {"persona", "Roles"},
            {"trigger", QJsonObject{ {"kind", "command"}, {"name", "regions"}, {"description", "Regions"}, {"roles", QJsonArray{ "5" }} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Pick"},
                {"menu", QJsonObject{ {"placeholder", "Region"}, {"multiple", true}, {"roles", QJsonArray{ "7", "8", "9" }}, {"who", QJsonArray()} }} } }},
        };
        const QString key(43, QLatin1Char('k'));
        const QJsonObject gallery{
            {"name", "Gallery"}, {"persona", "Pictures"},
            {"trigger", QJsonObject{ {"kind", "member_join"} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", ""}, {"media", QJsonArray{
                QJsonObject{ {"kind", "image"}, {"id", QString(32, QLatin1Char('a'))}, {"key", key}, {"type", "png"}, {"w", 64}, {"h", 64},
                             {"bytes", 100}, {"name", "a.png"} },
                QJsonObject{ {"kind", "video"}, {"id", QString(32, QLatin1Char('b'))}, {"key", key}, {"w", 0}, {"h", 0}, {"ms", 0},
                             {"bytes", 0}, {"name", "b.mp4"},
                             {"poster", QJsonObject{ {"id", QString(32, QLatin1Char('c'))}, {"key", key}, {"type", "jpeg"}, {"w", 64},
                                                     {"h", 36}, {"bytes", 10}, {"name", "c.jpg"} }} } }} } }},
        };
        const QJsonObject tickets{
            {"name", "Tickets"}, {"persona", "Helpdesk"},
            {"trigger", QJsonObject{ {"kind", "command"}, {"name", "ticket"}, {"description", "Open a ticket"}, {"roles", QJsonArray{ "1" }} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "create_channel"}, {"name", "ticket-{member.name}"}, {"category", "7"}, {"type", "text"},
                             {"roles", QJsonArray{ "30" }}, {"perMember", 1}, {"idleDays", 7} },
                QJsonObject{ {"kind", "post"}, {"into", "new"}, {"text", "Hi {member.mention}, this is {new.channel}"},
                             {"buttons", QJsonArray{ QJsonObject{ {"label", "Close"}, {"steps", QJsonArray{
                                 QJsonObject{ {"kind", "lock"}, {"into", "here"}, {"roles", QJsonArray{ "30" }}, {"minutes", 0} },
                                 QJsonObject{ {"kind", "delete_channel"}, {"into", "here"}, {"minutes", 4320} } }} } }} } }},
        };
        return { welcome, hug, warn, weekly, apply, raid, flood, soon, listen, reacted, regions, gallery, tickets };
    }

    /** @brief Every value inside a document, to put back somewhere else. */
    void collect(const QJsonValue& v, QVector<QJsonValue>& out) {
        out.append(v);
        if (v.isObject())
            for (const QJsonValue& inner : v.toObject()) collect(inner, out);
        else if (v.isArray())
            for (const QJsonValue& inner : v.toArray()) collect(inner, out);
    }

    /** @brief Makes the wrong things a client could send, from valid parts and odd values. */
    class Mutator {
    public:
        Mutator(quint32 seed, const QVector<QJsonObject>& from) : random_(seed) {
            for (const QJsonObject& o : from) collect(o, parts_);
            for (const QJsonObject& o : from)
                for (auto it = o.begin(); it != o.end(); ++it) keys_ << it.key();
            for (const QJsonValue& v : parts_)
                if (v.isObject()) keys_ << v.toObject().keys();
            keys_.removeDuplicates();
        }

        int below(int n) { return n > 0 ? int(random_.bounded(quint32(n))) : 0; }
        bool chance(int percent) { return below(100) < percent; }

        /** @return One to a few changes to a copy of the document. */
        QJsonObject mutate(const QJsonObject& o) {
            QJsonValue v = o;
            const int changes = 1 + below(4);
            for (int i = 0; i < changes; ++i) v = change(v, 0);
            return v.isObject() ? v.toObject() : o;
        }

        /** @return A template made of the characters that matter to one. */
        QString text() {
            static const QStringList pieces{
                "{", "}", "{{", "}}", "|", ":", ".", "member", "user", "option", "who", "value", "rank", "top", "count",
                "mention", "name", "server", "channel", "channel:", "trigger", "form", "event", "warnings", "ordinal",
                "thousands", "plural:a:b", "5", "0", "99", "18446744073709551616", "<@1>", "<@&2>", "<#3>", "<x:1>", "<",
                ">", "\\", " ", "a", "é", QString(QChar(0x202E)), QString::fromUtf8("\xF0\x9F\x98\x80"), QString(QChar(0xD800)), QString(QChar(0)),
            };
            QString out;
            const int n = below(40);
            for (int i = 0; i < n; ++i) out += pieces[below(pieces.size())];
            if (chance(2)) out += QString(below(kMaxTextLength * 3), QLatin1Char('{'));
            return out;
        }

    private:
        QJsonValue odd() {
            switch (below(22)) {
                case 0: return QJsonValue();
                case 1: return true;
                case 2: return false;
                case 3: return 0;
                case 4: return -1;
                case 5: return 1e308;
                case 6: return -9.2e18;
                case 7: return 0.5;
                case 8: return double(std::numeric_limits<int>::max()) + 1;
                case 9: return QString();
                case 10: return QStringLiteral("0");
                case 11: return QStringLiteral("18446744073709551615");
                case 12: return QStringLiteral("99999999999999999999999");
                case 13: return QString(kMaxTextLength + 1, QLatin1Char('x'));
                case 14: return QString(100000, QLatin1Char('{'));
                case 15: return text();
                case 16: return QJsonArray();
                case 17: return QJsonObject();
                case 18: {
                    // Many of one thing: more than any limit allows.
                    QJsonArray many;
                    const QJsonValue one = parts_[below(parts_.size())];
                    const int n = 1 + below(200);
                    for (int i = 0; i < n; ++i) many.append(one);
                    return many;
                }
                case 19: {
                    // Ifs inside ifs, deeper than allowed.
                    QJsonObject inner{ {"kind", "reply"}, {"to", "channel"}, {"text", "x"} };
                    const int n = 2 + below(30);
                    for (int i = 0; i < n; ++i)
                        inner = QJsonObject{ {"kind", "if"},
                                             {"condition", QJsonObject{ {"kind", "compare"}, {"value", "option.times"}, {"op", "at_least"}, {"operand", "1"} }},
                                             {"then", QJsonArray{ inner }} };
                    return inner;
                }
                case 20: {
                    // Buttons under buttons.
                    QJsonObject post{ {"kind", "post"}, {"channel", "4"}, {"text", "x"} };
                    const int n = 1 + below(6);
                    for (int i = 0; i < n; ++i)
                        post = QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "x"},
                                            {"buttons", QJsonArray{ QJsonObject{ {"label", "b"}, {"steps", QJsonArray{ post }} } }} };
                    return post;
                }
                default: return parts_[below(parts_.size())];
            }
        }

        QJsonValue change(const QJsonValue& v, int depth) {
            // Replace this one, or go into it and change something there.
            if (depth > 0 && chance(depth > 6 ? 60 : 15)) return odd();
            if (v.isObject()) {
                QJsonObject o = v.toObject();
                const QStringList keys = o.keys();
                if (keys.isEmpty() || chance(10)) {
                    o.insert(chance(80) ? keys_[below(keys_.size())] : text(), odd());
                    return o;
                }
                const QString key = keys[below(keys.size())];
                if (chance(10)) o.remove(key);
                else o.insert(key, change(o.value(key), depth + 1));
                return o;
            }
            if (v.isArray()) {
                QJsonArray a = v.toArray();
                if (a.isEmpty() || chance(10)) {
                    a.insert(below(a.size() + 1), odd());
                    return a;
                }
                const int at = below(a.size());
                if (chance(10)) a.removeAt(at);
                else if (chance(10)) a.insert(at, a.at(at));
                else a.replace(at, change(a.at(at), depth + 1));
                return a;
            }
            return odd();
        }

        QRandomGenerator random_;
        QVector<QJsonValue> parts_;
        QStringList keys_;
    };

    /** @return The deepest a step sits: 1 for those of the reflex itself. */
    int depthOf(const std::vector<Step>& steps) {
        int deepest = 0;
        for (const Step& s : steps) {
            int inner = std::max(depthOf(s.then), depthOf(s.otherwise));
            for (const Button& b : s.buttons) inner = std::max(inner, depthOf(b.steps));
            deepest = std::max(deepest, 1 + inner);
        }
        return deepest;
    }

    /** @return Why an accepted reflex breaks a limit; empty when it keeps to them. */
    QString brokenLimit(const Definition& d) {
        if (d.name.isEmpty() || d.name.size() > kMaxNameLength) return "name";
        if (d.persona.size() < kMinPersonaLength || d.persona.size() > kMaxPersonaLength) return "persona";
        if (d.conditions.size() > kMaxConditions) return "conditions";
        if (d.options.size() > kMaxOptions) return "options";
        if (d.words.size() > kMaxWords) return "words";
        if (d.emoji.size() > kMaxEmoji) return "emoji";
        if (depthOf(d.steps) > kMaxDepth + 1) return "depth";

        int steps = 0, media = 0;
        QString broken;
        forEachStep(d.steps, [&](const Step& s) {
            ++steps;
            media += static_cast<int>(s.media.size());
            if (s.media.size() > size_t(kMaxMediaPerStep)) broken = "media";

            // Whatever was accepted is written as tokens the client reads exactly, and nothing more.
            static const QRegularExpression tokens(QStringLiteral(
                "\\A(?:<img:[0-9a-f]{32}:[A-Za-z0-9_-]{43}:(?:png|jpeg|webp|gif):[0-9]{1,5}x[0-9]{1,5}:[0-9]{1,9}:[A-Za-z0-9%._~-]{0,300}>)*"
                "(?:<video:[0-9a-f]{32}:[A-Za-z0-9_-]{43}:[0-9]{1,5}x[0-9]{1,5}:[0-9]{1,10}:[0-9]{1,13}:(?:[0-9a-f]{32})?:[A-Za-z0-9%._~-]{0,1600}>)*\\z"));
            if (!tokens.match(mediaTokens(s.media)).hasMatch()) broken = "media tokens";
            if (s.buttons.size() > size_t(kMaxButtons)) broken = "buttons";
            if (s.menu && (s.menu->roles.isEmpty() || s.menu->roles.size() > kMaxMenuRoles || s.menu->roles.contains(1))) broken = "menu";
            if (s.fields.size() > kMaxCardFields) broken = "fields";
            if (s.choices.size() > kMaxChoices) broken = "choices";
            if (s.title.size() > kMaxCardTitle) broken = "title";
            for (const Button& b : s.buttons) {
                if (b.label.size() > kMaxButtonLabel) broken = "label";
                for (const Step& inner : b.steps)
                    if (!inner.buttons.empty()) broken = "button under a button";
            }
            for (const QString& t : templatesOf(s)) {
                if (t.size() > kMaxTextLength) broken = "text";
                QString why;
                if (!parseTemplate(t, why)) broken = "template " + why;
            }
        });
        if (steps > kMaxSteps) return "steps";
        if (media > kMaxMediaPerReflex) return "media";
        return broken;
    }

    /** @return What a run could have, each value long and odd, to fill templates with. */
    Values oddValues(Mutator& m, const QVector<Part>& parts) {
        Values values;
        for (const Part& p : parts) {
            if (!p.value) continue;
            Value v;
            v.text = m.text() + QString(m.below(kMaxTextLength), QLatin1Char('*'));
            if (m.chance(30)) v.mention = QStringLiteral("<@1>");
            if (m.chance(30)) v.number = qint64(m.below(2000000)) - 1000000;
            if (m.chance(10)) v.number = std::numeric_limits<qint64>::min();
            if (m.chance(20))
                for (int i = 0; i < kMaxTop; ++i) v.lines << QString(kMaxLineLength, QLatin1Char('-'));
            values.insert(p.text, v);
        }
        return values;
    }
}

class TestReflexFuzz : public QObject {
    Q_OBJECT

private slots:
    void theSeedsAreValid() {
        Catalog catalog;
        catalog.insert("warnings", SavedValue{ "warnings", true, true, 0, 1000, 0 });
        catalog.insert("quotes", SavedValue{ "quotes", false, false, 0, 0, 0 });
        for (const QJsonObject& o : seeds()) {
            QString error, where;
            QVERIFY2(parse(o, error, where, &catalog), qPrintable(o["name"].toString() + ": " + error + " " + where));
        }
    }

    void wrongReflexesAreRefusedQuickly() {
        Catalog catalog;
        catalog.insert("warnings", SavedValue{ "warnings", true, true, 0, 1000, 0 });
        catalog.insert("quotes", SavedValue{ "quotes", false, false, 0, 0, 0 });
        const QVector<QJsonObject> from = seeds();
        Mutator m(seed(), from);

        int accepted = 0;
        qint64 slowest = 0;
        QElapsedTimer timer;
        for (int i = 0; i < rounds(); ++i) {
            const QJsonObject o = m.mutate(from[m.below(from.size())]);
            QString error, where;
            timer.start();
            const auto d = parse(o, error, where, m.chance(80) ? &catalog : nullptr);
            const qint64 took = timer.elapsed();
            slowest = std::max(slowest, took);
            const QByteArray what = QJsonDocument(o).toJson(QJsonDocument::Compact).left(2000);
            QVERIFY2(took <= kMaxReadMs, what.constData());

            if (!d) {
                // A refusal always says why.
                QVERIFY2(!error.isEmpty(), what.constData());
                continue;
            }
            ++accepted;
            const QString broken = brokenLimit(*d);
            QVERIFY2(broken.isEmpty(), qPrintable(broken + ": " + QString::fromUtf8(what)));

            // What is accepted reads back the same.
            QString again, at;
            const auto round = parse(toJson(*d), again, at, &catalog);
            QVERIFY2(round, qPrintable(again + " " + at + ": " + QString::fromUtf8(what)));
            QCOMPARE(toJson(*round), toJson(*d));
        }
        qInfo().noquote() << QStringLiteral("%1 of %2 changed reflexes still valid; slowest read %3 ms")
                                 .arg(QString::number(accepted), QString::number(rounds()), QString::number(slowest));
        QVERIFY(accepted > 0);
    }

    void brokenJsonNeverReachesFurther() {
        // The same documents as bytes, with bytes changed: whatever still reads as an object goes on to parse().
        const QVector<QJsonObject> from = seeds();
        Mutator m(seed() + 1, from);
        for (int i = 0; i < rounds(); ++i) {
            QByteArray bytes = QJsonDocument(from[m.below(from.size())]).toJson(QJsonDocument::Compact);
            const int changes = 1 + m.below(8);
            for (int c = 0; c < changes && !bytes.isEmpty(); ++c) {
                const int at = m.below(bytes.size());
                switch (m.below(4)) {
                    case 0: bytes[at] = char(m.below(256)); break;
                    case 1: bytes.remove(at, 1 + m.below(8)); break;
                    case 2: bytes.insert(at, bytes.mid(m.below(bytes.size()), m.below(64))); break;
                    default: bytes.insert(at, QByteArray(1 + m.below(4), "{[\":,}]"[m.below(7)])); break;
                }
            }
            const QJsonDocument doc = QJsonDocument::fromJson(bytes);
            if (!doc.isObject()) continue;
            QString error, where;
            if (const auto d = parse(doc.object(), error, where))
                QVERIFY2(brokenLimit(*d).isEmpty(), bytes.left(2000).constData());
        }
    }

    void templatesStayInBounds() {
        Mutator m(seed() + 2, seeds());
        for (int i = 0; i < rounds(); ++i) {
            const QString text = m.text();
            QString error;
            const auto parts = parseTemplate(text, error);
            if (!parts) {
                QVERIFY(!error.isEmpty());
                continue;
            }

            // Literal text comes back as it was; a value never adds markup of its own.
            const Values values = oddValues(m, *parts);
            const QString once = render(*parts, values, false);
            const QString pinging = render(*parts, values, true);
            QVERIFY(!once.contains(QStringLiteral("<x:")) || text.contains(QStringLiteral("<x:")));
            for (const Part& p : *parts) {
                if (p.value) continue;
                QVERIFY(once.contains(p.text));
                QVERIFY(pinging.contains(p.text));
            }
        }
    }

    void wordsMatchAsASearchWould() {
        // Anywhere in a word, the matcher finds what a plain search finds, in one pass.
        using namespace synapsys::controller::reflexes;
        Mutator m(seed() + 3, seeds());
        static const QStringList letters{ "a", "b", "ab", "ba", "é", "E", " ", "  ", "c" };
        const auto word = [&] {
            QString w;
            const int n = 1 + m.below(4);
            for (int i = 0; i < n; ++i) w += letters[m.below(letters.size())];
            return w;
        };
        for (int round = 0; round < rounds() / 10; ++round) {
            Matcher matcher;
            QStringList words;
            const int n = 1 + m.below(kMaxWords);
            for (int i = 0; i < n; ++i) {
                words << word();
                matcher.add(words.last(), i, false);
            }
            matcher.build();
            for (int t = 0; t < 10; ++t) {
                QString text;
                const int length = m.below(60);
                for (int i = 0; i < length; ++i) text += letters[m.below(letters.size())];
                const QString folded = foldForMatching(text);

                QVector<int> found = matcher.match(folded);
                std::sort(found.begin(), found.end());
                found.erase(std::unique(found.begin(), found.end()), found.end());
                QVector<int> expected;
                for (int i = 0; i < words.size(); ++i) {
                    const QString w = foldForMatching(words[i]);
                    if (!w.isEmpty() && folded.contains(w)) expected << i;
                }
                QCOMPARE(found, expected);
            }
        }
    }
};

QTEST_APPLESS_MAIN(TestReflexFuzz)
#include "tst_reflexfuzz.moc"
