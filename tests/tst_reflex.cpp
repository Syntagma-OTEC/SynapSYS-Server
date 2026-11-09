/**
 * @file tst_reflex.cpp
 * @brief A reflex's definition as the server reads it, and its message templates.
 *
 * A reflex arrives from a client and is untrusted: anything not exactly as
 * expected is refused, and the values a template fills in can never become
 * markup of their own.
 */

#include <QtTest>
#include "src/model/Reflex.h"
#include "src/controller/reflexes/ReflexMatcher.h"
#include "src/controller/reflexes/ReflexSchedule.h"
#include "src/controller/reflexes/ReflexValues.h"

using namespace synapsys::model::reflex;

namespace {
    QJsonObject welcome() {
        return QJsonObject{
            {"name", "Welcome message"}, {"persona", "Welcome"},
            {"trigger", QJsonObject{ {"kind", "member_join"} }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "post"}, {"channel", "42"}, {"text", "Welcome {member.mention} to {server.name}!"}, {"pings", "member"} },
                QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"seconds", 3600} } }},
        };
    }

    /** @brief A command with an option of every kind. */
    QJsonObject command() {
        return QJsonObject{
            {"name", "Hug"}, {"persona", "Hugger"},
            {"trigger", QJsonObject{
                {"kind", "command"}, {"name", "hug"}, {"description", "Hug someone"},
                {"roles", QJsonArray{ "1" }}, {"channels", QJsonArray{ "42" }},
                {"cooldown", QJsonObject{ {"per", "member"}, {"seconds", 5} }},
                {"options", QJsonArray{
                    QJsonObject{ {"name", "who"}, {"type", "member"}, {"required", true}, {"notSelf", true} },
                    QJsonObject{ {"name", "times"}, {"type", "number"}, {"min", 1}, {"max", 10} },
                    QJsonObject{ {"name", "how"}, {"type", "choice"}, {"choices", QJsonArray{ "gently", "tightly" }} },
                    QJsonObject{ {"name", "note"}, {"type", "text"}, {"maxLength", 50} },
                    QJsonObject{ {"name", "role"}, {"type", "role"} },
                    QJsonObject{ {"name", "where"}, {"type", "channel"} },
                    QJsonObject{ {"name", "loud"}, {"type", "yesno"} } }} }},
            {"conditions", QJsonArray{ QJsonObject{ {"kind", "in_channel"}, {"channels", QJsonArray{ "42" }} } }},
            {"steps", QJsonArray{
                QJsonObject{ {"kind", "reply"}, {"to", "channel"}, {"choices", QJsonArray{ "{user.mention} hugs {option.who}", "A hug for {option.who.name}" }} },
                QJsonObject{ {"kind", "if"},
                             {"condition", QJsonObject{ {"kind", "compare"}, {"value", "option.times"}, {"op", "at_least"}, {"operand", "5"} }},
                             {"then", QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"target", "option.who"} } }},
                             {"else", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "That was {option.times|plural:hug:hugs}."} } }} } }},
        };
    }

    /** @return Steps nested in ifs @p depth deep, a post at the bottom. */
    QJsonArray nested(int depth) {
        QJsonArray steps{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "deep"} } };
        for (int i = 0; i < depth; ++i)
            steps = QJsonArray{ QJsonObject{ {"kind", "if"},
                                             {"condition", QJsonObject{ {"kind", "has_role"}, {"role", "7"} }},
                                             {"then", steps} } };
        return steps;
    }
}

class TestReflex : public QObject {
    Q_OBJECT

private slots:
    void readsAWelcomeReflex() {
        QString error, where;
        const auto d = parse(welcome(), error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->trigger, Trigger::MemberJoin);
        QCOMPARE(d->steps.size(), 2);
        QCOMPARE(d->steps[0].channel, 42ull);
        QVERIFY(d->steps[0].pingMember);
        QCOMPARE(d->steps[1].role, 7ull);
        QCOMPARE(d->steps[1].seconds, 3600);

        // And writes back what it read.
        QString again, at;
        const auto round = parse(toJson(*d), again, at);
        QVERIFY(round);
        QCOMPARE(toJson(*round), toJson(*d));
    }

    void aPickListensForOneRoleOrAnyInSomeRolesChannels() {
        QJsonObject o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "role_picked"} };
        QString error, where;
        auto d = parse(o, error, where);
        QVERIFY2(d, qPrintable(error + QLatin1Char(' ') + where));
        QCOMPARE(d->trigger, Trigger::RolePicked);
        QCOMPARE(d->triggerRole, quint64(0));
        QVERIFY(d->channels.isEmpty());
        QVERIFY(valueKeysFor(*d).contains(QStringLiteral("role.name")));
        QVERIFY(valueKeysFor(*d).contains(QStringLiteral("member.mention")));

        o["trigger"] = QJsonObject{ {"kind", "role_dropped"}, {"role", "12"}, {"channels", QJsonArray{ "40", "41" }} };
        d = parse(o, error, where);
        QVERIFY2(d, qPrintable(error));
        QCOMPARE(d->triggerRole, quint64(12));
        QCOMPARE(d->channels, (QVector<quint64>{ 40, 41 }));
        const auto round = parse(toJson(*d), error, where);
        QVERIFY(round);
        QCOMPARE(toJson(*round), toJson(*d));
    }

    void refusesWhatIsNotExactlyAsExpected_data() {
        QTest::addColumn<QJsonObject>("reflex");
        QTest::addColumn<QString>("error");

        QJsonObject o = welcome();
        o["extra"] = 1;
        QTest::newRow("unknown field") << o << "UNKNOWN_FIELD";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "member_explodes"} };
        QTest::newRow("unknown trigger") << o << "INVALID_TRIGGER";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "role_given"} };
        QTest::newRow("role trigger without role") << o << "INVALID_ROLE";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "member_join"}, {"role", "5"} };
        QTest::newRow("role on a join") << o << "UNKNOWN_FIELD";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "role_picked"}, {"role", "0"} };
        QTest::newRow("pick of no role") << o << "INVALID_ROLE";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "role_dropped"}, {"channels", "7"} };
        QTest::newRow("picks in a channel not listed") << o << "INVALID_CHANNEL";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "role_picked"}, {"words", QJsonArray{ "x" }} };
        QTest::newRow("words on a pick") << o << "UNKNOWN_FIELD";

        o = welcome();
        o["trigger"] = QJsonObject{ {"kind", "member_join"}, {"cooldown", QJsonObject{ {"per", "member"}, {"seconds", kMinCooldownSeconds - 1} }} };
        QTest::newRow("cooldown too short") << o << "INVALID_COOLDOWN";

        o = welcome();
        o["steps"] = QJsonArray{};
        QTest::newRow("no steps") << o << "TOO_MANY_STEPS";

        o = welcome();
        QJsonArray many;
        for (int i = 0; i < kMaxSteps + 1; ++i) many.append(QJsonObject{ {"kind", "take_role"}, {"role", "7"} });
        o["steps"] = many;
        QTest::newRow("41 steps") << o << "TOO_MANY_STEPS";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "run_script"} } };
        QTest::newRow("unknown step") << o << "INVALID_STEP";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "-3"}, {"text", "hi there"} } };
        QTest::newRow("bad channel id") << o << "INVALID_CHANNEL";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", QString(kMaxTextLength + 1, 'a')} } };
        QTest::newRow("text too long") << o << "INVALID_TEXT";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Hi {member.password}"} } };
        QTest::newRow("unknown value") << o << "TEMPLATE_VALUE";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "<img:abc:def> look"} } };
        QTest::newRow("attachment markup") << o << "TEMPLATE_MARKUP";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"seconds", 30} } };
        QTest::newRow("role for 30 s") << o << "INVALID_DURATION";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "take_role"}, {"role", "7"}, {"seconds", 3600} } };
        QTest::newRow("take for a while") << o << "UNKNOWN_FIELD";

        o = welcome();
        o["persona"] = "W";
        QTest::newRow("persona too short") << o << "INVALID_PERSONA";

        // Answering is for what a person used; so is naming who used it.
        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "hi"} } };
        QTest::newRow("reply to a join") << o << "INVALID_STEP";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Hi {user.mention}"} } };
        QTest::newRow("user on a join") << o << "TEMPLATE_VALUE";

        o = welcome();
        o["conditions"] = QJsonArray{ QJsonObject{ {"kind", "has_role"}, {"subject", "user"}, {"role", "7"} } };
        QTest::newRow("user subject on a join") << o << "INVALID_SUBJECT";

        o = welcome();
        o["conditions"] = QJsonArray{ QJsonObject{ {"kind", "in_channel"}, {"channels", QJsonArray{ "4" }} } };
        QTest::newRow("in a channel on a join") << o << "INVALID_CONDITION";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Hi {member.name|shout}"} } };
        QTest::newRow("unknown format") << o << "TEMPLATE_FORMAT";

        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"choices", QJsonArray{}} } };
        QTest::newRow("no choices") << o << "INVALID_TEXT";

        o = welcome();
        o["steps"] = nested(kMaxDepth + 1);
        QTest::newRow("ifs too deep") << o << "TOO_DEEP";

        // Nested steps count toward the forty.
        o = welcome();
        QJsonArray inner;
        for (int i = 0; i < kMaxSteps; ++i) inner.append(QJsonObject{ {"kind", "take_role"}, {"role", "7"} });
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "if"}, {"condition", QJsonObject{ {"kind", "has_role"}, {"role", "7"} }},
                                              {"then", inner} } };
        QTest::newRow("41 steps nested") << o << "TOO_MANY_STEPS";

        // Commands.
        const auto withTrigger = [](const QString& key, const QJsonValue& value) {
            QJsonObject o = command();
            QJsonObject t = o["trigger"].toObject();
            if (value.isUndefined()) t.remove(key);
            else t[key] = value;
            o["trigger"] = t;
            return o;
        };
        QTest::newRow("command name with capitals") << withTrigger("name", "Hug") << "INVALID_COMMAND";
        QTest::newRow("command name with a space") << withTrigger("name", "hug me") << "INVALID_COMMAND";
        QTest::newRow("command for no one") << withTrigger("roles", QJsonArray{}) << "INVALID_ROLE";
        QTest::newRow("command without roles") << withTrigger("roles", QJsonValue::Undefined) << "INVALID_ROLE";
        QTest::newRow("command with a label") << withTrigger("label", "Hug") << "UNKNOWN_FIELD";
        QTest::newRow("description too long") << withTrigger("description", QString(kMaxDescription + 1, 'a')) << "INVALID_DESCRIPTION";

        const auto withOption = [&](const QJsonObject& option) {
            return withTrigger("options", QJsonArray{ option, QJsonObject{ {"name", "who"}, {"type", "member"} },
                                                      QJsonObject{ {"name", "times"}, {"type", "number"} } });
        };
        QTest::newRow("option twice") << withOption(QJsonObject{ {"name", "who"}, {"type", "text"} }) << "INVALID_OPTION";
        QTest::newRow("option of no type") << withOption(QJsonObject{ {"name", "x"}, {"type", "file"} }) << "INVALID_OPTION";
        QTest::newRow("number with a length") << withOption(QJsonObject{ {"name", "x"}, {"type", "number"}, {"maxLength", 5} }) << "UNKNOWN_FIELD";
        QTest::newRow("min above max") << withOption(QJsonObject{ {"name", "x"}, {"type", "number"}, {"min", 5}, {"max", 1} }) << "INVALID_OPTION";
        QTest::newRow("choice of nothing") << withOption(QJsonObject{ {"name", "x"}, {"type", "choice"}, {"choices", QJsonArray{}} }) << "INVALID_OPTION";
        QTest::newRow("same choice twice") << withOption(QJsonObject{ {"name", "x"}, {"type", "choice"}, {"choices", QJsonArray{ "a", "a" }} }) << "INVALID_OPTION";
        QTest::newRow("option text too long") << withOption(QJsonObject{ {"name", "x"}, {"type", "text"}, {"maxLength", kMaxOptionText + 1} }) << "INVALID_OPTION";

        QJsonArray eleven;
        for (int i = 0; i <= kMaxOptions; ++i) eleven.append(QJsonObject{ {"name", QStringLiteral("o%1").arg(i)}, {"type", "text"} });
        QTest::newRow("eleven options") << withTrigger("options", eleven) << "INVALID_OPTION";

        // An option it does not have, or a role given to a text.
        o = command();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "{option.what}"} } };
        QTest::newRow("unknown option") << o << "TEMPLATE_VALUE";

        o = command();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"target", "option.note"} } };
        QTest::newRow("role for a text option") << o << "INVALID_SUBJECT";

        o = command();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"to", "everyone"}, {"text", "hi"} } };
        QTest::newRow("reply to no one") << o << "INVALID_STEP";

        // Actions.
        o = QJsonObject{ {"name", "Report"}, {"persona", "Reporter"},
                         {"trigger", QJsonObject{ {"kind", "message_action"}, {"roles", QJsonArray{ "1" }}, {"label", ""} }},
                         {"steps", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "Thanks"} } }} };
        QTest::newRow("action without a label") << o << "INVALID_LABEL";

        o["trigger"] = QJsonObject{ {"kind", "member_action"}, {"roles", QJsonArray{ "1" }}, {"label", "Greet"} };
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "{message.text}"} } };
        QTest::newRow("message on a member action") << o << "TEMPLATE_VALUE";

        o["trigger"] = QJsonObject{ {"kind", "member_action"}, {"roles", QJsonArray{ "1" }}, {"label", "Greet"}, {"icon", "skull"} };
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "Hi"} } };
        QTest::newRow("icon not on the list") << o << "INVALID_ICON";

        o["trigger"] = QJsonObject{ {"kind", "member_action"}, {"roles", QJsonArray{ "1" }}, {"label", "Greet"}, {"icon", 3} };
        QTest::newRow("icon not a name") << o << "INVALID_ICON";

        o["trigger"] = QJsonObject{ {"kind", "member_join"}, {"icon", "flag"} };
        QTest::newRow("icon on a join") << o << "UNKNOWN_FIELD";
    }

    void keepsAnActionIcon() {
        QJsonObject o{ {"name", "Report"}, {"persona", "Reporter"},
                       {"trigger", QJsonObject{ {"kind", "message_action"}, {"roles", QJsonArray{ "1" }}, {"label", "Report"}, {"icon", "flag"} }},
                       {"steps", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "Thanks"} } }} };
        QString error, where;
        const auto d = parse(o, error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->icon, QStringLiteral("flag"));
        QCOMPARE(toJson(*d)["trigger"].toObject()["icon"].toString(), QStringLiteral("flag"));

        // The bolt is the default, and kept as none.
        o["trigger"] = QJsonObject{ {"kind", "message_action"}, {"roles", QJsonArray{ "1" }}, {"label", "Report"}, {"icon", "bolt"} };
        const auto bolt = parse(o, error, where);
        QVERIFY(bolt);
        QVERIFY(bolt->icon.isEmpty());
        QVERIFY(!toJson(*bolt)["trigger"].toObject().contains("icon"));
        QCOMPARE(kActionIcons.size(), 24);
    }

    void refusesWhatIsNotExactlyAsExpected() {
        QFETCH(QJsonObject, reflex);
        QFETCH(QString, error);

        QString why, where;
        QVERIFY(!parse(reflex, why, where));
        QCOMPARE(why, error);
    }

    void fillsATemplateIn() {
        QString error;
        const auto parts = parseTemplate(QStringLiteral("Hi {member.mention}, read {channel:9} before {{anything}}. #{server.members}"), error);
        QVERIFY2(parts, qPrintable(error));

        Values v;
        v.insert(QStringLiteral("member.mention"), Value{ QStringLiteral("Ada"), QStringLiteral("<@123>"), {}, {} });
        v.insert(QStringLiteral("server.members"), Value{ QStringLiteral("128"), {}, {}, 128 });
        QCOMPARE(render(*parts, v, true), QStringLiteral("Hi <@123>, read <#9> before {anything}. #128"));

        // Without pinging, the member is named and nothing more.
        QCOMPARE(render(*parts, v, false), QStringLiteral("Hi \\@Ada, read <#9> before {anything}. #128"));
    }

    void aValueNeverBecomesMarkup() {
        // A display name made to look like a mention, formatting and a line break.
        QString error;
        const auto parts = parseTemplate(QStringLiteral("{member.name}"), error);
        QVERIFY(parts);

        Values v;
        v.insert(QStringLiteral("member.name"), Value{ QStringLiteral("<@everyone> **bold**\n# heading"), {}, {}, {} });
        const QString out = render(*parts, v, true);
        QVERIFY(!out.contains(QStringLiteral("<@everyone>")));
        QVERIFY(!out.contains(QLatin1Char('\n')));
        QCOMPARE(out, QStringLiteral("\\<\\@everyone\\> \\*\\*bold\\*\\* \\# heading"));
    }

    void bracesMustClose() {
        QString error;
        QVERIFY(!parseTemplate(QStringLiteral("Hi {member.mention"), error));
        QCOMPARE(error, QStringLiteral("TEMPLATE_BRACE"));
        QVERIFY(!parseTemplate(QStringLiteral("Hi } there"), error));
        QVERIFY(!parseTemplate(QStringLiteral("{channel:0}"), error));
    }

    void readsACommand() {
        QString error, where;
        const auto d = parse(command(), error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->trigger, Trigger::Command);
        QCOMPARE(d->command, QStringLiteral("hug"));
        QCOMPARE(d->options.size(), 7);
        QCOMPARE(d->options[0].type, OptionType::Member);
        QVERIFY(d->options[0].required);
        QVERIFY(d->options[0].notSelf);
        QCOMPARE(*d->options[1].max, 10);
        QCOMPARE(d->options[2].choices, (QStringList{ "gently", "tightly" }));
        QCOMPARE(d->options[3].maxLength, 50);
        QCOMPARE(d->roles, (QVector<quint64>{ 1 }));
        QCOMPARE(d->channels, (QVector<quint64>{ 42 }));
        QCOMPARE(d->conditions.size(), 1);
        QCOMPARE(d->steps.size(), 2u);
        QVERIFY(!d->steps[0].toUser);
        QCOMPARE(d->steps[0].choices.size(), 2);
        QCOMPARE(d->steps[1].kind, StepKind::If);
        QCOMPARE(d->steps[1].then.front().target, QStringLiteral("option.who"));
        QVERIFY(d->steps[1].otherwise.front().toUser);

        QString again, at;
        const auto round = parse(toJson(*d), again, at);
        QVERIFY2(round, qPrintable(again + " " + at));
        QCOMPARE(toJson(*round), toJson(*d));
    }

    void ifsGoThreeDeep() {
        QJsonObject o = welcome();
        o["steps"] = nested(kMaxDepth);
        QString error, where;
        QVERIFY2(parse(o, error, where), qPrintable(error + " " + where));
    }

    void formatsAValue() {
        const Value n{ QStringLiteral("1234567"), {}, {}, 1234567 };
        QCOMPARE(formatted(n, QStringLiteral("thousands")), QStringLiteral("1,234,567"));
        QCOMPARE(formatted(Value{ QStringLiteral("-1000"), {}, {}, -1000 }, QStringLiteral("thousands")), QStringLiteral("-1,000"));
        QCOMPARE(formatted(Value{ QStringLiteral("999"), {}, {}, 999 }, QStringLiteral("thousands")), QStringLiteral("999"));

        const QVector<QPair<qint64, QString>> ordinals{ { 1, "1st" }, { 2, "2nd" }, { 3, "3rd" }, { 4, "4th" }, { 11, "11th" },
                                                        { 12, "12th" }, { 13, "13th" }, { 21, "21st" }, { 112, "112th" }, { 123, "123rd" } };
        for (const auto& [number, written] : ordinals)
            QCOMPARE(formatted(Value{ QString::number(number), {}, {}, number }, QStringLiteral("ordinal")), written);

        QCOMPARE(formatted(Value{ QStringLiteral("1"), {}, {}, 1 }, QStringLiteral("plural:hug:hugs")), QStringLiteral("1 hug"));
        QCOMPARE(formatted(Value{ QStringLiteral("3"), {}, {}, 3 }, QStringLiteral("plural:hug:hugs")), QStringLiteral("3 hugs"));
        QCOMPARE(formatted(Value{ QStringLiteral("Ada"), {}, {}, {} }, QStringLiteral("upper")), QStringLiteral("ADA"));

        // Words that do not count stay as they are.
        QCOMPARE(formatted(Value{ QStringLiteral("many"), {}, {}, {} }, QStringLiteral("ordinal")), QStringLiteral("many"));

        // A format never lets markup through, nor pings.
        QString error;
        const auto parts = parseTemplate(QStringLiteral("{member.mention|upper}"), error);
        QVERIFY(parts);
        Values v;
        v.insert(QStringLiteral("member.mention"), Value{ QStringLiteral("a*b"), QStringLiteral("<@5>"), {}, {} });
        QCOMPARE(render(*parts, v, true), QStringLiteral("A\\*B"));
    }

    void onlyItsValuesAreAllowed() {
        QString error, where;
        const auto d = parse(command(), error, where);
        QVERIFY(d);
        const QSet<QString> keys = valueKeysFor(*d);
        QVERIFY(keys.contains(QStringLiteral("option.who.mention")));
        QVERIFY(keys.contains(QStringLiteral("option.role.name")));
        QVERIFY(keys.contains(QStringLiteral("user.mention")));
        QVERIFY(keys.contains(QStringLiteral("here")));
        QVERIFY(!keys.contains(QStringLiteral("option.note.mention")));
        QVERIFY(!keys.contains(QStringLiteral("message.text")));
    }

    void readsWhatRemembersAndWaits() {
        // Saved values a reflex may name: a number per member, a list for the server.
        Catalog catalog;
        catalog.insert("warnings", SavedValue{ "warnings", true, true, 0, 1000, 0 });
        catalog.insert("quotes", SavedValue{ "quotes", false, false, 0, 0, 0 });

        QJsonObject warn{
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
                                                  QJsonObject{ {"kind", "change_value"}, {"value", "warnings"}, {"target", "option.who"}, {"op", "set"}, {"amount", 0} } }} } }} };
        QString error, where;
        const auto d = parse(warn, error, where, &catalog);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->notes, QStringLiteral("Three warnings, then an hour out."));
        QCOMPARE(d->steps[3].unit, 60);
        QCOMPARE(valuesUsedBy(*d), (QSet<QString>{ "warnings", "quotes" }));

        QString again, at;
        const auto round = parse(toJson(*d), again, at, &catalog);
        QVERIFY2(round, qPrintable(again + " " + at));
        QCOMPARE(toJson(*round), toJson(*d));

        // Without the values there are, it names nothing it may.
        QVERIFY(!parse(warn, error, where));
        QCOMPARE(error, QStringLiteral("VALUE_NOT_FOUND"));

        // A list is not a number, a server's value is nobody's, and a schedule is about nobody.
        QJsonObject wrong = warn;
        wrong["steps"] = QJsonArray{ QJsonObject{ {"kind", "change_value"}, {"value", "quotes"}, {"op", "add"}, {"amount", 1} } };
        QVERIFY(!parse(wrong, error, where, &catalog));
        QCOMPARE(error, QStringLiteral("VALUE_NOT_FOUND"));
        wrong["steps"] = QJsonArray{ QJsonObject{ {"kind", "add_line"}, {"value", "quotes"}, {"target", "member"}, {"text", "x"} } };
        QVERIFY(!parse(wrong, error, where, &catalog));
        QCOMPARE(error, QStringLiteral("UNKNOWN_FIELD"));

        QJsonObject weekly{ {"name", "Weekly"}, {"persona", "Reminder"},
                            {"trigger", QJsonObject{ {"kind", "schedule"}, {"every", "weekdays"}, {"days", QJsonArray{ 1, 5 }}, {"time", "09:30"}, {"zone", "Europe/Berlin"} }},
                            {"steps", QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Stand-up, {server.value.quotes}"} } }} };
        QVERIFY2(parse(weekly, error, where, &catalog), qPrintable(error + " " + where));
        weekly["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Hi {member.name}"} } };
        QVERIFY(!parse(weekly, error, where, &catalog));
        QCOMPARE(error, QStringLiteral("TEMPLATE_VALUE"));
        weekly["steps"] = QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "7"} } };
        QVERIFY(!parse(weekly, error, where, &catalog));
        QCOMPARE(error, QStringLiteral("INVALID_SUBJECT"));

        // A wait is a minute to thirty days.
        QJsonObject waiting = welcome();
        waiting["steps"] = QJsonArray{ QJsonObject{ {"kind", "wait"}, {"seconds", 30} } };
        QVERIFY(!parse(waiting, error, where, &catalog));
        QCOMPARE(error, QStringLiteral("INVALID_DURATION"));
    }

    void matchesWordsInOnePass() {
        using namespace synapsys::controller::reflexes;
        Matcher m;
        m.add(QStringLiteral("Café"), 0, false);
        m.add(QStringLiteral("cat"), 1, true);
        m.add(QStringLiteral("he"), 2, false);
        m.add(QStringLiteral("she sells"), 3, false);
        m.add(QStringLiteral("hers"), 4, true);
        m.build();

        const auto found = [&](const QString& text) {
            QVector<int> owners = m.match(foldForMatching(text));
            std::sort(owners.begin(), owners.end());
            return owners;
        };
        QCOMPARE(found("We met at a CAFE"), (QVector<int>{ 0 }));
        QCOMPARE(found("concatenate"), (QVector<int>{}));        // "cat" only as a word
        QCOMPARE(found("my cat!"), (QVector<int>{ 1 }));
        QCOMPARE(found("ushers"), (QVector<int>{ 2 }));           // "he" inside, "hers" not a word there
        QCOMPARE(found("SHE   sells hers"), (QVector<int>{ 2, 3, 4 }));
        QCOMPARE(found(""), (QVector<int>{}));
    }

    void schedulesFindTheirNextRun() {
        using namespace synapsys::controller::reflexes;
        Schedule s;
        s.zone = QStringLiteral("Europe/Berlin");
        s.minute = 9 * 60 + 30;
        const QTimeZone berlin("Europe/Berlin");
        const auto ms = [&](int y, int mo, int d, int h, int mi) { return QDateTime(QDate(y, mo, d), QTime(h, mi), berlin).toMSecsSinceEpoch(); };

        // Every day: later today, or tomorrow once it has passed.
        QCOMPARE(*nextRun(s, ms(2026, 10, 10, 8, 0)), ms(2026, 10, 10, 9, 30));
        QCOMPARE(*nextRun(s, ms(2026, 10, 10, 9, 30)), ms(2026, 10, 11, 9, 30));

        // Mondays and Fridays: 10 October 2026 is a Saturday.
        s.every = QStringLiteral("weekdays");
        s.weekdays = { 1, 5 };
        QCOMPARE(*nextRun(s, ms(2026, 10, 10, 12, 0)), ms(2026, 10, 12, 9, 30));

        // The 31st, in a month of 30 days, is its last day.
        s.every = QStringLiteral("month");
        s.day = 31;
        QCOMPARE(*nextRun(s, ms(2026, 11, 1, 0, 0)), ms(2026, 11, 30, 9, 30));

        // Once, and never again.
        s.every = QStringLiteral("once");
        s.date = QStringLiteral("2026-12-24");
        QCOMPARE(*nextRun(s, ms(2026, 10, 10, 0, 0)), ms(2026, 12, 24, 9, 30));
        QVERIFY(!nextRun(s, ms(2026, 12, 25, 0, 0)));

        // Across the clocks going back, the same wall time.
        s.every = QStringLiteral("day");
        QCOMPARE(*nextRun(s, ms(2026, 10, 24, 12, 0)), ms(2026, 10, 25, 9, 30));
        s.zone = QStringLiteral("Not/AZone");
        QVERIFY(!nextRun(s, ms(2026, 10, 10, 0, 0)));
    }

    void ranksShareTiesAndStayInRange() {
        using namespace synapsys::controller::reflexes;
        ValueStore store;
        int writes = 0;
        store.setPersist([&](uint64_t, uint64_t, const ValueStore::Entry*) { ++writes; });
        store.putDefinition({ 1, SavedValue{ "points", true, true, 0, 100, 0 }, 0 });

        store.change(1, 11, false, 50, 9, 0, 1);
        store.change(1, 12, false, 70, 9, 0, 1);
        store.change(1, 13, false, 50, 9, 0, 1);
        QCOMPARE(store.change(1, 14, false, 500, 9, 0, 1), qint64(100));   // kept within its range
        QCOMPARE(*store.rank(1, 14), 1);
        QCOMPARE(*store.rank(1, 12), 2);
        QCOMPARE(*store.rank(1, 11), 3);
        QCOMPARE(*store.rank(1, 13), 3);                                     // a tie shares the place
        QVERIFY(!store.rank(1, 99));
        const auto top = store.top(1, 2);
        QCOMPARE(top.size(), 2);
        QCOMPARE(top[0].first, uint64_t(14));
        QCOMPARE(top[1].second, qint64(70));

        // Back at the start: no entry, no rank.
        store.change(1, 12, true, 0, 9, 0, 2);
        QVERIFY(!store.rank(1, 12));
        QCOMPARE(store.entryCount(1), 3);

        // Gone: out of the ranks, kept a while, then forgotten.
        store.markLeft(11, 100);
        QVERIFY(!store.rank(1, 11));
        QCOMPARE(*store.rank(1, 13), 2);
        QCOMPARE(store.purgeLeft(50), 0);
        QCOMPARE(store.purgeLeft(101), 1);
        QCOMPARE(store.entryCount(1), 2);
        QVERIFY(writes > 0);

        // A list keeps lines up to its limit.
        store.putDefinition({ 2, SavedValue{ "quotes", false, false, 0, 0, 0 }, 0 });
        for (int i = 0; i < kMaxLines; ++i) QVERIFY(store.addLine(2, 0, QString::number(i), 9, 0, 3).isEmpty());
        QCOMPARE(store.addLine(2, 0, "one too many", 9, 0, 3), QStringLiteral("LIST_FULL"));
        QVERIFY(store.removeLine(2, 0, 0, 7, 4));
        QCOMPARE(store.lines(2, 0).first(), QStringLiteral("1"));
    }

    void valueWritesGoOutInOrderAndUnlocked() {
        using namespace synapsys::controller::reflexes;
        ValueStore store;
        store.putDefinition({ 1, SavedValue{ "points", true, true, 0, 1000, 0 }, 0 });

        // Every write as it was made, in that order; and while one is written, the store reads on.
        QVector<qint64> written;
        bool readWhileWriting = false;
        store.setPersist([&](uint64_t, uint64_t member, const ValueStore::Entry* e) {
            written.append(e ? e->number : -1);
            if (member == 11) readWhileWriting = store.catalog().contains(QStringLiteral("points")) && store.number(1, 11) >= 0;
        });
        for (int i = 1; i <= 5; ++i) store.change(1, 11, false, 1, 9, 0, i);
        store.reset(1, 11);
        QCOMPARE(written, (QVector<qint64>{ 1, 2, 3, 4, 5, -1 }));
        QVERIFY(readWhileWriting);

        // Writes from several threads land in the order the changes were made: the last one written is the last made.
        written.clear();
        QVector<QThread*> threads;
        for (int t = 0; t < 4; ++t)
            threads.append(QThread::create([&store] {
                for (int i = 0; i < 50; ++i) store.change(1, 12, false, 1, 9, 0, i);
            }));
        for (QThread* t : threads) t->start();
        for (QThread* t : threads) {
            t->wait();
            delete t;
        }
        QCOMPARE(written.size(), 200);
        QCOMPARE(written.last(), store.number(1, 12));
        QCOMPARE(store.number(1, 12), qint64(200));
        for (int i = 1; i < written.size(); ++i) QVERIFY(written[i] > written[i - 1]);
    }

    void aWriteThatFailsIsTriedAgainAndNothingAfterItIsLost() {
        using namespace synapsys::controller::reflexes;
        ValueStore store;
        store.putDefinition({ 1, SavedValue{ "points", true, true, 0, 1000, 0 }, 0 });

        // The database drops while the second of three changes is written: the run goes on, nothing throws out of
        // the change, and at the next flush the second and third are written, in order, ahead of anything newer.
        QVector<qint64> written;
        bool down = true;
        store.setPersist([&](uint64_t, uint64_t, const ValueStore::Entry* e) {
            if (e && e->number == 2 && down) throw std::runtime_error("connection lost");
            written.append(e ? e->number : -1);
        });
        store.change(1, 11, false, 1, 9, 0, 1);
        store.change(1, 11, false, 1, 9, 0, 2);
        store.change(1, 11, false, 1, 9, 0, 3);
        QCOMPARE(store.number(1, 11), qint64(3));      // what members see is the newest, written or not
        QVERIFY(written.size() < 3);

        down = false;
        store.change(1, 11, false, 1, 9, 0, 4);
        QCOMPARE(written, (QVector<qint64>{ 1, 2, 3, 4 }));

        // One that never gets through is dropped after a few tries, and what follows it is written.
        written.clear();
        store.setPersist([&](uint64_t, uint64_t, const ValueStore::Entry* e) {
            if (e && e->number == 5) throw std::runtime_error("too big");
            written.append(e ? e->number : -1);
        });
        for (int i = 0; i < 6; ++i) store.change(1, 11, false, 1, 9, 0, 10 + i);   // 5 fails five flushes in a row
        QCOMPARE(written, (QVector<qint64>{ 6, 7, 8, 9, 10 }));
    }

    void aValueForgetsWhoChangedItByHand() {
        using namespace synapsys::controller::reflexes;
        ValueStore store;
        store.putDefinition({ 1, SavedValue{ "points", true, true, 0, 100, 0 }, 0 });
        store.change(1, 11, true, 5, 0, 77, 1);
        store.change(1, 12, true, 6, 0, 78, 1);
        QVector<uint64_t> rewritten;
        store.setPersist([&](uint64_t, uint64_t member, const ValueStore::Entry*) { rewritten.append(member); });

        store.forgetHand(77);
        QCOMPARE(rewritten, QVector<uint64_t>{ 11 });
        const auto entries = store.entries(1);
        for (const auto& [member, e] : entries) QCOMPARE(e.byHand, member == 11 ? uint64_t(0) : uint64_t(78));
        QCOMPARE(store.number(1, 11), qint64(5));

        // The catalog follows the saved values as they come and go.
        QVERIFY(store.catalog().contains(QStringLiteral("points")));
        store.removeDefinition(1);
        QVERIFY(store.catalog().isEmpty());
        QCOMPARE(rewritten.size(), 3);   // both entries written away as well
    }

    void readsCardsButtonsAndForms() {
        // /apply: a form, then a card in a channel with buttons only role 9 may press.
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
        QString error, where;
        const auto d = parse(apply, error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->steps[0].kind, StepKind::AskForm);
        QVERIFY(d->steps[1].card);
        QCOMPARE(d->steps[1].buttons.size(), size_t(2));
        QCOMPARE(d->steps[1].buttons[0].roles, (QVector<quint64>{ 9 }));
        QCOMPARE(d->steps[1].buttons[0].steps[1].kind, StepKind::Mark);
        QString again, at;
        const auto round = parse(toJson(*d), again, at);
        QVERIFY2(round, qPrintable(again + " " + at));
        QCOMPARE(toJson(*round), toJson(*d));

        // A mark only under a button; no buttons under a button; no form on an event; form values only after a form.
        const auto refused = [&](QJsonObject o, const QString& expected) {
            QString why, place;
            const bool read = parse(o, why, place).has_value();
            if (read || why != expected) qWarning() << "expected" << expected << "got" << why << place;
            return !read && why == expected;
        };
        QJsonObject o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "mark"}, {"text", "x"} } };
        QVERIFY(refused(o, "INVALID_STEP"));

        o = apply;
        QJsonArray steps = o["steps"].toArray();
        QJsonObject post = steps[1].toObject();
        QJsonArray buttons = post["buttons"].toArray();
        QJsonObject accept = buttons[0].toObject();
        accept["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "x"},
                                                   {"buttons", QJsonArray{ QJsonObject{ {"label", "Again"}, {"steps", QJsonArray()} } }} } };
        buttons[0] = accept;
        post["buttons"] = buttons;
        steps[1] = post;
        o["steps"] = steps;
        QVERIFY(refused(o, "INVALID_BUTTON"));

        o = welcome();
        o["steps"] = QJsonArray{ apply["steps"].toArray()[0] };
        QVERIFY(refused(o, "INVALID_STEP"));

        o = command();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "{form.1}"} } };
        QVERIFY(refused(o, "TEMPLATE_VALUE"));

        // Whoever presses is the user, even where nobody used anything.
        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Hi {member.name}"},
                                              {"buttons", QJsonArray{ QJsonObject{ {"label", "Wave"}, {"again", true},
                                                  {"steps", QJsonArray{ QJsonObject{ {"kind", "reply"}, {"to", "user"}, {"text", "{user.name} waved"} } }} } }} } };
        QVERIFY2(parse(o, error, where), qPrintable(error + " " + where));

        // Six buttons are too many; a card needs words.
        QJsonArray six;
        for (int i = 0; i < 6; ++i) six.append(QJsonObject{ {"label", QString::number(i)}, {"steps", QJsonArray()} });
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "x"}, {"buttons", six} } };
        QVERIFY(refused(o, "INVALID_BUTTON"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", ""}, {"style", "card"} } };
        QVERIFY(refused(o, "INVALID_TEXT"));
    }

    void readsProtectionAndModeration() {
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
        QString error, where;
        const auto d = parse(raid, error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->trigger, Trigger::JoinWave);
        QVERIFY(!hasMember(d->trigger));
        QCOMPARE(d->steps[1].roles, (QVector<quint64>{ 9 }));
        QString again, at;
        QVERIFY(parse(toJson(*d), again, at));
        QCOMPARE(toJson(*parse(toJson(*d), again, at)), toJson(*d));

        // A join wave has no member to name; slow mode only to the app's own lengths.
        QJsonObject o = raid;
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "43"}, {"text", "{member.name}"} } };
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("TEMPLATE_VALUE"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "slow_mode"}, {"seconds", 7}, {"minutes", 15} } };
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("INVALID_DURATION"));

        // A flood names the member and can delete their last messages; a mention count too low is refused.
        const QJsonObject flood{
            {"name", "Flood"}, {"persona", "Guard"},
            {"trigger", QJsonObject{ {"kind", "flood"}, {"count", 5}, {"seconds", 10}, {"scope", "channel"} }},
            {"steps", QJsonArray{ QJsonObject{ {"kind", "delete"}, {"what", "recent"}, {"target", "member"}, {"count", 10} },
                                  QJsonObject{ {"kind", "timeout"}, {"target", "member"}, {"seconds", 600} } }},
        };
        QVERIFY2(parse(flood, error, where), qPrintable(error + " " + where));
        o = flood;
        o["trigger"] = QJsonObject{ {"kind", "mentions"}, {"count", 2} };
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("INVALID_AMOUNT"));
        o["trigger"] = QJsonObject{ {"kind", "new_links"}, {"seconds", 86400} };
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete"}, {"what", "message"} } };
        QVERIFY2(parse(o, error, where), qPrintable(error + " " + where));

        // The other kinds of channel, and before a calendar event.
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
        const auto e = parse(soon, error, where);
        QVERIFY2(e, qPrintable(error + " " + where));
        QCOMPARE(toJson(*parse(toJson(*e), again, at)), toJson(*e));
        o = soon;
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "create_thread"}, {"title", "On the message"} } };
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("INVALID_CHANNEL"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "create_poll"}, {"channel", "4"}, {"title", "?"}, {"choices", QJsonArray{ "Yes", "No" }},
                                              {"closesIn", 1234} } };
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("INVALID_DURATION"));
    }

    void stepsThatMakeAndCloseChannelsAreFixedWhenSaved() {
        QString error, where, again, at;
        const auto refused = [](const QJsonObject& o, const QString& expected) {
            QString why, place;
            const bool read = parse(o, why, place).has_value();
            if (read || why != expected) qWarning() << "expected" << expected << "got" << why << place;
            return !read && why == expected;
        };

        // A command makes a channel for whoever used it, tells them where, and puts the way to close it in the new one.
        const QJsonObject create{ {"kind", "create_channel"}, {"name", "ticket-{member.name}"}, {"category", "7"}, {"type", "text"},
                                  {"roles", QJsonArray{ "30" }}, {"perMember", 1}, {"idleDays", 7} };
        const QJsonObject closeIt{
            {"kind", "post"}, {"into", "new"}, {"text", "Hi {member.mention}, this is {new.channel}"},
            {"buttons", QJsonArray{ QJsonObject{ {"label", "Close"}, {"steps", QJsonArray{
                QJsonObject{ {"kind", "lock"}, {"into", "here"}, {"roles", QJsonArray{ "30" }}, {"minutes", 0} },
                QJsonObject{ {"kind", "delete_channel"}, {"into", "here"}, {"minutes", 4320} } }} } }} };
        QJsonObject o{
            {"name", "Ticket"}, {"persona", "Helpdesk"},
            {"trigger", QJsonObject{ {"kind", "command"}, {"name", "ticket"}, {"description", "Open a ticket"}, {"roles", QJsonArray{ "1" }} }},
            {"steps", QJsonArray{ create, closeIt, QJsonObject{ {"kind", "reply"}, {"text", "Opened: {new.channel}"} } }} };
        const auto read = parse(o, error, where);
        QVERIFY2(read, qPrintable(error + " " + where));
        QCOMPARE(toJson(*parse(toJson(*read), again, at)), toJson(*read));
        QCOMPARE(read->steps[0].channelType, QStringLiteral("text"));
        QCOMPARE(read->steps[1].place, QStringLiteral("new"));

        // Where and what kind are fixed here: a category is needed, and a rules channel is never made.
        QJsonObject bad = create;
        bad.remove("category");
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_CHANNEL"));
        bad = create;
        bad["type"] = "rules";
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_STEP"));
        bad["type"] = "nonsense";
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_STEP"));

        // Its limits.
        bad = create;
        bad["perMember"] = 6;
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_AMOUNT"));
        bad = create;
        bad["idleDays"] = 91;
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_DURATION"));
        bad = create;
        bad["roles"] = QJsonArray{ "1", "2", "3", "4", "5", "6" };
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_ROLE"));
        bad = create;
        bad["name"] = QString(61, QLatin1Char('x'));
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "INVALID_TEXT"));
        bad = create;
        bad["extra"] = 1;
        o["steps"] = QJsonArray{ bad };
        QVERIFY(refused(o, "UNKNOWN_FIELD"));

        // For someone: nothing set off by a schedule makes one for nobody.
        o["trigger"] = QJsonObject{ {"kind", "schedule"}, {"every", "day"}, {"time", "09:00"}, {"zone", "Europe/Berlin"} };
        o["steps"] = QJsonArray{ create };
        QVERIFY(refused(o, "INVALID_STEP"));

        // "new" is only a channel an earlier step made; "here" only where it happened; a channel is never named by a value.
        o["trigger"] = QJsonObject{ {"kind", "command"}, {"name", "ticket"}, {"description", "Open"}, {"roles", QJsonArray{ "1" }} };
        o["steps"] = QJsonArray{ closeIt };
        QVERIFY(refused(o, "INVALID_CHANNEL"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete_channel"}, {"into", "new"} } };
        QVERIFY(refused(o, "INVALID_CHANNEL"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete_channel"}, {"into", "{member.name}"} } };
        QVERIFY(refused(o, "INVALID_CHANNEL"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete_channel"}, {"channel", "5"} } };
        QVERIFY(refused(o, "UNKNOWN_FIELD"));
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete_channel"}, {"into", "here"}, {"minutes", 43201} } };
        QVERIFY(refused(o, "INVALID_DURATION"));
        o["trigger"] = QJsonObject{ {"kind", "member_join"} };
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "delete_channel"}, {"into", "here"} } };
        QVERIFY(refused(o, "INVALID_CHANNEL"));

        // A post names a channel by id or by place, never both; a lock the same.
        o["trigger"] = QJsonObject{ {"kind", "command"}, {"name", "ticket"}, {"description", "Open"}, {"roles", QJsonArray{ "1" }} };
        o["steps"] = QJsonArray{ create, QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"into", "new"}, {"text", "x"} } };
        QVERIFY(refused(o, "INVALID_CHANNEL"));
        o["steps"] = QJsonArray{ create, QJsonObject{ {"kind", "lock"}, {"channels", QJsonArray{ "4" }}, {"into", "new"} } };
        QVERIFY(refused(o, "INVALID_CHANNEL"));

        // What a made channel's values say is only there after the step that makes it.
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "reply"}, {"text", "Opened: {new.channel}"} }, create };
        QVERIFY(!parse(o, error, where));
    }

    void buttonsWaitForNothingAndAgainDecidesNothing() {
        // No wait in what a press runs; no mark under a button that may be pressed again.
        const auto refused = [](const QJsonObject& o, const QString& expected) {
            QString why, place;
            const bool read = parse(o, why, place).has_value();
            if (read || why != expected) qWarning() << "expected" << expected << "got" << why << place;
            return !read && why == expected;
        };
        const auto withButton = [](bool again, const QJsonObject& step) {
            QJsonObject o = welcome();
            o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Press"},
                                                  {"buttons", QJsonArray{ QJsonObject{ {"label", "Go"}, {"again", again},
                                                                                       {"steps", QJsonArray{ step }} } }} } };
            return o;
        };
        QVERIFY(refused(withButton(false, QJsonObject{ {"kind", "wait"}, {"seconds", 600} }), "INVALID_STEP"));
        QVERIFY(refused(withButton(true, QJsonObject{ {"kind", "mark"}, {"text", "Done"} }), "INVALID_STEP"));
        QString error, where;
        QVERIFY2(parse(withButton(false, QJsonObject{ {"kind", "mark"}, {"text", "Done"} }), error, where), qPrintable(error + " " + where));
    }

    void theWholeHasALimitToo() {
        // Each part within its own limit, all of them together past the whole's.
        QJsonObject o = welcome();
        QJsonArray steps;
        for (int i = 0; i < kMaxSteps; ++i)
            steps.append(QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", QString(kMaxTextLength, QLatin1Char('x'))} });
        o["steps"] = steps;
        QString error, where;
        QVERIFY(!parse(o, error, where));
        QCOMPARE(error, QStringLiteral("TOO_LARGE"));

        // A number past what a whole number holds is refused, not converted.
        o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "give_role"}, {"role", "7"}, {"seconds", 1e300} } };
        QVERIFY(!parse(o, error, where));
    }

    void aDropdownOffersRoles() {
        // One role at a time, or several; never @everyone, never under a button, never only to the user.
        QJsonObject o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "Pick a region"},
                                              {"menu", QJsonObject{ {"placeholder", "Region"}, {"multiple", false},
                                                                    {"roles", QJsonArray{ "7", "8" }}, {"who", QJsonArray{ "9" }} }},
                                              {"buttons", QJsonArray{ QJsonObject{ {"label", "Clear"}, {"steps", QJsonArray()} } }} } };
        QString error, where;
        const auto d = parse(o, error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QVERIFY(d->steps[0].menu);
        QCOMPARE(d->steps[0].menu->roles, (QVector<quint64>{ 7, 8 }));
        QCOMPARE(d->steps[0].menu->who, (QVector<quint64>{ 9 }));
        QString again, at;
        QCOMPARE(toJson(*parse(toJson(*d), again, at)), toJson(*d));

        const auto refused = [&](const QJsonObject& menu, const QString& expected) {
            QJsonObject p = o;
            QJsonArray steps = p["steps"].toArray();
            QJsonObject post = steps[0].toObject();
            post["menu"] = menu;
            steps[0] = post;
            p["steps"] = steps;
            QString why, place;
            const bool read = parse(p, why, place).has_value();
            if (read || why != expected) qWarning() << "expected" << expected << "got" << why << place;
            return !read && why == expected;
        };
        QVERIFY(refused(QJsonObject{ {"roles", QJsonArray{ "1" }} }, "INVALID_ROLE"));
        QVERIFY(refused(QJsonObject{ {"roles", QJsonArray()} }, "INVALID_ROLE"));
        QJsonArray many;
        for (int i = 0; i < kMaxMenuRoles + 1; ++i) many.append(QString::number(100 + i));
        QVERIFY(refused(QJsonObject{ {"roles", many} }, "INVALID_ROLE"));
        QVERIFY(refused(QJsonObject{ {"roles", QJsonArray{ "7" }}, {"placeholder", QString(kMaxMenuPlaceholder + 1, QLatin1Char('x'))} },
                        "INVALID_MENU"));
        QVERIFY(refused(QJsonObject{ {"roles", QJsonArray{ "7" }}, {"colour", "red"} }, "UNKNOWN_FIELD"));

        QJsonObject inButton = welcome();
        inButton["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "x"},
            {"buttons", QJsonArray{ QJsonObject{ {"label", "Go"}, {"steps", QJsonArray{
                QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "y"}, {"menu", QJsonObject{ {"roles", QJsonArray{ "7" }} }} } }} } }} } };
        QVERIFY(!parse(inButton, error, where));
        QCOMPARE(error, QStringLiteral("INVALID_MENU"));
    }

    void anOptionCalledRankIsNoSavedValue() {
        QCOMPARE(savedValueOf(QStringLiteral("option.rank.name")), QString());
        QCOMPARE(savedValueOf(QStringLiteral("option.value.mention")), QString());
        QCOMPARE(savedValueOf(QStringLiteral("option.who.value.points")), QStringLiteral("points"));
        QCOMPARE(savedValueOf(QStringLiteral("member.rank.points")), QStringLiteral("points"));
        QCOMPARE(savedValueOf(QStringLiteral("server.value.quotes")), QStringLiteral("quotes"));
        QCOMPARE(savedValueOf(QStringLiteral("top.points")), QStringLiteral("points"));
    }

    void aLineIsKeptAsItsWords() {
        // A list keeps a line plain; it is made safe when it is shown, once.
        QString error;
        const auto parts = parseTemplate(QStringLiteral("\u201c{option.line}\u201d \u00b7 {user.name}"), error);
        QVERIFY(parts);
        Values values;
        values.insert(QStringLiteral("option.line"), Value{ QStringLiteral("Don't panic!"), {}, {}, {}, {} });
        values.insert(QStringLiteral("user.name"), Value{ QStringLiteral("Jo"), QStringLiteral("<@5>"), {}, {}, {} });
        QCOMPARE(render(*parts, values, false, true), QStringLiteral("\u201cDon't panic!\u201d \u00b7 @Jo"));
        QVERIFY(render(*parts, values, false).contains(QStringLiteral("Don\\'t panic\\!")));
    }

    void showsPicturesAndVideosAsMessagesNameThem() {
        // A picture and a video with its poster, and no words: the pictures say it.
        const QString key(43, QLatin1Char('A'));
        const QJsonObject picture{ {"kind", "image"}, {"id", QString(32, QLatin1Char('a'))}, {"key", key}, {"type", "gif"},
                                   {"w", 320}, {"h", 240}, {"bytes", 5000}, {"name", "wave hi.gif"} };
        const QJsonObject poster{ {"id", QString(32, QLatin1Char('c'))}, {"key", key}, {"type", "jpeg"},
                                  {"w", 1280}, {"h", 720}, {"bytes", 900}, {"name", "poster.jpg"} };
        const QJsonObject video{ {"kind", "video"}, {"id", QString(32, QLatin1Char('b'))}, {"key", key}, {"w", 1280}, {"h", 720},
                                 {"ms", 4200}, {"bytes", 123456}, {"name", "clip.mp4"}, {"poster", poster} };
        QJsonObject o = welcome();
        o["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", ""}, {"media", QJsonArray{ picture, video }} } };
        QString error, where;
        const auto d = parse(o, error, where);
        QVERIFY2(d, qPrintable(error + " " + where));
        QCOMPARE(d->steps[0].media.size(), size_t(2));
        QCOMPARE(mediaIdsOf(*d).size(), 3);
        QString again, at;
        QCOMPARE(toJson(*parse(toJson(*d), again, at)), toJson(*d));

        // Pictures and posters first, then videos, in the shape the client reads.
        QCOMPARE(mediaTokens(d->steps[0].media),
                 QStringLiteral("<img:%1:%2:gif:320x240:5000:wave%20hi.gif><img:%3:%2:jpeg:1280x720:900:poster.jpg>"
                                "<video:%4:%2:1280x720:4200:123456:%3:clip.mp4>")
                     .arg(QString(32, QLatin1Char('a')), key, QString(32, QLatin1Char('c')), QString(32, QLatin1Char('b'))));

        const auto refused = [&](const QJsonArray& media, const QString& expected, const QString& text = QString()) {
            QJsonObject p = welcome();
            p["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", text}, {"media", media} } };
            QString why, place;
            const bool read = parse(p, why, place).has_value();
            if (read || why != expected) qWarning() << "expected" << expected << "got" << why << place;
            return !read && why == expected;
        };
        const auto with = [&](const QString& field, const QJsonValue& value) {
            QJsonObject changed = picture;
            changed[field] = value;
            return QJsonArray{ changed };
        };
        QVERIFY(refused(QJsonArray(), "INVALID_MEDIA", "x"));
        QVERIFY(refused(with("key", QString(42, QLatin1Char('A'))), "INVALID_MEDIA"));
        QVERIFY(refused(with("key", QString(42, QLatin1Char('A')) + QLatin1Char('>')), "INVALID_MEDIA"));
        QVERIFY(refused(with("id", QString(32, QLatin1Char('A'))), "INVALID_MEDIA"));
        QVERIFY(refused(with("type", "svg"), "INVALID_MEDIA"));
        QVERIFY(refused(with("w", 0), "INVALID_MEDIA"));
        QVERIFY(refused(with("w", 5000), "INVALID_MEDIA"));      // 5000 x 240: thinner than one in twenty
        QVERIFY(refused(with("w", 320.5), "INVALID_MEDIA"));
        QVERIFY(refused(with("bytes", 0), "INVALID_MEDIA"));
        QVERIFY(refused(with("name", QString(kMaxImageName + 1, QLatin1Char('n'))), "INVALID_MEDIA"));
        QVERIFY(refused(with("name", QStringLiteral("a\nb")), "INVALID_MEDIA"));
        QVERIFY(refused(with("name", QString(40, QChar(0x4E2D))), "INVALID_MEDIA"));  // fits, but not once encoded
        QVERIFY(refused(with("colour", "red"), "UNKNOWN_FIELD"));
        QVERIFY(refused(QJsonArray{ picture, picture }, "INVALID_MEDIA"));
        QVERIFY(refused(QJsonArray{ picture, QJsonObject{ {"kind", "file"} } }, "INVALID_MEDIA"));

        // Four a post, ten a reflex.
        QJsonArray five;
        for (int i = 0; i < 5; ++i) {
            QJsonObject p = picture;
            p["id"] = QString(31, QLatin1Char('a')) + QString::number(i);
            five.append(p);
        }
        QVERIFY(refused(five, "INVALID_MEDIA"));
        QJsonArray posts;
        for (int i = 0; i < 3; ++i) {
            QJsonArray four;
            for (int j = 0; j < 4; ++j) {
                QJsonObject p = picture;
                p["id"] = QString(30, QLatin1Char('a')) + QString::number(i) + QString::number(j);
                four.append(p);
            }
            posts.append(QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", "x"}, {"media", four} });
        }
        QJsonObject many = welcome();
        many["steps"] = posts;
        QVERIFY(!parse(many, error, where));
        QCOMPARE(error, QStringLiteral("TOO_MANY_MEDIA"));

        // Words still say something when nothing is shown.
        QJsonObject silent = welcome();
        silent["steps"] = QJsonArray{ QJsonObject{ {"kind", "post"}, {"channel", "4"}, {"text", " "} } };
        QVERIFY(!parse(silent, error, where));
    }

    void linkedChannelsAreFound() {
        QString error;
        const auto parts = parseTemplate(QStringLiteral("{channel:3} and {channel:5} and {channel:3}"), error);
        QVERIFY(parts);
        QCOMPARE(linkedChannels(*parts), (QVector<quint64>{ 3, 5 }));
    }
};

QTEST_APPLESS_MAIN(TestReflex)
#include "tst_reflex.moc"
