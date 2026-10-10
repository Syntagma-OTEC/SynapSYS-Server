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
        o["trigger"] = QJsonObject{ {"kind", "member_join"}, {"cooldown", QJsonObject{ {"per", "member"}, {"seconds", 5} }} };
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
        v.memberId = 123;
        v.memberName = QStringLiteral("Asuka");
        v.memberCount = 128;
        QCOMPARE(render(*parts, v, true), QStringLiteral("Hi <@123>, read <#9> before {anything}. #128"));

        // Without pinging, the member is named and nothing more.
        QCOMPARE(render(*parts, v, false), QStringLiteral("Hi \\@Asuka, read <#9> before {anything}. #128"));
    }

    void aValueNeverBecomesMarkup() {
        // A display name made to look like a mention, formatting and a line break.
        QString error;
        const auto parts = parseTemplate(QStringLiteral("{member.name}"), error);
        QVERIFY(parts);

        Values v;
        v.memberName = QStringLiteral("<@everyone> **bold**\n# heading");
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

    void linkedChannelsAreFound() {
        QString error;
        const auto parts = parseTemplate(QStringLiteral("{channel:3} and {channel:5} and {channel:3}"), error);
        QVERIFY(parts);
        QCOMPARE(linkedChannels(*parts), (QVector<quint64>{ 3, 5 }));
    }
};

QTEST_APPLESS_MAIN(TestReflex)
#include "tst_reflex.moc"
