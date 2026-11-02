/**
 * @file tst_template.cpp
 * @brief What Template.h lets through of an import plan, and what it refuses.
 *
 * A plan comes from a client and makes roles, categories and channels with
 * permissions on them, so every refusal below is a way in if it regresses:
 * permissions where they may not go, @everyone given what it never may, a
 * reference that leads nowhere, or a plan too large to apply.
 */

#include <QtTest>
#include "src/model/Template.h"

using namespace synapsys::model;
namespace tmpl = synapsys::model::tmpl;

namespace {
    /** @brief A small, valid plan: two roles, a category, a text channel and a forum. */
    QJsonObject goodPlan() {
        tmpl::Plan plan;
        plan.name = QStringLiteral("Club");
        plan.everyone = ViewChannel | SendMessages;
        plan.roles = {
            { QStringLiteral("r1"), QStringLiteral("Member"), 0x58ff, false, true, AttachFiles },
            { QStringLiteral("r2"), QStringLiteral("Mod"), 0xce1414, true, false, KickMembers | ManageMessages },
        };
        plan.categories = { { QStringLiteral("k1"), QStringLiteral("Talk"),
                              { { tmpl::everyoneRef(), 0, ViewChannel }, { QStringLiteral("r1"), ViewChannel, 0 } } } };
        plan.channels = {
            { QStringLiteral("c1"), QStringLiteral("k1"), QStringLiteral("general"), ChannelType::Text, {} },
            { QStringLiteral("c2"), QStringLiteral("k1"), QStringLiteral("help"), ChannelType::Forum,
              { { QStringLiteral("r2"), ManageForumPosts, 0 } }, false },
        };
        return plan.toJson();
    }

    /** @brief The plan with one value at a path replaced. */
    QJsonObject with(QJsonObject o, const QString& list, int index, const QString& key, const QJsonValue& value) {
        QJsonArray a = o[list].toArray();
        QJsonObject e = a[index].toObject();
        e[key] = value;
        a[index] = e;
        o[list] = a;
        return o;
    }

    QJsonObject overwrite(const QString& role, quint64 allow, quint64 deny) {
        return { {"role", role}, {"allow", QString::number(allow)}, {"deny", QString::number(deny)} };
    }
}

class TestTemplate : public QObject {
    Q_OBJECT

private slots:
    void aGoodPlanSurvivesTheRoundTrip() {
        const auto plan = tmpl::Plan::fromJson(goodPlan());
        QVERIFY(plan);
        QCOMPARE(plan->name, QStringLiteral("Club"));
        QCOMPARE(plan->mode, tmpl::Mode::Add);
        QCOMPARE(*plan->everyone, quint64(ViewChannel | SendMessages));
        QCOMPARE(plan->roles.size(), 2);
        QCOMPARE(plan->roles[1].permissions, quint64(KickMembers | ManageMessages));
        QCOMPARE(plan->roles[1].color, quint32(0xce1414));
        QVERIFY(plan->roles[1].hoist);
        QCOMPARE(plan->channels[1].type, ChannelType::Forum);
        QCOMPARE(plan->channels[1].overwrites[0].allow, quint64(ManageForumPosts));
        QCOMPARE(plan->overwriteCount(), 3);
        QCOMPARE(plan->toJson(), goodPlan());
    }

    void everyoneIsLeftAloneUnlessNamed() {
        QJsonObject o = goodPlan();
        o.remove("everyone");
        const auto plan = tmpl::Plan::fromJson(o);
        QVERIFY(plan);
        QVERIFY(!plan->everyone);
    }

    void replaceIsReadAndAnythingElseRefused() {
        QJsonObject o = goodPlan();
        o["mode"] = "replace";
        QCOMPARE(tmpl::Plan::fromJson(o)->mode, tmpl::Mode::Replace);
        o["mode"] = "merge";
        QVERIFY(!tmpl::Plan::fromJson(o));
        o.remove("mode");
        QVERIFY(!tmpl::Plan::fromJson(o));
    }

    void everyoneNeverGetsWhatItMayNotHold() {
        for (quint64 bit : { Administrator, ManageRoles, ManagePermissions, DeleteAccounts, ManageChannels,
                             KickMembers, BanMembers, ViewAccountIds, ViewAuditLog }) {
            QJsonObject o = goodPlan();
            o["everyone"] = QString::number(ViewChannel | bit);
            QVERIFY2(!tmpl::Plan::fromJson(o), qPrintable(QString::number(bit)));
        }
    }

    void permissionsBeyondTheKnownAreRefused() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", QString::number(1ull << 22))));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", QString::number(1ull << 63))));

        QJsonObject o = goodPlan();
        o["everyone"] = QString::number(1ull << 50);
        QVERIFY(!tmpl::Plan::fromJson(o));
    }

    void bitmasksMustBeDecimalStrings() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", 1024)));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", "0x400")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", "-1")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", "")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "permissions", "99999999999999999999")));
    }

    void overwritesCarryOnlyChannelPermissions() {
        const QJsonArray server{ overwrite(tmpl::everyoneRef(), ManageRoles, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", server)));

        const QJsonArray admin{ overwrite("r1", Administrator, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", admin)));
    }

    void anOverwriteSaysSomethingAndNeverBothWays() {
        const QJsonArray both{ overwrite("r1", SendMessages, SendMessages) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", both)));

        const QJsonArray nothing{ overwrite("r1", 0, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", nothing)));
    }

    void anOverwriteNamesAKnownRoleOnce() {
        const QJsonArray unknown{ overwrite("r9", SendMessages, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", unknown)));

        const QJsonArray category{ overwrite("k1", SendMessages, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", category)));

        const QJsonArray twice{ overwrite("r1", SendMessages, 0), overwrite("r1", 0, AttachFiles) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 1, "overwrites", twice)));
    }

    void aDividerIsANameAndNothingElse() {
        // A divider travels with the plan.
        QJsonObject plan = with(goodPlan(), "roles", 0, "divider", true);
        plan = with(plan, "roles", 0, "permissions", "0");
        plan = with(plan, "roles", 0, "color", 0);
        plan = with(plan, "roles", 0, "mentionable", false);
        plan = with(plan, "categories", 0, "overwrites", QJsonArray{ overwrite(tmpl::everyoneRef(), 0, ViewChannel) });

        const auto read = tmpl::Plan::fromJson(plan);
        QVERIFY(read);
        QVERIFY(read->roles[0].divider);
        QVERIFY(!read->roles[1].divider);
        QCOMPARE(read->toJson(), plan);

        // Nothing it could give, and not a flag of another type.
        QVERIFY(!tmpl::Plan::fromJson(with(plan, "roles", 0, "permissions", QString::number(SendMessages))));
        QVERIFY(!tmpl::Plan::fromJson(with(plan, "roles", 0, "color", 0x123456)));
        QVERIFY(!tmpl::Plan::fromJson(with(plan, "roles", 0, "hoist", true)));
        QVERIFY(!tmpl::Plan::fromJson(with(plan, "roles", 0, "divider", "yes")));

        // And no overwrite may name it.
        const QJsonArray naming{ overwrite("r1", SendMessages, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(plan, "channels", 1, "overwrites", naming)));
    }

    void aChannelIsSyncedOrHoldsExactlyWhatItLists() {
        const auto plan = tmpl::Plan::fromJson(goodPlan());
        QVERIFY(plan);
        QVERIFY(plan->channels[0].synced);
        QVERIFY(!plan->channels[1].synced);

        // Synced lists nothing: the category's set is what applies.
        const QJsonArray some{ overwrite("r1", SendMessages, 0) };
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "overwrites", some)));

        // A set of its own may be empty: then nothing is said there at all.
        const auto own = tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "synced", false));
        QVERIFY(own);
        QVERIFY(!own->channels[0].synced);
        QVERIFY(own->channels[0].overwrites.isEmpty());

        // Unsaid, a list means its own set and none means synced; anything but a flag is refused.
        QJsonObject unsaid = goodPlan();
        QJsonArray channels = unsaid["channels"].toArray();
        for (qsizetype i = 0; i < channels.size(); ++i) {
            QJsonObject c = channels[i].toObject();
            c.remove("synced");
            channels[i] = c;
        }
        unsaid["channels"] = channels;
        const auto read = tmpl::Plan::fromJson(unsaid);
        QVERIFY(read);
        QVERIFY(read->channels[0].synced);
        QVERIFY(!read->channels[1].synced);
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "synced", "yes")));
    }

    void referencesAreShortUniqueAndPlain() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 1, "ref", "r1")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "categories", 0, "ref", "r1")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "ref", "everyone")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "ref", "R1")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "ref", "temp-1")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "ref", "r1234567890ab")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "ref", "")));
    }

    void aChannelSitsInOneOfThePlansCategories() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "category", "k2")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "category", "123456")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "category", "c2")));
    }

    void kindsAreKnownAndRulesComeOnce() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "type", "stage")));
        QVERIFY(tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "type", "voice")));

        const QJsonObject oneRules = with(goodPlan(), "channels", 0, "type", "rules");
        QVERIFY(tmpl::Plan::fromJson(oneRules));
        QVERIFY(!tmpl::Plan::fromJson(with(oneRules, "channels", 1, "type", "rules")));
    }

    void namesAreThereAndNotTooLong() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "name", "  ")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "name", QString(kRoleNameMaxLength + 1, QLatin1Char('a')))));
        QVERIFY(tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "name", QString(tmpl::kMaxNameChars, QLatin1Char('a')))));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "channels", 0, "name", QString(tmpl::kMaxNameChars + 1, QLatin1Char('a')))));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "categories", 0, "name", 7)));

        QJsonObject o = goodPlan();
        o["name"] = QString(tmpl::kMaxNameChars + 1, QLatin1Char('a'));
        QVERIFY(!tmpl::Plan::fromJson(o));
    }

    void colourAndFlagsHaveTheirTypes() {
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "color", 0x1000000)));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "color", -1)));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "color", "red")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "hoist", "yes")));
        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "roles", 0, "mentionable", 1)));
    }

    void countsAreBounded() {
        QJsonObject o = goodPlan();
        QJsonArray roles;
        for (int i = 0; i <= tmpl::kMaxPlanRoles; ++i)
            roles.append(QJsonObject{ {"ref", QStringLiteral("r%1").arg(i + 10)}, {"name", QStringLiteral("R%1").arg(i)},
                                      {"color", 0}, {"hoist", false}, {"mentionable", false}, {"permissions", "0"} });
        o["roles"] = roles;
        QVERIFY(!tmpl::Plan::fromJson(o));

        o = goodPlan();
        QJsonArray channels = o["channels"].toArray();
        while (channels.size() + o["categories"].toArray().size() <= tmpl::kMaxPlanItems)
            channels.append(QJsonObject{ {"ref", QStringLiteral("c%1").arg(channels.size() + 10)}, {"category", "k1"},
                                         {"name", "x"}, {"type", "text"}, {"overwrites", QJsonArray()} });
        o["channels"] = channels;
        QVERIFY(!tmpl::Plan::fromJson(o));
    }

    void overwritesAreBoundedAcrossThePlan() {
        // One overwrite per role on each channel, past the plan's limit in total.
        QJsonObject o = goodPlan();
        QJsonArray roles;
        for (int i = 0; i < 60; ++i)
            roles.append(QJsonObject{ {"ref", QStringLiteral("r%1").arg(i)}, {"name", QStringLiteral("R%1").arg(i)},
                                      {"color", 0}, {"hoist", false}, {"mentionable", false}, {"permissions", "0"} });
        o["roles"] = roles;

        QJsonArray each;
        for (int i = 0; i < 60; ++i) each.append(overwrite(QStringLiteral("r%1").arg(i), SendMessages, 0));

        QJsonArray channels;
        for (int i = 0; i < tmpl::kMaxPlanOverwrites / 60 + 1; ++i)
            channels.append(QJsonObject{ {"ref", QStringLiteral("c%1").arg(i)}, {"category", "k1"},
                                         {"name", "x"}, {"type", "text"}, {"overwrites", each} });
        o["channels"] = channels;
        o["categories"] = QJsonArray{ QJsonObject{ {"ref", "k1"}, {"name", "Talk"}, {"overwrites", QJsonArray()} } };
        QVERIFY(!tmpl::Plan::fromJson(o));

        channels.removeLast();
        o["channels"] = channels;
        QVERIFY(tmpl::Plan::fromJson(o));
    }

    void shapesAreChecked() {
        QVERIFY(!tmpl::Plan::fromJson(QJsonObject()));

        QJsonObject o = goodPlan();
        o["roles"] = QJsonObject();
        QVERIFY(!tmpl::Plan::fromJson(o));

        o = goodPlan();
        o["channels"] = QJsonArray{ 5 };
        QVERIFY(!tmpl::Plan::fromJson(o));

        QVERIFY(!tmpl::Plan::fromJson(with(goodPlan(), "categories", 0, "overwrites", QJsonObject())));
    }
};

QTEST_APPLESS_MAIN(TestTemplate)
#include "tst_template.moc"
