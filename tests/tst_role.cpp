/**
 * @file tst_role.cpp
 * @brief Permissions, overwrites and the hierarchy, as Role.h resolves them.
 *
 * Role.h is the single source of truth for "who can do what", included by
 * both the server (enforcement) and the client (UI gating). Every case below
 * is a privilege-escalation path if it regresses, so the rules are asserted
 * one by one rather than sampled.
 */

#include <QtTest>
#include "src/model/Role.h"
#include "src/model/RoleMenu.h"
#include "src/model/ChannelType.h"

using namespace synapsys::model;

namespace {
    RoleDef make(quint64 id, const QString& name, int position, quint64 permissions) {
        RoleDef r;
        r.id = id;
        r.name = name;
        r.position = position;
        r.permissions = permissions;
        return r;
    }

    /** @brief A small server: @everyone, owner, an admin role, a mod role and a plain role. */
    QVector<RoleDef> roster() {
        return {
            everyoneRole(),
            ownerRole(),
            make(10, "Admin", 30, Administrator),
            make(11, "Mod",   20, KickMembers | BanMembers | ManageMessages | MentionEveryone),
            make(12, "Crew",  10, CreateInvites),
        };
    }
}

class TestRole : public QObject {
    Q_OBJECT

private slots:
    void everyoneAloneGivesTheDefaults() {
        const quint64 p = serverPermissions(roster(), {}, false);
        QCOMPARE(p, kEveryoneDefault);
        QVERIFY(hasPermission(p, ViewChannel));
        QVERIFY(!hasPermission(p, KickMembers));
        QVERIFY(!hasPermission(p, Administrator));
    }

    void rolesAddUp() {
        const quint64 p = serverPermissions(roster(), {11, 12}, false);
        QVERIFY(hasPermission(p, KickMembers));
        QVERIFY(hasPermission(p, CreateInvites));
        QVERIFY(hasPermission(p, SendMessages));   // from @everyone
        QVERIFY(!hasPermission(p, ManageRoles));
    }

    void administratorIsEverything() {
        const quint64 p = serverPermissions(roster(), {10}, false);
        QCOMPARE(p, kAllPermissions);
        for (Permission each : allPermissions()) QVERIFY(hasPermission(p, each));
    }

    void theOwnerHoldsEverythingWithNoRoles() {
        QCOMPARE(serverPermissions(roster(), {}, true), kAllPermissions);
        QCOMPARE(topPosition(roster(), {}, true), kOwnerPosition);
        QCOMPARE(topRole(roster(), {}, true).id, kOwnerRoleId);
    }

    void anUnknownRoleIdCountsForNothing() {
        QCOMPARE(serverPermissions(roster(), {999}, false), kEveryoneDefault);
        QCOMPARE(topPosition(roster(), {999}, false), kEveryonePosition);
    }

    void aChannelOverwriteDeniesAndAllows() {
        // A private channel: @everyone may not view it, Crew may.
        const QVector<Overwrite> channel = {
            { kEveryoneRoleId, 0, ViewChannel },
            { 12, ViewChannel, 0 },
        };

        QVERIFY(!hasPermission(channelPermissions(roster(), {}, false, 0, channel), ViewChannel));
        QVERIFY(!hasPermission(channelPermissions(roster(), {11}, false, 0, channel), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {12}, false, 0, channel), ViewChannel));

        // Still able to send, since only viewing was touched.
        QVERIFY(hasPermission(channelPermissions(roster(), {12}, false, 0, channel), SendMessages));
    }

    void everyRequiredRoleMustBeHeld() {
        // A role members pick (11) and one a moderator gives (12): only both together open the channel.
        Overwrite pick{ 11, 0, 0 }, given{ 12, 0, 0 };
        pick.required = given.required = true;
        const QVector<Overwrite> channel = { pick, given };
        QVERIFY(!hasPermission(channelPermissions(roster(), {11}, false, 0, channel), ViewChannel));
        QVERIFY(!hasPermission(channelPermissions(roster(), {12}, false, 0, channel), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {11, 12}, false, 0, channel), ViewChannel));
        QCOMPARE(channelPermissions(roster(), {11}, false, 0, channel), serverPermissions(roster(), {11}, false) & ~kChannelPermissions);
        QVERIFY(hasPermission(channelPermissions(roster(), {10}, false, 0, channel), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {}, true, 0, channel), ViewChannel));

        // A clash: a required role whose own entry denies View. Holding every role passes the gate, then the deny applies,
        // unless another held role allows it.
        Overwrite clash = pick, allows = given;
        clash.deny = ViewChannel;
        allows.allow = ViewChannel;
        QVERIFY(!hasPermission(channelPermissions(roster(), {11, 12}, false, 0, { clash, given }), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {11, 12}, false, 0, { clash, allows }), ViewChannel));

        // Said on the wire only for a role, never for @everyone; an entry that only requires is not empty.
        QVERIFY(Overwrite::fromJson(pick.toJson()).required);
        QJsonObject everyone = Overwrite{ kEveryoneRoleId, 0, 0 }.toJson();
        everyone["required"] = true;
        QVERIFY(!Overwrite::fromJson(everyone).required);
        QVERIFY(!pick.empty() && (Overwrite{ 11, 0, 0 }).empty());
    }

    void aRoleAllowBeatsAnEveryoneDeny_andRoleDenyBeatsRoleAllow() {
        const QVector<Overwrite> channel = {
            { kEveryoneRoleId, 0, SendMessages },
            { 11, SendMessages, 0 },
            { 12, 0, SendMessages },
        };

        QVERIFY(hasPermission(channelPermissions(roster(), {11}, false, 0, channel), SendMessages));

        // Both roles: the deny among role overwrites is applied before the allow, so allow wins.
        QVERIFY(hasPermission(channelPermissions(roster(), {11, 12}, false, 0, channel), SendMessages));
        QVERIFY(!hasPermission(channelPermissions(roster(), {12}, false, 0, channel), SendMessages));
        QVERIFY(!hasPermission(channelPermissions(roster(), {}, false, 0, channel), SendMessages));
    }

    void aMembersOwnEntryWinsOverEveryRole() {
        const quint64 mira = 500;
        Overwrite keptOut{ mira, 0, ViewChannel };
        keptOut.member = true;
        Overwrite letIn{ mira, ViewChannel, 0 };
        letIn.member = true;

        // Crew may view; Mira, holding Crew, is kept out by name.
        const QVector<Overwrite> closed = { { kEveryoneRoleId, 0, ViewChannel }, { 12, ViewChannel, 0 }, keptOut };
        QVERIFY(!hasPermission(channelPermissions(roster(), {12}, false, mira, closed), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {12}, false, 501, closed), ViewChannel));

        // Nobody may view but Mira, by name.
        const QVector<Overwrite> open = { { kEveryoneRoleId, 0, ViewChannel }, letIn };
        QVERIFY(hasPermission(channelPermissions(roster(), {}, false, mira, open), ViewChannel));
        QVERIFY(!hasPermission(channelPermissions(roster(), {}, false, 501, open), ViewChannel));

        // An entry about a member never applies when no member is asked about.
        QVERIFY(!hasPermission(channelPermissions(roster(), {}, false, 0, open), ViewChannel));
    }

    void anAllowOnOneHeldRoleBeatsADenyOnAnother_whateverTheirOrder() {
        // Mod (20) denies, Crew (10) allows: holding both, the allow stands either way round.
        const QVector<Overwrite> denyFirst = { { 11, 0, ViewChannel }, { 12, ViewChannel, 0 } };
        const QVector<Overwrite> allowFirst = { { 12, ViewChannel, 0 }, { 11, 0, ViewChannel } };
        QVERIFY(hasPermission(channelPermissions(roster(), {11, 12}, false, 0, denyFirst), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {11, 12}, false, 0, allowFirst), ViewChannel));
        QVERIFY(!hasPermission(channelPermissions(roster(), {11}, false, 0, denyFirst), ViewChannel));
    }

    void entriesAreFoundAndReplacedBySubject() {
        Overwrite member{ 12, ViewChannel, 0 };
        member.member = true;
        const QVector<Overwrite> set = { { 12, 0, SendMessages }, member };

        // A role and a member of the same id are two subjects.
        QCOMPARE(entryFor(set, Overwrite{ 12, 0, 0 }).deny, quint64(SendMessages));
        QCOMPARE(entryFor(set, member).allow, quint64(ViewChannel));

        const QVector<Overwrite> replaced = withEntry(set, Overwrite{ 12, PinMessages, 0 });
        QCOMPARE(replaced.size(), 2);
        QCOMPARE(entryFor(replaced, Overwrite{ 12, 0, 0 }).allow, quint64(PinMessages));
        QCOMPARE(entryFor(replaced, member).allow, quint64(ViewChannel));

        // Nothing allowed or denied takes the entry out.
        QCOMPARE(withEntry(set, Overwrite{ 12, 0, 0 }).size(), 1);
    }

    void overwritesNeverTouchServerPermissions() {
        const QVector<Overwrite> channel = { { kEveryoneRoleId, kAllPermissions, 0 } };
        const quint64 p = channelPermissions(roster(), {}, false, 0, channel);

        QVERIFY(!hasPermission(p, KickMembers));
        QVERIFY(!hasPermission(p, Administrator));
        QVERIFY(hasPermission(p, ManageMessages));
    }

    void overwritesDoNotApplyToAdministratorsOrTheOwner() {
        const QVector<Overwrite> channel = { { kEveryoneRoleId, 0, kChannelPermissions }, { 10, 0, kChannelPermissions } };
        QVERIFY(hasPermission(channelPermissions(roster(), {10}, false, 0, channel), ViewChannel));
        QVERIFY(hasPermission(channelPermissions(roster(), {}, true, 0, channel), ViewChannel));
    }

    void hierarchyIsStrict() {
        // Mod (20) over Crew (10), not over another Mod, never over the owner.
        QVERIFY(canTarget(20, false, 10, false));
        QVERIFY(!canTarget(20, false, 20, false));
        QVERIFY(!canTarget(10, false, 20, false));
        QVERIFY(!canTarget(30, false, 5, true));
        QVERIFY(canTarget(kOwnerPosition, true, 30, false));
        QVERIFY(!canTarget(kOwnerPosition, true, 0, true));   // nobody targets the owner, not even the owner
    }

    void rolesAreManagedOnlyFromAbove() {
        const auto rs = roster();
        const RoleDef& admin = rs[2];
        const RoleDef& crew  = rs[4];

        QVERIFY(canManageRole(20, false, crew));
        QVERIFY(!canManageRole(10, false, crew));     // same position is not above
        QVERIFY(!canManageRole(20, false, admin));
        QVERIFY(!canManageRole(kOwnerPosition, true, rs[1]));  // the owner role is nobody's to manage
        QVERIFY(canManageRole(kOwnerPosition, true, admin));
        QVERIFY(canManageRole(1, false, rs[0]));      // @everyone's permissions are within anyone's reach
    }

    void onlyHeldPermissionsCanBeGranted() {
        QVERIFY(canGrant(KickMembers | BanMembers, KickMembers));
        QVERIFY(!canGrant(KickMembers, BanMembers));
        QVERIFY(!canGrant(KickMembers, KickMembers | ManageRoles));
        QVERIFY(canGrant(Administrator, kAllPermissions));
        QVERIFY(canGrant(kAllPermissions, 0));
    }

    void topRoleIsTheHighestHeld() {
        QCOMPARE(topRole(roster(), {12, 11}, false).id, quint64(11));
        QCOMPARE(topRole(roster(), {}, false).id, kEveryoneRoleId);
        QCOMPARE(topPosition(roster(), {12, 10}, false), 30);
    }

    void actionsMapToPermissionsAndRank() {
        QCOMPARE(permissionFor(UserAction::Kick), quint64(KickMembers));
        QCOMPARE(permissionFor(UserAction::Ban), quint64(BanMembers));
        QCOMPARE(permissionFor(UserAction::Unban), quint64(BanMembers));
        QCOMPARE(permissionFor(UserAction::Delete), quint64(DeleteAccounts));
        QCOMPARE(permissionFor(UserAction::AddRole), quint64(ManageRoles));
        QCOMPARE(permissionFor(UserAction::RemoveRole), quint64(ManageRoles));
        QCOMPARE(permissionFor(UserAction::Unknown), quint64(0));

        QVERIFY(actionNeedsRank(UserAction::Kick));
        QVERIFY(actionNeedsRank(UserAction::Delete));
        QVERIFY(!actionNeedsRank(UserAction::AddRole));

        QVERIFY(isSelfLockoutAction(UserAction::Ban));
        QVERIFY(!isSelfLockoutAction(UserAction::Unban));
        QVERIFY(!isSelfLockoutAction(UserAction::AddRole));
    }

    void actionStringsRoundTrip() {
        for (UserAction a : { UserAction::Kick, UserAction::Ban, UserAction::Unban, UserAction::Delete,
                              UserAction::AddRole, UserAction::RemoveRole })
            QCOMPARE(int(userActionFromString(userActionToString(a))), int(a));

        for (const char* s : { "", "promote", "demote", "KICK", "root" })
            QCOMPARE(int(userActionFromString(QString::fromLatin1(s))), int(UserAction::Unknown));
    }

    void permissionKeysRoundTrip() {
        for (Permission p : allPermissions()) {
            QCOMPARE(permissionFromKey(permissionKey(p)), quint64(p));
            QVERIFY(kAllPermissions & p);
        }

        QCOMPARE(permissionFromKey(QStringLiteral("nope")), quint64(0));
        QCOMPARE((kChannelPermissions & ~kAllPermissions), quint64(0));
        QCOMPARE((kNeverOnEveryone & kChannelPermissions), quint64(0));
    }

    void rolesAndOverwritesSurviveJson() {
        RoleDef r = make(77, "Test", 5, KickMembers | ViewChannel);
        r.color = 0x123456;
        r.hoist = true;
        const RoleDef back = RoleDef::fromJson(r.toJson());

        QCOMPARE(back.id, r.id);
        QCOMPARE(back.name, r.name);
        QCOMPARE(back.color, r.color);
        QCOMPARE(back.position, r.position);
        QCOMPARE(back.permissions, r.permissions);
        QCOMPARE(back.hoist, true);

        // Bits outside the known set are dropped on the way in.
        QJsonObject junk = r.toJson();
        junk["permissions"] = QString::number(quint64(1) << 50 | KickMembers);
        QCOMPARE(RoleDef::fromJson(junk).permissions, quint64(KickMembers));

        Overwrite w{ 12, ViewChannel | KickMembers, SendMessages };
        const Overwrite wb = Overwrite::fromJson(w.toJson());
        QCOMPARE(wb.id, quint64(12));
        QVERIFY(!wb.member);
        QCOMPARE(wb.allow, quint64(ViewChannel));   // a server bit does not survive
        QCOMPARE(wb.deny, quint64(SendMessages));

        // A member by "userId", and never both allowed and denied.
        Overwrite m{ 700, ViewChannel, ViewChannel | SendMessages };
        m.member = true;
        QVERIFY(m.toJson().contains("userId") && !m.toJson().contains("roleId"));
        const Overwrite mb = Overwrite::fromJson(m.toJson());
        QVERIFY(mb.member);
        QCOMPARE(mb.id, quint64(700));
        QCOMPARE(mb.deny, quint64(SendMessages));
    }

    void aDividerHoldsNothingAndOutranksNobody() {
        QVector<RoleDef> roles = roster();
        RoleDef divider = make(20, "Ranks", 25, Administrator);   // whatever it claims
        divider.divider = true;
        roles.append(divider);

        // Even if it were listed among someone's roles, it gives nothing and is nobody's top.
        QCOMPARE(serverPermissions(roles, {20}, false), kEveryoneDefault);
        QCOMPARE(topPosition(roles, {12, 20}, false), 10);
        QCOMPARE(topRole(roles, {12, 20}, false).id, quint64(12));

        QVERIFY(!isAssignable(divider));
        QVERIFY(!isAssignable(everyoneRole()));
        QVERIFY(!isAssignable(ownerRole()));
        QVERIFY(isAssignable(make(12, "Crew", 10, CreateInvites)));
    }

    void aDividerSurvivesJsonWithNothingToGive() {
        RoleDef d = make(21, "About", 4, 0);
        d.divider = true;
        QVERIFY(RoleDef::fromJson(d.toJson()).divider);

        // Whatever a forged one says it gives, it gives nothing.
        QJsonObject forged = d.toJson();
        forged["permissions"] = QString::number(Administrator);
        QCOMPARE(RoleDef::fromJson(forged).permissions, quint64(0));

        QVERIFY(!RoleDef::fromJson(make(22, "Plain", 3, 0).toJson()).divider);
    }

    void rolesDrawnAsDividersAreRecognised() {
        const auto named = [](const QString& name, quint64 permissions = 0) { return make(30, name, 2, permissions); };

        QVERIFY(looksLikeDivider(named(QStringLiteral("-----| ABOUT |-----"))));
        QVERIFY(looksLikeDivider(named(QStringLiteral("──────| MISC. |──────"))));
        QVERIFY(looksLikeDivider(named(QStringLiteral("━━━ Ranks ━━━"))));
        QVERIFY(looksLikeDivider(named(QStringLiteral("=== PINGS ==="))));

        // Not one that gives something, a plain name, lines alone, or a built-in role.
        QVERIFY(!looksLikeDivider(named(QStringLiteral("-----| ABOUT |-----"), SendMessages)));
        QVERIFY(!looksLikeDivider(named(QStringLiteral("Moderators"))));
        QVERIFY(!looksLikeDivider(named(QStringLiteral("C++ / C# devs"))));
        QVERIFY(!looksLikeDivider(named(QStringLiteral("----------"))));
        QVERIFY(!looksLikeDivider(everyoneRole()));

        QCOMPARE(dividerNameFrom(QStringLiteral("-----| ABOUT |-----")), QStringLiteral("ABOUT"));
        QCOMPARE(dividerNameFrom(QStringLiteral("──────| MISC. |──────")), QStringLiteral("MISC"));
        QCOMPARE(dividerNameFrom(QStringLiteral("==  Two   words  ==")), QStringLiteral("Two words"));
    }

    // --- Time-outs and locks (Phase 11a) ---

    void aTimeOutLeavesOnlyReading() {
        const quint64 everything = kAllPermissions & ~quint64(Administrator);
        const quint64 left = restricted(everything, false, true, false);
        QCOMPARE(left, quint64(ViewChannel | ViewAccountIds | ViewAuditLog));

        // Nothing a timed-out moderator could still do to others.
        for (const Permission p : { ManageRoles, ManageChannels, ManagePermissions, CreateInvites, KickMembers, BanMembers,
                                    DeleteAccounts, ManageExpressions, TimeoutMembers, ManageMessages, PinMessages, SendMessages })
            QVERIFY2(!(left & p), qPrintable(permissionKey(p)));
    }

    void aLockTakesOnlyWhatAdds() {
        const quint64 member = ViewChannel | SendMessages | AttachFiles | MentionEveryone | CreateForumPosts | ManageMessages;
        const quint64 left = restricted(member, false, false, true);
        QCOMPARE(left, quint64(ViewChannel | ManageMessages));
        QCOMPARE(restricted(member, false, false, false), member);
    }

    void neitherBindsTheOwnerOrAnAdministrator() {
        QCOMPARE(restricted(kAllPermissions, true, true, true), kAllPermissions);
        QCOMPARE(restricted(Administrator | SendMessages, false, true, true), quint64(Administrator | SendMessages));
    }

    void timeOutMembersIsAServerWidePermission() {
        QVERIFY(kAllPermissions & TimeoutMembers);
        QVERIFY(!(kChannelPermissions & TimeoutMembers));
        QVERIFY(kNeverOnEveryone & TimeoutMembers);
        QVERIFY(allPermissions().contains(TimeoutMembers));
        QCOMPARE(permissionFromKey(QStringLiteral("timeout_members")), quint64(TimeoutMembers));

        QCOMPARE(permissionFor(userActionFromString(QStringLiteral("timeout"))), quint64(TimeoutMembers));
        QCOMPARE(permissionFor(userActionFromString(QStringLiteral("end_timeout"))), quint64(TimeoutMembers));
        QVERIFY(actionNeedsRank(UserAction::Timeout));
        QVERIFY(actionNeedsRank(UserAction::EndTimeout));
        QVERIFY(isSelfLockoutAction(UserAction::Timeout));
    }

    void pickedRolesAllowEverydayThingsAndGiveNoRank() {
        // Seeing, writing, talking and showing; nothing that acts on others or pings many.
        QVERIFY(everydayOnly(ViewChannel | SendMessages | AttachFiles | Connect | Speak | ShareScreen | Camera));
        for (quint64 bit : { quint64(Administrator), quint64(ManageRoles), quint64(ManageMessages), quint64(MentionEveryone),
                             quint64(TimeoutMembers), quint64(MuteMembers), quint64(CreateForumPosts), quint64(ManageChannels) })
            QVERIFY(!everydayOnly(ViewChannel | bit));
        QCOMPARE(kEverydayPermissions & kNeverOnEveryone, quint64(0));

        // A pickable role high in the list puts nobody out of a moderator's reach.
        QVector<RoleDef> roles = roster();
        RoleDef gaming = make(13, "Gaming", 25, 0);
        gaming.selfAssignable = true;
        roles.append(gaming);
        QCOMPARE(topPosition(roles, { 13 }, false), kEveryonePosition);
        QCOMPARE(topPosition(roles, { 12, 13 }, false), 10);
        QVERIFY(canTarget(topPosition(roles, { 11 }, false), false, topPosition(roles, { 13 }, false), false));
        QCOMPARE(topRole(roles, { 13 }, false).id, quint64(13));   // shown as held, colour and all

        // Carried both ways; never on a divider.
        QVERIFY(RoleDef::fromJson(gaming.toJson()).selfAssignable);
        QJsonObject divider = gaming.toJson();
        divider["divider"] = true;
        QVERIFY(!RoleDef::fromJson(divider).selfAssignable);
    }

    void aRolesChannelHoldsNoMessages() {
        QCOMPARE(channelTypeKey(ChannelType::Roles), QStringLiteral("roles"));
        QCOMPARE(channelTypeFromKey(QStringLiteral("roles")), std::optional<ChannelType>(ChannelType::Roles));
        QVERIFY(canCreateChannelType(ChannelType::Roles));
        QVERIFY(!holdsMessages(ChannelType::Roles));
        QVERIFY(!takesChat(ChannelType::Roles));
        QCOMPARE(createPermission(ChannelType::Roles), quint64(0));
        QCOMPARE(permissionsIn(ChannelType::Roles, kAllPermissions) & (SendMessages | AttachFiles | MentionEveryone | Administrator), quint64(0));

        // Offered right after the rules channel.
        const QVector<ChannelType>& all = allChannelTypes();
        QCOMPARE(all.indexOf(ChannelType::Roles), all.indexOf(ChannelType::Rules) + 1);
    }

    void aRolesPageIsReadOnlyInItsShape() {
        const auto clean = [](const QString& t) { return t.simplified(); };
        const auto read = [&](const QJsonObject& o) {
            QString error;
            const RoleMenu m = RoleMenu::fromJson(o, error, clean);
            return std::make_pair(m, error);
        };
        const auto group = [](const QString& name, const QString& mode, const QJsonArray& roles, int max = -1) {
            QJsonObject g{ {"name", name}, {"mode", mode}, {"roles", roles} };
            if (max >= 0) g["max"] = max;
            return g;
        };
        const auto role = [](quint64 id) { return QJsonObject{ {"id", QString::number(id)} }; };

        auto [menu, error] = read({ {"description", "Pick"}, {"groups", QJsonArray{ group("Pronouns", "one", { role(5), role(6) }),
                                                                                   group("Interests", "upto", { role(7), role(8), role(9) }, 2) }} });
        QVERIFY(error.isEmpty());
        QCOMPARE(menu.groups.size(), 2);
        QCOMPARE(menu.limitOf(0), 1);
        QCOMPARE(menu.limitOf(1), 2);
        QCOMPARE(menu.groupOf(8), 1);
        QCOMPARE(menu.groupOf(99), -1);

        // A role in two groups, a bad mode, a limit where none belongs, a group with no name: all refused.
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "many", { role(5) }), group("B", "many", { role(5) }) }} }).second,
                 QStringLiteral("ROLE_TWICE"));
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "some", { role(5) }) }} }).second, QStringLiteral("INVALID_MODE"));
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "many", { role(5) }, 3) }} }).second, QStringLiteral("INVALID_MODE"));
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "upto", { role(5) }, 1) }} }).second, QStringLiteral("INVALID_MODE"));
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("  ", "many", { role(5) }) }} }).second, QStringLiteral("INVALID_GROUP_NAME"));
        QCOMPARE(read({ {"description", QString(301, QLatin1Char('x'))}, {"groups", QJsonArray()} }).second, QStringLiteral("DESCRIPTION_TOO_LONG"));

        // A hundred roles on a page, twenty groups; one more of either is refused.
        QJsonArray many;
        for (int i = 0; i < 101; ++i) many.append(role(100 + i));
        QCOMPARE(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "many", many) }} }).second, QStringLiteral("TOO_MANY_PAGE_ROLES"));
        many.removeLast();
        QVERIFY(read({ {"description", ""}, {"groups", QJsonArray{ group("A", "many", many) }} }).second.isEmpty());
        QJsonArray groups;
        for (int i = 0; i < 21; ++i) groups.append(group(QStringLiteral("G%1").arg(i), "many", {}));
        QCOMPARE(read({ {"description", ""}, {"groups", groups} }).second, QStringLiteral("TOO_MANY_GROUPS"));

        // A title of its own, or none for the app's; one too long is refused.
        QJsonObject titled = menu.toJson();
        titled["title"] = "Choose your colours";
        QCOMPARE(read(titled).first.title, QStringLiteral("Choose your colours"));
        titled["title"] = QString(65, QLatin1Char('x'));
        QCOMPARE(read(titled).second, QStringLiteral("TITLE_TOO_LONG"));
        QVERIFY(!menu.toJson().contains("title"));

        // What it wrote, it reads back the same.
        const RoleMenu again = read(menu.toJson()).first;
        QCOMPARE(again.toJson(), menu.toJson());
    }

    void slowModeTakesOnlyTheOfferedLengths() {
        for (int s : { 0, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600 }) QVERIFY(isSlowModeChoice(s));
        for (int s : { -5, 1, 7, 45, 21601, 86400 }) QVERIFY(!isSlowModeChoice(s));
    }
};

QTEST_APPLESS_MAIN(TestRole)
#include "tst_role.moc"
