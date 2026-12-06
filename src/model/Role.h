/**
 * @file Role.h
 * @brief Roles, permissions, and how they combine into what a user may do.
 * @author SashexSRB
 *
 * The one source of "who can do what": the server enforces it, the client offers from it. Kept byte-identical on both sides.
 * One overwrite set applies to a channel: its category's while synced, else its own, copied from the category on first change.
 */

#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <algorithm>

namespace synapsys::model {

    /** @brief One permission bit. Bits below 16 are server-wide; bits 16 up are channel-scoped, the only ones an overwrite may touch. */
    enum Permission : quint64 {
        Administrator     = 1ull << 0,   ///< Everything, everywhere, overwrites aside.
        ManageRoles       = 1ull << 1,   ///< Create, edit, delete, reorder and assign roles below one's own.
        ManageChannels    = 1ull << 2,   ///< Create, rename, move and delete channels and categories.
        ManagePermissions = 1ull << 3,   ///< Set a channel's or category's overwrites.
        CreateInvites     = 1ull << 4,   ///< Mint registration codes.
        KickMembers       = 1ull << 5,   ///< End someone's sessions.
        BanMembers        = 1ull << 6,   ///< Deactivate and reactivate accounts.
        DeleteAccounts    = 1ull << 7,   ///< Remove accounts outright.
        ViewAccountIds    = 1ull << 8,   ///< See account ids in the member list.
        ViewAuditLog      = 1ull << 9,   ///< Read what was done to the server, and by whom.
        ManageExpressions = 1ull << 10,  ///< Add, rename and remove the server's emoji and stickers.
        TimeoutMembers    = 1ull << 11,  ///< Stop someone below one's own roles from writing anywhere, for a while.
        ManageReflexes    = 1ull << 12,  ///< Make, change and switch the server's reflexes, which act with their saver's permissions.

        ViewChannel       = 1ull << 16,  ///< See the channel, its history and its messages.
        SendMessages      = 1ull << 17,  ///< Write in it.
        AttachFiles       = 1ull << 18,  ///< Send pictures, videos and files in it.
        MentionEveryone   = 1ull << 19,  ///< Ping @everyone and @here in it.
        ManageMessages    = 1ull << 20,  ///< Delete and move other people's messages in it.
        PinMessages       = 1ull << 21,  ///< Pin and unpin messages in it.
        // Bit 22 is retired; stored roles may still carry it, so never reuse it.

        // Content besides messages, one pair per kind: Create starts one, Manage changes, deletes or settles other
        // people's. Replies and comments in their threads are messages, under Manage Messages like any other.
        CreateEvents        = 1ull << 23,  ///< Add events to a calendar, and start an availability poll.
        ManageEvents        = 1ull << 24,  ///< Change and cancel other people's events and polls.
        CreateAnnouncements = 1ull << 25,  ///< Post in an announcements channel.
        ManageAnnouncements = 1ull << 26,  ///< Delete other people's announcements.
        CreateForumPosts    = 1ull << 27,  ///< Start a post in a forum.
        ManageForumPosts    = 1ull << 28,  ///< Mark solutions, retag and delete other people's forum posts.
        CreateListItems     = 1ull << 29,  ///< Add items to a list.
        ManageListItems     = 1ull << 30,  ///< Change, move and delete other people's list items.
        CreatePages         = 1ull << 31,  ///< Write and change a docs channel's pages.
        ManagePages         = 1ull << 32,  ///< Delete other people's pages.
        CreateMedia         = 1ull << 33,  ///< Upload pictures and videos, and add links, to a media channel.
        ManageMedia         = 1ull << 34,  ///< Delete other people's media.

        // Voice and streaming channels; each bit counts only where callPermissionsIn() gives it.
        Connect             = 1ull << 35,  ///< Join a call: listen, and watch streams.
        Speak               = 1ull << 36,  ///< Send one's voice in a call.
        UseVoiceActivity    = 1ull << 37,  ///< Talk without holding a key; without it, push to talk only.
        Whisper             = 1ull << 38,  ///< Talk to one person or one room of the same voice channel.
        Broadcast           = 1ull << 39,  ///< Talk to every room of a voice channel at once.
        PrioritySpeaker     = 1ull << 40,  ///< Turn the rest of one's room down while talking.
        CreateRooms         = 1ull << 41,  ///< Add temporary rooms to a voice channel.
        MoveMembers         = 1ull << 42,  ///< Move people between rooms, and take them out of a call.
        MuteMembers         = 1ull << 43,  ///< Mute someone for everyone; also stops their stream.
        DeafenMembers       = 1ull << 44,  ///< Stop someone hearing anything in calls.
        ShareScreen         = 1ull << 45,  ///< Show a screen or a window in a streaming channel, or to one's room in a voice channel.
        Camera              = 1ull << 46,  ///< Show one's camera in a streaming channel.

        // Threads: moderating them, apart from their messages.
        ManagePublicThreads = 1ull << 47,  ///< Lock, archive, rename, delete and turn into a forum post other people's threads.
        ManagePrivateThreads = 1ull << 48, ///< See every private thread, choose who is in it, and moderate it as the above.
    };

    /** @brief The content pairs: everything a channel holds besides messages. */
    inline constexpr quint64 kContentPermissions =
        CreateEvents | ManageEvents | CreateAnnouncements | ManageAnnouncements | CreateForumPosts | ManageForumPosts
        | CreateListItems | ManageListItems | CreatePages | ManagePages | CreateMedia | ManageMedia;

    /** @brief What a voice or streaming channel's calls take. */
    inline constexpr quint64 kCallPermissions =
        Connect | Speak | UseVoiceActivity | Whisper | Broadcast | PrioritySpeaker | CreateRooms | MoveMembers
        | MuteMembers | DeafenMembers | ShareScreen | Camera;

    /** @brief Every permission there is. */
    inline constexpr quint64 kAllPermissions =
        Administrator | ManageRoles | ManageChannels | ManagePermissions | CreateInvites
        | KickMembers | BanMembers | DeleteAccounts | ViewAccountIds | ViewAuditLog | ManageExpressions | TimeoutMembers
        | ManageReflexes
        | ViewChannel | SendMessages | AttachFiles | MentionEveryone | ManageMessages | PinMessages
        | kContentPermissions | kCallPermissions | ManagePublicThreads | ManagePrivateThreads;

    /** @brief The permissions an overwrite may allow or deny. */
    inline constexpr quint64 kChannelPermissions =
        ViewChannel | SendMessages | AttachFiles | MentionEveryone | ManageMessages | PinMessages | kContentPermissions
        | kCallPermissions | ManagePublicThreads | ManagePrivateThreads;

    /** @brief What @everyone starts with: messages and talking in calls. Content, screens, cameras and the louder ways to talk are for roles. */
    inline constexpr quint64 kEveryoneDefault = ViewChannel | SendMessages | AttachFiles | Connect | Speak
                                              | UseVoiceActivity;

    /**
     * @brief Permissions the @everyone role may never be given.
     * Each changes who holds what or shows what few should (account ids, audit log); on a role every account has, that undoes all roles.
     */
    inline constexpr quint64 kNeverOnEveryone = Administrator | ManageRoles | ManagePermissions | DeleteAccounts
                                              | ManageChannels | KickMembers | BanMembers | ViewAccountIds | ViewAuditLog
                                              | TimeoutMembers | ManageReflexes;

    /**
     * @brief What a lock takes from a member in a channel: everything that adds to it.
     * Reading and moderating others' things stay. Reactions, votes and answers need only View, so the server stops those itself.
     */
    inline constexpr quint64 kLockedOut = SendMessages | AttachFiles | MentionEveryone | CreateEvents
                                        | CreateAnnouncements | CreateForumPosts | CreateListItems | CreatePages
                                        | CreateMedia;

    /** @brief What a timed-out member keeps: reading, and what reading needs. */
    inline constexpr quint64 kTimedOutKeeps = ViewChannel | ViewAccountIds | ViewAuditLog;

    /** @brief The shortest time-out, in seconds. */
    inline constexpr int kTimeoutMinSeconds = 60;

    /** @brief The longest time-out, in seconds: 28 days. */
    inline constexpr int kTimeoutMaxSeconds = 28 * 24 * 3600;

    /** @brief The longest reason a time-out may carry, in characters. */
    inline constexpr int kTimeoutReasonMaxLength = 200;

    /** @brief The longest lock with an end, in minutes: 24 hours. A lock may also last until it is lifted. */
    inline constexpr int kLockMaxMinutes = 24 * 60;

    /** @brief How many roles a lock may leave a channel open to. */
    inline constexpr int kLockMaxExempt = 25;

    /** @brief Whether a slow mode length in seconds is one the settings offer: 0 (off) or a fixed choice up to six hours. */
    inline bool isSlowModeChoice(int seconds) {
        static constexpr int kChoices[] = { 0, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600 };
        for (int c : kChoices)
            if (c == seconds) return true;
        return false;
    }

    /**
     * @brief Applies a time-out and a lock to what someone may do.
     * The one place both are decided. Administrators and the owner are never restricted, so nobody can lock them out of undoing a mistake.
     * @p lockedOut: the channel is locked now and none of their roles is exempt.
     */
    inline quint64 restricted(quint64 perms, bool owner, bool timedOut, bool lockedOut) {
        if (owner || (perms & Administrator)) return perms;
        if (timedOut) perms &= kTimedOutKeeps;
        if (lockedOut) perms &= ~kLockedOut;
        return perms;
    }

    /**
     * @brief What a self-assignable role may allow, on itself and in any overwrite: seeing, writing, talking, showing.
     * Anyone may take such a role, so it must not let them do more than an ordinary member.
     */
    inline constexpr quint64 kEverydayPermissions = ViewChannel | SendMessages | AttachFiles | Connect | Speak
                                                  | UseVoiceActivity | ShareScreen | Camera;

    /** @brief Whether a set of permissions is all everyday: what a self-assignable role may hold. */
    inline bool everydayOnly(quint64 permissions) {
        return (permissions & ~kEverydayPermissions) == 0;
    }

    /** @brief Id of the @everyone role, fixed so both sides know it without a lookup. */
    inline constexpr quint64 kEveryoneRoleId = 1;

    /** @brief Id of the owner role, fixed likewise. */
    inline constexpr quint64 kOwnerRoleId = 2;

    /** @brief The @everyone role's position: below every other. */
    inline constexpr int kEveryonePosition = 0;

    /** @brief The owner role's position: above every other, and not a real slot. */
    inline constexpr int kOwnerPosition = 1000000;

    /** @brief Longest role name accepted. */
    inline constexpr int kRoleNameMaxLength = 64;

    /** @brief Most roles a server may have, the built-in two included. */
    inline constexpr int kMaxRoles = 250;

    /** @brief One role as it is stored, sent and shown. */
    struct RoleDef {
        quint64 id = 0;             ///< Snowflake, or one of the fixed ids above.
        QString name;               ///< Shown on pills and in lists; unique.
        quint32 color = 0;          ///< 0xRRGGBB, or 0 for the theme's own colour.
        int     position = 0;       ///< Higher outranks lower.
        quint64 permissions = 0;    ///< What holding it allows.
        bool    hoist = false;      ///< Whether its holders get a section of their own in the member list.
        bool    mentionable = false;///< Reserved: whether anyone may ping the role.
        bool    divider = false;    ///< A heading on member cards for the roles below it, to the next divider; no permissions, colour or list place, never held.
        bool    selfAssignable = false; ///< Members pick it in a Roles channel; allows only kEverydayPermissions and gives no rank.

        /** @brief Whether this is the @everyone role. */
        bool isEveryone() const { return id == kEveryoneRoleId; }

        /** @brief Whether this is the owner role. */
        bool isOwner() const { return id == kOwnerRoleId; }

        /** @brief Whether the role is one the server made and nobody deletes. */
        bool isBuiltin() const { return isEveryone() || isOwner(); }

        /** @brief Serialises the role for transport; ids and bitmasks as decimal strings, since JSON numbers lose 64 bits. */
        QJsonObject toJson() const {
            QJsonObject o;
            o["id"]          = QString::number(id);
            o["name"]        = name;
            o["color"]       = static_cast<qint64>(color);
            o["position"]    = position;
            o["permissions"] = QString::number(permissions);
            o["hoist"]       = hoist;
            o["mentionable"] = mentionable;
            if (divider) o["divider"] = true;
            if (selfAssignable) o["selfAssignable"] = true;
            return o;
        }

        /** @brief Rebuilds a role from what toJson wrote; an unparsable id yields id 0. */
        static RoleDef fromJson(const QJsonObject& o) {
            RoleDef r;
            r.id          = o["id"].toString().toULongLong();
            r.name        = o["name"].toString();
            r.color       = static_cast<quint32>(o["color"].toInteger());
            r.position    = o["position"].toInt();
            r.permissions = o["permissions"].toString().toULongLong() & kAllPermissions;
            r.hoist       = o["hoist"].toBool();
            r.mentionable = o["mentionable"].toBool();
            r.divider     = o["divider"].toBool();
            r.selfAssignable = o["selfAssignable"].toBool() && !r.divider;
            if (r.divider) r.permissions = 0;
            return r;
        }
    };

    /** @brief Most members one category or channel may say something about. */
    inline constexpr int kMaxMemberOverwrites = 100;

    /** @brief Most roles one category or channel may require a member to hold all of. */
    inline constexpr int kMaxRequiredRoles = 10;

    /** @brief What a channel or category says about one role or one member, on top of the roles. */
    struct Overwrite {
        quint64 id = 0;         ///< The role, or the member's account when member is set.
        quint64 allow = 0;      ///< Channel permissions granted here whatever the roles say.
        quint64 deny = 0;       ///< Channel permissions taken away here whatever the roles say.
        bool    member = false; ///< Whether id names a member rather than a role. After id, allow and deny, so { role, allow, deny } initialisers still work.
        bool    required = false; ///< A role a member must hold to have any permission here; never a member's entry or @everyone.

        /** @brief Whether it says nothing: no allow, no deny, not required. */
        bool empty() const { return allow == 0 && deny == 0 && !required; }

        /** @brief Whether this is about @everyone. */
        bool isEveryone() const { return !member && id == kEveryoneRoleId; }

        /** @brief Whether this and @p other are about the same role or member. */
        bool sameSubject(const Overwrite& other) const { return member == other.member && id == other.id; }

        /** @brief Serialises the overwrite: a role by "roleId", a member by "userId". */
        QJsonObject toJson() const {
            QJsonObject o{ {member ? "userId" : "roleId", QString::number(id)}, {"allow", QString::number(allow)}, {"deny", QString::number(deny)} };
            if (required) o["required"] = true;
            return o;
        }

        /** @brief Rebuilds an overwrite from what toJson wrote; one naming neither yields id 0. */
        static Overwrite fromJson(const QJsonObject& o) {
            Overwrite w;
            w.member = o.contains("userId");
            w.id     = o[w.member ? "userId" : "roleId"].toString().toULongLong();
            w.allow  = o["allow"].toString().toULongLong() & kChannelPermissions;
            w.deny   = o["deny"].toString().toULongLong() & kChannelPermissions & ~w.allow;
            w.required = !w.member && w.id != kEveryoneRoleId && o["required"].toBool();
            return w;
        }
    };

    /** @brief The entry @p set holds about @p subject's role or member, or an empty one about the same subject. */
    inline Overwrite entryFor(const QVector<Overwrite>& set, const Overwrite& subject) {
        for (const Overwrite& w : set)
            if (w.sameSubject(subject)) return w;

        Overwrite none;
        none.id = subject.id;
        none.member = subject.member;
        return none;
    }

    /** @brief @p set with @p entry in place of what it said about the same subject; an entry saying nothing removes it. */
    inline QVector<Overwrite> withEntry(QVector<Overwrite> set, const Overwrite& entry) {
        set.erase(std::remove_if(set.begin(), set.end(), [&](const Overwrite& w) { return w.sameSubject(entry); }), set.end());
        if (!entry.empty()) set.append(entry);
        return set;
    }

    /** @brief Whether a permission set includes one permission; Administrator counts as every permission. */
    inline bool hasPermission(quint64 permissions, Permission wanted) {
        return (permissions & Administrator) != 0 || (permissions & wanted) != 0;
    }

    /**
     * @brief The permissions a user holds server-wide.
     * The union of every held role and @everyone (@p held may list it or not). Administrator expands to every bit.
     */
    inline quint64 serverPermissions(const QVector<RoleDef>& roles, const QVector<quint64>& held, bool owner) {
        if (owner) return kAllPermissions;
        quint64 out = 0;
        for (const RoleDef& r : roles)
            if (!r.divider && (r.isEveryone() || held.contains(r.id))) out |= r.permissions;
        return (out & Administrator) ? kAllPermissions : out;
    }

    /**
     * @brief The permissions a user holds in one channel, or in a category.
     * Administrators and the owner keep the server-wide set. Else a required role not held leaves no channel bit; otherwise
     * @everyone's deny then allow, all held roles' denies then allows, then the user's own (@p userId, 0 for none).
     * @p overwrites: the category's set for a synced channel, else the channel's own. Only channel-scoped bits change.
     */
    inline quint64 channelPermissions(const QVector<RoleDef>& roles, const QVector<quint64>& held, bool owner,
                                      quint64 userId, const QVector<Overwrite>& overwrites) {
        const quint64 base = serverPermissions(roles, held, owner);
        if (base & Administrator) return base;
        for (const Overwrite& w : overwrites)
            if (w.required && !held.contains(w.id)) return base & ~kChannelPermissions;

        quint64 everyoneAllow = 0, everyoneDeny = 0;
        quint64 rolesAllow = 0, rolesDeny = 0;
        quint64 ownAllow = 0, ownDeny = 0;
        for (const Overwrite& w : overwrites) {
            if (w.member) {
                if (userId != 0 && w.id == userId) { ownAllow = w.allow; ownDeny = w.deny; }
            } else if (w.id == kEveryoneRoleId) {
                everyoneAllow = w.allow;
                everyoneDeny = w.deny;
            } else if (held.contains(w.id)) {
                rolesAllow |= w.allow;
                rolesDeny  |= w.deny;
            }
        }

        quint64 out = base;
        out &= ~(everyoneDeny & kChannelPermissions);
        out |=  (everyoneAllow & kChannelPermissions);

        out &= ~(rolesDeny & kChannelPermissions);
        out |=  (rolesAllow & kChannelPermissions);

        out &= ~(ownDeny & kChannelPermissions);
        out |=  (ownAllow & kChannelPermissions);
        return out;
    }

    /**
     * @brief The position of the highest role a user holds.
     * kOwnerPosition for the owner, kEveryonePosition if none. Self-assignable roles count for nothing: anyone may pick
     * one, so holding it must not put anyone beyond a moderator's reach.
     */
    inline int topPosition(const QVector<RoleDef>& roles, const QVector<quint64>& held, bool owner) {
        if (owner) return kOwnerPosition;
        int top = kEveryonePosition;
        for (const RoleDef& r : roles)
            if (!r.divider && !r.selfAssignable && held.contains(r.id) && r.position > top) top = r.position;
        return top;
    }

    /** @brief The @everyone role as a fresh server has it. */
    inline RoleDef everyoneRole() {
        RoleDef r;
        r.id = kEveryoneRoleId;
        r.name = QStringLiteral("@everyone");
        r.position = kEveryonePosition;
        r.permissions = kEveryoneDefault;
        return r;
    }

    /** @brief The highest role a user holds, for colour and grouping; an @everyone-shaped default if none. */
    inline RoleDef topRole(const QVector<RoleDef>& roles, const QVector<quint64>& held, bool owner) {
        // Nothing else held: the list's own @everyone row if any, so its name and permissions are the server's.
        RoleDef best = everyoneRole();
        bool any = false;
        for (const RoleDef& r : roles) {
            if (owner && r.isOwner()) return r;
            if (r.isEveryone()) { if (!any) best = r; continue; }
            if (r.divider) continue;
            if (held.contains(r.id) && (!any || r.position > best.position)) { best = r; any = true; }
        }
        return best;
    }

    /** @brief The colour of the highest coloured role held (the owner holds the owner role); 0 for none. */
    inline quint32 topRoleColor(const QVector<RoleDef>& roles, const QVector<quint64>& held) {
        const RoleDef* best = nullptr;
        for (const RoleDef& r : roles)
            if (r.color && (held.contains(r.id) || (r.isOwner() && held.contains(kOwnerRoleId))) && (!best || r.position > best->position)) best = &r;
        return best ? best->color : 0;
    }

    /** @brief Whether one user may act on another by rank: the owner acts on anyone and nobody acts on the owner; else strictly higher top role. */
    inline bool canTarget(int actorTop, bool actorOwner, int targetTop, bool targetOwner) {
        if (targetOwner) return false;
        if (actorOwner) return true;
        return actorTop > targetTop;
    }

    /**
     * @brief Whether a user may manage, assign or reorder a given role.
     * Only roles strictly below their own top, never the owner role. @everyone keeps its identity; its permissions are managed separately.
     */
    inline bool canManageRole(int actorTop, bool actorOwner, const RoleDef& role) {
        if (role.isOwner()) return false;
        if (actorOwner) return true;
        return role.position < actorTop;
    }

    /**
     * @brief Whether a user may grant a set of permissions.
     * Only what they hold, so nobody hands out through a role what they could not do directly. Administrators grant anything.
     */
    inline bool canGrant(quint64 actorPermissions, quint64 granted) {
        if (actorPermissions & Administrator) return true;
        return (granted & ~actorPermissions) == 0;
    }

    /** @brief Whether a character is the kind a name is drawn out with into a line: dashes, lines, bars, dots and spaces. */
    inline bool isDividerStroke(QChar c) {
        if (c.isSpace()) return true;

        // Box drawing (U+2500 to U+257F) and the general punctuation dashes and bullets.
        const char16_t u = c.unicode();
        if ((u >= 0x2500 && u <= 0x257F) || (u >= 0x2010 && u <= 0x2015) || u == 0x2022 || u == 0x00B7 || u == 0x2219) return true;

        static const QString kStrokes = QStringLiteral("-_=~*+.:|/\\<>[](){}#");
        return kStrokes.contains(c);
    }

    /** @brief The words of a divider-style role name without the lines around them: "-----| ABOUT |-----" gives "ABOUT", only lines give empty. */
    inline QString dividerNameFrom(const QString& name) {
        int from = 0, to = name.size();
        while (from < to && isDividerStroke(name.at(from))) ++from;
        while (to > from && isDividerStroke(name.at(to - 1))) --to;
        return name.mid(from, to - from).simplified();
    }

    /** @brief Whether a plain role looks like a divider: no permissions, a name mostly of lines around a word or two. Only a suggestion. */
    inline bool looksLikeDivider(const RoleDef& role) {
        if (role.divider || role.isBuiltin() || role.permissions != 0) return false;

        int strokes = 0;
        for (const QChar c : role.name)
            if (isDividerStroke(c) && !c.isSpace()) ++strokes;

        const QString words = dividerNameFrom(role.name);
        return strokes >= 3 && !words.isEmpty() && words.size() * 2 <= role.name.size();
    }

    /** @brief Whether a role may be given to a member at all. @return false for @everyone, the owner role and dividers. */
    inline bool isAssignable(const RoleDef& role) {
        return !role.isBuiltin() && !role.divider;
    }

    /** @brief A moderation action one user can take against another. */
    enum class UserAction : quint8 {
        Kick,        ///< Disconnect the target.
        Ban,         ///< Deactivate the account and disconnect it.
        Unban,       ///< Reactivate a banned account.
        Delete,      ///< Remove the account entirely.
        AddRole,     ///< Give the target a role.
        RemoveRole,  ///< Take a role away.
        Timeout,     ///< Stop the target from writing anywhere until a time.
        EndTimeout,  ///< Lift a time-out before it ends.
        Unknown      ///< Unrecognised, always refused.
    };

    /** @brief Parses a lowercase action name from a request; UserAction::Unknown if none matches. */
    inline UserAction userActionFromString(const QString& s) {
        if (s == "kick") return UserAction::Kick;
        if (s == "ban") return UserAction::Ban;
        if (s == "unban") return UserAction::Unban;
        if (s == "delete") return UserAction::Delete;
        if (s == "add_role") return UserAction::AddRole;
        if (s == "remove_role") return UserAction::RemoveRole;
        if (s == "timeout") return UserAction::Timeout;
        if (s == "end_timeout") return UserAction::EndTimeout;
        return UserAction::Unknown;
    }

    /** @brief Formats an action for a request. @return Its name, lowercase. */
    inline QString userActionToString(UserAction a) {
        switch (a) {
            case UserAction::Kick:       return "kick";
            case UserAction::Ban:        return "ban";
            case UserAction::Unban:      return "unban";
            case UserAction::Delete:     return "delete";
            case UserAction::AddRole:    return "add_role";
            case UserAction::RemoveRole: return "remove_role";
            case UserAction::Timeout:    return "timeout";
            case UserAction::EndTimeout: return "end_timeout";
            case UserAction::Unknown:    break;
        }
        return "unknown";
    }

    /** @brief The permission an action needs. @return The permission, or 0 for an unknown action. */
    inline quint64 permissionFor(UserAction a) {
        switch (a) {
            case UserAction::Kick:       return KickMembers;
            case UserAction::Ban:
            case UserAction::Unban:      return BanMembers;
            case UserAction::Delete:     return DeleteAccounts;
            case UserAction::AddRole:
            case UserAction::RemoveRole: return ManageRoles;
            case UserAction::Timeout:
            case UserAction::EndTimeout: return TimeoutMembers;
            case UserAction::Unknown:    break;
        }
        return 0;
    }

    /** @brief Whether an action must not be self-targeted, since it would lock you out. */
    inline bool isSelfLockoutAction(UserAction a) {
        switch (a) {
            case UserAction::Kick:
            case UserAction::Ban:
            case UserAction::Delete:
            case UserAction::Timeout:
                return true;
            default:
                return false;
        }
    }

    /** @brief Whether an action needs the actor to outrank the target; adding or removing a role is bounded by the role's position instead. */
    inline bool actionNeedsRank(UserAction a) {
        return a == UserAction::Kick || a == UserAction::Ban || a == UserAction::Unban || a == UserAction::Delete
            || a == UserAction::Timeout || a == UserAction::EndTimeout;
    }

    /** @brief Every permission, in the order a settings page lists them. @return The bits, server-wide first. */
    inline QVector<Permission> allPermissions() {
        return { Administrator, ManageRoles, ManageChannels, ManagePermissions, CreateInvites,
                 KickMembers, BanMembers, TimeoutMembers, DeleteAccounts, ViewAccountIds, ViewAuditLog, ManageExpressions,
                 ManageReflexes,
                 ViewChannel, SendMessages, AttachFiles, MentionEveryone, ManageMessages, ManagePublicThreads,
                 ManagePrivateThreads, PinMessages,
                 CreateAnnouncements, ManageAnnouncements, CreateForumPosts, ManageForumPosts, CreateListItems,
                 ManageListItems, CreatePages, ManagePages, CreateMedia, ManageMedia, CreateEvents, ManageEvents,
                 Connect, Speak, UseVoiceActivity, Whisper, Broadcast, PrioritySpeaker, CreateRooms, MoveMembers,
                 MuteMembers, DeafenMembers, ShareScreen, Camera };
    }

    /** @brief A stable key for a permission, for storage, logs and translation lookups. @return A short lowercase name. */
    inline QString permissionKey(Permission p) {
        switch (p) {
            case Administrator:     return "administrator";
            case ManageRoles:       return "manage_roles";
            case ManageChannels:    return "manage_channels";
            case ManagePermissions: return "manage_permissions";
            case CreateInvites:     return "create_invites";
            case KickMembers:       return "kick_members";
            case BanMembers:        return "ban_members";
            case DeleteAccounts:    return "delete_accounts";
            case ViewAccountIds:    return "view_account_ids";
            case ViewAuditLog:      return "view_audit_log";
            case ManageExpressions: return "manage_expressions";
            case TimeoutMembers:    return "timeout_members";
            case ManageReflexes:    return "manage_reflexes";
            case ViewChannel:       return "view_channel";
            case SendMessages:      return "send_messages";
            case AttachFiles:       return "attach_files";
            case MentionEveryone:   return "mention_everyone";
            case ManageMessages:    return "manage_messages";
            case PinMessages:       return "pin_messages";
            case CreateEvents:        return "create_events";
            case ManageEvents:        return "manage_events";
            case CreateAnnouncements: return "create_announcements";
            case ManageAnnouncements: return "manage_announcements";
            case CreateForumPosts:    return "create_forum_posts";
            case ManageForumPosts:    return "manage_forum_posts";
            case CreateListItems:     return "create_list_items";
            case ManageListItems:     return "manage_list_items";
            case CreatePages:         return "create_pages";
            case ManagePages:         return "manage_pages";
            case CreateMedia:         return "create_media";
            case ManageMedia:         return "manage_media";
            case Connect:             return "connect";
            case Speak:               return "speak";
            case UseVoiceActivity:    return "use_voice_activity";
            case Whisper:             return "whisper";
            case Broadcast:           return "broadcast";
            case PrioritySpeaker:     return "priority_speaker";
            case CreateRooms:         return "create_rooms";
            case MoveMembers:         return "move_members";
            case MuteMembers:         return "mute_members";
            case DeafenMembers:       return "deafen_members";
            case ShareScreen:         return "share_screen";
            case Camera:              return "camera";
            case ManagePublicThreads: return "manage_public_threads";
            case ManagePrivateThreads: return "manage_private_threads";
        }
        return "unknown";
    }

    /** @brief Parses a permission key. @return The bit, or 0 for an unknown key. */
    inline quint64 permissionFromKey(const QString& key) {
        for (Permission p : allPermissions())
            if (permissionKey(p) == key) return p;
        return 0;
    }

    /** @brief The owner role: every permission, above every role, never assigned. There is one owner, made on first run. */
    inline RoleDef ownerRole() {
        RoleDef r;
        r.id = kOwnerRoleId;
        r.name = QStringLiteral("Owner");
        r.color = 0xE8B923;
        r.position = kOwnerPosition;
        r.permissions = kAllPermissions;
        r.hoist = true;
        return r;
    }
}
