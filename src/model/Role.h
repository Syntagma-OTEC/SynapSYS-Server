/**
 * @file Role.h
 * @brief Roles, permissions, and how they combine into what a user may do.
 * @author SashexSRB
 *
 * The single source of truth for "who can do what". The server includes it
 * to enforce and the client to decide what to offer, so the two cannot drift
 * apart. Everything here is pure: it takes the roles a user holds and the
 * overwrites a channel carries, and answers. Loading and storing them is the
 * server's business, and the client gets them over the wire.
 *
 * How it works:
 *
 *  - Every role carries a set of permissions and a position. A user's
 *    server-wide permissions are the union of their roles' permissions and
 *    the @everyone role's, which every user holds.
 *  - A category may overwrite the channel-scoped permissions per role or
 *    per member: allow some, deny some. Its channels are synced with it and
 *    follow its overwrites, or hold a set of their own instead: a channel
 *    that is changed takes a copy of its category's set first. One set
 *    applies to a channel, never two on top of each other.
 *  - Within the set: @everyone's deny, then its allow, then every held
 *    role's deny, then every held role's allow, then the member's own deny
 *    and allow. An allow on one held role beats a deny on another, whatever
 *    their order; the member's own entry beats both.
 *  - Administrator grants everything and is not subject to overwrites.
 *  - The owner holds everything, outranks every role, and can be neither
 *    targeted nor assigned: there is exactly one, made when the server first
 *    runs.
 *  - Hierarchy: a user acts on another only from a strictly higher top role;
 *    a user manages, assigns and reorders only roles below their own top;
 *    and grants only permissions they hold themselves, unless they are an
 *    administrator.
 *  - A divider is a row among the roles that only names the ones below it,
 *    down to the next divider, on member cards. It holds no permissions,
 *    no colour and no place in the member list, and nobody holds it.
 *  - A self-assignable role is one members pick for themselves in a Roles
 *    channel. It allows only everyday things (kEverydayPermissions), on
 *    itself and in every overwrite, and gives no rank: who holds it is
 *    neither above nor below anyone for having picked it.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <algorithm>

namespace synapsys::model {

    /**
     * @enum Permission
     * @brief One thing a role may allow. Combined as a bitmask in a quint64.
     *
     * The low bits are server-wide; the bits from 16 up are channel-scoped
     * and are the only ones an overwrite may touch.
     */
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
        AttachFiles       = 1ull << 18,  ///< Send images in it.
        MentionEveryone   = 1ull << 19,  ///< Ping @everyone and @here in it.
        ManageMessages    = 1ull << 20,  ///< Delete and move other people's messages in it.
        PinMessages       = 1ull << 21,  ///< Pin and unpin messages in it.
        // Bit 22 was "Create posts", for every kind of item at once, before
        // each kind had a pair of its own. It is never used again.

        // What a channel holds besides messages: one pair per kind. Create starts one;
        // Manage changes, deletes or settles other people's. Replies and comments in
        // their threads are messages, and Manage Messages' as any are.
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

        // Voice and streaming channels (Phase 14). Each means something only in
        // the kinds of call channel callPermissionsIn() gives it to.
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
        ShareScreen         = 1ull << 45,  ///< Show a screen or a window in a streaming channel.
        Camera              = 1ull << 46,  ///< Show one's camera in a streaming channel.

        // Threads (Phase 15i): moderating them, apart from their messages.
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

    /**
     * @brief What the @everyone role starts out with: reading and writing messages, and talking in calls.
     *
     * No content: what each kind of channel holds besides messages is for the
     * roles the server's administration gives it to. Calls likewise keep
     * screens, cameras and the louder ways of talking for roles.
     */
    inline constexpr quint64 kEveryoneDefault = ViewChannel | SendMessages | AttachFiles | Connect | Speak
                                              | UseVoiceActivity;

    /**
     * @brief Permissions the @everyone role may never be given.
     *
     * Each of these lets a holder change who holds what, or see what only
     * a few should (account ids, the audit log); on a role every account
     * has, that is the same as having no roles at all.
     */
    inline constexpr quint64 kNeverOnEveryone = Administrator | ManageRoles | ManagePermissions | DeleteAccounts
                                              | ManageChannels | KickMembers | BanMembers | ViewAccountIds | ViewAuditLog
                                              | TimeoutMembers | ManageReflexes;

    /**
     * @brief What a lock takes from a member in a channel: everything that adds to it.
     *
     * Reading stays, and so does what a moderator does to others' things
     * (Manage Messages and the Manage content bits), so they can clean up
     * while it lasts. Reactions, votes and answers are View-gated; the
     * server stops those separately for a locked channel.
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

    /**
     * @brief Whether a slow mode length is one the settings offer.
     * @param seconds The length; 0 is off.
     * @return true for 0 and the fixed choices up to six hours.
     */
    inline bool isSlowModeChoice(int seconds) {
        static constexpr int kChoices[] = { 0, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600 };
        for (int c : kChoices)
            if (c == seconds) return true;
        return false;
    }

    /**
     * @brief Applies a time-out and a lock to what someone may do.
     *
     * The one place both are decided, on the server for every request and
     * in the channel tree the client draws its controls from. Administrator
     * and the owner are never restricted: nobody can lock them out of
     * undoing a mistake.
     *
     * @param perms What their roles and the overwrites allow.
     * @param owner Whether they own the server.
     * @param timedOut Whether they are timed out now.
     * @param lockedOut Whether the channel is locked now and none of their roles is exempt.
     * @return What is left.
     */
    inline quint64 restricted(quint64 perms, bool owner, bool timedOut, bool lockedOut) {
        if (owner || (perms & Administrator)) return perms;
        if (timedOut) perms &= kTimedOutKeeps;
        if (lockedOut) perms &= ~kLockedOut;
        return perms;
    }

    /**
     * @brief What a self-assignable role may allow, on itself and in any overwrite: seeing, writing, talking, showing.
     *
     * Nothing that acts on others, pings many or hands out items: a role
     * anyone may take must not let anyone do more than an ordinary member.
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

    /**
     * @struct RoleDef
     * @brief One role as it is stored, sent and shown.
     */
    struct RoleDef {
        quint64 id = 0;             ///< Snowflake, or one of the fixed ids above.
        QString name;               ///< Shown on pills and in lists; unique.
        quint32 color = 0;          ///< 0xRRGGBB, or 0 for the theme's own colour.
        int     position = 0;       ///< Higher outranks lower.
        quint64 permissions = 0;    ///< What holding it allows.
        bool    hoist = false;      ///< Whether its holders get a section of their own in the member list.
        bool    mentionable = false;///< Reserved: whether anyone may ping the role.
        bool    divider = false;    ///< A heading for the roles below it, never held; see the file comment.
        bool    selfAssignable = false; ///< Members may pick it in a Roles channel; see the file comment.

        /** @return Whether this is the @everyone role. */
        bool isEveryone() const { return id == kEveryoneRoleId; }

        /** @return Whether this is the owner role. */
        bool isOwner() const { return id == kOwnerRoleId; }

        /** @return Whether the role is one the server made and nobody deletes. */
        bool isBuiltin() const { return isEveryone() || isOwner(); }

        /**
         * @brief Serialises the role for transport.
         * @return The role as JSON; ids and bitmasks as decimal strings, since JSON numbers lose 64 bits.
         */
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

        /**
         * @brief Rebuilds a role from what toJson wrote.
         * @param o The JSON.
         * @return The role; an unparsable id yields id 0.
         */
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

    /**
     * @struct Overwrite
     * @brief What a channel or category says about one role or one member, on top of the roles.
     */
    struct Overwrite {
        quint64 id = 0;         ///< The role, or the member's account when member is set.
        quint64 allow = 0;      ///< Channel permissions granted here whatever the roles say.
        quint64 deny = 0;       ///< Channel permissions taken away here whatever the roles say.
        bool    member = false; ///< Whether id names a member rather than a role. Last, so { role, allow, deny } still reads as before.

        /** @return Whether this is about @everyone. */
        bool isEveryone() const { return !member && id == kEveryoneRoleId; }

        /** @return Whether this and @p other are about the same role or member. */
        bool sameSubject(const Overwrite& other) const { return member == other.member && id == other.id; }

        /** @brief Serialises the overwrite: a role by "roleId", a member by "userId". */
        QJsonObject toJson() const {
            return QJsonObject{ {member ? "userId" : "roleId", QString::number(id)},
                                {"allow", QString::number(allow)},
                                {"deny",  QString::number(deny)} };
        }

        /** @brief Rebuilds an overwrite from what toJson wrote; one naming neither yields id 0. */
        static Overwrite fromJson(const QJsonObject& o) {
            Overwrite w;
            w.member = o.contains("userId");
            w.id     = o[w.member ? "userId" : "roleId"].toString().toULongLong();
            w.allow  = o["allow"].toString().toULongLong() & kChannelPermissions;
            w.deny   = o["deny"].toString().toULongLong() & kChannelPermissions & ~w.allow;
            return w;
        }
    };

    /**
     * @brief The entry a set holds about one role or member.
     * @param set The overwrites.
     * @param subject Any overwrite about the role or member wanted.
     * @return The entry, or an empty one about the same subject.
     */
    inline Overwrite entryFor(const QVector<Overwrite>& set, const Overwrite& subject) {
        for (const Overwrite& w : set)
            if (w.sameSubject(subject)) return w;

        Overwrite none;
        none.id = subject.id;
        none.member = subject.member;
        return none;
    }

    /**
     * @brief A set with one entry put in, replacing what it said about the same subject.
     * @param set The overwrites.
     * @param entry The new entry; with nothing allowed or denied, the subject's entry goes.
     * @return The changed set.
     */
    inline QVector<Overwrite> withEntry(QVector<Overwrite> set, const Overwrite& entry) {
        set.erase(std::remove_if(set.begin(), set.end(), [&](const Overwrite& w) { return w.sameSubject(entry); }), set.end());
        if (entry.allow != 0 || entry.deny != 0) set.append(entry);
        return set;
    }

    /**
     * @brief Whether a permission set includes one permission.
     *
     * Administrator counts as every permission, which is what makes it one.
     *
     * @param permissions The set, as computed below.
     * @param wanted The permission asked about.
     * @return true if it is held.
     */
    inline bool hasPermission(quint64 permissions, Permission wanted) {
        return (permissions & Administrator) != 0 || (permissions & wanted) != 0;
    }

    /**
     * @brief The permissions a user holds server-wide.
     *
     * The union of every role they hold and of @everyone. Administrator
     * expands to everything so that callers can test bits without knowing.
     *
     * @param roles Every role there is.
     * @param held Ids of the roles the user holds, @everyone included or not.
     * @param owner Whether the user is the owner.
     * @return The permission set.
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
     *
     * Starts from the server-wide set. Administrators and the owner keep it
     * whole: overwrites do not apply to them. For everyone else the one set
     * that applies there is laid on in a single pass: @everyone's deny, its
     * allow, the denies of every held role together, their allows together,
     * and last the user's own deny and allow. Only channel-scoped bits are
     * ever changed.
     *
     * @param roles Every role there is.
     * @param held Ids of the roles the user holds.
     * @param owner Whether the user is the owner.
     * @param userId The user, for an entry about them as a member; 0 for none.
     * @param overwrites The set that applies: the category's for a synced channel, else the channel's own.
     * @return The permission set there.
     */
    inline quint64 channelPermissions(const QVector<RoleDef>& roles, const QVector<quint64>& held, bool owner,
                                      quint64 userId, const QVector<Overwrite>& overwrites) {
        const quint64 base = serverPermissions(roles, held, owner);
        if (base & Administrator) return base;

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
     * @param roles Every role there is.
     * @param held Ids of the roles the user holds.
     * @param owner Whether the user is the owner.
     * @return kOwnerPosition for the owner, otherwise the highest held position, kEveryonePosition if none.
     *
     * A self-assignable role counts for nothing here: anyone may pick it, so
     * holding it must not put anyone beyond the reach of a moderator.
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
        // @everyone when nothing else is held: the list's own row if it has
        // one, so its name and permissions are the server's, else the default.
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

    /**
     * @brief Whether one user may act on another on hierarchy grounds.
     *
     * The owner may act on anyone but is acted on by nobody. Otherwise the
     * actor's top role must be strictly above the target's.
     *
     * @param actorTop The actor's top position.
     * @param actorOwner Whether the actor is the owner.
     * @param targetTop The target's top position.
     * @param targetOwner Whether the target is the owner.
     * @return true if the action may proceed on privilege grounds.
     */
    inline bool canTarget(int actorTop, bool actorOwner, int targetTop, bool targetOwner) {
        if (targetOwner) return false;
        if (actorOwner) return true;
        return actorTop > targetTop;
    }

    /**
     * @brief Whether a user may manage, assign or reorder a given role.
     *
     * Only roles strictly below their own top, never the owner role, and
     * never @everyone's identity (its permissions are managed separately).
     *
     * @param actorTop The actor's top position.
     * @param actorOwner Whether the actor is the owner.
     * @param role The role in question.
     * @return true if the role is within reach.
     */
    inline bool canManageRole(int actorTop, bool actorOwner, const RoleDef& role) {
        if (role.isOwner()) return false;
        if (actorOwner) return true;
        return role.position < actorTop;
    }

    /**
     * @brief Whether a user may grant a set of permissions.
     *
     * Only what they hold themselves, so nobody can hand out through a role
     * what they could not do directly. Administrators may grant anything.
     *
     * @param actorPermissions What the actor holds.
     * @param granted The permissions being put on a role or an overwrite.
     * @return true if every granted bit is held.
     */
    inline bool canGrant(quint64 actorPermissions, quint64 granted) {
        if (actorPermissions & Administrator) return true;
        return (granted & ~actorPermissions) == 0;
    }

    /**
     * @brief Whether a character is the kind a name is drawn out with into a line.
     * @param c The character.
     * @return true for dashes, lines, bars, dots and the like, and spaces.
     */
    inline bool isDividerStroke(QChar c) {
        if (c.isSpace()) return true;

        // Box drawing (U+2500 to U+257F) and the general punctuation dashes and bullets.
        const char16_t u = c.unicode();
        if ((u >= 0x2500 && u <= 0x257F) || (u >= 0x2010 && u <= 0x2015) || u == 0x2022 || u == 0x00B7 || u == 0x2219) return true;

        static const QString kStrokes = QStringLiteral("-_=~*+.:|/\\<>[](){}#");
        return kStrokes.contains(c);
    }

    /**
     * @brief The name a divider made from a role would have: the words, without the lines around them.
     * @param name The role's name, e.g. "-----| ABOUT |-----".
     * @return "ABOUT", or empty when nothing but lines is left.
     */
    inline QString dividerNameFrom(const QString& name) {
        int from = 0, to = name.size();
        while (from < to && isDividerStroke(name.at(from))) ++from;
        while (to > from && isDividerStroke(name.at(to - 1))) --to;
        return name.mid(from, to - from).simplified();
    }

    /**
     * @brief Whether a role is one made to look like a divider before dividers existed.
     *
     * Such roles hold no permissions, and their names are mostly lines
     * drawn around a word or two. Only a suggestion: nothing is changed
     * without the user asking.
     *
     * @param role The role.
     * @return true if turning it into a divider would lose nothing and keep its meaning.
     */
    inline bool looksLikeDivider(const RoleDef& role) {
        if (role.divider || role.isBuiltin() || role.permissions != 0) return false;

        int strokes = 0;
        for (const QChar c : role.name)
            if (isDividerStroke(c) && !c.isSpace()) ++strokes;

        const QString words = dividerNameFrom(role.name);
        return strokes >= 3 && !words.isEmpty() && words.size() * 2 <= role.name.size();
    }

    /**
     * @brief Whether a role may be given to a member at all.
     * @param role The role.
     * @return false for @everyone, the owner role and dividers.
     */
    inline bool isAssignable(const RoleDef& role) {
        return !role.isBuiltin() && !role.divider;
    }

    /**
     * @enum UserAction
     * @brief A moderation action one user can take against another.
     */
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

    /**
     * @brief Parses an action name from a request.
     * @param s Action name, lowercase.
     * @return The matching action, or UserAction::Unknown.
     */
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

    /**
     * @brief Formats an action for a request.
     * @param a The action.
     * @return Its name, lowercase.
     */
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

    /**
     * @brief The permission an action needs.
     * @param a The action.
     * @return The permission, or 0 for an unknown action.
     */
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

    /**
     * @brief Whether performing this on yourself would lock you out.
     * @param a The action.
     * @return true for actions that must not be self-targeted.
     */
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

    /**
     * @brief Whether an action needs the actor to outrank the target.
     *
     * Adding or removing a role is bounded by the role's position instead,
     * so a role manager can give a role to anyone below the role.
     *
     * @param a The action.
     * @return true if canTarget applies.
     */
    inline bool actionNeedsRank(UserAction a) {
        return a == UserAction::Kick || a == UserAction::Ban || a == UserAction::Unban || a == UserAction::Delete
            || a == UserAction::Timeout || a == UserAction::EndTimeout;
    }

    /**
     * @brief Every permission, in the order a settings page lists them.
     * @return The bits, server-wide first.
     */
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

    /**
     * @brief A stable key for a permission, for storage, logs and translation lookups.
     * @param p The permission.
     * @return A short lowercase name.
     */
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

    /**
     * @brief Parses a permission key.
     * @param key As permissionKey wrote it.
     * @return The bit, or 0 for an unknown key.
     */
    inline quint64 permissionFromKey(const QString& key) {
        for (Permission p : allPermissions())
            if (permissionKey(p) == key) return p;
        return 0;
    }

    /**
     * @brief The owner role.
     * @return The role.
     */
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
