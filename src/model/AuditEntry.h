/**
 * @file AuditEntry.h
 * @brief One thing done to the server, by whom and to what, for the audit log.
 * @author SashexSRB
 *
 * An entry names people by user id only. Usernames are sealed at rest and an
 * entry is not, so a name is looked up when the log is read, never written
 * into it; an account that is gone simply has no name any more. Nothing
 * secret goes in: no invite codes, no passwords, no addresses, no message
 * text. Channel and role names do, as they were at the time, since the
 * thing named may be gone by the time anyone reads about it.
 */

#pragma once

#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <cstdint>

namespace synapsys::model {

    /** @brief What kind of thing an entry is about. Stored as its number. */
    enum class AuditTarget : int {
        None     = 0, ///< Nothing in particular, as for a reorder.
        User     = 1, ///< An account.
        Role     = 2, ///< A role.
        Channel  = 3, ///< A channel.
        Category = 4, ///< A category.
        Invite   = 5, ///< An invite code, never named.
    };

    /**
     * @brief The actor of what the server console does.
     *
     * No account has this id: user ids are snowflakes, far larger. Kept apart
     * from 0, which an entry's actor becomes when the account is forgotten,
     * and from 1, which is User::kDeletedUserId on kept messages, so neither
     * ever reads as the console.
     */
    inline constexpr uint64_t kAuditConsole = 2;

    /** @brief One recorded action. */
    struct AuditEntry {
        uint64_t    id = 0;        ///< Snowflake, so newer entries sort higher.
        QDateTime   at;            ///< When, in UTC.
        uint64_t    actorId = 0;   ///< Who did it; kAuditConsole for the server console, 0 for an account since forgotten.
        uint64_t    actorAlias = 0; ///< For a forgotten actor: one random number per forgotten account, so its entries still read as one.
        QString     action;        ///< An auditKey(), or a key an older server stored.
        AuditTarget targetKind = AuditTarget::None; ///< What it was done to.
        uint64_t    targetId = 0;  ///< Its id; 0 when there is none or it was forgotten.
        QJsonObject details;       ///< What changed; each action's fields are listed where it is recorded.
    };

    /** @brief Which entries a reader asked for. */
    struct AuditQuery {
        uint64_t    before = 0;  ///< Only entries older than this one; 0 for the newest.
        int         limit = 50;  ///< How many at most.
        QStringList actions;     ///< Only these actions; empty for all.
        uint64_t    actorId = 0; ///< Only what this account did; 0 for anyone.
    };

    /** @brief Every action as X(name, key), in the stored order. Append only: stored entries name them by key. */
#define SYNAPSYS_AUDIT_ACTIONS(X) \
    /* Members */ \
    X(MemberRegister, "member.register") X(MemberKick, "member.kick") X(MemberBan, "member.ban") \
    X(MemberUnban, "member.unban") X(MemberDelete, "member.delete") X(MemberSelfDelete, "member.self_delete") \
    X(MemberRoleAdd, "member.role_add") X(MemberRoleRemove, "member.role_remove") X(MemberOwner, "member.owner") \
    X(MemberForcePassword, "member.force_password") X(MemberRecover, "member.recover") \
    X(MemberTimeout, "member.timeout") X(MemberTimeoutEnd, "member.timeout_end") \
    /* Members in calls, by a moderator */ \
    X(MemberCallMute, "member.call_mute") X(MemberCallUnmute, "member.call_unmute") \
    X(MemberCallDeafen, "member.call_deafen") X(MemberCallUndeafen, "member.call_undeafen") \
    X(MemberCallDisconnect, "member.call_disconnect") X(MemberCallStopStream, "member.call_stop_stream") \
    X(MemberCallMove, "member.call_move") X(MemberCallStageUp, "member.call_stage_up") \
    X(MemberCallStageDown, "member.call_stage_down") X(MemberCallLowerHand, "member.call_lower_hand") \
    /* The account's own devices, backup codes and synced history */ \
    X(DeviceList, "device.list") /* A new list (details: version, added and removed as counts). */ \
    X(DeviceReset, "device.reset") \
    X(DeviceRemoved, "device.removed") /* A device the list no longer holds (details: version). */ \
    /* Added once by a backup code's admit token (details: version, removed: 0 or 1). */ \
    X(DeviceRecovered, "device.recovered") \
    X(CodesOpened, "codes.opened") /* A backup code spent to open its wrap, the password kept (details: left). */ \
    X(SyncEnabled, "sync.enabled") X(SyncDisabled, "sync.disabled") \
    /* Roles, and roles members picked or dropped themselves */ \
    X(RoleCreate, "role.create") X(RoleUpdate, "role.update") X(RoleDelete, "role.delete") \
    X(RoleReorder, "role.reorder") \
    X(PickAdd, "pick.add") /* Many: a group of their own, left out of the whole log unless asked for. */ \
    X(PickDrop, "pick.drop") \
    /* Channels, categories and threads */ \
    X(CategoryCreate, "category.create") X(CategoryRename, "category.rename") X(CategoryDelete, "category.delete") \
    X(ChannelCreate, "channel.create") X(ChannelRename, "channel.rename") X(ChannelDelete, "channel.delete") \
    /* Written by servers that had a default channel; kept so their entries still read and filter. */ \
    X(ChannelDefault, "channel.default") \
    X(ChannelMove, "channel.move") X(ChannelReorder, "channel.reorder") X(ChannelRules, "channel.rules") \
    X(ChannelForum, "channel.forum") X(ChannelList, "channel.list") \
    /* A list template applied; the next two keep or remove one. */ \
    X(ChannelListTemplateApply, "channel.list_template_apply") \
    X(ListTemplateSave, "channel.list_template_save") X(ListTemplateDelete, "channel.list_template_delete") \
    X(ChannelSlowMode, "channel.slowmode") X(ChannelLock, "channel.lock") X(ChannelUnlock, "channel.unlock") \
    /* A reflex-made channel handed to the administrators: no reflex may delete or lock it any more. */ \
    X(ChannelTakeOver, "channel.takeover") \
    X(ChannelRolesPage, "channel.roles_page") /* A Roles channel's page saved: its groups and the roles in them. */ \
    X(ThreadRename, "thread.rename") X(ThreadDelete, "thread.delete") X(ThreadLock, "thread.lock") \
    X(ThreadUnlock, "thread.unlock") X(ThreadArchive, "thread.archive") X(ThreadUnarchive, "thread.unarchive") \
    X(ThreadToForum, "thread.to_forum") /* A thread copied into a forum post, which it now points to, locked. */ \
    /* A private thread's roles and people changed by a moderator: how many came and went. */ \
    X(ThreadAudience, "thread.audience") \
    /* Voice channels and their rooms, and permission overwrites */ \
    X(ChannelVoiceSettings, "channel.voice_settings") X(ChannelRoomCreate, "channel.room_create") \
    X(ChannelRoomUpdate, "channel.room_update") X(ChannelRoomDelete, "channel.room_delete") \
    X(OverwriteSet, "overwrite.set") X(OverwriteClear, "overwrite.clear") X(OverwriteSync, "overwrite.sync") \
    X(OverwriteDetach, "overwrite.detach") \
    /* Invites */ \
    X(InviteCreate, "invite.create") X(InviteRevoke, "invite.revoke") X(InvitePause, "invite.pause") \
    X(InviteResume, "invite.resume") \
    /* Messages and what is posted: someone else's, by whoever manages them */ \
    X(MessageDelete, "message.delete") X(MessageBulkDelete, "message.bulk_delete") \
    X(MessageBulkMove, "message.bulk_move") X(MessagePin, "message.pin") X(MessageUnpin, "message.unpin") \
    X(MessageCardClose, "message.card_close") X(MessagePageDelete, "message.page_delete") \
    /* A docs page's access rows set; the next two keep or remove a docs template. */ \
    X(MessagePageAccess, "message.page_access") \
    X(MessagePageTemplate, "message.page_template") X(MessagePageTemplateDelete, "message.page_template_delete") \
    X(MessagePageCommentResolve, "message.page_comment_resolve") \
    X(MessagePageCommentReopen, "message.page_comment_reopen") \
    X(MessagePageCommentDelete, "message.page_comment_delete") \
    /* Someone else's announcement post, set to go out later, cancelled. */ \
    X(MessagePostScheduleCancel, "message.post_schedule_cancel") \
    X(MessageItemDelete, "message.item_delete") X(MessageReactionClear, "message.reaction_clear") \
    X(MessageForumSolve, "message.forum_solve") X(MessageForumTags, "message.forum_tags") \
    X(MessageForumLock, "message.forum_lock") X(MessageForumDuplicate, "message.forum_duplicate") \
    X(MessageForumMerge, "message.forum_merge") X(MessageItemEdit, "message.item_edit") \
    X(MessageAlbumEdit, "message.album_edit") X(MessageAlbumDelete, "message.album_delete") \
    /* Events and availability polls: someone else's */ \
    X(EventEdit, "event.edit") X(EventDelete, "event.delete") X(EventPollClose, "event.poll_close") \
    X(EventPollReplace, "event.poll_replace") \
    /* Settings */ \
    X(SettingsUpdate, "settings.update") X(SettingsTemplateImport, "settings.template_import") \
    X(SettingsServerProfile, "settings.server_profile") \
    /* The anchor's scrub found a part changed outside the server (details: part). */ \
    X(SettingsIntegrityMismatch, "settings.integrity_mismatch") \
    X(SettingsIntegrityAccept, "settings.integrity_accept") \
    /* Server emoji and stickers */ \
    X(ExpressionAdd, "expression.add") X(ExpressionRename, "expression.rename") \
    X(ExpressionDelete, "expression.delete") \
    /* Reflexes: changes, and what they do that is not a member's action */ \
    X(ReflexCreate, "reflex.create") X(ReflexUpdate, "reflex.update") X(ReflexDelete, "reflex.delete") \
    X(ReflexEnable, "reflex.enable") X(ReflexDisable, "reflex.disable") X(ReflexPauseAll, "reflex.pause_all") \
    X(ReflexResumeAll, "reflex.resume_all") X(ReflexPaused, "reflex.paused") X(ReflexPost, "reflex.post") \
    X(ReflexRestore, "reflex.restore") X(ReflexValueCreate, "reflex.value_create") \
    X(ReflexValueUpdate, "reflex.value_update") X(ReflexValueDelete, "reflex.value_delete") \
    X(ReflexValueSet, "reflex.value_set") X(ReflexPress, "reflex.press") X(ReflexStopRun, "reflex.stop_run") \
    X(ReflexRunAgain, "reflex.run_again") X(ReflexRunNow, "reflex.run_now") \
    /* Plexus links: the operator's changes, and what a link did itself as the console (never an address) */ \
    X(PlexusLinkAdd, "plexus.link_add") X(PlexusLinkRemove, "plexus.link_remove") \
    X(PlexusLinkPause, "plexus.link_pause") X(PlexusLinkResume, "plexus.link_resume") \
    X(PlexusLinkAutoPause, "plexus.link_auto_pause") X(PlexusLinkKeyChanged, "plexus.link_key_changed") \
    X(PlexusLinkApprove, "plexus.link_approve") X(PlexusLinkKeyKept, "plexus.link_key_kept") \
    X(PlexusServerBlock, "plexus.server_block") X(PlexusServerUnblock, "plexus.server_unblock") \
    X(PlexusPeerLogForked, "plexus.peer_log_forked") X(PlexusUserBlock, "plexus.user_block") \
    X(PlexusUserUnblock, "plexus.user_unblock") \
    /* Calls across links (counts and flags only, never an address or a name) */ \
    X(PlexusMediaChanged, "plexus.media_changed") \
    X(PlexusCallTicket, "plexus.call_ticket") /* A call this server hosts for a person over a link. */ \
    /* Plexus Hubs: the operator's changes; from hub_role on also a staff member's signed act ("by" in details) */ \
    X(PlexusHubNew, "plexus.hub_new") X(PlexusHubInvite, "plexus.hub_invite") X(PlexusHubAnswer, "plexus.hub_answer") \
    X(PlexusHubWithdraw, "plexus.hub_withdraw") X(PlexusHubRemoveServer, "plexus.hub_remove_server") \
    X(PlexusHubClose, "plexus.hub_close") X(PlexusHubMayJoin, "plexus.hub_may_join") \
    X(PlexusHubChannel, "plexus.hub_channel") X(PlexusHubRole, "plexus.hub_role") X(PlexusHubKick, "plexus.hub_kick") \
    X(PlexusHubBan, "plexus.hub_ban") X(PlexusHubUnban, "plexus.hub_unban") X(PlexusHubRemove, "plexus.hub_remove") \
    /* A hub moderator acted on someone in a hub call hosted here. */ \
    X(PlexusHubCallModerate, "plexus.hub_call_moderate") \
    /* A hub move on the old host or the target (details: hub, name, the other end, the reason). */ \
    X(PlexusHubMoveStart, "plexus.hub_move_start") \
    X(PlexusHubMoveAnswer, "plexus.hub_move_answer") X(PlexusHubMoveDone, "plexus.hub_move_done") \
    X(PlexusHubMoveFailed, "plexus.hub_move_failed")

    /** @brief The actions an entry may record. */
    enum class AuditAction : int {
#define SYNAPSYS_AUDIT_NAME(name, key) name,
        SYNAPSYS_AUDIT_ACTIONS(SYNAPSYS_AUDIT_NAME)
#undef SYNAPSYS_AUDIT_NAME
    };

    namespace detail {
#define SYNAPSYS_AUDIT_KEY(name, key) key,
        inline constexpr const char* kAuditKeys[] = { SYNAPSYS_AUDIT_ACTIONS(SYNAPSYS_AUDIT_KEY) };
#undef SYNAPSYS_AUDIT_KEY
    }

    /** @return The key @p action is stored and shown under. */
    inline QString auditKey(AuditAction action) {
        return QString::fromLatin1(detail::kAuditKeys[static_cast<int>(action)]);
    }

    /** @return Every action's key, in the enum's order. */
    inline const QStringList& auditActions() {
        static const QStringList all = [] {
            QStringList keys;
            for (const char* key : detail::kAuditKeys) keys << QString::fromLatin1(key);
            return keys;
        }();
        return all;
    }

    /** @return The groups a reader may filter by. */
    inline const QStringList& auditGroups() {
        static const QStringList groups = {
            QStringLiteral("members"), QStringLiteral("roles"), QStringLiteral("picks"), QStringLiteral("channels"),
            QStringLiteral("invites"), QStringLiteral("messages"), QStringLiteral("settings"),
            QStringLiteral("expressions"), QStringLiteral("reflexes"),
        };
        return groups;
    }

    /** @return Every action but members' own picks: what the whole log shows, so they do not bury the rest. */
    inline QStringList auditActionsShownByDefault() {
        QStringList out;
        for (const QString& action : auditActions())
            if (!action.startsWith(QLatin1String("pick."))) out << action;
        return out;
    }

    /**
     * @brief The actions in one group.
     * @param group One of auditGroups().
     * @return Its actions; empty for a group that does not exist.
     */
    inline QStringList auditActionsIn(const QString& group) {
        static const QHash<QString, QStringList> prefixes = {
            { QStringLiteral("members"),  { QStringLiteral("member."), QStringLiteral("device."), QStringLiteral("codes."),
                                            QStringLiteral("sync.") } },
            { QStringLiteral("roles"),    { QStringLiteral("role.") } },
            { QStringLiteral("picks"),    { QStringLiteral("pick.") } },
            { QStringLiteral("channels"), { QStringLiteral("category."), QStringLiteral("channel."), QStringLiteral("thread."),
                                            QStringLiteral("overwrite.") } },
            { QStringLiteral("invites"),  { QStringLiteral("invite.") } },
            { QStringLiteral("messages"), { QStringLiteral("message."), QStringLiteral("event.") } },
            { QStringLiteral("settings"), { QStringLiteral("settings."), QStringLiteral("plexus.") } },
            { QStringLiteral("expressions"), { QStringLiteral("expression.") } },
            { QStringLiteral("reflexes"), { QStringLiteral("reflex.") } },
        };

        QStringList out;
        const QStringList wanted = prefixes.value(group);
        for (const QString& action : auditActions())
            for (const QString& prefix : wanted)
                if (action.startsWith(prefix)) out << action;
        return out;
    }

}
