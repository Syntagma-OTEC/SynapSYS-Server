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

    /**
     * @enum AuditTarget
     * @brief What kind of thing an entry is about. Stored as its number.
     */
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

    /**
     * @struct AuditEntry
     * @brief One recorded action.
     */
    struct AuditEntry {
        uint64_t    id = 0;        ///< Snowflake, so newer entries sort higher.
        QDateTime   at;            ///< When, in UTC.
        uint64_t    actorId = 0;   ///< Who did it; kAuditConsole for the server console, 0 for an account since forgotten.
        uint64_t    actorAlias = 0; ///< For a forgotten actor: one random number per forgotten account, so its entries still read as one.
        QString     action;        ///< One of auditActions().
        AuditTarget targetKind = AuditTarget::None; ///< What it was done to.
        uint64_t    targetId = 0;  ///< Its id; 0 when there is none or it was forgotten.
        QJsonObject details;       ///< What changed; each action's fields are listed where it is recorded.
    };

    /**
     * @struct AuditQuery
     * @brief Which entries a reader asked for.
     */
    struct AuditQuery {
        uint64_t    before = 0;  ///< Only entries older than this one; 0 for the newest.
        int         limit = 50;  ///< How many at most.
        QStringList actions;     ///< Only these actions; empty for all.
        uint64_t    actorId = 0; ///< Only what this account did; 0 for anyone.
    };

    /** @brief The actions an entry may record, by group. Append only: stored entries name them. */
    namespace audit {
        // Members
        inline const QString MemberRegister   = QStringLiteral("member.register");
        inline const QString MemberKick       = QStringLiteral("member.kick");
        inline const QString MemberBan        = QStringLiteral("member.ban");
        inline const QString MemberUnban      = QStringLiteral("member.unban");
        inline const QString MemberDelete     = QStringLiteral("member.delete");
        inline const QString MemberSelfDelete = QStringLiteral("member.self_delete");
        inline const QString MemberRoleAdd    = QStringLiteral("member.role_add");
        inline const QString MemberRoleRemove = QStringLiteral("member.role_remove");
        inline const QString MemberOwner      = QStringLiteral("member.owner");
        inline const QString MemberForcePassword = QStringLiteral("member.force_password");
        inline const QString MemberRecover    = QStringLiteral("member.recover");
        inline const QString MemberTimeout    = QStringLiteral("member.timeout");
        inline const QString MemberTimeoutEnd = QStringLiteral("member.timeout_end");
        inline const QString MemberCallMute = QStringLiteral("member.call_mute");
        inline const QString MemberCallUnmute = QStringLiteral("member.call_unmute");
        inline const QString MemberCallDeafen = QStringLiteral("member.call_deafen");
        inline const QString MemberCallUndeafen = QStringLiteral("member.call_undeafen");
        inline const QString MemberCallDisconnect = QStringLiteral("member.call_disconnect");
        inline const QString MemberCallStopStream = QStringLiteral("member.call_stop_stream");
        inline const QString MemberCallMove = QStringLiteral("member.call_move");
        inline const QString MemberCallStageUp = QStringLiteral("member.call_stage_up");
        inline const QString MemberCallStageDown = QStringLiteral("member.call_stage_down");
        inline const QString MemberCallLowerHand = QStringLiteral("member.call_lower_hand");
        // Linked devices, each by the account itself: a new list (details: version, added, removed, as counts),
        // starting over with new keys, and a device the list no longer holds (details: version)
        inline const QString DeviceList    = QStringLiteral("device.list");
        inline const QString DeviceReset   = QStringLiteral("device.reset");
        inline const QString DeviceRemoved = QStringLiteral("device.removed");
        // A device added to the list once by a backup code's admit token (details: version, removed: 0 or the 1 that made room)
        inline const QString DeviceRecovered = QStringLiteral("device.recovered");
        // A backup code spent to open its wrap, the password kept (details: left, the codes still unspent)
        inline const QString CodesOpened = QStringLiteral("codes.opened");
        // The account's sealed history on the server, its switch turned on or off by the account itself
        inline const QString SyncEnabled  = QStringLiteral("sync.enabled");
        inline const QString SyncDisabled = QStringLiteral("sync.disabled");
        // Roles
        inline const QString RoleCreate  = QStringLiteral("role.create");
        inline const QString RoleUpdate  = QStringLiteral("role.update");
        inline const QString RoleDelete  = QStringLiteral("role.delete");
        inline const QString RoleReorder = QStringLiteral("role.reorder");
        // Roles members picked or dropped for themselves in a Roles channel: many, so a group of their own,
        // left out of the whole log unless asked for.
        inline const QString PickAdd     = QStringLiteral("pick.add");
        inline const QString PickDrop    = QStringLiteral("pick.drop");
        // Channels and categories
        inline const QString CategoryCreate  = QStringLiteral("category.create");
        inline const QString CategoryRename  = QStringLiteral("category.rename");
        inline const QString CategoryDelete  = QStringLiteral("category.delete");
        inline const QString ChannelCreate   = QStringLiteral("channel.create");
        inline const QString ChannelRename   = QStringLiteral("channel.rename");
        inline const QString ChannelDelete   = QStringLiteral("channel.delete");
        /// Written by servers that had a default channel; kept so their entries still read and filter.
        inline const QString ChannelDefault  = QStringLiteral("channel.default");
        inline const QString ChannelMove     = QStringLiteral("channel.move");
        inline const QString ChannelReorder  = QStringLiteral("channel.reorder");
        inline const QString ChannelRules    = QStringLiteral("channel.rules");
        inline const QString ChannelForum    = QStringLiteral("channel.forum");
        inline const QString ChannelList     = QStringLiteral("channel.list");
        // A list template applied to a list; kept for the server, or removed
        inline const QString ChannelListTemplateApply = QStringLiteral("channel.list_template_apply");
        inline const QString ListTemplateSave         = QStringLiteral("channel.list_template_save");
        inline const QString ListTemplateDelete       = QStringLiteral("channel.list_template_delete");
        inline const QString ChannelSlowMode = QStringLiteral("channel.slowmode");
        inline const QString ChannelVoiceSettings = QStringLiteral("channel.voice_settings");
        inline const QString ChannelRoomCreate = QStringLiteral("channel.room_create");
        inline const QString ChannelRoomUpdate = QStringLiteral("channel.room_update");
        inline const QString ChannelRoomDelete = QStringLiteral("channel.room_delete");
        inline const QString ChannelLock     = QStringLiteral("channel.lock");
        inline const QString ChannelUnlock   = QStringLiteral("channel.unlock");
        /// A reflex-made channel handed to the administrators: no reflex may delete or lock it any more.
        inline const QString ChannelTakeOver = QStringLiteral("channel.takeover");
        /// A Roles channel's page saved: its groups and the roles in them.
        inline const QString ChannelRolesPage = QStringLiteral("channel.roles_page");
        inline const QString ThreadRename    = QStringLiteral("thread.rename");
        inline const QString ThreadDelete    = QStringLiteral("thread.delete");
        inline const QString ThreadLock      = QStringLiteral("thread.lock");
        inline const QString ThreadUnlock    = QStringLiteral("thread.unlock");
        inline const QString ThreadArchive   = QStringLiteral("thread.archive");
        inline const QString ThreadUnarchive = QStringLiteral("thread.unarchive");
        /// A thread copied into a forum post, which it now points to, locked.
        inline const QString ThreadToForum   = QStringLiteral("thread.to_forum");
        /// A private thread's roles and people changed by a moderator: how many came and went.
        inline const QString ThreadAudience  = QStringLiteral("thread.audience");
        inline const QString OverwriteSet    = QStringLiteral("overwrite.set");
        inline const QString OverwriteClear  = QStringLiteral("overwrite.clear");
        inline const QString OverwriteSync   = QStringLiteral("overwrite.sync");
        inline const QString OverwriteDetach = QStringLiteral("overwrite.detach");
        // Invites
        inline const QString InviteCreate = QStringLiteral("invite.create");
        inline const QString InviteRevoke = QStringLiteral("invite.revoke");
        inline const QString InvitePause  = QStringLiteral("invite.pause");
        inline const QString InviteResume = QStringLiteral("invite.resume");
        // Messages
        inline const QString MessageDelete     = QStringLiteral("message.delete");
        inline const QString MessageBulkDelete = QStringLiteral("message.bulk_delete");
        inline const QString MessageBulkMove   = QStringLiteral("message.bulk_move");
        inline const QString MessagePin        = QStringLiteral("message.pin");
        inline const QString MessageUnpin      = QStringLiteral("message.unpin");
        inline const QString MessageCardClose  = QStringLiteral("message.card_close");
        inline const QString MessagePageDelete = QStringLiteral("message.page_delete");
        // A docs page's access rows set; a docs template kept or removed
        inline const QString MessagePageAccess         = QStringLiteral("message.page_access");
        inline const QString MessagePageTemplate       = QStringLiteral("message.page_template");
        inline const QString MessagePageTemplateDelete = QStringLiteral("message.page_template_delete");
        // Someone else's comment on a docs page resolved, opened again, or deleted
        inline const QString MessagePageCommentResolve = QStringLiteral("message.page_comment_resolve");
        inline const QString MessagePageCommentReopen  = QStringLiteral("message.page_comment_reopen");
        inline const QString MessagePageCommentDelete  = QStringLiteral("message.page_comment_delete");
        // Someone else's announcement post, set to go out later, cancelled
        inline const QString MessagePostScheduleCancel = QStringLiteral("message.post_schedule_cancel");
        inline const QString MessageItemDelete = QStringLiteral("message.item_delete");
        inline const QString MessageReactionClear = QStringLiteral("message.reaction_clear");
        inline const QString MessageForumSolve = QStringLiteral("message.forum_solve");
        inline const QString MessageForumTags  = QStringLiteral("message.forum_tags");
        // A forum post locked or unlocked, closed as a duplicate or reopened, or merged into another
        inline const QString MessageForumLock      = QStringLiteral("message.forum_lock");
        inline const QString MessageForumDuplicate = QStringLiteral("message.forum_duplicate");
        inline const QString MessageForumMerge     = QStringLiteral("message.forum_merge");
        inline const QString MessageItemEdit   = QStringLiteral("message.item_edit");
        // A media album, changed or deleted by whoever manages media, not its maker
        inline const QString MessageAlbumEdit   = QStringLiteral("message.album_edit");
        inline const QString MessageAlbumDelete = QStringLiteral("message.album_delete");
        // Events: somebody else's, changed or cancelled by whoever manages events
        inline const QString EventEdit         = QStringLiteral("event.edit");
        inline const QString EventDelete       = QStringLiteral("event.delete");
        // Availability polls: somebody else's, closed or replaced by whoever manages events
        inline const QString EventPollClose    = QStringLiteral("event.poll_close");
        inline const QString EventPollReplace  = QStringLiteral("event.poll_replace");
        // Settings
        inline const QString SettingsUpdate    = QStringLiteral("settings.update");
        inline const QString SettingsTemplateImport = QStringLiteral("settings.template_import");
        inline const QString SettingsServerProfile  = QStringLiteral("settings.server_profile");
        // The anchor's scrub found a part changed outside the server (details: part), or the operator accepted it
        inline const QString SettingsIntegrityMismatch = QStringLiteral("settings.integrity_mismatch");
        inline const QString SettingsIntegrityAccept   = QStringLiteral("settings.integrity_accept");
        // Server emoji and stickers
        inline const QString ExpressionAdd     = QStringLiteral("expression.add");
        inline const QString ExpressionRename  = QStringLiteral("expression.rename");
        inline const QString ExpressionDelete  = QStringLiteral("expression.delete");
        // Reflexes: changes to them, and what they do that is not already a member's action
        inline const QString ReflexCreate    = QStringLiteral("reflex.create");
        inline const QString ReflexUpdate    = QStringLiteral("reflex.update");
        inline const QString ReflexDelete    = QStringLiteral("reflex.delete");
        inline const QString ReflexEnable    = QStringLiteral("reflex.enable");
        inline const QString ReflexDisable   = QStringLiteral("reflex.disable");
        inline const QString ReflexPauseAll  = QStringLiteral("reflex.pause_all");
        inline const QString ReflexResumeAll = QStringLiteral("reflex.resume_all");
        inline const QString ReflexPaused    = QStringLiteral("reflex.paused");
        inline const QString ReflexPost      = QStringLiteral("reflex.post");
        inline const QString ReflexRestore   = QStringLiteral("reflex.restore");
        inline const QString ReflexValueCreate = QStringLiteral("reflex.value_create");
        inline const QString ReflexValueUpdate = QStringLiteral("reflex.value_update");
        inline const QString ReflexValueDelete = QStringLiteral("reflex.value_delete");
        inline const QString ReflexValueSet    = QStringLiteral("reflex.value_set");
        inline const QString ReflexPress       = QStringLiteral("reflex.press");
        inline const QString ReflexStopRun     = QStringLiteral("reflex.stop_run");
        inline const QString ReflexRunAgain    = QStringLiteral("reflex.run_again");
        inline const QString ReflexRunNow      = QStringLiteral("reflex.run_now");
        // Plexus links (17g-1): the operator's changes, and what a link did by itself (actor: the console).
        // Details: alias and fingerprint, never an address.
        inline const QString PlexusLinkAdd        = QStringLiteral("plexus.link_add");
        inline const QString PlexusLinkRemove     = QStringLiteral("plexus.link_remove");
        inline const QString PlexusLinkPause      = QStringLiteral("plexus.link_pause");
        inline const QString PlexusLinkResume     = QStringLiteral("plexus.link_resume");
        inline const QString PlexusLinkAutoPause  = QStringLiteral("plexus.link_auto_pause");
        inline const QString PlexusLinkKeyChanged = QStringLiteral("plexus.link_key_changed");
        inline const QString PlexusLinkApprove    = QStringLiteral("plexus.link_approve");
        inline const QString PlexusLinkKeyKept    = QStringLiteral("plexus.link_key_kept");
        inline const QString PlexusServerBlock    = QStringLiteral("plexus.server_block");
        inline const QString PlexusServerUnblock  = QStringLiteral("plexus.server_unblock");
        inline const QString PlexusPeerLogForked  = QStringLiteral("plexus.peer_log_forked");
        inline const QString PlexusUserBlock      = QStringLiteral("plexus.user_block");
        inline const QString PlexusUserUnblock    = QStringLiteral("plexus.user_unblock");
        // Calls across links (17g-4): a linked server's media changed (its flags and how many addresses, never one), and a
        // call this server hosts for a person over a link (counts only: no names, no content).
        inline const QString PlexusMediaChanged   = QStringLiteral("plexus.media_changed");
        inline const QString PlexusCallTicket     = QStringLiteral("plexus.call_ticket");
        // Plexus Hubs (17g-5): the operator's changes to hubs hosted here and to those taken part in.
        inline const QString PlexusHubNew          = QStringLiteral("plexus.hub_new");
        inline const QString PlexusHubInvite       = QStringLiteral("plexus.hub_invite");
        inline const QString PlexusHubAnswer       = QStringLiteral("plexus.hub_answer");
        inline const QString PlexusHubWithdraw     = QStringLiteral("plexus.hub_withdraw");
        inline const QString PlexusHubRemoveServer = QStringLiteral("plexus.hub_remove_server");
        inline const QString PlexusHubClose        = QStringLiteral("plexus.hub_close");
        inline const QString PlexusHubMayJoin      = QStringLiteral("plexus.hub_may_join");
        inline const QString PlexusHubChannel      = QStringLiteral("plexus.hub_channel");
        // Protocol 65 (17g-6a): hub roles and moderation; who acted is the operator, or for a hub staff member's signed act the
        // server itself with the actor as name@alias in the details ("by").
        inline const QString PlexusHubRole         = QStringLiteral("plexus.hub_role");
        inline const QString PlexusHubKick         = QStringLiteral("plexus.hub_kick");
        inline const QString PlexusHubBan          = QStringLiteral("plexus.hub_ban");
        inline const QString PlexusHubUnban        = QStringLiteral("plexus.hub_unban");
        inline const QString PlexusHubRemove       = QStringLiteral("plexus.hub_remove");
        /** @brief A hub moderator muted, unmuted, disconnected or stopped the stream of someone in a hub call hosted here (17g-6c). */
        inline const QString PlexusHubCallModerate = QStringLiteral("plexus.hub_call_moderate");
        // Protocol 68 (17g-6d): moving a hub. On the old host: start (the owner or the operator), the target's answer, done or
        // failed; on the target: the operator's answer, done or failed. details carry hub, name, the other end and the reason.
        inline const QString PlexusHubMoveStart    = QStringLiteral("plexus.hub_move_start");
        inline const QString PlexusHubMoveAnswer   = QStringLiteral("plexus.hub_move_answer");
        inline const QString PlexusHubMoveDone     = QStringLiteral("plexus.hub_move_done");
        inline const QString PlexusHubMoveFailed   = QStringLiteral("plexus.hub_move_failed");
    }

    /** @return Every action there is. */
    inline const QStringList& auditActions() {
        using namespace audit;
        static const QStringList all = {
            MemberRegister, MemberKick, MemberBan, MemberUnban, MemberDelete, MemberSelfDelete,
            MemberRoleAdd, MemberRoleRemove, MemberOwner, MemberForcePassword, MemberRecover,
            MemberTimeout, MemberTimeoutEnd,
            MemberCallMute, MemberCallUnmute, MemberCallDeafen, MemberCallUndeafen, MemberCallDisconnect, MemberCallStopStream, MemberCallMove,
            MemberCallStageUp, MemberCallStageDown, MemberCallLowerHand,
            DeviceList, DeviceReset, DeviceRemoved, DeviceRecovered, CodesOpened, SyncEnabled, SyncDisabled,
            RoleCreate, RoleUpdate, RoleDelete, RoleReorder, PickAdd, PickDrop,
            CategoryCreate, CategoryRename, CategoryDelete,
            ChannelCreate, ChannelRename, ChannelDelete, ChannelDefault, ChannelMove, ChannelReorder,
            ChannelRules, ChannelForum, ChannelList, ChannelListTemplateApply, ListTemplateSave, ListTemplateDelete, ChannelSlowMode, ChannelLock, ChannelUnlock, ChannelTakeOver, ChannelRolesPage, ThreadRename, ThreadDelete,
            ThreadLock, ThreadUnlock, ThreadArchive, ThreadUnarchive, ThreadToForum, ThreadAudience,
            ChannelVoiceSettings, ChannelRoomCreate, ChannelRoomUpdate, ChannelRoomDelete,
            OverwriteSet, OverwriteClear, OverwriteSync, OverwriteDetach,
            InviteCreate, InviteRevoke, InvitePause, InviteResume,
            MessageDelete, MessageBulkDelete, MessageBulkMove, MessagePin, MessageUnpin, MessageCardClose, MessagePageDelete, MessagePageAccess, MessagePageTemplate,
            MessagePageTemplateDelete, MessagePageCommentResolve, MessagePageCommentReopen, MessagePageCommentDelete, MessagePostScheduleCancel, MessageItemDelete,
            MessageReactionClear, MessageForumSolve, MessageForumTags, MessageForumLock, MessageForumDuplicate, MessageForumMerge,
            MessageItemEdit, MessageAlbumEdit, MessageAlbumDelete,
            EventEdit, EventDelete, EventPollClose, EventPollReplace,
            SettingsUpdate, SettingsTemplateImport, SettingsServerProfile, SettingsIntegrityMismatch, SettingsIntegrityAccept,
            ExpressionAdd, ExpressionRename, ExpressionDelete,
            ReflexCreate, ReflexUpdate, ReflexDelete, ReflexEnable, ReflexDisable, ReflexPauseAll, ReflexResumeAll,
            ReflexPaused, ReflexPost, ReflexRestore, ReflexValueCreate, ReflexValueUpdate, ReflexValueDelete, ReflexValueSet,
            ReflexPress, ReflexStopRun, ReflexRunAgain, ReflexRunNow,
            PlexusLinkAdd, PlexusLinkRemove, PlexusLinkPause, PlexusLinkResume, PlexusLinkAutoPause,
            PlexusLinkKeyChanged, PlexusLinkApprove, PlexusLinkKeyKept, PlexusServerBlock, PlexusServerUnblock,
            PlexusPeerLogForked, PlexusUserBlock, PlexusUserUnblock, PlexusMediaChanged, PlexusCallTicket,
            PlexusHubNew, PlexusHubInvite, PlexusHubAnswer, PlexusHubWithdraw, PlexusHubRemoveServer, PlexusHubClose,
            PlexusHubMayJoin, PlexusHubChannel, PlexusHubRole, PlexusHubKick, PlexusHubBan, PlexusHubUnban, PlexusHubRemove,
            PlexusHubCallModerate, PlexusHubMoveStart, PlexusHubMoveAnswer, PlexusHubMoveDone, PlexusHubMoveFailed,
        };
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
