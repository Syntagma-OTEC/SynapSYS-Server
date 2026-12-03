/** @file AccountData.h @brief Every table and collection the server keeps, with the columns that name an account in it. */
#pragma once

namespace synapsys::store {

    /** @brief The MySQL schema, the relay's coturn database (TURN_DB), or the MongoDB database. */
    enum class Store { Sql, Relay, Mongo };

    /** @brief What deleting an account does to the rows its column names; "IfAsked" when only with no trace asked for. */
    enum class OnDelete { Erase, EraseIfAsked, Anonymize, AnonymizeIfAsked, Keep };

    /** @brief One table or collection and one column naming an account in it; a table without any has one row. */
    struct AccountRow {
        Store store;
        const char* name;
        const char* account;  ///< The column or field naming a local account; null for none.
        OnDelete onDelete;
        bool sealed;          ///< Under RowSeal or DocSeal.
        const char* wipe;     ///< What an apoptosis-code wipe deletes by (eraseAccountData), in its order; null for nothing.
    };

    /** @brief Every row; eraseAccountData deletes by each wipe clause in this order. */
    inline constexpr AccountRow kAccountData[] = {
        { Store::Sql, "dm_code_wraps",           "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_keyring_wrap",         "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_admit_tokens",         "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "sync_log_pins",           "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "sync_log",                "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "sync_log_state",          "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_device_lists",         "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_devices",              "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_signed_prekeys",       "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "dm_one_time_prekeys",     "user_id",          OnDelete::Erase,            false, "user_id = :user_id" },
        { Store::Sql, "dm_control_mailbox",      "to_user_id",       OnDelete::Erase,            false, "to_user_id = :user_id OR from_user_id = :user_id" },
        { Store::Sql, "dm_control_mailbox",      "from_user_id",     OnDelete::Erase,            false, nullptr },
        { Store::Sql, "dm_message_mailbox",      "to_user_id",       OnDelete::Erase,            false, "to_user_id = :user_id OR from_user_id = :user_id" },
        { Store::Sql, "dm_message_mailbox",      "from_user_id",     OnDelete::Erase,            false, nullptr },
        { Store::Sql, "dm_sessions",             "user_lo",          OnDelete::Erase,            true,  "user_lo = :user_id OR user_hi = :user_id" },
        { Store::Sql, "dm_sessions",             "user_hi",          OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "dm_sessions",             "requested_by",     OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "user_blocks",             "blocker_id",       OnDelete::Erase,            true,  "blocker_id = :user_id" },
        { Store::Sql, "user_blocks",             "blocked_id",       OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "dm_remote_sessions",      "local_user_id",    OnDelete::Erase,            true,  "local_user_id = :user_id" },
        { Store::Sql, "plexus_dm_sent",          "from_user_id",     OnDelete::Erase,            true,  "from_user_id = :user_id" },
        { Store::Sql, "plexus_member_blocks",    "local_user_id",    OnDelete::Erase,            true,  "local_user_id = :user_id" },
        { Store::Sql, "plexus_profile_sent",     "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },
        { Store::Sql, "plexus_hub_members",      "user_id",          OnDelete::Erase,            true,  "user_id = :user_id" },

        { Store::Sql, "audit_log",               "actor_id",         OnDelete::AnonymizeIfAsked, true,  nullptr },  // forgetInAuditLog: an alias in its place
        { Store::Sql, "audit_log",               "target_id",        OnDelete::AnonymizeIfAsked, true,  nullptr },  // where target_kind is a member
        { Store::Sql, "call_moderation",         "user_id",          OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "call_moderation",         "set_by",           OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "channel_lock_exempt",     nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "channel_moderation",      "locked_by",        OnDelete::AnonymizeIfAsked, true,  nullptr },  // RoleService::forgetModerator
        { Store::Sql, "channel_own_permissions", nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "expressions",             "created_by",       OnDelete::Anonymize,        true,  nullptr },  // ON DELETE SET NULL
        { Store::Sql, "invite_pause",            "paused_by",        OnDelete::AnonymizeIfAsked, true,  nullptr },  // InvitePause::forgetBy
        { Store::Sql, "keylog_heads",            nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "keylog_leaves",           "user_id",          OnDelete::Keep,             true,  nullptr },  // the key log is append-only
        { Store::Sql, "keylog_nodes",            nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "media_albums",            "maker_id",         OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "media_album_items",       nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "member_overwrites",       "user_id",          OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "member_timeouts",         "user_id",          OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "member_timeouts",         "set_by",           OnDelete::AnonymizeIfAsked, true,  nullptr },  // RoleService::forgetModerator
        { Store::Sql, "permission_overwrites",   nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_blocked_servers",  nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_blocked_users",    nullptr,            OnDelete::Keep,             true,  nullptr },  // people on linked servers
        { Store::Sql, "plexus_dm_seen",          nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_hubs",             nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_links",            nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_peer_heads",       nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "plexus_queue",            "owner_user_id",    OnDelete::Erase,            true,  nullptr },  // PlexusDm::forget
        { Store::Sql, "plexus_remote_profiles",  nullptr,            OnDelete::Keep,             true,  nullptr },  // people on linked servers
        { Store::Sql, "released_usernames",      "released_by",      OnDelete::Keep,             true,  nullptr },  // held back for a while, then swept
        { Store::Sql, "resume_chains",           "user_id",          OnDelete::Erase,            true,  nullptr },  // wiped too, all but the chain kept: eraseAccountData
        { Store::Sql, "roles",                   nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "role_menus",              nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "role_menu_groups",        nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "role_menu_roles",         nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "schema_version",          nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Sql, "server_profile",          nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "server_settings",         nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "users",                   "user_id",          OnDelete::Erase,            true,  nullptr },  // wiped into a new profile: eraseAccountData
        { Store::Sql, "user_roles",              "user_id",          OnDelete::Erase,            true,  nullptr },
        { Store::Sql, "voice_rooms",             "created_by",       OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "voice_room_roles",        nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "voice_room_speakers",     nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Sql, "voice_settings",          nullptr,            OnDelete::Keep,             true,  nullptr },

        // coturn's own tables in TURN_DB: the relay's allowlist of linked servers, no account in them.
        { Store::Relay, "admin_user",              nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "allowed_peer_ip",         nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "denied_peer_ip",          nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "oauth_key",               nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "turn_origin_to_realm",    nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "turn_realm_option",       nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "turn_secret",             nullptr,            OnDelete::Keep,             false, nullptr },
        { Store::Relay, "turnusers_lt",            nullptr,            OnDelete::Keep,             false, nullptr },

        { Store::Mongo, "messages",                "user_id",          OnDelete::EraseIfAsked,     true,  nullptr },  // removing messages tombstones or erases them; no trace alone puts the anonymous id in
        { Store::Mongo, "messages",                "pinnedBy",         OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "messages",                "invocation.user",  OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "messages",                "reactions.u",      OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "messages",                "forward.author",   OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "messages",                "moved.by",         OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "meta",                    nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "categories",              nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "channels",                nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "threads",                 "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "threads",                 "followers",        OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "threads",                 "members",          OnDelete::Keep,             true,  nullptr },  // a private thread's audience
        { Store::Mongo, "cards",                   nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "card_answers",            "user",             OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "rules",                   "updatedBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "rules",                   "history.by",       OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "rule_agreements",         "_id",              OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "forum_posts",             "authorId",         OnDelete::EraseIfAsked,     true,  nullptr },  // one answered under is kept, made nobody's
        { Store::Mongo, "forum_posts",             "solvedBy",         OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "forum_answers",           "voters",           OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "forum_settings",          "updatedBy",        OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "doc_pages",               "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "doc_pages",               "editedBy",         OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "doc_versions",            "editedBy",         OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "doc_templates",           "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "doc_comments",            "authorId",         OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "doc_comments",            "resolvedBy",       OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "list_items",              "assignee",         OnDelete::Anonymize,        true,  nullptr },
        { Store::Mongo, "list_items",              "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "list_items",              "activity.by",      OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "list_items",              "voters",           OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "list_items",              "activity.to",      OnDelete::Keep,             true,  nullptr },  // an assignment's entry
        { Store::Mongo, "list_settings",           "updatedBy",        OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "list_templates",          "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "post_acks",               "ackers",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "post_acks",               "authorId",         OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "post_reminders",          "userId",           OnDelete::Erase,            false, nullptr },
        { Store::Mongo, "scheduled_posts",         "authorId",         OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "events",                  "organizerId",      OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "event_rsvps",             "userId",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "sched_polls",             "createdBy",        OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "sched_answers",           "userId",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "reflexes",                "saver",            OnDelete::Keep,             true,  nullptr },  // paused once the saver leaves
        { Store::Mongo, "reflex_waits",            "user",             OnDelete::EraseIfAsked,     true,  nullptr },  // ReflexEngine::memberLeft, by its callers
        { Store::Mongo, "reflex_runs",             "people",           OnDelete::AnonymizeIfAsked, true,  nullptr },  // and the ids in its sealed data
        { Store::Mongo, "reflex_versions",         "data.saver",       OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "reflex_runs_waiting",     "people",           OnDelete::AnonymizeIfAsked, true,  nullptr },  // and the ids in its sealed data
        { Store::Mongo, "reflex_values",           nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "reflex_value_entries",    "data.member",      OnDelete::Erase,            true,  nullptr },  // a month after the member left
        { Store::Mongo, "reflex_value_entries",    "data.byHand",      OnDelete::AnonymizeIfAsked, true,  nullptr },
        { Store::Mongo, "reflex_posts",            "people",           OnDelete::AnonymizeIfAsked, true,  nullptr },  // and the ids in its sealed data
        { Store::Mongo, "reflex_undo",             nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "reflex_post_defs",        nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "reflex_channels",         "data.member",      OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "attachments",             "owner",            OnDelete::Erase,            true,  nullptr },  // DM files and unused uploads; files on kept messages stay, made nobody's if asked
        { Store::Mongo, "attachments",             "recipient",        OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "attachments",             "syncPins",         OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "attachments",             "hubUser",          OnDelete::EraseIfAsked,     true,  nullptr },  // with hubFp; files of hub posts it removes
        { Store::Mongo, "attachment_chunks",       "toUser",           OnDelete::Erase,            false, nullptr },
        { Store::Mongo, "attachment_uses",         "u",                OnDelete::Keep,             true,  nullptr },  // a reflex's grant of a file
        { Store::Mongo, "hubs",                    "creator",          OnDelete::Keep,             true,  nullptr },  // with creatorFp
        { Store::Mongo, "hub_servers",             nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_members",             "userId",           OnDelete::EraseIfAsked,     true,  nullptr },  // with fp; left behind with its card unless asked
        { Store::Mongo, "hub_channels",            nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_posts",               "userId",           OnDelete::EraseIfAsked,     true,  nullptr },  // with fp; a post others replied under stays as a stub
        { Store::Mongo, "hub_posts",               "removed.byUserId", OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_reactions",           "userId",           OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "hub_avatars",             "userId",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "hub_cards",               "userId",           OnDelete::EraseIfAsked,     true,  nullptr },
        { Store::Mongo, "hub_roles",               "userId",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "hub_roles",               "byUserId",         OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_bans",                "userId",           OnDelete::Erase,            true,  nullptr },
        { Store::Mongo, "hub_bans",                "byUserId",         OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_modacts",             nullptr,            OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_moves",               "byUserId",         OnDelete::Keep,             true,  nullptr },
        { Store::Mongo, "hub_pointers",            nullptr,            OnDelete::Keep,             true,  nullptr },
    };

}
