/** @file ExportSpec.h @brief What a member's data export holds: one decision for every account row of AccountData.h. */
#pragma once

#include "src/store/sql/AccountData.h"

#include <cstddef>

namespace synapsys::services::dataexport {

    using store::Store;

    /** @brief Data: written to data/<file>.json; Count: only how many, in the README; Excluded: left out, the README says why. */
    enum class Use { Data, Count, Excluded };

    /** @brief The export's decision for one AccountData row (store, name, account). */
    struct ExportRow {
        Store store;
        const char* name;
        const char* account;
        Use use;
        const char* file;     ///< data/<file>.json for Data; "account" rows go into account.json, built apart.
        const char* fields;   ///< What Data writes, comma-separated, dotted into objects; the account field itself never.
        const char* wrapped;  ///< Of those, what the client wrapped under the channel key; "a[].b" opens b in the JSON array a.
        const char* channel;  ///< The field naming that channel; "card>cards" reads it from the cards document card names.
        const char* server;   ///< Hub rows: the field naming the account's server, this one or none.
        const char* note;     ///< Data: what the file holds. Count and Excluded: why only that.
    };

    namespace detail {
        inline constexpr const char* kKeys = "Key material: kept to let your devices open what only they can read.";
        inline constexpr const char* kSync = "End-to-end ciphertext between your own devices; only they can read it.";
        inline constexpr const char* kQueued = "End-to-end ciphertext waiting for delivery; deleted once fetched.";
        inline constexpr const char* kOthers = "It names other people, whose data this export does not give out.";
        inline constexpr const char* kReflex = "Kept under keyed tags or inside sealed data that cannot be matched to you without "
                                               "opening every other member's.";
        inline constexpr const char* kTheirs = "Someone else's record (a moderator's or the author's); it names them.";
    }

    /** @brief Every account row of kAccountData, in its order. */
    inline constexpr ExportRow kExport[] = {
        { Store::Sql, "dm_code_wraps",        "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "dm_keyring_wrap",      "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "dm_admit_tokens",      "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "sync_log_pins",        "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kSync },
        { Store::Sql, "sync_log",             "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kSync },
        { Store::Sql, "sync_log_state",       "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kSync },
        { Store::Sql, "dm_device_lists",      "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "dm_devices",           "user_id",       Use::Data, "devices", "device_id,last_seen", nullptr, nullptr, nullptr,
          "Your devices: each one's id and when it was last seen." },
        { Store::Sql, "dm_signed_prekeys",    "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "dm_one_time_prekeys",  "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "dm_control_mailbox",   "to_user_id",    Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr, detail::kQueued },
        { Store::Sql, "dm_control_mailbox",   "from_user_id",  Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kQueued },
        { Store::Sql, "dm_message_mailbox",   "to_user_id",    Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr, detail::kQueued },
        { Store::Sql, "dm_message_mailbox",   "from_user_id",  Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kQueued },
        { Store::Sql, "dm_sessions",          "user_lo",       Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your direct conversations; each names the other person. Your devices list them." },
        { Store::Sql, "dm_sessions",          "user_hi",       Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your direct conversations; each names the other person. Your devices list them." },
        { Store::Sql, "dm_sessions",          "requested_by",  Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "Counted with your direct conversations." },
        { Store::Sql, "user_blocks",          "blocker_id",    Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "The people you blocked; your app lists them." },
        { Store::Sql, "user_blocks",          "blocked_id",    Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kTheirs },
        { Store::Sql, "dm_remote_sessions",   "local_user_id", Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr, detail::kOthers },
        { Store::Sql, "plexus_dm_sent",       "from_user_id",  Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Receipts of direct messages sent to linked servers; each names the recipient." },
        { Store::Sql, "plexus_member_blocks", "local_user_id", Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "The people on linked servers you blocked; your app lists them." },
        { Store::Sql, "plexus_profile_sent",  "user_id",       Use::Data, "profile_shared", "link_id,sent_at", nullptr, nullptr, nullptr,
          "Which linked servers were sent your profile, and when." },
        { Store::Sql, "plexus_hub_members",   "user_id",       Use::Data, "hubs_joined", "link_id,hub_id,state,at", nullptr, nullptr, nullptr,
          "The hubs on linked servers you joined." },

        { Store::Sql, "audit_log",            "actor_id",      Use::Data, "audit_log", "entry_id,created_at,action,target_kind", nullptr,
          nullptr, nullptr, "What you did that the server keeps a record of; what you acted on is left out, as it names others." },
        { Store::Sql, "audit_log",            "target_id",     Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kTheirs },
        { Store::Sql, "call_moderation",      "user_id",       Use::Data, "voice_moderation", "muted,deafened,set_ms", nullptr, nullptr,
          nullptr, "Whether a moderator muted or deafened you in calls." },
        { Store::Sql, "call_moderation",      "set_by",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kOthers },
        { Store::Sql, "channel_moderation",   "locked_by",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Channels you locked; about the channel, not you." },
        { Store::Sql, "expressions",          "created_by",    Use::Data, "expressions", "expression_id,kind,animated,name,image_hash,created_at",
          nullptr, nullptr, nullptr, "The emoji and stickers you added; the pictures stay on the server for everyone." },
        { Store::Sql, "invite_pause",         "paused_by",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Whether you paused invites; about the server, not you." },
        { Store::Sql, "keylog_leaves",        "user_id",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kKeys },
        { Store::Sql, "media_albums",         "maker_id",      Use::Data, "albums", "album_id,channel_id,name,updated_at", "name", "channel_id",
          nullptr, "The media albums you made." },
        { Store::Sql, "member_overwrites",    "user_id",       Use::Data, "channel_permissions",
          "target_id,target_kind,allow_bits,deny_bits,required", nullptr, nullptr, nullptr,
          "Permissions set for you alone in channels and categories." },
        { Store::Sql, "member_timeouts",      "user_id",       Use::Data, "timeouts", "until_ms", nullptr, nullptr, nullptr,
          "A time-out on you, and until when." },
        { Store::Sql, "member_timeouts",      "set_by",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kOthers },
        { Store::Sql, "plexus_queue",         "owner_user_id", Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr, detail::kQueued },
        { Store::Sql, "released_usernames",   "released_by",   Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Names you gave up, held back for a while; only a keyed hash of each is kept." },
        { Store::Sql, "resume_chains",        "user_id",       Use::Data, "sessions", "created_at,used_at,via_code,device_id", nullptr,
          nullptr, nullptr, "Your signed-in sessions: when each started and was last used. Their secrets are left out." },
        { Store::Sql, "users",                "user_id",       Use::Data, "account", nullptr, nullptr, nullptr, nullptr,
          "Your profile and account settings; your password, codes and keys are left out." },
        { Store::Sql, "user_roles",           "user_id",       Use::Data, "account", nullptr, nullptr, nullptr, nullptr,
          "Your roles, in account.json." },
        { Store::Sql, "voice_rooms",          "created_by",    Use::Data, "voice_rooms", "room_id,channel_id,name", nullptr, nullptr, nullptr,
          "The voice rooms you made." },

        { Store::Mongo, "messages",           "user_id",       Use::Data, "messages", "_id,channelId,threadId,timestamp,editedAt,deleted,kind,content",
          "content", "channelId", nullptr, "The messages you wrote, posts, forum topics and polls included." },
        { Store::Mongo, "messages",           "pinnedBy",      Use::Data, "pins", "_id,channelId,pinnedAt", nullptr, nullptr, nullptr,
          "The messages you pinned." },
        { Store::Mongo, "messages",           "invocation.user", Use::Data, "commands", "_id,channelId,timestamp,invocation", "invocation.args",
          "channelId", nullptr, "The commands you gave a reflex." },
        { Store::Mongo, "messages",           "reactions.u",   Use::Data, "reactions", "_id,channelId,reactions", nullptr, nullptr, nullptr,
          "Your reactions, by message." },
        { Store::Mongo, "messages",           "forward.author", Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "Someone else's message forwarding yours; yours is in messages.json." },
        { Store::Mongo, "messages",           "moved.by",      Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Messages you moved; they are their authors'." },
        { Store::Mongo, "threads",            "createdBy",     Use::Data, "threads", "_id,channelId,name,created_at", nullptr, nullptr, nullptr,
          "The threads you started." },
        { Store::Mongo, "threads",            "followers",     Use::Data, "threads_followed", "_id,channelId", nullptr, nullptr, nullptr,
          "The threads you follow." },
        { Store::Mongo, "threads",            "members",       Use::Data, "threads_private", "_id,channelId", nullptr, nullptr, nullptr,
          "The private threads you are in." },
        { Store::Mongo, "card_answers",       "user",          Use::Data, "card_answers", "card,at,first,picks,answers", "answers[].text",
          "card>cards", nullptr, "Your answers to polls and forms." },
        { Store::Mongo, "rules",              "updatedBy",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your edits of the server's rules; the rules are the server's." },
        { Store::Mongo, "rules",              "history.by",    Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "Counted with your edits of the rules." },
        { Store::Mongo, "rule_agreements",    "_id",           Use::Data, "rules_agreed", "version,at", nullptr, nullptr, nullptr,
          "Which version of the rules you agreed to, and when." },
        { Store::Mongo, "forum_posts",        "authorId",      Use::Data, "forum_topics", "_id,channelId,threadId,tags,createdAt", nullptr,
          nullptr, nullptr, "The forum topics you opened; their words are in messages.json under the same id." },
        { Store::Mongo, "forum_posts",        "solvedBy",      Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Topics you marked solved; they are their authors'." },
        { Store::Mongo, "forum_answers",      "voters",        Use::Data, "forum_votes", "_id,postId,forumId", nullptr, nullptr, nullptr,
          "The forum answers you voted for." },
        { Store::Mongo, "forum_settings",     "updatedBy",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your edits of a forum's settings; about the channel, not you." },
        { Store::Mongo, "doc_pages",          "createdBy",     Use::Data, "doc_pages", "_id,channelId,title,content,version,createdAt,editedAt",
          "title,content", "channelId", nullptr, "The pages you made, as they are now." },
        { Store::Mongo, "doc_pages",          "editedBy",      Use::Data, "doc_pages_edited", "_id,channelId,title,content,version,editedAt",
          "title,content", "channelId", nullptr, "The pages whose last edit is yours, as they are now." },
        { Store::Mongo, "doc_versions",       "editedBy",      Use::Data, "doc_versions", "pageId,channelId,version,title,content,editedAt",
          "title,content", "channelId", nullptr, "Earlier versions of pages, written by you." },
        { Store::Mongo, "doc_templates",      "createdBy",     Use::Data, "doc_templates", "_id,channelId,title,content,createdAt",
          "title,content", "channelId", nullptr, "The page templates you made." },
        { Store::Mongo, "doc_comments",       "authorId",      Use::Data, "doc_comments", "_id,channelId,pageId,threadId,content,createdAt,resolved",
          "content", "channelId", nullptr, "Your comments on pages." },
        { Store::Mongo, "doc_comments",       "resolvedBy",    Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Comments you resolved; they are their authors'." },
        { Store::Mongo, "list_items",         "assignee",      Use::Data, "list_items_assigned", "_id,channelId,column,title,due", "title",
          "channelId", nullptr, "The list items given to you." },
        { Store::Mongo, "list_items",         "createdBy",     Use::Data, "list_items",
          "_id,channelId,column,title,content,label,due,createdAt,updatedAt", "title,content", "channelId", nullptr,
          "The list items you made." },
        { Store::Mongo, "list_items",         "activity.by",   Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your changes to list items; the entries name other people." },
        { Store::Mongo, "list_items",         "voters",        Use::Data, "list_votes", "_id,channelId", nullptr, nullptr, nullptr,
          "The list items you voted for." },
        { Store::Mongo, "list_items",         "activity.to",   Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kTheirs },
        { Store::Mongo, "list_settings",      "updatedBy",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your edits of a list's settings; about the channel, not you." },
        { Store::Mongo, "list_templates",     "createdBy",     Use::Data, "list_templates", "_id,content,createdAt", nullptr, nullptr, nullptr,
          "The list templates you made." },
        { Store::Mongo, "post_acks",          "ackers",        Use::Data, "acknowledged", "_id,channelId", nullptr, nullptr, nullptr,
          "The posts you acknowledged." },
        { Store::Mongo, "post_acks",          "authorId",      Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Acknowledgements of your posts; each names who acknowledged." },
        { Store::Mongo, "post_reminders",     "userId",        Use::Data, "reminders", "messageId,channelId,at", nullptr, nullptr, nullptr,
          "The posts you asked to be reminded of." },
        { Store::Mongo, "scheduled_posts",    "authorId",      Use::Data, "scheduled_posts", "_id,channelId,publishAt,content", "content",
          "channelId", nullptr, "Your posts waiting for their time." },
        { Store::Mongo, "events",             "organizerId",   Use::Data, "events",
          "_id,channelId,title,content,start,end,until,allDay,repeat,zone", "title,content", "channelId", nullptr,
          "The events you organize." },
        { Store::Mongo, "event_rsvps",        "userId",        Use::Data, "event_answers", "eventId,occurrence,channelId,status,answers,at",
          "answers[].text", "channelId", nullptr, "Your answers to events." },
        { Store::Mongo, "sched_polls",        "createdBy",     Use::Data, "scheduling_polls", "_id,channelId,title,closesAt,createdAt", "title",
          "channelId", nullptr, "The scheduling polls you started." },
        { Store::Mongo, "sched_answers",      "userId",        Use::Data, "scheduling_answers", "pollId,channelId,free,at", nullptr, nullptr,
          nullptr, "When you said you are free, as a bitmap of the poll's slots." },
        { Store::Mongo, "reflexes",           "saver",         Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Reflexes you saved; their steps are the server's and name other members." },
        { Store::Mongo, "reflex_waits",       "user",          Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_runs",        "people",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_versions",    "data.saver",    Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_runs_waiting", "people",       Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_value_entries", "data.member", Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_value_entries", "data.byHand", Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_posts",       "people",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "reflex_channels",    "data.member",   Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kReflex },
        { Store::Mongo, "attachments",        "owner",         Use::Data, "files", "_id,scope,size,createdAt,expiresAt,messageId", nullptr, nullptr,
          nullptr, "The files you uploaded; the server cannot open them, so your app adds your channel files after the download." },
        { Store::Mongo, "attachments",        "recipient",     Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Files sent to you directly, end-to-end encrypted; your devices keep them." },
        { Store::Mongo, "attachments",        "syncPins",      Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr, detail::kSync },
        { Store::Mongo, "attachments",        "hubUser",       Use::Count,    nullptr, nullptr, nullptr, nullptr, nullptr,
          "Files of your hub posts; listed with the posts in hub_posts.json." },
        { Store::Mongo, "attachment_chunks",  "toUser",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "The encrypted bytes of files; your app adds your channel files after the download." },
        { Store::Mongo, "attachment_uses",    "u",             Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "A reflex's grant of a file; the server's record." },
        { Store::Mongo, "hubs",               "creator",       Use::Data, "hubs_made", "_id,name,description,createdAt", nullptr, nullptr,
          "creatorFp", "The hubs you made on this server." },
        { Store::Mongo, "hub_members",        "userId",        Use::Data, "hub_memberships", "hub,joinedAt,left,card", nullptr, nullptr, "fp",
          "The hubs on this server you joined, with the member card they show." },
        { Store::Mongo, "hub_posts",          "userId",        Use::Data, "hub_posts", "hub,ch,postId,time,text,thread,files,edit.time,edit.text,del.time",
          nullptr, nullptr, "fp", "What you wrote in hubs on this server." },
        { Store::Mongo, "hub_posts",          "removed.byUserId", Use::Count, nullptr, nullptr, nullptr, nullptr, "removed.byFp",
          "Hub posts you removed; they are their authors'." },
        { Store::Mongo, "hub_reactions",      "userId",        Use::Data, "hub_reactions", "hub,ch,postId,emoji,time,on", nullptr, nullptr, "fp",
          "Your reactions in hubs on this server." },
        { Store::Mongo, "hub_avatars",        "userId",        Use::Excluded, nullptr, nullptr, nullptr, nullptr, nullptr,
          "Your pictures as hubs show them; the same as in account.json." },
        { Store::Mongo, "hub_cards",          "userId",        Use::Count,    nullptr, nullptr, nullptr, nullptr, "fp",
          "Earlier copies of your member card; the current one is in hub_memberships.json." },
        { Store::Mongo, "hub_roles",          "userId",        Use::Data, "hub_roles", "hub,role,at", nullptr, nullptr, "fp",
          "Your roles in hubs on this server." },
        { Store::Mongo, "hub_roles",          "byUserId",      Use::Count,    nullptr, nullptr, nullptr, nullptr, "byFp",
          "Roles you gave in hubs; each names the member." },
        { Store::Mongo, "hub_bans",           "userId",        Use::Data, "hub_bans", "hub,at", nullptr, nullptr, "fp",
          "Hubs on this server that banned you." },
        { Store::Mongo, "hub_bans",           "byUserId",      Use::Count,    nullptr, nullptr, nullptr, nullptr, "byFp", detail::kOthers },
        { Store::Mongo, "hub_moves",          "byUserId",      Use::Count,    nullptr, nullptr, nullptr, nullptr, "byFp",
          "Hub moves you started; about the hub, not you." },
    };

    namespace detail {
        constexpr bool same(const char* a, const char* b) {
            if (!a || !b) return a == b;
            while (*a && *a == *b) { ++a; ++b; }
            return *a == *b;
        }

        constexpr bool decided(const store::AccountRow& r) {
            for (const ExportRow& e : kExport)
                if (e.store == r.store && same(e.name, r.name) && same(e.account, r.account)) return true;
            return false;
        }

        constexpr bool everyAccountRowDecided() {
            for (const store::AccountRow& r : store::kAccountData)
                if (r.account && !decided(r)) return false;
            return true;
        }

        constexpr bool rowsWellFormed() {
            for (std::size_t i = 0; i < sizeof(kExport) / sizeof(kExport[0]); ++i) {
                const ExportRow& e = kExport[i];
                if (!e.note || (e.use == Use::Data) != (e.file != nullptr)) return false;
                if (e.use == Use::Data && !same(e.file, "account") && !e.fields) return false;
                if ((e.wrapped != nullptr) != (e.channel != nullptr)) return false;
                for (std::size_t j = 0; j < i; ++j)
                    if (e.file && !same(e.file, "account") && same(e.file, kExport[j].file)) return false;
            }
            return true;
        }
    }

    static_assert(detail::everyAccountRowDecided(), "a row of kAccountData has no export decision: add it to kExport");
    static_assert(detail::rowsWellFormed(), "an export row lacks its note, file or fields, has wrapped fields but no channel, "
                                            "or shares its file");

}
