#include "src/store/sql/SchemaMigrations.h"

namespace synapsys::services {

    const std::vector<Migration> &schemaMigrations() {
        // APPEND ONLY: deployed databases never re-run an edited migration. Statements must be idempotent:
        // DDL commits implicitly, so a corrected migration re-runs from its first statement.
        static const std::vector<Migration> migrations = {
            {
                kBaselineVersion,
                kBaselineName,
                {
                    // Accounts. Names, bios, statuses and recovery salts are sealed by FieldCipher, bound to column and row;
                    // username_index and username_skeleton are its keyed hashes. presence: 0 online, 1 idle, 2 do not disturb, 3 invisible.
                    // apoptosis: the account's Apoptosis Code, sealed by FieldCipher: kind, whether chosen, when used, Argon2 hash. Empty until set.
                    // wipe_mark: random, new at each erase of the account's data: a device that last saw another one erases its own copy.
                    // row_mac: a keyed seal on every trusted row (RowSeal.h), which the server fills in.
                    // codes_writer: the device that wrote the current backup codes (NULL if unknown): a list that removes it clears the set,
                    // whose codes it may hold. In the users row's seal.
                    // plexus_requests: requests from other servers: linked (the default) or off.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `users` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `account_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `username` varchar(255) NOT NULL,
                          `backup_codes` text DEFAULT NULL,
                          `profile_picture` longtext DEFAULT NULL,
                          `hashed_password` varchar(255) NOT NULL,
                          `recovery_public_key` varchar(64) DEFAULT NULL,
                          `dm_public_key` varchar(64) DEFAULT NULL,
                          `dm_sign_public_key` varchar(64) DEFAULT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `is_active` tinyint(1) NOT NULL DEFAULT 1,
                          `dm_mailbox_on` tinyint(1) NOT NULL DEFAULT 1,
                          `profile_picture_hash` char(64) DEFAULT NULL,
                          `recovery_salt` text DEFAULT NULL,
                          `must_change_password` tinyint(1) NOT NULL DEFAULT 0,
                          `bio` text DEFAULT NULL,
                          `banner` longtext DEFAULT NULL,
                          `banner_hash` char(64) DEFAULT NULL,
                          `username_index` char(64) NOT NULL,
                          `custom_status` text DEFAULT NULL,
                          `username_skeleton` char(64) DEFAULT NULL,
                          `login_salt` char(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `presence` tinyint(3) unsigned NOT NULL DEFAULT 0,
                          `display_name` text DEFAULT NULL,
                          `apoptosis` text DEFAULT NULL,
                          `wipe_mark` char(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `codes_writer` char(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `plexus_requests` varchar(8) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL DEFAULT 'linked',
                          `plexus_profile` varchar(8) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL DEFAULT 'everyone',
                          `restricted` tinyint(1) NOT NULL DEFAULT 0,
                          PRIMARY KEY (`user_id`),
                          UNIQUE KEY `uq_users_account_id` (`account_id`),
                          UNIQUE KEY `uq_users_username_index` (`username_index`),
                          KEY `idx_users_active` (`is_active`),
                          KEY `idx_users_avatar_hash` (`profile_picture_hash`),
                          KEY `idx_users_banner_hash` (`banner_hash`),
                          KEY `idx_users_username_skeleton` (`username_skeleton`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Roles, holders and per-channel overwrites. A divider role only heads the ones below it on member cards
                    // (Role.h): nobody holds it, and it has no colour, flags or permissions.
                    // self_assignable: members may pick the role in a Roles channel; only set for a role that allows everyday things alone.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `roles` (
                          `role_id` bigint(20) unsigned NOT NULL,
                          `name` varchar(64) NOT NULL,
                          `color` int(10) unsigned NOT NULL DEFAULT 0,
                          `position` int(11) NOT NULL DEFAULT 1,
                          `permissions` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `hoist` tinyint(1) NOT NULL DEFAULT 0,
                          `mentionable` tinyint(1) NOT NULL DEFAULT 0,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `is_divider` tinyint(1) NOT NULL DEFAULT 0,
                          `self_assignable` tinyint(1) NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`role_id`),
                          UNIQUE KEY `uq_roles_name` (`name`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // What was done to the server; ids only, never names.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `audit_log` (
                          `entry_id` bigint(20) unsigned NOT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `actor_id` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `action` varchar(48) NOT NULL,
                          `target_kind` tinyint(4) NOT NULL DEFAULT 0,
                          `target_id` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `details` text DEFAULT NULL,
                          `actor_alias` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`entry_id`),
                          KEY `idx_audit_created` (`created_at`),
                          KEY `idx_audit_actor` (`actor_id`,`entry_id`),
                          KEY `idx_audit_target` (`target_kind`,`target_id`),
                          KEY `idx_audit_action` (`action`,`entry_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Values set from the app; a setting with no row takes its default from the .env.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `server_settings` (
                          `name` varchar(64) NOT NULL,
                          `value` varchar(255) NOT NULL,
                          `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`name`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Channels holding their own permission set; others follow their category's. pending_fold: RoleService folds
                    // the category's set into this one at the next start, then clears it.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `channel_own_permissions` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `pending_fold` tinyint(1) NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A channel's slow mode and lock (lock_until_ms 0: until lifted). Channels live in MongoDB, so RoleService
                    // removes a deleted channel's row, as for channel_own_permissions.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `channel_moderation` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `slow_seconds` int(11) NOT NULL DEFAULT 0,
                          `locked` tinyint(1) NOT NULL DEFAULT 0,
                          `lock_until_ms` bigint(20) NOT NULL DEFAULT 0,
                          `locked_by` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // At most one row: while it says so, no invite registers an account.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `invite_pause` (
                          `id` tinyint(4) NOT NULL,
                          `until_ms` bigint(20) NOT NULL DEFAULT 0,
                          `indefinite` tinyint(1) NOT NULL DEFAULT 0,
                          `paused_by` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Usernames given up by a rename or deletion, by keyed skeleton, held back a while so nobody takes over a
                    // known name. released_by may take it back (0: a deleted account). No foreign key: it outlives the account.
                    // Expired rows are swept hourly.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `released_usernames` (
                          `username_skeleton` char(64) NOT NULL,
                          `released_by` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `released_ms` bigint(20) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`username_skeleton`,`released_by`),
                          KEY `idx_released_usernames_time` (`released_ms`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A voice channel's non-default settings. Channels live in MongoDB, so CallService's sweep removes a deleted one's row.
                    // video_cap: a streaming channel's top quality (0: 720p30, 1: 1080p30, 2: 1080p60) and most people live at once.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `voice_settings` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `bitrate_kbps` int(11) NOT NULL DEFAULT 96,
                          `temp_rooms` tinyint(1) NOT NULL DEFAULT 1,
                          `max_rooms` int(11) NOT NULL DEFAULT 25,
                          `default_limit` int(11) NOT NULL DEFAULT 0,
                          `video_cap` int(11) NOT NULL DEFAULT 2,
                          `max_streams` int(11) NOT NULL DEFAULT 16,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A voice channel's permanent rooms (temporary ones are never stored). Removed with the channel.
                    // roles_gone: a room kept to roles that were all deleted stays shut to all but managers; the cascade on
                    // voice_room_roles leaves no trace, so the room says so itself.
                    // stage: a voice room may be a stage: speakers and a listening audience; its people limit is then the audience's.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `voice_rooms` (
                          `room_id` bigint(20) unsigned NOT NULL,
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `name` varchar(200) NOT NULL,
                          `people_limit` int(11) NOT NULL DEFAULT 0,
                          `ptt_only` tinyint(1) NOT NULL DEFAULT 0,
                          `position` int(11) NOT NULL DEFAULT 0,
                          `created_by` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `roles_gone` tinyint(1) NOT NULL DEFAULT 0,
                          `stage` tinyint(1) NOT NULL DEFAULT 0,
                          `max_speakers` int(11) NOT NULL DEFAULT 6,
                          `raise_hands` tinyint(1) NOT NULL DEFAULT 1,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`room_id`),
                          KEY `idx_voice_rooms_channel` (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A Roles channel's page text. Removed with the channel, and its groups and roles with it.
                    // title: a Roles channel's heading, for a server with more than one; empty for the app's own.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `role_menus` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `description` varchar(300) NOT NULL DEFAULT '',
                          `title` varchar(64) NOT NULL DEFAULT '',
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Media albums: name sealed under the channel's key, creator, cover item (0: its first ones). Removed with the channel.
                    // cover_picture: an album's uploaded cover: its token sealed under the channel's key, and its file, owned by the album.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `media_albums` (
                          `album_id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `name` varchar(1024) NOT NULL,
                          `maker_id` bigint(20) unsigned NOT NULL,
                          `cover_item` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `updated_at` bigint(20) NOT NULL DEFAULT 0,
                          `cover_picture` varchar(2048) NOT NULL DEFAULT '',
                          `cover_blob` varchar(32) NOT NULL DEFAULT '',
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`album_id`),
                          KEY `idx_media_albums_channel` (`channel_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
                    )SQL",
                    // The name, message of the day and picture the owner sets from the app; one row.
                    // With no row the .env's SERVER_NAME, MOTD and SERVER_ICON_PATH still decide.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `server_profile` (
                          `id` tinyint(3) unsigned NOT NULL,
                          `name` varchar(40) NOT NULL,
                          `motd` varchar(200) NOT NULL DEFAULT '',
                          `icon` mediumblob DEFAULT NULL,
                          `icon_animated` mediumblob DEFAULT NULL,
                          `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Every DM identity key and device list stored, one leaf each, never removed (security/integrity/KeyLog.h): index,
                    // hash, kind (1 identity, 2 device list), account, bytes (public only) and time in ms. No foreign key: a leaf
                    // outlives its account. Filled at the first start from what is on file. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `keylog_leaves` (
                          `idx` bigint(20) unsigned NOT NULL,
                          `leaf_hash` binary(32) NOT NULL,
                          `kind` tinyint(3) unsigned NOT NULL,
                          `user_id` bigint(20) unsigned NOT NULL,
                          `payload` blob NOT NULL,
                          `created_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`idx`),
                          KEY `idx_keylog_leaves_user` (`user_id`,`kind`,`idx`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Every perfect subtree's hash: level L, index k covers leaves [k * 2^L, (k + 1) * 2^L). Proofs read O(log n). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `keylog_nodes` (
                          `level` tinyint(3) unsigned NOT NULL,
                          `idx` bigint(20) unsigned NOT NULL,
                          `hash` binary(32) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`level`,`idx`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Heads the server signed: size, root, time and the server identity's signature. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `keylog_heads` (
                          `size` bigint(20) unsigned NOT NULL,
                          `root` binary(32) NOT NULL,
                          `timestamp` bigint(20) unsigned NOT NULL,
                          `signature` binary(64) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`size`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Linked servers (plexus/link/PlexusLinks.h): alias, address as typed, identity fingerprint (raw, 32 bytes) and
                    // key once seen. state (up, connecting, unreachable, waiting, keyChanged, paused, blocked) since state_since (ms);
                    // pending_fingerprint: a key presented instead, until approved. tx_epoch, tx_next_seq: this side's queue towards it;
                    // rx_epoch, rx_last_seq: what was taken from it. Sealed.
                    // peer_max_file_mb: what a linked server said of itself: largest file (hello's maxAttachmentMb, kept across restarts), name, and
                    // icon as rebuilt here. The icon (base64 PNG) is outside the row seal, sealed by peer_icon_hash, which members ask by.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_links` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `fingerprint` binary(32) NOT NULL,
                          `alias` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `address` varchar(262) NOT NULL,
                          `state` varchar(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `paused` tinyint(3) unsigned NOT NULL DEFAULT 0,
                          `auto_paused` tinyint(3) unsigned NOT NULL DEFAULT 0,
                          `pending_fingerprint` varbinary(32) DEFAULT NULL,
                          `last_error` varchar(200) DEFAULT NULL,
                          `state_since` bigint(20) unsigned NOT NULL,
                          `features` varchar(600) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL DEFAULT '',
                          `link_version` smallint(5) unsigned NOT NULL DEFAULT 0,
                          `peer_key` varbinary(32) DEFAULT NULL,
                          `tx_epoch` binary(16) NOT NULL,
                          `tx_next_seq` bigint(20) unsigned NOT NULL DEFAULT 1,
                          `rx_epoch` varbinary(16) DEFAULT NULL,
                          `rx_last_seq` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `created_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `peer_max_file_mb` int(10) unsigned NOT NULL DEFAULT 0,
                          `peer_name` varchar(40) DEFAULT NULL,
                          `peer_icon_hash` varchar(64) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `peer_icon` mediumblob DEFAULT NULL,
                          PRIMARY KEY (`link_id`),
                          UNIQUE KEY `uq_plexus_links_fingerprint` (`fingerprint`),
                          UNIQUE KEY `uq_plexus_links_alias` (`alias`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Servers blocked by fingerprint, linked or not, with their alias if any and since when (ms). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_blocked_servers` (
                          `fingerprint` binary(32) NOT NULL,
                          `alias_at_block` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `since` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`fingerprint`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // People on other servers the operator blocked, by server fingerprint (so a block outlives re-adding the link),
                    // with their name and alias. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_blocked_users` (
                          `fingerprint` binary(32) NOT NULL,
                          `remote_user_id` bigint(20) unsigned NOT NULL,
                          `name` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `alias_at_block` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `since` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`fingerprint`,`remote_user_id`)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Public DM keys: the signed prekey, current and previous, and a stock of one-time prekeys.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_signed_prekeys` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `current_key_id` bigint(20) unsigned DEFAULT NULL,
                          `current_public_key` varchar(64) DEFAULT NULL,
                          `current_signature` varchar(128) DEFAULT NULL,
                          `current_created_at` bigint(20) unsigned DEFAULT NULL,
                          `previous_key_id` bigint(20) unsigned DEFAULT NULL,
                          `previous_public_key` varchar(64) DEFAULT NULL,
                          `previous_signature` varchar(128) DEFAULT NULL,
                          `previous_created_at` bigint(20) unsigned DEFAULT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`device_id`),
                          CONSTRAINT `fk_spk_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_one_time_prekeys` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `key_id` bigint(20) unsigned NOT NULL,
                          `public_key` varchar(64) NOT NULL,
                          PRIMARY KEY (`user_id`,`device_id`,`key_id`),
                          CONSTRAINT `fk_opk_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The mailboxes: what waits for an account that is offline.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_control_mailbox` (
                          `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
                          `to_user_id` bigint(20) unsigned NOT NULL,
                          `from_user_id` bigint(20) unsigned DEFAULT NULL,
                          `kind` varchar(16) NOT NULL,
                          `payload` mediumtext NOT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `to_device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `from_device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `from_link_id` bigint(20) unsigned DEFAULT NULL,
                          `from_remote_user` bigint(20) unsigned DEFAULT NULL,
                          PRIMARY KEY (`id`),
                          KEY `idx_control_mailbox_recipient` (`to_user_id`,`id`),
                          KEY `fk_control_mailbox_from` (`from_user_id`),
                          KEY `idx_control_mailbox_device` (`to_user_id`,`to_device_id`,`id`),
                          KEY `idx_control_mailbox_remote` (`to_user_id`,`to_device_id`,`from_link_id`,`from_remote_user`),
                          KEY `fk_control_mailbox_from_link` (`from_link_id`),
                          CONSTRAINT `fk_control_mailbox_from` FOREIGN KEY (`from_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_control_mailbox_from_link` FOREIGN KEY (`from_link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_control_mailbox_to` FOREIGN KEY (`to_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_message_mailbox` (
                          `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
                          `to_user_id` bigint(20) unsigned NOT NULL,
                          `from_user_id` bigint(20) unsigned DEFAULT NULL,
                          `ciphertext` mediumtext NOT NULL,
                          `nonce` varchar(64) NOT NULL,
                          `timestamp` bigint(20) unsigned NOT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `ratchet_pub` varchar(64) NOT NULL DEFAULT '',
                          `prev_chain_len` int(10) unsigned NOT NULL DEFAULT 0,
                          `msg_num` int(10) unsigned NOT NULL DEFAULT 0,
                          `to_device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `from_device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `key_nonce` varchar(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `key_ciphertext` varchar(512) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                          `copy_to` bigint(20) unsigned DEFAULT NULL,
                          `from_link_id` bigint(20) unsigned DEFAULT NULL,
                          `from_remote_user` bigint(20) unsigned DEFAULT NULL,
                          `copy_to_link_id` bigint(20) unsigned DEFAULT NULL,
                          `send_id` varchar(24) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
                          PRIMARY KEY (`id`),
                          KEY `idx_message_mailbox_recipient` (`to_user_id`,`id`),
                          KEY `fk_message_mailbox_from` (`from_user_id`),
                          KEY `idx_message_mailbox_device` (`to_user_id`,`to_device_id`,`id`),
                          KEY `idx_message_mailbox_remote` (`to_user_id`,`to_device_id`,`from_link_id`,`from_remote_user`),
                          KEY `fk_message_mailbox_from_link` (`from_link_id`),
                          KEY `fk_message_mailbox_copy_link` (`copy_to_link_id`),
                          CONSTRAINT `fk_message_mailbox_copy_link` FOREIGN KEY (`copy_to_link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_message_mailbox_from` FOREIGN KEY (`from_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_message_mailbox_from_link` FOREIGN KEY (`from_link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_message_mailbox_to` FOREIGN KEY (`to_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Direct conversation pairs, the lower user id first.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_sessions` (
                          `user_lo` bigint(20) unsigned NOT NULL,
                          `user_hi` bigint(20) unsigned NOT NULL,
                          `state` varchar(16) NOT NULL,
                          `requested_by` bigint(20) unsigned NOT NULL,
                          `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_lo`,`user_hi`),
                          KEY `fk_dm_sessions_hi` (`user_hi`),
                          CONSTRAINT `fk_dm_sessions_hi` FOREIGN KEY (`user_hi`) REFERENCES `users` (`user_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_dm_sessions_lo` FOREIGN KEY (`user_lo`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `user_roles` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`role_id`),
                          KEY `fk_user_roles_role` (`role_id`),
                          CONSTRAINT `fk_user_roles_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_user_roles_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `permission_overwrites` (
                          `target_id` bigint(20) unsigned NOT NULL,
                          `target_kind` tinyint(4) NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `allow_bits` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `deny_bits` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `required` tinyint(1) NOT NULL DEFAULT 0,
                          PRIMARY KEY (`target_id`,`target_kind`,`role_id`),
                          KEY `fk_overwrites_role` (`role_id`),
                          CONSTRAINT `fk_overwrites_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Server-wide pictures, not personal data: fetched by hash like avatars. Names are unique per kind
                    // ignoring case, as :name: is typed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `expressions` (
                          `expression_id` bigint(20) unsigned NOT NULL,
                          `kind` tinyint(3) unsigned NOT NULL,
                          `animated` tinyint(1) NOT NULL DEFAULT 0,
                          `name` varchar(32) NOT NULL,
                          `image` mediumtext NOT NULL,
                          `image_hash` char(64) NOT NULL,
                          `created_by` bigint(20) unsigned DEFAULT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`expression_id`),
                          UNIQUE KEY `uq_expressions_name` (`kind`,`name`),
                          KEY `idx_expressions_hash` (`image_hash`),
                          KEY `fk_expressions_creator` (`created_by`),
                          CONSTRAINT `fk_expressions_creator` FOREIGN KEY (`created_by`) REFERENCES `users` (`user_id`) ON DELETE SET NULL
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A device's chain of resume tokens, which logs it back in without its password; only digests of the secrets.
                    // The next one is kept apart until used, so a lost answer costs nothing. Times are UTC.
                    // via_code: whether a device's chain began with the code rather than the password.
                    // device_id: the device a resume chain logs in on, once its connection named it: a removed device's chains go with it.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `resume_chains` (
                          `chain_id` char(32) NOT NULL,
                          `user_id` bigint(20) unsigned NOT NULL,
                          `current_hash` char(64) NOT NULL,
                          `next_hash` char(64) DEFAULT NULL,
                          `created_at` datetime NOT NULL,
                          `used_at` datetime NOT NULL,
                          `via_code` tinyint(1) NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `device_id` char(32) DEFAULT NULL,
                          PRIMARY KEY (`chain_id`),
                          KEY `idx_resume_chains_user` (`user_id`,`used_at`),
                          CONSTRAINT `fk_resume_chains_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin
                    )SQL",
                    // What a category or channel says about one member, as permission_overwrites does for a role. Goes with the account.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `member_overwrites` (
                          `target_id` bigint(20) unsigned NOT NULL,
                          `target_kind` tinyint(4) NOT NULL,
                          `user_id` bigint(20) unsigned NOT NULL,
                          `allow_bits` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `deny_bits` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `required` tinyint(1) NOT NULL DEFAULT 0,
                          PRIMARY KEY (`target_id`,`target_kind`,`user_id`),
                          KEY `idx_member_overwrites_user` (`user_id`),
                          CONSTRAINT `fk_member_overwrites_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Who may not write until when. Goes with the account; expired rows are removed when next read or at start.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `member_timeouts` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `until_ms` bigint(20) NOT NULL,
                          `set_by` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`),
                          CONSTRAINT `fk_member_timeouts_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles a lock leaves a channel open to. Goes with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `channel_lock_exempt` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`,`role_id`),
                          KEY `idx_channel_lock_exempt_role` (`role_id`),
                          CONSTRAINT `fk_channel_lock_exempt_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Who blocked whom. Goes with either account; the second key finds who blocked an account being deleted.
                    // The server keeps all of it in memory.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `user_blocks` (
                          `blocker_id` bigint(20) unsigned NOT NULL,
                          `blocked_id` bigint(20) unsigned NOT NULL,
                          `created_ms` bigint(20) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`blocker_id`,`blocked_id`),
                          KEY `idx_user_blocks_blocked` (`blocked_id`),
                          CONSTRAINT `fk_user_blocks_blocked` FOREIGN KEY (`blocked_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_user_blocks_blocker` FOREIGN KEY (`blocker_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Accounts muted or deafened in every call by a moderator, and by whom. Goes with the account;
                    // a row with neither is removed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `call_moderation` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `muted` tinyint(1) NOT NULL DEFAULT 0,
                          `deafened` tinyint(1) NOT NULL DEFAULT 0,
                          `set_by` bigint(20) unsigned NOT NULL,
                          `set_ms` bigint(20) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`),
                          CONSTRAINT `fk_call_moderation_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles a room is kept to. Goes with the room and with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `voice_room_roles` (
                          `room_id` bigint(20) unsigned NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`room_id`,`role_id`),
                          KEY `fk_voice_room_roles_role` (`role_id`),
                          CONSTRAINT `fk_voice_room_roles_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_voice_room_roles_room` FOREIGN KEY (`room_id`) REFERENCES `voice_rooms` (`room_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Its groups, in order: mode 0 pick one, 1 pick many, 2 up to max_picks.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `role_menu_groups` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `position` int(11) NOT NULL,
                          `name` varchar(64) NOT NULL,
                          `mode` tinyint(4) NOT NULL DEFAULT 1,
                          `max_picks` int(11) NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`,`position`),
                          CONSTRAINT `fk_role_menu_groups_menu` FOREIGN KEY (`channel_id`) REFERENCES `role_menus` (`channel_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles that go straight on a stage. Go with the room and with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `voice_room_speakers` (
                          `room_id` bigint(20) unsigned NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`room_id`,`role_id`),
                          KEY `fk_voice_room_speakers_role` (`role_id`),
                          CONSTRAINT `fk_voice_room_speakers_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_voice_room_speakers_room` FOREIGN KEY (`room_id`) REFERENCES `voice_rooms` (`room_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Each album's items in order, by kind: 0 picture, 1 video, 2 sound, 3 link. Go with the album.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `media_album_items` (
                          `album_id` bigint(20) unsigned NOT NULL,
                          `item_id` bigint(20) unsigned NOT NULL,
                          `position` int(11) NOT NULL,
                          `kind` tinyint(4) NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`album_id`,`item_id`),
                          KEY `idx_media_album_items_item` (`item_id`),
                          CONSTRAINT `fk_media_album_items_album` FOREIGN KEY (`album_id`) REFERENCES `media_albums` (`album_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The account's device list as its identity key signed it: one row, ids as a sorted JSON array. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_device_lists` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `version` int(10) unsigned NOT NULL,
                          `devices` text CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `signature` varchar(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`),
                          CONSTRAINT `fk_device_lists_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // One row per listed device: when last active and whose mailbox is whose. Sealed except last_seen.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_devices` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `last_seen` datetime DEFAULT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`device_id`),
                          CONSTRAINT `fk_devices_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The account's sync log, written and read back in order by its devices. sealed is opaque; sealed_hash is the
                    // server's hash of it, sealed in its place. once_tag is set only for entries allowed once, so the unique key holds
                    // only for those. pending marks a compaction's page until its commit. Sealed except the sealed column.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `sync_log` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `seq` bigint(20) unsigned NOT NULL,
                          `skv` int(10) unsigned NOT NULL,
                          `tag` binary(32) NOT NULL,
                          `once` tinyint(1) NOT NULL DEFAULT 0,
                          `once_tag` binary(32) DEFAULT NULL,
                          `kind` tinyint(3) unsigned NOT NULL,
                          `size` int(10) unsigned NOT NULL,
                          `sealed` mediumblob NOT NULL,
                          `sealed_hash` binary(32) NOT NULL,
                          `device_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `pending` tinyint(1) NOT NULL DEFAULT 0,
                          `compaction_id` char(32) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
                          `created_at` datetime NOT NULL DEFAULT current_timestamp(),
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`seq`),
                          UNIQUE KEY `uq_sync_log_once` (`user_id`,`once_tag`),
                          KEY `idx_sync_log_compaction` (`user_id`,`compaction_id`),
                          CONSTRAINT `fk_sync_log_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // DM attachments the log keeps for the account past fetch and expiry; seq is the entry that pinned each,
                    // ordering them by age. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `sync_log_pins` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `attachment_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                          `seq` bigint(20) unsigned NOT NULL,
                          `size` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`attachment_id`),
                          KEY `idx_sync_log_pins_age` (`user_id`,`seq`),
                          CONSTRAINT `fk_sync_log_pins_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // One row per account with a log: next seq, history switch, bytes counted against the cap, and the
                    // compaction lease (until in ms; bytes are its pages so far). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `sync_log_state` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `next_seq` bigint(20) unsigned NOT NULL DEFAULT 1,
                          `enabled` tinyint(1) NOT NULL DEFAULT 1,
                          `used_bytes` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `compaction_id` char(32) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
                          `compaction_device` char(32) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
                          `compaction_until` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `compaction_bytes` bigint(20) unsigned NOT NULL DEFAULT 0,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`),
                          CONSTRAINT `fk_sync_log_state_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Each backup code's wrap of the account's code key, made on a device under a key only that code gives; opaque.
                    // slot: the code's place in users.backup_codes; set_id: its set's hash (rules/CodeSet.h setIdOf()), so wraps
                    // of an earlier set never pass for the current one. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_code_wraps` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `slot` tinyint(3) unsigned NOT NULL,
                          `set_id` binary(32) NOT NULL,
                          `salt` varbinary(16) NOT NULL,
                          `sealed` varbinary(128) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`slot`),
                          CONSTRAINT `fk_code_wraps_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The keyring, every sync key of the account wrapped under the code key; version is the keys'. Opaque. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_keyring_wrap` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `version` int(10) unsigned NOT NULL,
                          `sealed` blob NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`),
                          CONSTRAINT `fk_keyring_wrap_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Hashes of the admit tokens a code handed out, each good for one device list publish until expires_at (ms). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_admit_tokens` (
                          `user_id` bigint(20) unsigned NOT NULL,
                          `token_hash` binary(32) NOT NULL,
                          `expires_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`user_id`,`token_hash`),
                          KEY `idx_admit_tokens_expiry` (`expires_at`),
                          CONSTRAINT `fk_admit_tokens_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Each link's queue: opaque bodies in seq order until taken or expired (ms). body_hash seals the body and a read
                    // checks it, so a seal never reads megabytes back. Sealed.
                    // owner_user_id: the member an item was queued for, so a deleted, erased or banned account's items leave the queue.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_queue` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `seq` bigint(20) unsigned NOT NULL,
                          `kind` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `body` mediumblob NOT NULL,
                          `body_hash` binary(32) NOT NULL,
                          `created_at` bigint(20) unsigned NOT NULL,
                          `expires_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `owner_user_id` bigint(20) unsigned DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`seq`),
                          KEY `idx_plexus_queue_expiry` (`expires_at`),
                          KEY `idx_plexus_queue_owner` (`link_id`,`owner_user_id`),
                          CONSTRAINT `fk_plexus_queue_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Members' conversations with people on linked servers (plexus/dm/PlexusDm.h): state requested or accepted, and
                    // whether the member wrote first. Removing the link or replacing its key takes the rows. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `dm_remote_sessions` (
                          `local_user_id` bigint(20) unsigned NOT NULL,
                          `link_id` bigint(20) unsigned NOT NULL,
                          `remote_user_id` bigint(20) unsigned NOT NULL,
                          `state` varchar(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `requested_by_local` tinyint(3) unsigned NOT NULL DEFAULT 0,
                          `updated_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`local_user_id`,`link_id`,`remote_user_id`),
                          KEY `idx_dm_remote_sessions_link` (`link_id`,`remote_user_id`),
                          CONSTRAINT `fk_dm_remote_sessions_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_dm_remote_sessions_user` FOREIGN KEY (`local_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Ids of delivered items per link, so an item resent after a lost ack is delivered once. Written in the
                    // delivering transaction; kept eight days, longer than any queue keeps an item. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_dm_seen` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `item_id` binary(16) NOT NULL,
                          `seen_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`item_id`),
                          KEY `idx_plexus_dm_seen_at` (`seen_at`),
                          CONSTRAINT `fk_plexus_dm_seen_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Sends queued for a linked server with no answer yet: only those become a status for their sender. Kept past
                    // expiry so a late receipt still clears it; pruned a day after the queue's time to live. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_dm_sent` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `send_id` binary(16) NOT NULL,
                          `from_user_id` bigint(20) unsigned NOT NULL,
                          `to_user_id` bigint(20) unsigned NOT NULL,
                          `created_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`send_id`),
                          KEY `idx_plexus_dm_sent_at` (`created_at`),
                          KEY `fk_plexus_dm_sent_user` (`from_user_id`),
                          CONSTRAINT `fk_plexus_dm_sent_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_plexus_dm_sent_user` FOREIGN KEY (`from_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Each linked server's key log head as verified (role current) and, once two heads contradict, both as
                    // evidence (fork_held, fork_heard). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_peer_heads` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `role` varchar(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `size` bigint(20) unsigned NOT NULL,
                          `root` binary(32) NOT NULL,
                          `timestamp` bigint(20) unsigned NOT NULL,
                          `signature` binary(64) NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`role`),
                          CONSTRAINT `fk_plexus_peer_heads_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // People on linked servers a member blocked: what they send is dropped. One cap with local blocks. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_member_blocks` (
                          `local_user_id` bigint(20) unsigned NOT NULL,
                          `link_id` bigint(20) unsigned NOT NULL,
                          `remote_user_id` bigint(20) unsigned NOT NULL,
                          `created_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`local_user_id`,`link_id`,`remote_user_id`),
                          KEY `idx_plexus_member_blocks_remote` (`link_id`,`remote_user_id`),
                          CONSTRAINT `fk_plexus_member_blocks_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_plexus_member_blocks_user` FOREIGN KEY (`local_user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Profiles of remote people members talk with: name, display name as cleaned here, avatar as rebuilt here
                    // (base64, outside the seal, sealed by avatar_hash). Gone with the last conversation. Sealed.
                    // bio: what a remote person shares with their profile; the banner is fetched by its hash, as the avatar is.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_remote_profiles` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `remote_user_id` bigint(20) unsigned NOT NULL,
                          `username` varchar(32) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `display_name` varchar(32) DEFAULT NULL,
                          `avatar` mediumblob DEFAULT NULL,
                          `avatar_hash` varchar(64) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          `updated_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          `bio` varchar(190) DEFAULT NULL,
                          `custom_status` varchar(128) DEFAULT NULL,
                          `banner` mediumblob DEFAULT NULL,
                          `banner_hash` varchar(64) CHARACTER SET ascii COLLATE ascii_general_ci DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`remote_user_id`),
                          KEY `idx_plexus_remote_profiles_avatar` (`avatar_hash`),
                          KEY `idx_plexus_remote_profiles_banner` (`banner_hash`),
                          CONSTRAINT `fk_plexus_remote_profiles_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The hash of the profile each member last sent each linked server, so an unchanged one is not resent. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_profile_sent` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `user_id` bigint(20) unsigned NOT NULL,
                          `hash` binary(32) NOT NULL,
                          `sent_at` bigint(20) unsigned NOT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`user_id`),
                          KEY `fk_plexus_profile_sent_user` (`user_id`),
                          CONSTRAINT `fk_plexus_profile_sent_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_plexus_profile_sent_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Hubs on linked servers this server joins or is invited to (plexus/hubs/PlexusHubs.h): id there, name, description,
                    // counts and channels as the host last said, and whether members may join; no posts. Goes with the link.
                    // card_keys: the keys the members' cards were issued under, so a key change re-issues them. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_hubs` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `hub_id` char(32) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `state` varchar(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `name` varchar(255) NOT NULL,
                          `description` text NOT NULL,
                          `servers` int(10) unsigned NOT NULL DEFAULT 0,
                          `members` int(10) unsigned NOT NULL DEFAULT 0,
                          `channels` mediumtext NOT NULL,
                          `may_join` tinyint(3) unsigned NOT NULL DEFAULT 1,
                          `invited_at` bigint(20) unsigned NOT NULL,
                          `updated_at` bigint(20) unsigned NOT NULL,
                          `card_keys` char(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL DEFAULT '',
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`hub_id`),
                          CONSTRAINT `fk_plexus_hubs_link` FOREIGN KEY (`link_id`) REFERENCES `plexus_links` (`link_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles in each group: in one group per channel at most; removed from every page when deleted.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `role_menu_roles` (
                          `channel_id` bigint(20) unsigned NOT NULL,
                          `role_id` bigint(20) unsigned NOT NULL,
                          `group_pos` int(11) NOT NULL,
                          `position` int(11) NOT NULL,
                          `about` varchar(100) NOT NULL DEFAULT '',
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`channel_id`,`role_id`),
                          KEY `fk_role_menu_roles_group` (`channel_id`,`group_pos`),
                          KEY `fk_role_menu_roles_role` (`role_id`),
                          CONSTRAINT `fk_role_menu_roles_group` FOREIGN KEY (`channel_id`, `group_pos`) REFERENCES `role_menu_groups` (`channel_id`, `position`) ON DELETE CASCADE,
                          CONSTRAINT `fk_role_menu_roles_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`role_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Members who joined (or are joining) each such hub, with the signing key their card names, so an act signed
                    // with another key is refused here, never struck at the host. Goes with the hub or the account. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS `plexus_hub_members` (
                          `link_id` bigint(20) unsigned NOT NULL,
                          `hub_id` char(32) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `user_id` bigint(20) unsigned NOT NULL,
                          `state` varchar(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
                          `at` bigint(20) unsigned NOT NULL,
                          `sign_pub` varbinary(32) DEFAULT NULL,
                          `row_mac` varbinary(32) DEFAULT NULL,
                          PRIMARY KEY (`link_id`,`hub_id`,`user_id`),
                          KEY `idx_plexus_hub_members_user` (`user_id`),
                          CONSTRAINT `fk_plexus_hub_members_hub` FOREIGN KEY (`link_id`, `hub_id`) REFERENCES `plexus_hubs` (`link_id`, `hub_id`) ON DELETE CASCADE,
                          CONSTRAINT `fk_plexus_hub_members_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The built-in roles a new server starts with; the owner gets role 2, which RoleService grants every bit.
                    R"SQL(
                        INSERT IGNORE INTO roles (role_id, name, color, position, permissions, hoist) VALUES
                            (1, '@everyone', 0, 0, 240518627328, 0),
                            (2, 'Owner', 15251747, 1000000, 422212467098111, 1),
                            (3, 'Administrator', 5793266, 2, 1, 1),
                            (4, 'Moderator', 3908957, 1, 140760390830176, 1)
                    )SQL",
                }
            },

            // Template for the next one; ADD COLUMN IF NOT EXISTS makes a re-run after a partial failure safe.
            // {
            //     2,
            //     "short description",
            //     {
            //         R"SQL(
            //             ALTER TABLE users
            //             ADD COLUMN IF NOT EXISTS some_column VARCHAR(32) DEFAULT NULL
            //         )SQL",
            //     }
            // },
        };

        return migrations;
    }

    std::string schemaRefusal(int version, const std::string& first) {
        const std::string at = "this database is at schema version " + std::to_string(version);
        if (beforeOneZero(version, first) && version < kLastBeforeOneZero)
            return at + " from before 1.0, older than this server upgrades. Upgrade it with the last SynapSYS release "
                        "before 1.0 first, then start this one.";
        const int newest = beforeOneZero(version, first) ? kLastBeforeOneZero : schemaMigrations().back().version;
        if (version > newest) return at + ", which this server does not know. Start the release that made it; nothing was changed.";
        return {};
    }
} // namespace synapsys::services
