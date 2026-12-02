#include "src/store/sql/SchemaMigrations.h"

namespace synapsys::services {

    const std::vector<Migration> &schemaMigrations() {
        // APPEND ONLY. Editing a migration that has already run leaves
        // deployed schemas diverged, because they will not run it again.
        // Every statement must also be idempotent: DDL commits implicitly, so
        // a corrected migration re-runs from its first statement.
        static const std::vector<Migration> migrations = {
            {
                kBaselineVersion,
                "baseline schema",
                {
                    // Accounts. Usernames, display names, bios, statuses and
                    // recovery salts are sealed by FieldCipher, each bound to
                    // its column and row; username_index and username_skeleton
                    // are its keyed hashes of the name and of what the name
                    // looks like. presence is the one the account chose:
                    // 0 online, 1 idle, 2 do not disturb, 3 invisible; see
                    // Presence.h.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS users (
                            user_id               BIGINT UNSIGNED NOT NULL,
                            account_id            CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            username              VARCHAR(255)    NOT NULL,
                            backup_codes          TEXT            DEFAULT NULL,
                            profile_picture       LONGTEXT        DEFAULT NULL,
                            hashed_password       VARCHAR(255)    NOT NULL,
                            recovery_public_key   VARCHAR(64)     DEFAULT NULL,
                            dm_public_key         VARCHAR(64)     DEFAULT NULL,
                            dm_sign_public_key    VARCHAR(64)     DEFAULT NULL,
                            created_at            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            is_active             TINYINT(1)      NOT NULL DEFAULT 1,
                            dm_mailbox_on         TINYINT(1)      NOT NULL DEFAULT 1,
                            profile_picture_hash  CHAR(64)        DEFAULT NULL,
                            recovery_salt         TEXT            DEFAULT NULL,
                            must_change_password  TINYINT(1)      NOT NULL DEFAULT 0,
                            bio                   TEXT            DEFAULT NULL,
                            banner                LONGTEXT        DEFAULT NULL,
                            banner_hash           CHAR(64)        DEFAULT NULL,
                            username_index        CHAR(64)        NOT NULL,
                            custom_status         TEXT            DEFAULT NULL,
                            username_skeleton     CHAR(64)        DEFAULT NULL,
                            login_salt            CHAR(32) CHARACTER SET ascii DEFAULT NULL,
                            presence              TINYINT UNSIGNED NOT NULL DEFAULT 0,
                            display_name          TEXT            DEFAULT NULL,
                            PRIMARY KEY (user_id),
                            UNIQUE KEY uq_users_account_id (account_id),
                            UNIQUE KEY uq_users_username_index (username_index),
                            KEY idx_users_active (is_active),
                            KEY idx_users_avatar_hash (profile_picture_hash),
                            KEY idx_users_banner_hash (banner_hash),
                            KEY idx_users_username_skeleton (username_skeleton)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Public DM keys: the signed prekey, the current one and the
                    // one before, and a stock of one-time prekeys.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_signed_prekeys (
                            user_id             BIGINT UNSIGNED NOT NULL,
                            current_key_id      BIGINT UNSIGNED DEFAULT NULL,
                            current_public_key  VARCHAR(64)     DEFAULT NULL,
                            current_signature   VARCHAR(128)    DEFAULT NULL,
                            current_created_at  BIGINT UNSIGNED DEFAULT NULL,
                            previous_key_id     BIGINT UNSIGNED DEFAULT NULL,
                            previous_public_key VARCHAR(64)     DEFAULT NULL,
                            previous_signature  VARCHAR(128)    DEFAULT NULL,
                            previous_created_at BIGINT UNSIGNED DEFAULT NULL,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_spk_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_one_time_prekeys (
                            user_id    BIGINT UNSIGNED NOT NULL,
                            key_id     BIGINT UNSIGNED NOT NULL,
                            public_key VARCHAR(64)     NOT NULL,
                            PRIMARY KEY (user_id, key_id),
                            CONSTRAINT fk_opk_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The mailboxes: what waits for an account that is offline.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_control_mailbox (
                            id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                            to_user_id   BIGINT UNSIGNED NOT NULL,
                            from_user_id BIGINT UNSIGNED NOT NULL,
                            kind         VARCHAR(16)     NOT NULL,
                            payload      MEDIUMTEXT      NOT NULL,
                            created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            PRIMARY KEY (id),
                            KEY idx_control_mailbox_recipient (to_user_id, id),
                            CONSTRAINT fk_control_mailbox_to FOREIGN KEY (to_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_control_mailbox_from FOREIGN KEY (from_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_message_mailbox (
                            id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                            to_user_id     BIGINT UNSIGNED NOT NULL,
                            from_user_id   BIGINT UNSIGNED NOT NULL,
                            ciphertext     MEDIUMTEXT      NOT NULL,
                            nonce          VARCHAR(64)     NOT NULL,
                            timestamp      BIGINT UNSIGNED NOT NULL,
                            created_at     DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            ratchet_pub    VARCHAR(64)     NOT NULL DEFAULT '',
                            prev_chain_len INT UNSIGNED    NOT NULL DEFAULT 0,
                            msg_num        INT UNSIGNED    NOT NULL DEFAULT 0,
                            PRIMARY KEY (id),
                            KEY idx_message_mailbox_recipient (to_user_id, id),
                            CONSTRAINT fk_message_mailbox_to FOREIGN KEY (to_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_message_mailbox_from FOREIGN KEY (from_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Direct conversation pairs, the lower user id first.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_sessions (
                            user_lo      BIGINT UNSIGNED NOT NULL,
                            user_hi      BIGINT UNSIGNED NOT NULL,
                            state        VARCHAR(16)     NOT NULL,
                            requested_by BIGINT UNSIGNED NOT NULL,
                            updated_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                            PRIMARY KEY (user_lo, user_hi),
                            CONSTRAINT fk_dm_sessions_lo FOREIGN KEY (user_lo)
                                REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_dm_sessions_hi FOREIGN KEY (user_hi)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Roles, who holds them, and the per-channel overwrites. A
                    // divider is a row among the roles that only heads the ones
                    // below it on member cards; see Role.h. Nobody holds one,
                    // and it carries no colour, flags or permissions.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS roles (
                            role_id      BIGINT UNSIGNED NOT NULL,
                            name         VARCHAR(64)     NOT NULL,
                            color        INT UNSIGNED    NOT NULL DEFAULT 0,
                            position     INT             NOT NULL DEFAULT 1,
                            permissions  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            hoist        TINYINT(1)      NOT NULL DEFAULT 0,
                            mentionable  TINYINT(1)      NOT NULL DEFAULT 0,
                            created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            is_divider   TINYINT(1)      NOT NULL DEFAULT 0,
                            PRIMARY KEY (role_id),
                            UNIQUE KEY uq_roles_name (name)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS user_roles (
                            user_id  BIGINT UNSIGNED NOT NULL,
                            role_id  BIGINT UNSIGNED NOT NULL,
                            PRIMARY KEY (user_id, role_id),
                            CONSTRAINT fk_user_roles_user
                                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_user_roles_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS permission_overwrites (
                            target_id    BIGINT UNSIGNED NOT NULL,
                            target_kind  TINYINT         NOT NULL,
                            role_id      BIGINT UNSIGNED NOT NULL,
                            allow_bits   BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            deny_bits    BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (target_id, target_kind, role_id),
                            CONSTRAINT fk_overwrites_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The built-in roles. @everyone and Owner must exist: the
                    // owner is given role 2. The Owner's own bits do not
                    // matter; RoleService grants the owner every permission.
                    // Administrator: the administrator bit. Moderator: kick,
                    // ban, time out, manage messages, view, send, attach, and
                    // manage each kind of content (bits 24, 26, 28, 30, 32, 34).
                    R"SQL(
                        INSERT IGNORE INTO roles (role_id, name, color, position, permissions, hoist) VALUES
                            (1, '@everyone',     0,        0,       458752,      0),
                            (2, 'Owner',         15251747, 1000000, 2032127,     1),
                            (3, 'Administrator', 5793266,  2,       1,           1),
                            (4, 'Moderator',     3908957,  1,       22902474848, 1)
                    )SQL",

                    // What was done to the server; ids only, never names.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS audit_log (
                            entry_id     BIGINT UNSIGNED NOT NULL,
                            created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            actor_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            action       VARCHAR(48)     NOT NULL,
                            target_kind  TINYINT         NOT NULL DEFAULT 0,
                            target_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            details      TEXT            DEFAULT NULL,
                            actor_alias  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (entry_id),
                            KEY idx_audit_created (created_at),
                            KEY idx_audit_actor (actor_id, entry_id),
                            KEY idx_audit_target (target_kind, target_id),
                            KEY idx_audit_action (action, entry_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Values set from the app; a setting with no row takes its default from the .env.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS server_settings (
                            name       VARCHAR(64)  NOT NULL,
                            value      VARCHAR(255) NOT NULL,
                            updated_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                            PRIMARY KEY (name)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Pictures everyone on the server may use, not anybody's
                    // personal data: kept as they are, fetched by hash like avatars.
                    // Names are unique per kind without regard to case, as
                    // :name: is typed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS expressions (
                            expression_id BIGINT UNSIGNED  NOT NULL,
                            kind          TINYINT UNSIGNED NOT NULL,
                            animated      TINYINT(1)       NOT NULL DEFAULT 0,
                            name          VARCHAR(32)      NOT NULL,
                            image         MEDIUMTEXT       NOT NULL,
                            image_hash    CHAR(64)         NOT NULL,
                            created_by    BIGINT UNSIGNED  NULL,
                            created_at    DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            PRIMARY KEY (expression_id),
                            UNIQUE KEY uq_expressions_name (kind, name),
                            KEY idx_expressions_hash (image_hash),
                            CONSTRAINT fk_expressions_creator FOREIGN KEY (created_by)
                                REFERENCES users (user_id) ON DELETE SET NULL
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // A device's chain of resume tokens: what logs it back in
                    // without its password. Only digests of the secrets, never
                    // the secrets. The next one is kept apart until the device
                    // uses it, so an answer lost on the way costs nothing.
                    // Times are UTC.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS resume_chains (
                            chain_id      CHAR(32)        CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            user_id       BIGINT UNSIGNED NOT NULL,
                            current_hash  CHAR(64)        CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            next_hash     CHAR(64)        CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
                            created_at    DATETIME        NOT NULL,
                            used_at       DATETIME        NOT NULL,
                            PRIMARY KEY (chain_id),
                            KEY idx_resume_chains_user (user_id, used_at),
                            CONSTRAINT fk_resume_chains_user FOREIGN KEY (user_id)
                                REFERENCES users (user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=ascii
                          COLLATE=ascii_bin
                    )SQL",

                    // What a category or channel says about one member, as
                    // permission_overwrites does about a role. Goes with the account.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS member_overwrites (
                            target_id    BIGINT UNSIGNED NOT NULL,
                            target_kind  TINYINT         NOT NULL,
                            user_id      BIGINT UNSIGNED NOT NULL,
                            allow_bits   BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            deny_bits    BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (target_id, target_kind, user_id),
                            KEY idx_member_overwrites_user (user_id),
                            CONSTRAINT fk_member_overwrites_user
                                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The channels holding a set of their own; every other
                    // channel follows its category's. pending_fold marks a
                    // channel whose category's set RoleService still has to
                    // fold into its own at the next start, where it knows
                    // which category that is; it then clears the mark.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS channel_own_permissions (
                            channel_id    BIGINT UNSIGNED NOT NULL,
                            pending_fold  TINYINT(1)      NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Who may not write until when. Goes with the account; a
                    // row whose time has passed means nothing and is removed
                    // when it is next looked at or at the next start.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS member_timeouts (
                            user_id   BIGINT UNSIGNED NOT NULL,
                            until_ms  BIGINT          NOT NULL,
                            set_by    BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_member_timeouts_user
                                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A channel's slow mode and lock. Channels live in MongoDB,
                    // so a deleted channel's row is removed by RoleService,
                    // as channel_own_permissions' is. lock_until_ms 0 is a
                    // lock that lasts until it is lifted.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS channel_moderation (
                            channel_id     BIGINT UNSIGNED NOT NULL,
                            slow_seconds   INT             NOT NULL DEFAULT 0,
                            locked         TINYINT(1)      NOT NULL DEFAULT 0,
                            lock_until_ms  BIGINT          NOT NULL DEFAULT 0,
                            locked_by      BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles a lock leaves a channel open to. Goes with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS channel_lock_exempt (
                            channel_id  BIGINT UNSIGNED NOT NULL,
                            role_id     BIGINT UNSIGNED NOT NULL,
                            PRIMARY KEY (channel_id, role_id),
                            KEY idx_channel_lock_exempt_role (role_id),
                            CONSTRAINT fk_channel_lock_exempt_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // At most one row: while it says so, no invite registers an account.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS invite_pause (
                            id         TINYINT         NOT NULL,
                            until_ms   BIGINT          NOT NULL DEFAULT 0,
                            indefinite TINYINT(1)      NOT NULL DEFAULT 0,
                            paused_by  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // A username given up by a rename or an account deletion,
                    // by its look-alike skeleton (keyed, as on users), kept
                    // from everyone else for a while so nobody takes over a
                    // name people know. released_by is the account that may
                    // take it back; 0 for a deleted one. No foreign key: the
                    // reservation outlives the account it came from. Rows past
                    // their time mean nothing and are swept hourly.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS released_usernames (
                            username_skeleton  CHAR(64)        NOT NULL,
                            released_by        BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            released_ms        BIGINT          NOT NULL,
                            PRIMARY KEY (username_skeleton, released_by),
                            KEY idx_released_usernames_time (released_ms)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Who blocked whom, and when. Goes with either account.
                    // The second key answers "who blocked this one" when an
                    // account is deleted; the server keeps all of it in memory.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS user_blocks (
                            blocker_id  BIGINT UNSIGNED NOT NULL,
                            blocked_id  BIGINT UNSIGNED NOT NULL,
                            created_ms  BIGINT          NOT NULL,
                            PRIMARY KEY (blocker_id, blocked_id),
                            KEY idx_user_blocks_blocked (blocked_id),
                            CONSTRAINT fk_user_blocks_blocker
                                FOREIGN KEY (blocker_id) REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_user_blocks_blocked
                                FOREIGN KEY (blocked_id) REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            // Numbered past the 27 the schema had before its baseline was
            // folded to 1, so a database recorded at either version takes it.
            {
                28,
                "apoptosis codes",
                {
                    // The account's Apoptosis Code, sealed by FieldCipher like
                    // a name: its kind, whether its holder chose it, when it
                    // was used, and its Argon2 hash. Empty until one is set.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS apoptosis TEXT DEFAULT NULL
                    )SQL",
                    // Random, and new each time the account's data is erased:
                    // a device that last saw another one erases its own copy.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS wipe_mark CHAR(32) CHARACTER SET ascii DEFAULT NULL
                    )SQL",
                    // Whether a device's chain began with the code rather than the password.
                    R"SQL(
                        ALTER TABLE resume_chains
                        ADD COLUMN IF NOT EXISTS via_code TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                }
            },

            {
                29,
                "calls",
                {
                    // @everyone gains what Role.h's kEveryoneDefault now
                    // starts with: Connect, Speak and Use voice activity
                    // (bits 35 to 37). OR-ing them in is safe to repeat.
                    R"SQL(
                        UPDATE roles
                        SET permissions = permissions | 240518168576
                        WHERE role_id = 1
                    )SQL",
                    // Who is muted or deafened in every call by a moderator,
                    // and by whom. Goes with the account; a row with neither
                    // is removed rather than kept.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS call_moderation (
                            user_id     BIGINT UNSIGNED NOT NULL,
                            muted       TINYINT(1)      NOT NULL DEFAULT 0,
                            deafened    TINYINT(1)      NOT NULL DEFAULT 0,
                            set_by      BIGINT UNSIGNED NOT NULL,
                            set_ms      BIGINT          NOT NULL,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_call_moderation_user
                                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                30,
                "voice rooms",
                {
                    // A voice channel's settings, where they differ from the
                    // defaults. Channels live in MongoDB, so a deleted
                    // channel's row is removed by CallService's sweep.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS voice_settings (
                            channel_id     BIGINT UNSIGNED NOT NULL,
                            bitrate_kbps   INT             NOT NULL DEFAULT 96,
                            temp_rooms     TINYINT(1)      NOT NULL DEFAULT 1,
                            max_rooms      INT             NOT NULL DEFAULT 25,
                            default_limit  INT             NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // A voice channel's permanent rooms; temporary ones are
                    // never stored. Removed with the channel, as above.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS voice_rooms (
                            room_id        BIGINT UNSIGNED NOT NULL,
                            channel_id     BIGINT UNSIGNED NOT NULL,
                            name           VARCHAR(200)    NOT NULL,
                            people_limit   INT             NOT NULL DEFAULT 0,
                            ptt_only       TINYINT(1)      NOT NULL DEFAULT 0,
                            position       INT             NOT NULL DEFAULT 0,
                            created_by     BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            PRIMARY KEY (room_id),
                            KEY idx_voice_rooms_channel (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles a room is kept to. Goes with the room and with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS voice_room_roles (
                            room_id  BIGINT UNSIGNED NOT NULL,
                            role_id  BIGINT UNSIGNED NOT NULL,
                            PRIMARY KEY (room_id, role_id),
                            CONSTRAINT fk_voice_room_roles_room
                                FOREIGN KEY (room_id) REFERENCES voice_rooms(room_id) ON DELETE CASCADE,
                            CONSTRAINT fk_voice_room_roles_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                31,
                "streaming settings",
                {
                    // A streaming channel's highest picture (0: 720p30,
                    // 1: 1080p30, 2: 1080p60) and most people live at once.
                    R"SQL(
                        ALTER TABLE voice_settings
                            ADD COLUMN IF NOT EXISTS video_cap   INT NOT NULL DEFAULT 2,
                            ADD COLUMN IF NOT EXISTS max_streams INT NOT NULL DEFAULT 16
                    )SQL",
                }
            },

            {
                32,
                "voice rooms closed when their roles are gone",
                {
                    // A room kept to roles that were all deleted stays shut to
                    // everyone but managers; the cascade on voice_room_roles
                    // leaves no trace of it, so the room says so itself.
                    R"SQL(
                        ALTER TABLE voice_rooms
                            ADD COLUMN IF NOT EXISTS roles_gone TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                }
            },

            {
                33,
                "roles channels",
                {
                    // Members may pick the role in a Roles channel. Only ever
                    // set for a role that allows everyday things alone.
                    R"SQL(
                        ALTER TABLE roles
                            ADD COLUMN IF NOT EXISTS self_assignable TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                    // A Roles channel's page: what it says above its groups.
                    // Removed with the channel; its groups and roles with it.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS role_menus (
                            channel_id   BIGINT UNSIGNED NOT NULL,
                            description  VARCHAR(300)    NOT NULL DEFAULT '',
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // Its groups, in order: mode 0 pick one, 1 pick many, 2 up to max_picks.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS role_menu_groups (
                            channel_id  BIGINT UNSIGNED NOT NULL,
                            position    INT             NOT NULL,
                            name        VARCHAR(64)     NOT NULL,
                            mode        TINYINT         NOT NULL DEFAULT 1,
                            max_picks   INT             NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id, position),
                            CONSTRAINT fk_role_menu_groups_menu
                                FOREIGN KEY (channel_id) REFERENCES role_menus(channel_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    // The roles in each group. A role sits in one group of a
                    // channel at most, and goes from every page when deleted.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS role_menu_roles (
                            channel_id  BIGINT UNSIGNED NOT NULL,
                            role_id     BIGINT UNSIGNED NOT NULL,
                            group_pos   INT             NOT NULL,
                            position    INT             NOT NULL,
                            about       VARCHAR(100)    NOT NULL DEFAULT '',
                            PRIMARY KEY (channel_id, role_id),
                            CONSTRAINT fk_role_menu_roles_group
                                FOREIGN KEY (channel_id, group_pos) REFERENCES role_menu_groups(channel_id, position) ON DELETE CASCADE,
                            CONSTRAINT fk_role_menu_roles_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                34,
                "roles channel titles",
                {
                    // A Roles channel's heading, for a server with more than
                    // one; empty for the app's own.
                    R"SQL(
                        ALTER TABLE role_menus
                            ADD COLUMN IF NOT EXISTS title VARCHAR(64) NOT NULL DEFAULT ''
                    )SQL",
                }
            },

            {
                35,
                "stage rooms",
                {
                    // A voice room may be a stage: speakers and an audience
                    // that listens. Its people limit is then the audience's.
                    R"SQL(
                        ALTER TABLE voice_rooms
                            ADD COLUMN IF NOT EXISTS stage        TINYINT(1) NOT NULL DEFAULT 0,
                            ADD COLUMN IF NOT EXISTS max_speakers INT        NOT NULL DEFAULT 6,
                            ADD COLUMN IF NOT EXISTS raise_hands  TINYINT(1) NOT NULL DEFAULT 1
                    )SQL",
                    // The roles that go straight on a stage. Go with the room and with the role.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS voice_room_speakers (
                            room_id  BIGINT UNSIGNED NOT NULL,
                            role_id  BIGINT UNSIGNED NOT NULL,
                            PRIMARY KEY (room_id, role_id),
                            CONSTRAINT fk_voice_room_speakers_room
                                FOREIGN KEY (room_id) REFERENCES voice_rooms(room_id) ON DELETE CASCADE,
                            CONSTRAINT fk_voice_room_speakers_role
                                FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                36,
                "media albums",
                {
                    // A media channel's albums: a name sealed under the
                    // channel's key, who made it, and the item that is its
                    // cover (0 for its first ones). Removed with the channel.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS media_albums (
                            album_id    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                            channel_id  BIGINT UNSIGNED NOT NULL,
                            name        VARCHAR(1024)   NOT NULL,
                            maker_id    BIGINT UNSIGNED NOT NULL,
                            cover_item  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            updated_at  BIGINT          NOT NULL DEFAULT 0,
                            PRIMARY KEY (album_id),
                            KEY idx_media_albums_channel (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_bin
                    )SQL",
                    // What each holds, in order, and what kind each item is:
                    // 0 picture, 1 video, 2 sound, 3 link. Go with the album.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS media_album_items (
                            album_id  BIGINT UNSIGNED NOT NULL,
                            item_id   BIGINT UNSIGNED NOT NULL,
                            position  INT             NOT NULL,
                            kind      TINYINT         NOT NULL DEFAULT 0,
                            PRIMARY KEY (album_id, item_id),
                            KEY idx_media_album_items_item (item_id),
                            CONSTRAINT fk_media_album_items_album
                                FOREIGN KEY (album_id) REFERENCES media_albums(album_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                37,
                "media album covers of their own",
                {
                    // A picture uploaded as an album's cover: its token sealed
                    // under the channel's key, and its file, the album's own.
                    R"SQL(
                        ALTER TABLE media_albums
                        ADD COLUMN IF NOT EXISTS cover_picture VARCHAR(2048) NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS cover_blob    VARCHAR(32)   NOT NULL DEFAULT ''
                    )SQL",
                }
            },

            {
                38,
                "media albums hold sounds only",
                {
                    // An album is a list of tracks: what else albums held
                    // leaves them. The items themselves stay in their gallery.
                    R"SQL(
                        DELETE FROM media_album_items WHERE kind <> 2
                    )SQL",
                }
            },

            {
                39,
                "manage public threads",
                {
                    // Moderating threads leaves Manage Messages (bit 20) for
                    // Manage public threads (bit 47): whoever could do it keeps
                    // it, on roles and in overwrites alike. OR-ing is safe to repeat.
                    R"SQL(
                        UPDATE roles
                        SET permissions = permissions | 140737488355328
                        WHERE permissions & 1048576
                    )SQL",
                    R"SQL(
                        UPDATE permission_overwrites
                        SET allow_bits = allow_bits | IF(allow_bits & 1048576, 140737488355328, 0),
                            deny_bits = deny_bits | IF(deny_bits & 1048576, 140737488355328, 0)
                    )SQL",
                    R"SQL(
                        UPDATE member_overwrites
                        SET allow_bits = allow_bits | IF(allow_bits & 1048576, 140737488355328, 0),
                            deny_bits = deny_bits | IF(deny_bits & 1048576, 140737488355328, 0)
                    )SQL",
                }
            },

            {
                40,
                "manage private threads",
                {
                    // Private threads were planned to be seen by whoever
                    // manages channels (bit 2): those roles get Manage private
                    // threads (bit 48). Overwrites never held Manage Channels.
                    R"SQL(
                        UPDATE roles
                        SET permissions = permissions | 281474976710656
                        WHERE permissions & 4
                    )SQL",
                }
            },

            {
                41,
                "server profile",
                {
                    // The name, message of the day and picture the owner sets from the app; one row.
                    // With no row the .env's SERVER_NAME, MOTD and SERVER_ICON_PATH still decide.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS server_profile (
                            id            TINYINT UNSIGNED NOT NULL,
                            name          VARCHAR(40)  NOT NULL,
                            motd          VARCHAR(200) NOT NULL DEFAULT '',
                            icon          MEDIUMBLOB   NULL,
                            icon_animated MEDIUMBLOB   NULL,
                            updated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                            PRIMARY KEY (id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                42,
                "row seals",
                {
                    // A keyed seal on every row the server trusts (RowSeal.h). Empty
                    // here; the first start after this fills every one, once.
                    R"SQL(ALTER TABLE users ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE dm_signed_prekeys ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE dm_sessions ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE roles ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE user_roles ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE permission_overwrites ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE member_overwrites ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE channel_own_permissions ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE member_timeouts ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE channel_moderation ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE channel_lock_exempt ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE invite_pause ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE released_usernames ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE resume_chains ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE server_settings ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE server_profile ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE expressions ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE user_blocks ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE call_moderation ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE voice_settings ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE voice_rooms ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE voice_room_roles ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE voice_room_speakers ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE role_menus ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE role_menu_groups ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE role_menu_roles ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE media_albums ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                    R"SQL(ALTER TABLE media_album_items ADD COLUMN IF NOT EXISTS row_mac VARBINARY(32) NULL)SQL",
                }
            },

            {
                43,
                "linked devices",
                {
                    // The account's device list, as its identity key signed it: one
                    // row per account, the ids a sorted JSON array. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_device_lists (
                            user_id    BIGINT UNSIGNED NOT NULL,
                            version    INT UNSIGNED    NOT NULL,
                            devices    TEXT            CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            signature  VARCHAR(128)    CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            updated_at DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                            row_mac    VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_device_lists_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // One row per device in the list, kept with it: when each was
                    // last active, and whose mailbox is whose. Sealed but last_seen.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_devices (
                            user_id   BIGINT UNSIGNED NOT NULL,
                            device_id CHAR(32)        CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            last_seen DATETIME        NULL,
                            row_mac   VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id, device_id),
                            CONSTRAINT fk_devices_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Prekeys per device. Those on file were made for one device per
                    // account and signed without its id: they go, and each device
                    // uploads its own once it has named itself.
                    R"SQL(DELETE FROM dm_signed_prekeys)SQL",
                    R"SQL(
                        ALTER TABLE dm_signed_prekeys
                        ADD COLUMN IF NOT EXISTS device_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '' AFTER user_id,
                        DROP PRIMARY KEY,
                        ADD PRIMARY KEY (user_id, device_id)
                    )SQL",
                    R"SQL(DELETE FROM dm_one_time_prekeys)SQL",
                    R"SQL(
                        ALTER TABLE dm_one_time_prekeys
                        ADD COLUMN IF NOT EXISTS device_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '' AFTER user_id,
                        DROP PRIMARY KEY,
                        ADD PRIMARY KEY (user_id, device_id, key_id)
                    )SQL",

                    // Mailboxes per device. What waits now was sealed for one device
                    // per account in the protocol before; nothing can open it.
                    R"SQL(DELETE FROM dm_message_mailbox)SQL",
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD COLUMN IF NOT EXISTS to_device_id   CHAR(32)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS from_device_id CHAR(32)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS key_nonce      VARCHAR(48)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS key_ciphertext VARCHAR(512) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS copy_to        BIGINT UNSIGNED NULL,
                        ADD INDEX IF NOT EXISTS idx_message_mailbox_device (to_user_id, to_device_id, id)
                    )SQL",
                    R"SQL(DELETE FROM dm_control_mailbox)SQL",
                    R"SQL(
                        ALTER TABLE dm_control_mailbox
                        ADD COLUMN IF NOT EXISTS to_device_id   CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD COLUMN IF NOT EXISTS from_device_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
                        ADD INDEX IF NOT EXISTS idx_control_mailbox_device (to_user_id, to_device_id, id)
                    )SQL",

                    // The device a chain of resume tokens logs back in on, once
                    // its connection has named it: a removed device's chains go with it.
                    R"SQL(
                        ALTER TABLE resume_chains
                        ADD COLUMN IF NOT EXISTS device_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL
                    )SQL",
                }
            },

            {
                44,
                "sync log",
                {
                    // The account's sealed log, which its devices write and read back
                    // in order. sealed is opaque to the server; sealed_hash is the
                    // server's own hash of it, sealed in its place. once_tag is the
                    // tag of an entry that may be on file only once, NULL otherwise,
                    // so the unique key holds only for those. pending marks a
                    // compaction's page until its commit. Sealed but sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS sync_log (
                            user_id       BIGINT UNSIGNED  NOT NULL,
                            seq           BIGINT UNSIGNED  NOT NULL,
                            skv           INT UNSIGNED     NOT NULL,
                            tag           BINARY(32)       NOT NULL,
                            once          TINYINT(1)       NOT NULL DEFAULT 0,
                            once_tag      BINARY(32)       NULL,
                            kind          TINYINT UNSIGNED NOT NULL,
                            size          INT UNSIGNED     NOT NULL,
                            sealed        MEDIUMBLOB       NOT NULL,
                            sealed_hash   BINARY(32)       NOT NULL,
                            device_id     CHAR(32)         CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            pending       TINYINT(1)       NOT NULL DEFAULT 0,
                            compaction_id CHAR(32)         CHARACTER SET ascii COLLATE ascii_bin NULL,
                            created_at    DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            row_mac       VARBINARY(32)    NULL,
                            PRIMARY KEY (user_id, seq),
                            UNIQUE KEY uq_sync_log_once (user_id, once_tag),
                            KEY idx_sync_log_compaction (user_id, compaction_id),
                            CONSTRAINT fk_sync_log_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The DM attachments the log keeps for the account, past the
                    // deletion after every device fetched them and past their expiry.
                    // seq is the entry that pinned each, which orders them by age. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS sync_log_pins (
                            user_id       BIGINT UNSIGNED NOT NULL,
                            attachment_id CHAR(32)        CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                            seq           BIGINT UNSIGNED NOT NULL,
                            size          BIGINT UNSIGNED NOT NULL,
                            row_mac       VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id, attachment_id),
                            KEY idx_sync_log_pins_age (user_id, seq),
                            CONSTRAINT fk_sync_log_pins_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // One row per account with a log: the next sequence number, the
                    // history switch, the bytes counted against the cap, and the
                    // compaction lease (until in ms; bytes are its pages so far). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS sync_log_state (
                            user_id           BIGINT UNSIGNED NOT NULL,
                            next_seq          BIGINT UNSIGNED NOT NULL DEFAULT 1,
                            enabled           TINYINT(1)      NOT NULL DEFAULT 1,
                            used_bytes        BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            compaction_id     CHAR(32)        CHARACTER SET ascii COLLATE ascii_bin NULL,
                            compaction_device CHAR(32)        CHARACTER SET ascii COLLATE ascii_bin NULL,
                            compaction_until  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            compaction_bytes  BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            row_mac           VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_sync_log_state_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                45,
                "recovery on any device",
                {
                    // Each backup code's wrap of the account's code key, made on a
                    // device under a key only that code gives: opaque to the server.
                    // slot is the code's place in users.backup_codes; set_id the
                    // hash of the set it belongs to (rules/CodeSet.h setIdOf()), so
                    // wraps of an earlier set never pass for the current one. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_code_wraps (
                            user_id BIGINT UNSIGNED  NOT NULL,
                            slot    TINYINT UNSIGNED NOT NULL,
                            set_id  BINARY(32)       NOT NULL,
                            salt    VARBINARY(16)    NOT NULL,
                            sealed  VARBINARY(128)   NOT NULL,
                            row_mac VARBINARY(32)    NULL,
                            PRIMARY KEY (user_id, slot),
                            CONSTRAINT fk_code_wraps_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The keyring, every sync key of the account, wrapped under the
                    // code key; version is the keys' version. Opaque. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_keyring_wrap (
                            user_id BIGINT UNSIGNED NOT NULL,
                            version INT UNSIGNED    NOT NULL,
                            sealed  BLOB            NOT NULL,
                            row_mac VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id),
                            CONSTRAINT fk_keyring_wrap_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The hashes of the admit tokens a code handed out, each good for
                    // one device list publish until expires_at (ms). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_admit_tokens (
                            user_id    BIGINT UNSIGNED NOT NULL,
                            token_hash BINARY(32)      NOT NULL,
                            expires_at BIGINT UNSIGNED NOT NULL,
                            row_mac    VARBINARY(32)   NULL,
                            PRIMARY KEY (user_id, token_hash),
                            KEY idx_admit_tokens_expiry (expires_at),
                            CONSTRAINT fk_admit_tokens_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The device that wrote the current set of backup codes (its id),
                    // NULL when unknown: a list that removes it clears the set, whose
                    // codes it may hold. In the users row's seal.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS codes_writer CHAR(32) CHARACTER SET ascii DEFAULT NULL
                    )SQL",
                }
            },

            {
                46,
                "key log",
                {
                    // Every DM identity key and device list the server stored, one
                    // leaf each, never removed (security/integrity/KeyLog.h): its index in the
                    // log, its hash, its kind (1 identity, 2 device list), the account,
                    // its bytes (public keys and lists only) and its time in ms. No
                    // foreign key: a leaf outlives its account. Filled at the first
                    // start from what is on file. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS keylog_leaves (
                            idx        BIGINT UNSIGNED  NOT NULL,
                            leaf_hash  BINARY(32)       NOT NULL,
                            kind       TINYINT UNSIGNED NOT NULL,
                            user_id    BIGINT UNSIGNED  NOT NULL,
                            payload    BLOB             NOT NULL,
                            created_at BIGINT UNSIGNED  NOT NULL,
                            row_mac    VARBINARY(32)    NULL,
                            PRIMARY KEY (idx),
                            KEY idx_keylog_leaves_user (user_id, kind, idx)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The hash of every perfect subtree of the log: level L, index k
                    // covers the leaves [k * 2^L, (k + 1) * 2^L). A proof reads
                    // O(log n) of them. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS keylog_nodes (
                            `level` TINYINT UNSIGNED NOT NULL,
                            idx     BIGINT UNSIGNED  NOT NULL,
                            `hash`  BINARY(32)       NOT NULL,
                            row_mac VARBINARY(32)    NULL,
                            PRIMARY KEY (`level`, idx)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The heads the server signed: the log's size, its root, when, and
                    // the server identity's signature. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS keylog_heads (
                            `size`      BIGINT UNSIGNED NOT NULL,
                            root        BINARY(32)      NOT NULL,
                            `timestamp` BIGINT UNSIGNED NOT NULL,
                            signature   BINARY(64)      NOT NULL,
                            row_mac     VARBINARY(32)   NULL,
                            PRIMARY KEY (`size`)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                47,
                "plexus links",
                {
                    // The servers this one is linked with (plexus/link/PlexusLinks.h):
                    // the alias its operator gave it, the address as typed, its
                    // identity fingerprint (raw, 32 bytes) and, once seen, its key.
                    // state is the last one recorded (up, connecting, unreachable,
                    // waiting, keyChanged, paused, blocked) since state_since (ms);
                    // pending_fingerprint the key it presented instead, until the
                    // operator approves it. tx_epoch names this side's queue towards
                    // it, tx_next_seq the number its next item gets; rx_epoch and
                    // rx_last_seq what was taken from it. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_links (
                            link_id             BIGINT UNSIGNED   NOT NULL,
                            fingerprint         BINARY(32)        NOT NULL,
                            alias               VARCHAR(32)       CHARACTER SET ascii NOT NULL,
                            address             VARCHAR(262)      NOT NULL,
                            state               VARCHAR(16)       CHARACTER SET ascii NOT NULL,
                            paused              TINYINT UNSIGNED  NOT NULL DEFAULT 0,
                            auto_paused         TINYINT UNSIGNED  NOT NULL DEFAULT 0,
                            pending_fingerprint VARBINARY(32)     NULL,
                            last_error          VARCHAR(200)      NULL,
                            state_since         BIGINT UNSIGNED   NOT NULL,
                            features            VARCHAR(600)      CHARACTER SET ascii NOT NULL DEFAULT '',
                            link_version        SMALLINT UNSIGNED NOT NULL DEFAULT 0,
                            peer_key            VARBINARY(32)     NULL,
                            tx_epoch            BINARY(16)        NOT NULL,
                            tx_next_seq         BIGINT UNSIGNED   NOT NULL DEFAULT 1,
                            rx_epoch            VARBINARY(16)     NULL,
                            rx_last_seq         BIGINT UNSIGNED   NOT NULL DEFAULT 0,
                            created_at          BIGINT UNSIGNED   NOT NULL,
                            row_mac             VARBINARY(32)     NULL,
                            PRIMARY KEY (link_id),
                            UNIQUE KEY uq_plexus_links_fingerprint (fingerprint),
                            UNIQUE KEY uq_plexus_links_alias (alias)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Each link's queue: items in order of seq, opaque bodies of a
                    // kind, until the other side has taken them or they expire (ms).
                    // The body is sealed by its hash in body_hash, which a read checks
                    // it against, so a seal never reads megabytes back. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_queue (
                            link_id    BIGINT UNSIGNED NOT NULL,
                            seq        BIGINT UNSIGNED NOT NULL,
                            kind       VARCHAR(32)     CHARACTER SET ascii NOT NULL,
                            body       MEDIUMBLOB      NOT NULL,
                            body_hash  BINARY(32)      NOT NULL,
                            created_at BIGINT UNSIGNED NOT NULL,
                            expires_at BIGINT UNSIGNED NOT NULL,
                            row_mac    VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, seq),
                            KEY idx_plexus_queue_expiry (expires_at),
                            CONSTRAINT fk_plexus_queue_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Servers cut off and refused, linked or not, by fingerprint, with
                    // the alias they had when blocked, if any, and since when (ms). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_blocked_servers (
                            fingerprint    BINARY(32)      NOT NULL,
                            alias_at_block VARCHAR(32)     CHARACTER SET ascii NULL,
                            since          BIGINT UNSIGNED NOT NULL,
                            row_mac        VARBINARY(32)   NULL,
                            PRIMARY KEY (fingerprint)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },
            {
                48,
                "cross-server direct messages",
                {
                    // Conversations of this server's members with people on linked
                    // servers (plexus/dm/PlexusDm.h): the member, the link, the other
                    // person's id on that server; state requested or accepted, and
                    // whether the member asked (wrote first). A link removed, or its
                    // key replaced, takes its rows with it. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_remote_sessions (
                            local_user_id      BIGINT UNSIGNED  NOT NULL,
                            link_id            BIGINT UNSIGNED  NOT NULL,
                            remote_user_id     BIGINT UNSIGNED  NOT NULL,
                            state              VARCHAR(16)      CHARACTER SET ascii NOT NULL,
                            requested_by_local TINYINT UNSIGNED NOT NULL DEFAULT 0,
                            updated_at         BIGINT UNSIGNED  NOT NULL,
                            row_mac            VARBINARY(32)    NULL,
                            PRIMARY KEY (local_user_id, link_id, remote_user_id),
                            KEY idx_dm_remote_sessions_link (link_id, remote_user_id),
                            CONSTRAINT fk_dm_remote_sessions_user FOREIGN KEY (local_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_dm_remote_sessions_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The ids of the items from each link that delivered something,
                    // so an item sent twice (its acknowledgement lost) is delivered
                    // once; written in the transaction of what it delivered, and
                    // kept eight days (longer than any queue keeps an item). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_dm_seen (
                            link_id  BIGINT UNSIGNED NOT NULL,
                            item_id  BINARY(16)      NOT NULL,
                            seen_at  BIGINT UNSIGNED NOT NULL,
                            row_mac  VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, item_id),
                            KEY idx_plexus_dm_seen_at (seen_at),
                            CONSTRAINT fk_plexus_dm_seen_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // The sends this server queued for a linked server and has not had
                    // an answer for (delivered or refused): only those turn into a
                    // status for their sender. Kept past an expiry, so a late receipt
                    // still clears it, and pruned a day after the queue's time to live.
                    // Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_dm_sent (
                            link_id      BIGINT UNSIGNED NOT NULL,
                            send_id      BINARY(16)      NOT NULL,
                            from_user_id BIGINT UNSIGNED NOT NULL,
                            to_user_id   BIGINT UNSIGNED NOT NULL,
                            created_at   BIGINT UNSIGNED NOT NULL,
                            row_mac      VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, send_id),
                            KEY idx_plexus_dm_sent_at (created_at),
                            CONSTRAINT fk_plexus_dm_sent_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE,
                            CONSTRAINT fk_plexus_dm_sent_user FOREIGN KEY (from_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Each linked server's key log head as this server verified it
                    // (role current), and, once two of its heads contradict each
                    // other, both of them as evidence (fork_held, fork_heard). Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_peer_heads (
                            link_id    BIGINT UNSIGNED NOT NULL,
                            role       VARCHAR(16)     CHARACTER SET ascii NOT NULL,
                            size       BIGINT UNSIGNED NOT NULL,
                            root       BINARY(32)      NOT NULL,
                            timestamp  BIGINT UNSIGNED NOT NULL,
                            signature  BINARY(64)      NOT NULL,
                            row_mac    VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, role),
                            CONSTRAINT fk_plexus_peer_heads_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Requests from other servers: linked (the default) or off.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS plexus_requests VARCHAR(8) CHARACTER SET ascii NOT NULL DEFAULT 'linked'
                    )SQL",

                    // The mailboxes take what came over a link: no local sender
                    // (from_user_id NULL), the link and the person there instead; a
                    // copy of one's own message to someone there names that link.
                    // Rows already held keep their local sender. The link's rows go
                    // with it. send_id is the send a remote message or copy was.
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        MODIFY COLUMN from_user_id BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS from_link_id     BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS from_remote_user BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS copy_to_link_id  BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS send_id          VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NULL,
                        ADD INDEX IF NOT EXISTS idx_message_mailbox_remote (to_user_id, to_device_id, from_link_id, from_remote_user)
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD CONSTRAINT fk_message_mailbox_from_link FOREIGN KEY IF NOT EXISTS (from_link_id)
                            REFERENCES plexus_links(link_id) ON DELETE CASCADE
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD CONSTRAINT fk_message_mailbox_copy_link FOREIGN KEY IF NOT EXISTS (copy_to_link_id)
                            REFERENCES plexus_links(link_id) ON DELETE CASCADE
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_control_mailbox
                        MODIFY COLUMN from_user_id BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS from_link_id     BIGINT UNSIGNED NULL,
                        ADD COLUMN IF NOT EXISTS from_remote_user BIGINT UNSIGNED NULL,
                        ADD INDEX IF NOT EXISTS idx_control_mailbox_remote (to_user_id, to_device_id, from_link_id, from_remote_user)
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_control_mailbox
                        ADD CONSTRAINT fk_control_mailbox_from_link FOREIGN KEY IF NOT EXISTS (from_link_id)
                            REFERENCES plexus_links(link_id) ON DELETE CASCADE
                    )SQL",
                }
            },
            {
                49,
                "files, profiles, blocks and forgetting across links",
                {
                    // What a linked server said of itself: the largest file it takes
                    // (its hello's maxAttachmentMb, kept across restarts), its name and
                    // its icon as this server rebuilt it. The icon (base64 of a PNG) is
                    // left out of the row's seal and sealed by peer_icon_hash, the hash
                    // members ask for it by.
                    R"SQL(
                        ALTER TABLE plexus_links
                        ADD COLUMN IF NOT EXISTS peer_max_file_mb INT UNSIGNED NOT NULL DEFAULT 0,
                        ADD COLUMN IF NOT EXISTS peer_name        VARCHAR(40)  NULL,
                        ADD COLUMN IF NOT EXISTS peer_icon_hash   VARCHAR(64)  CHARACTER SET ascii NULL,
                        ADD COLUMN IF NOT EXISTS peer_icon        MEDIUMBLOB   NULL
                    )SQL",

                    // The member an item was queued for (a send, a file, a request), so
                    // a deleted, erased or banned account's items leave the queue.
                    R"SQL(
                        ALTER TABLE plexus_queue
                        ADD COLUMN IF NOT EXISTS owner_user_id BIGINT UNSIGNED NULL,
                        ADD INDEX IF NOT EXISTS idx_plexus_queue_owner (link_id, owner_user_id)
                    )SQL",

                    // People on linked servers a member blocked: what they send the
                    // member is taken and dropped. Counted with the member's local
                    // blocks against one cap. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_member_blocks (
                            local_user_id  BIGINT UNSIGNED NOT NULL,
                            link_id        BIGINT UNSIGNED NOT NULL,
                            remote_user_id BIGINT UNSIGNED NOT NULL,
                            created_at     BIGINT UNSIGNED NOT NULL,
                            row_mac        VARBINARY(32)   NULL,
                            PRIMARY KEY (local_user_id, link_id, remote_user_id),
                            KEY idx_plexus_member_blocks_remote (link_id, remote_user_id),
                            CONSTRAINT fk_plexus_member_blocks_user FOREIGN KEY (local_user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_plexus_member_blocks_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // People on other servers the operator blocked, by their server's
                    // fingerprint (so a block outlives removing and adding the link),
                    // with the name and alias they had when blocked. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_blocked_users (
                            fingerprint    BINARY(32)      NOT NULL,
                            remote_user_id BIGINT UNSIGNED NOT NULL,
                            name           VARCHAR(32)     CHARACTER SET ascii NULL,
                            alias_at_block VARCHAR(32)     CHARACTER SET ascii NULL,
                            since          BIGINT UNSIGNED NOT NULL,
                            row_mac        VARBINARY(32)   NULL,
                            PRIMARY KEY (fingerprint, remote_user_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Profiles of people on linked servers that members talk with: the
                    // name there, the display name as this server cleaned it, and the
                    // avatar as this server rebuilt it (base64, left out of the seal
                    // and sealed by avatar_hash). Gone with the last conversation. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_remote_profiles (
                            link_id        BIGINT UNSIGNED NOT NULL,
                            remote_user_id BIGINT UNSIGNED NOT NULL,
                            username       VARCHAR(32)     CHARACTER SET ascii NOT NULL,
                            display_name   VARCHAR(32)     NULL,
                            avatar         MEDIUMBLOB      NULL,
                            avatar_hash    VARCHAR(64)     CHARACTER SET ascii NULL,
                            updated_at     BIGINT UNSIGNED NOT NULL,
                            row_mac        VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, remote_user_id),
                            KEY idx_plexus_remote_profiles_avatar (avatar_hash),
                            CONSTRAINT fk_plexus_remote_profiles_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Which profile of each member went to each linked server (its
                    // hash), so an unchanged one is not sent again. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_profile_sent (
                            link_id  BIGINT UNSIGNED NOT NULL,
                            user_id  BIGINT UNSIGNED NOT NULL,
                            hash     BINARY(32)      NOT NULL,
                            sent_at  BIGINT UNSIGNED NOT NULL,
                            row_mac  VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, user_id),
                            CONSTRAINT fk_plexus_profile_sent_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE,
                            CONSTRAINT fk_plexus_profile_sent_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                50,
                "plexus hubs taken part in",
                {
                    // Hubs hosted on a linked server that this server takes part in, or is
                    // invited to (plexus/hubs/PlexusHubs.h): the hub's id there, its name,
                    // description, counts and channels as the host last told them, and
                    // whether this server's members may join. Nothing of its posts. A link
                    // removed takes its rows with it. card_keys: under which own and host
                    // keys the members' cards were issued, so a key change re-issues them. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_hubs (
                            link_id     BIGINT UNSIGNED  NOT NULL,
                            hub_id      CHAR(32)         CHARACTER SET ascii NOT NULL,
                            state       VARCHAR(16)      CHARACTER SET ascii NOT NULL,
                            name        VARCHAR(255)     NOT NULL,
                            description TEXT             NOT NULL,
                            servers     INT UNSIGNED     NOT NULL DEFAULT 0,
                            members     INT UNSIGNED     NOT NULL DEFAULT 0,
                            channels    MEDIUMTEXT       NOT NULL,
                            may_join    TINYINT UNSIGNED NOT NULL DEFAULT 1,
                            invited_at  BIGINT UNSIGNED  NOT NULL,
                            updated_at  BIGINT UNSIGNED  NOT NULL,
                            card_keys   CHAR(64)         CHARACTER SET ascii NOT NULL DEFAULT '',
                            row_mac     VARBINARY(32)    NULL,
                            PRIMARY KEY (link_id, hub_id),
                            CONSTRAINT fk_plexus_hubs_link FOREIGN KEY (link_id)
                                REFERENCES plexus_links(link_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Which of this server's members joined (or are joining) each of those
                    // hubs, with the signing key their card names (so an act signed with
                    // another key is refused here, never struck at the host). A hub dropped,
                    // or an account deleted, takes its rows. Sealed.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS plexus_hub_members (
                            link_id  BIGINT UNSIGNED NOT NULL,
                            hub_id   CHAR(32)        CHARACTER SET ascii NOT NULL,
                            user_id  BIGINT UNSIGNED NOT NULL,
                            state    VARCHAR(16)     CHARACTER SET ascii NOT NULL,
                            at       BIGINT UNSIGNED NOT NULL,
                            sign_pub VARBINARY(32)   NULL,
                            row_mac  VARBINARY(32)   NULL,
                            PRIMARY KEY (link_id, hub_id, user_id),
                            KEY idx_plexus_hub_members_user (user_id),
                            CONSTRAINT fk_plexus_hub_members_hub FOREIGN KEY (link_id, hub_id)
                                REFERENCES plexus_hubs(link_id, hub_id) ON DELETE CASCADE,
                            CONSTRAINT fk_plexus_hub_members_user FOREIGN KEY (user_id)
                                REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                51,
                "who on linked servers sees banner, bio and status",
                {
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS plexus_profile VARCHAR(8) CHARACTER SET ascii NOT NULL DEFAULT 'everyone'
                    )SQL",
                }
            },

            {
                52,
                "banner, bio and status of people on linked servers",
                {
                    // profile/v1: what a person there shares with their profile; the banner fetched by its hash, as the avatar is.
                    R"SQL(
                        ALTER TABLE plexus_remote_profiles
                        ADD COLUMN IF NOT EXISTS bio           VARCHAR(190) NULL,
                        ADD COLUMN IF NOT EXISTS custom_status VARCHAR(128) NULL,
                        ADD COLUMN IF NOT EXISTS banner        MEDIUMBLOB   NULL,
                        ADD COLUMN IF NOT EXISTS banner_hash   VARCHAR(64)  CHARACTER SET ascii NULL,
                        ADD INDEX IF NOT EXISTS idx_plexus_remote_profiles_banner (banner_hash)
                    )SQL",
                }
            },

            {
                53,
                "roles a member must hold all of to have any permission in a channel",
                {
                    R"SQL(ALTER TABLE permission_overwrites ADD COLUMN IF NOT EXISTS required TINYINT(1) NOT NULL DEFAULT 0)SQL",
                    R"SQL(ALTER TABLE member_overwrites ADD COLUMN IF NOT EXISTS required TINYINT(1) NOT NULL DEFAULT 0)SQL",
                }
            },

            // Template for the next one. ADD COLUMN IF NOT EXISTS is what
            // makes a re-run after a partial failure safe.
            //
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
} // namespace synapsys::services
