#include "src/store/sql/SchemaMigrations.h"

namespace synapsys::services {

    const std::vector<Migration> &schemaMigrations() {
        // APPEND ONLY: deployed databases never re-run an edited migration. Statements must be idempotent:
        // DDL commits implicitly, so a corrected migration re-runs from its first statement.
        static const std::vector<Migration> migrations = {
            {
                kBaselineVersion,
                "baseline schema",
                {
                    // Accounts. Names, bios, statuses and recovery salts are sealed by FieldCipher, bound to column and row;
                    // username_index and username_skeleton are its keyed hashes. presence: 0 online, 1 idle, 2 do not disturb, 3 invisible.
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
                    // Public DM keys: the signed prekey, current and previous, and a stock of one-time prekeys.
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

                    // Roles, holders and per-channel overwrites. A divider role only heads the ones below it on member cards
                    // (Role.h): nobody holds it, and it has no colour, flags or permissions.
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
                    // Built-in roles. @everyone and Owner must exist; the owner gets role 2 and RoleService grants it every bit.
                    // Administrator: the administrator bit. Moderator: kick, ban, time out, manage messages, view, send, attach,
                    // and manage each kind of content (bits 24, 26, 28, 30, 32, 34).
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

                    // Server-wide pictures, not personal data: fetched by hash like avatars. Names are unique per kind
                    // ignoring case, as :name: is typed.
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

                    // A device's chain of resume tokens, which logs it back in without its password; only digests of the secrets.
                    // The next one is kept apart until used, so a lost answer costs nothing. Times are UTC.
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

                    // What a category or channel says about one member, as permission_overwrites does for a role. Goes with the account.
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
                    // Channels holding their own permission set; others follow their category's. pending_fold: RoleService folds
                    // the category's set into this one at the next start, then clears it.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS channel_own_permissions (
                            channel_id    BIGINT UNSIGNED NOT NULL,
                            pending_fold  TINYINT(1)      NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",

                    // Who may not write until when. Goes with the account; expired rows are removed when next read or at start.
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
                    // A channel's slow mode and lock (lock_until_ms 0: until lifted). Channels live in MongoDB, so RoleService
                    // removes a deleted channel's row, as for channel_own_permissions.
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

                    // Usernames given up by a rename or deletion, by keyed skeleton, held back a while so nobody takes over a
                    // known name. released_by may take it back (0: a deleted account). No foreign key: it outlives the account.
                    // Expired rows are swept hourly.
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

                    // Who blocked whom. Goes with either account; the second key finds who blocked an account being deleted.
                    // The server keeps all of it in memory.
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

            // Numbered past the old 27, which the baseline folded into version 1, so a database recorded at 27 or at 1 takes it.
            {
                28,
                "apoptosis codes",
                {
                    // The account's Apoptosis Code, sealed by FieldCipher: kind, whether chosen, when used, Argon2 hash. Empty until set.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS apoptosis TEXT DEFAULT NULL
                    )SQL",
                    // Random, new at each erase of the account's data: a device that last saw another one erases its own copy.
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
                    // @everyone gains Connect, Speak and Use voice activity (bits 35 to 37), as in kEveryoneDefault. Safe to repeat.
                    R"SQL(
                        UPDATE roles
                        SET permissions = permissions | 240518168576
                        WHERE role_id = 1
                    )SQL",
                    // Accounts muted or deafened in every call by a moderator, and by whom. Goes with the account;
                    // a row with neither is removed.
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
                    // A voice channel's non-default settings. Channels live in MongoDB, so CallService's sweep removes a deleted one's row.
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
                    // A voice channel's permanent rooms (temporary ones are never stored). Removed with the channel.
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
                    // A streaming channel's top quality (0: 720p30, 1: 1080p30, 2: 1080p60) and most people live at once.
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
                    // A room kept to roles that were all deleted stays shut to all but managers; the cascade on
                    // voice_room_roles leaves no trace, so the room says so itself.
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
                    // Members may pick the role in a Roles channel; only set for a role that allows everyday things alone.
                    R"SQL(
                        ALTER TABLE roles
                            ADD COLUMN IF NOT EXISTS self_assignable TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                    // A Roles channel's page text. Removed with the channel, and its groups and roles with it.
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
                    // The roles in each group: in one group per channel at most; removed from every page when deleted.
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
                    // A Roles channel's heading, for a server with more than one; empty for the app's own.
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
                    // A voice room may be a stage: speakers and a listening audience; its people limit is then the audience's.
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
                    // Media albums: name sealed under the channel's key, creator, cover item (0: its first ones). Removed with the channel.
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
                    // Each album's items in order, by kind: 0 picture, 1 video, 2 sound, 3 link. Go with the album.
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
                    // An album's uploaded cover: its token sealed under the channel's key, and its file, owned by the album.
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
                    // An album is a list of tracks: other items leave albums and stay in their gallery.
                    R"SQL(
                        DELETE FROM media_album_items WHERE kind <> 2
                    )SQL",
                }
            },

            {
                39,
                "manage public threads",
                {
                    // Thread moderation moves from Manage Messages (bit 20) to Manage public threads (bit 47): holders keep it,
                    // on roles and in overwrites. Safe to repeat.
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
                    // Roles with Manage Channels (bit 2) get Manage private threads (bit 48); overwrites never held Manage Channels.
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
                    // A keyed seal on every trusted row (RowSeal.h), empty here; the next start fills every one, once.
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
                    // The account's device list as its identity key signed it: one row, ids as a sorted JSON array. Sealed.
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

                    // One row per listed device: when last active and whose mailbox is whose. Sealed except last_seen.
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

                    // Prekeys per device. Those on file were signed for one device per account without its id: they go,
                    // and each device uploads its own once named.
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

                    // Mailboxes per device. Rows waiting were sealed for a single device per account; nothing can open them.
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

                    // The device a resume chain logs in on, once its connection named it: a removed device's chains go with it.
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
                    // The account's sync log, written and read back in order by its devices. sealed is opaque; sealed_hash is the
                    // server's hash of it, sealed in its place. once_tag is set only for entries allowed once, so the unique key holds
                    // only for those. pending marks a compaction's page until its commit. Sealed except the sealed column.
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

                    // DM attachments the log keeps for the account past fetch and expiry; seq is the entry that pinned each,
                    // ordering them by age. Sealed.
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

                    // One row per account with a log: next seq, history switch, bytes counted against the cap, and the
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
                    // Each backup code's wrap of the account's code key, made on a device under a key only that code gives; opaque.
                    // slot: the code's place in users.backup_codes; set_id: its set's hash (rules/CodeSet.h setIdOf()), so wraps
                    // of an earlier set never pass for the current one. Sealed.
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

                    // The keyring, every sync key of the account wrapped under the code key; version is the keys'. Opaque. Sealed.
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

                    // Hashes of the admit tokens a code handed out, each good for one device list publish until expires_at (ms). Sealed.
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

                    // The device that wrote the current backup codes (NULL if unknown): a list that removes it clears the set,
                    // whose codes it may hold. In the users row's seal.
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
                    // Every DM identity key and device list stored, one leaf each, never removed (security/integrity/KeyLog.h): index,
                    // hash, kind (1 identity, 2 device list), account, bytes (public only) and time in ms. No foreign key: a leaf
                    // outlives its account. Filled at the first start from what is on file. Sealed.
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

                    // Every perfect subtree's hash: level L, index k covers leaves [k * 2^L, (k + 1) * 2^L). Proofs read O(log n). Sealed.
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

                    // Heads the server signed: size, root, time and the server identity's signature. Sealed.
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
                    // Linked servers (plexus/link/PlexusLinks.h): alias, address as typed, identity fingerprint (raw, 32 bytes) and
                    // key once seen. state (up, connecting, unreachable, waiting, keyChanged, paused, blocked) since state_since (ms);
                    // pending_fingerprint: a key presented instead, until approved. tx_epoch, tx_next_seq: this side's queue towards it;
                    // rx_epoch, rx_last_seq: what was taken from it. Sealed.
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

                    // Each link's queue: opaque bodies in seq order until taken or expired (ms). body_hash seals the body and a read
                    // checks it, so a seal never reads megabytes back. Sealed.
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

                    // Servers blocked by fingerprint, linked or not, with their alias if any and since when (ms). Sealed.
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
                    // Members' conversations with people on linked servers (plexus/dm/PlexusDm.h): state requested or accepted, and
                    // whether the member wrote first. Removing the link or replacing its key takes the rows. Sealed.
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

                    // Ids of delivered items per link, so an item resent after a lost ack is delivered once. Written in the
                    // delivering transaction; kept eight days, longer than any queue keeps an item. Sealed.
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

                    // Sends queued for a linked server with no answer yet: only those become a status for their sender. Kept past
                    // expiry so a late receipt still clears it; pruned a day after the queue's time to live. Sealed.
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

                    // Each linked server's key log head as verified (role current) and, once two heads contradict, both as
                    // evidence (fork_held, fork_heard). Sealed.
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

                    // Mailboxes take link messages: from_user_id NULL, the link and remote person instead; a copy of one's own
                    // message there names the link. Rows held keep their sender; the link's rows go with it. send_id: its send.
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
                    // What a linked server said of itself: largest file (hello's maxAttachmentMb, kept across restarts), name, and
                    // icon as rebuilt here. The icon (base64 PNG) is outside the row seal, sealed by peer_icon_hash, which members ask by.
                    R"SQL(
                        ALTER TABLE plexus_links
                        ADD COLUMN IF NOT EXISTS peer_max_file_mb INT UNSIGNED NOT NULL DEFAULT 0,
                        ADD COLUMN IF NOT EXISTS peer_name        VARCHAR(40)  NULL,
                        ADD COLUMN IF NOT EXISTS peer_icon_hash   VARCHAR(64)  CHARACTER SET ascii NULL,
                        ADD COLUMN IF NOT EXISTS peer_icon        MEDIUMBLOB   NULL
                    )SQL",

                    // The member an item was queued for, so a deleted, erased or banned account's items leave the queue.
                    R"SQL(
                        ALTER TABLE plexus_queue
                        ADD COLUMN IF NOT EXISTS owner_user_id BIGINT UNSIGNED NULL,
                        ADD INDEX IF NOT EXISTS idx_plexus_queue_owner (link_id, owner_user_id)
                    )SQL",

                    // People on linked servers a member blocked: what they send is dropped. One cap with local blocks. Sealed.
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

                    // People on other servers the operator blocked, by server fingerprint (so a block outlives re-adding the link),
                    // with their name and alias. Sealed.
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

                    // Profiles of remote people members talk with: name, display name as cleaned here, avatar as rebuilt here
                    // (base64, outside the seal, sealed by avatar_hash). Gone with the last conversation. Sealed.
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

                    // The hash of the profile each member last sent each linked server, so an unchanged one is not resent. Sealed.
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
                    // Hubs on linked servers this server joins or is invited to (plexus/hubs/PlexusHubs.h): id there, name, description,
                    // counts and channels as the host last said, and whether members may join; no posts. Goes with the link.
                    // card_keys: the keys the members' cards were issued under, so a key change re-issues them. Sealed.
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

                    // Members who joined (or are joining) each such hub, with the signing key their card names, so an act signed
                    // with another key is refused here, never struck at the host. Goes with the hub or the account. Sealed.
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
                    // What a remote person shares with their profile; the banner is fetched by its hash, as the avatar is.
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

            {
                54,
                "an account the operator restricted: kept as it is, but it cannot sign in",
                {
                    R"SQL(ALTER TABLE users ADD COLUMN IF NOT EXISTS restricted TINYINT(1) NOT NULL DEFAULT 0)SQL",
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
} // namespace synapsys::services
