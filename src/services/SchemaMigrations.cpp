#include "SchemaMigrations.h"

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
                    // Accounts. Usernames, bios, statuses and recovery salts
                    // are sealed by FieldCipher, each bound to its column and
                    // row; username_index and username_skeleton are its keyed
                    // hashes of the name and of what the name looks like.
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
                    // The one column a database recorded at the version before
                    // the baseline has more.
                    R"SQL(
                        ALTER TABLE users DROP COLUMN IF EXISTS password_scheme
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

                    // Roles, who holds them, and the per-channel overwrites.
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
                    // ban, manage messages, view, send, attach.
                    R"SQL(
                        INSERT IGNORE INTO roles (role_id, name, color, position, permissions, hoist) VALUES
                            (1, '@everyone',     0,        0,       458752,  0),
                            (2, 'Owner',         15251747, 1000000, 2032127, 1),
                            (3, 'Administrator', 5793266,  2,       1,       1),
                            (4, 'Moderator',     3908957,  1,       1572960, 1)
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
                }
            },

            {
                16,
                "presence the account chose",
                {
                    // 0 online, 1 idle, 2 do not disturb, 3 invisible; see Presence.h.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS presence TINYINT UNSIGNED NOT NULL DEFAULT 0
                    )SQL",
                }
            },

            {
                17,
                "server settings",
                {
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
                }
            },

            {
                18,
                "server emoji and stickers",
                {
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
                }
            },

            {
                19,
                "starting posts, events, list items and pages",
                {
                    // Bit 22, CreatePosts in Role.h: @everyone has it from the
                    // start, as on a new server. Setting a bit is safe to repeat.
                    R"SQL(
                        UPDATE roles SET permissions = permissions | 4194304 WHERE role_id = 1
                    )SQL",
                }
            },

            {
                20,
                "each kind of content its own permissions",
                {
                    // Bit 22, Create posts, gave way to a Create and a Manage
                    // permission per kind of content (Role.h), which nobody
                    // holds until given. Clearing a bit is safe to repeat.
                    R"SQL(
                        UPDATE roles SET permissions = permissions & ~CAST(4194304 AS UNSIGNED)
                    )SQL",
                    R"SQL(
                        UPDATE permission_overwrites
                        SET allow_bits = allow_bits & ~CAST(4194304 AS UNSIGNED),
                            deny_bits  = deny_bits  & ~CAST(4194304 AS UNSIGNED)
                    )SQL",
                    // The seeded Moderator, who managed everyone's messages, manages
                    // each kind of content too (bits 24, 26, 28, 30, 32, 34).
                    R"SQL(
                        UPDATE roles SET permissions = permissions | 22900899840 WHERE role_id = 4
                    )SQL",
                }
            },

            {
                21,
                "resume tokens",
                {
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
                }
            },

            {
                22,
                "role dividers",
                {
                    // A divider is a row among the roles that only heads the
                    // ones below it on member cards; see Role.h. Nobody holds
                    // one, and it carries no colour, flags or permissions.
                    R"SQL(
                        ALTER TABLE roles
                        ADD COLUMN IF NOT EXISTS is_divider TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                }
            },

            {
                23,
                "display names",
                {
                    // The name an account chooses to be shown by instead of its
                    // username. Sealed like the username, bio and custom status:
                    // FieldCipher, bound to this column and the row's id.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS display_name TEXT DEFAULT NULL
                    )SQL",
                }
            },

            {
                24,
                "member overwrites and synced channels",
                {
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
                    // channel follows its category's. pending_fold marks the
                    // ones whose overwrites applied on top of their category's
                    // until now: RoleService folds the category's set into
                    // each at the next start, where it knows which category
                    // that is, and clears the mark.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS channel_own_permissions (
                            channel_id    BIGINT UNSIGNED NOT NULL,
                            pending_fold  TINYINT(1)      NOT NULL DEFAULT 0,
                            PRIMARY KEY (channel_id)
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                    R"SQL(
                        INSERT IGNORE INTO channel_own_permissions (channel_id, pending_fold)
                        SELECT DISTINCT target_id, 1 FROM permission_overwrites WHERE target_kind = 0
                    )SQL",
                }
            },

            {
                25,
                "time-outs, slow mode, channel locks and the invite pause",
                {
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
                    // The seeded Moderator, who may kick, may time members out too
                    // (bit 11). Only while it still kicks: a role 4 the owner made
                    // into something else gains nothing.
                    R"SQL(
                        UPDATE roles SET permissions = permissions | 2048 WHERE role_id = 4 AND (permissions & 32) <> 0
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
                }
            },

            {
                26,
                "released usernames",
                {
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
                }
            },

            {
                27,
                "blocked users",
                {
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

            // Template for the next one. ADD COLUMN IF NOT EXISTS is what
            // makes a re-run after a partial failure safe.
            //
            // {
            //     28,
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
