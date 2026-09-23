#include "SchemaMigrations.h"

namespace synapsys::services {
    const std::vector<Migration> &schemaMigrations() {
        // ----------------------------------------------------------------------
        // APPEND ONLY.
        //
        // A migration that has ever run against a real database must never be
        // edited - deployed instances already recorded it as applied and will
        // not run it again, so a change here silently affects new installs only
        // and the two schemas diverge. To change something, add a new version.
        //
        // Every statement must also be IDEMPOTENT. MySQL/MariaDB implicitly
        // commits on DDL, so a migration that fails partway cannot be rolled
        // back; the runner deliberately does not record the version in that case,
        // which means a corrected migration re-runs from its first statement.
        // MariaDB supports IF NOT EXISTS on CREATE TABLE, CREATE INDEX and
        // ALTER TABLE ... ADD COLUMN, which covers most of what is needed.
        // ----------------------------------------------------------------------
        static const std::vector<Migration> migrations = {
            {
                1,
                "baseline schema",
                {
                    // users
                    R"SQL(
        CREATE TABLE IF NOT EXISTS users (
            user_id              BIGINT UNSIGNED NOT NULL,
            account_id            VARCHAR(32)     NOT NULL,
            username              VARCHAR(255)    NOT NULL,
            backup_codes          TEXT,
            profile_picture       LONGTEXT,
            hashed_password       VARCHAR(255)    NOT NULL,

            recovery_public_key   VARCHAR(64)     DEFAULT NULL,

            dm_public_key         VARCHAR(64)     DEFAULT NULL,
            dm_sign_public_key    VARCHAR(64)     DEFAULT NULL,

            role                  VARCHAR(128)    NOT NULL DEFAULT 'member',
            created_at            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            is_active             TINYINT(1)      NOT NULL DEFAULT 1,
            dm_mailbox_on        TINYINT(1)      NOT NULL DEFAULT 1,

            PRIMARY KEY (user_id),
            UNIQUE KEY uq_users_account_id (account_id),
            UNIQUE KEY uq_users_username (username),
            KEY idx_users_active (is_active)
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL",

                    // dm_signed_prekeys
                    R"SQL(
        CREATE TABLE IF NOT EXISTS dm_signed_prekeys (
            user_id              BIGINT UNSIGNED NOT NULL,

            current_key_id       BIGINT UNSIGNED DEFAULT NULL,
            current_public_key   VARCHAR(64)     DEFAULT NULL,
            current_signature    VARCHAR(128)    DEFAULT NULL,
            current_created_at   BIGINT UNSIGNED DEFAULT NULL,

            previous_key_id      BIGINT UNSIGNED DEFAULT NULL,
            previous_public_key  VARCHAR(64)     DEFAULT NULL,
            previous_signature   VARCHAR(128)    DEFAULT NULL,
            previous_created_at  BIGINT UNSIGNED DEFAULT NULL,

            PRIMARY KEY (user_id),

            CONSTRAINT fk_spk_user
                FOREIGN KEY (user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL",

                    // dm_one_time_prekeys
                    R"SQL(
        CREATE TABLE IF NOT EXISTS dm_one_time_prekeys (
            user_id      BIGINT UNSIGNED NOT NULL,
            key_id       BIGINT UNSIGNED NOT NULL,
            public_key   VARCHAR(64)     NOT NULL,

            PRIMARY KEY (user_id, key_id),

            CONSTRAINT fk_opk_user
                FOREIGN KEY (user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL",

                    // dm_control_mailbox
                    R"SQL(
        CREATE TABLE IF NOT EXISTS dm_control_mailbox (
            id            BIGINT UNSIGNED AUTO_INCREMENT,
            to_user_id    BIGINT UNSIGNED NOT NULL,
            from_user_id  BIGINT UNSIGNED NOT NULL,
            kind          VARCHAR(16) NOT NULL,
            payload       TEXT NOT NULL,
            created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

            PRIMARY KEY (id),
            KEY idx_control_mailbox_recipient (to_user_id, id),

            CONSTRAINT fk_control_mailbox_to
                FOREIGN KEY (to_user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE,

            CONSTRAINT fk_control_mailbox_from
                FOREIGN KEY (from_user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL",

                    // dm_message_mailbox
                    R"SQL(
        CREATE TABLE IF NOT EXISTS dm_message_mailbox (
            id            BIGINT UNSIGNED AUTO_INCREMENT,
            to_user_id    BIGINT UNSIGNED NOT NULL,
            from_user_id  BIGINT UNSIGNED NOT NULL,

            ciphertext    TEXT NOT NULL,
            nonce         VARCHAR(64) NOT NULL,
            timestamp     BIGINT UNSIGNED NOT NULL,

            created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

            PRIMARY KEY (id),
            KEY idx_message_mailbox_recipient (to_user_id, id),

            CONSTRAINT fk_message_mailbox_to
                FOREIGN KEY (to_user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE,

            CONSTRAINT fk_message_mailbox_from
                FOREIGN KEY (from_user_id)
                REFERENCES users(user_id)
                ON DELETE CASCADE
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL",
                }
            },

            {
                2,
                "add avatar content hash",
                {
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS profile_picture_hash CHAR(64) DEFAULT NULL
                    )SQL",
                    R"SQL(
                        CREATE INDEX IF NOT EXISTS idx_users_avatar_hash
                        ON users (profile_picture_hash)
                    )SQL",

                    // Backfill. SHA2(x, 256) over the base64 text is byte for byte
                    // what User::avatarHashOf computes, so rows written before this
                    // migration name their avatars the same way rows written after
                    // it do - without which every existing user's picture would be
                    // unfetchable until they next edited their profile.
                    R"SQL(
                        UPDATE users
                        SET profile_picture_hash = SHA2(profile_picture, 256)
                        WHERE profile_picture IS NOT NULL
                          AND profile_picture <> ''
                          AND profile_picture_hash IS NULL
                    )SQL",
                }
            },
            {
                3,
                "carry the Double Ratchet header on mailboxed DMs",
                {
                    /*
                     * Routing metadata, not content. The server still cannot
                     * read a direct message; it just has to hand back the same
                     * three fields it was given, or a recipient who was offline
                     * cannot tell which chain and which position a ciphertext
                     * belongs to, and the conversation stops decrypting.
                     *
                     * Defaulted rather than plain NOT NULL, so the ALTER
                     * succeeds on a table that already holds rows.
                     */
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD COLUMN IF NOT EXISTS ratchet_pub VARCHAR(64) NOT NULL DEFAULT ''
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD COLUMN IF NOT EXISTS prev_chain_len INT UNSIGNED NOT NULL DEFAULT 0
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        ADD COLUMN IF NOT EXISTS msg_num INT UNSIGNED NOT NULL DEFAULT 0
                    )SQL",
                }
            },


            // Template for the next one. Note ADD COLUMN IF NOT EXISTS - without
            // it, a re-run after a partial failure would abort on the column that
            // already exists.
            //
            // {
            //     4,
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
