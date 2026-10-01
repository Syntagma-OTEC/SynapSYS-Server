#include "SchemaMigrations.h"
#include "FieldCipher.h"
#include "../utils/UsernamePolicy.h"

#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <optional>
#include <vector>

namespace synapsys::services {
    namespace {
        /**
         * @brief Seals every username and bio still stored as plain text.
         *
         * A row with no username index has not been done yet, and the index
         * is written in the same UPDATE as the sealed values, so a re-run
         * after a failure picks up where this one stopped and never seals
         * anything twice.
         */
        /**
         * @brief Seals every recovery salt still stored as the 32 hex characters it was.
         *
         * A sealed salt is base64 of nonce and ciphertext, never 32 characters,
         * so what is left to do is exactly what is 32 characters long, and a
         * re-run after a failure finds only what it did not finish.
         */
        bool sealRecoverySalts(QSqlDatabase& db, const FieldCipher& cipher, std::string& error) {
            QSqlQuery rows(db);
            rows.setForwardOnly(true);
            if (!rows.exec("SELECT user_id, recovery_salt FROM users WHERE recovery_salt IS NOT NULL AND CHAR_LENGTH(recovery_salt) = 32")) {
                error = rows.lastError().text().toStdString();
                return false;
            }
            struct Row { quint64 id; QString salt; };
            std::vector<Row> pending;
            while (rows.next()) pending.push_back({ rows.value(0).toULongLong(), rows.value(1).toString() });

            if (!db.transaction()) {
                error = db.lastError().text().toStdString();
                return false;
            }
            for (const Row& row : pending) {
                QSqlQuery update(db);
                update.prepare(R"SQL(
                    UPDATE users SET recovery_salt = :salt
                    WHERE user_id = :id AND CHAR_LENGTH(recovery_salt) = 32
                )SQL");
                update.bindValue(":salt", cipher.seal(row.salt, "recovery_salt", row.id));
                update.bindValue(":id", QVariant::fromValue(row.id));
                if (!update.exec()) {
                    error = update.lastError().text().toStdString();
                    db.rollback();
                    return false;
                }
            }
            if (!db.commit()) {
                error = db.lastError().text().toStdString();
                db.rollback();
                return false;
            }
            return true;
        }

        bool fillUsernameSkeletons(QSqlDatabase& db, const FieldCipher& cipher, std::string& error) {
            QSqlQuery rows(db);
            rows.setForwardOnly(true);
            if (!rows.exec("SELECT user_id, username FROM users WHERE username_skeleton IS NULL")) {
                error = rows.lastError().text().toStdString();
                return false;
            }
            struct Row { quint64 id; QString username; };
            std::vector<Row> pending;
            while (rows.next()) {
                const quint64 id = rows.value(0).toULongLong();
                const std::optional<QString> name = cipher.open(rows.value(1).toString(), "username", id);
                // One that does not open stays without a skeleton; it is an
                // account nobody can log into either.
                if (name && !name->isEmpty()) pending.push_back({ id, *name });
            }
            if (!db.transaction()) {
                error = db.lastError().text().toStdString();
                return false;
            }
            for (const Row& row : pending) {
                QSqlQuery update(db);
                update.prepare("UPDATE users SET username_skeleton = :skeleton WHERE user_id = :id");
                update.bindValue(":skeleton", cipher.usernameIndex(QStringLiteral("skeleton:") + utils::usernameSkeleton(row.username)));
                update.bindValue(":id", QVariant::fromValue(row.id));
                if (!update.exec()) {
                    error = update.lastError().text().toStdString();
                    db.rollback();
                    return false;
                }
            }
            if (!db.commit()) {
                error = db.lastError().text().toStdString();
                db.rollback();
                return false;
            }
            return true;
        }

        bool sealUserColumns(QSqlDatabase& db, const FieldCipher& cipher, std::string& error) {
            QSqlQuery rows(db);
            rows.setForwardOnly(true);
            if (!rows.exec("SELECT user_id, username, bio FROM users WHERE username_index IS NULL")) {
                error = rows.lastError().text().toStdString();
                return false;
            }

            struct Row { quint64 id; QString username; QString bio; };
            std::vector<Row> pending;
            while (rows.next())
                pending.push_back({ rows.value(0).toULongLong(), rows.value(1).toString(), rows.value(2).toString() });

            if (!db.transaction()) {
                error = db.lastError().text().toStdString();
                return false;
            }
            for (const Row& row : pending) {
                QSqlQuery update(db);
                update.prepare(R"SQL(
                    UPDATE users
                    SET username = :username, username_index = :idx, bio = :bio
                    WHERE user_id = :id AND username_index IS NULL
                )SQL");
                update.bindValue(":username", cipher.seal(row.username, "username", row.id));
                update.bindValue(":idx", cipher.usernameIndex(row.username));
                const QString bio = cipher.seal(row.bio, "bio", row.id);
                update.bindValue(":bio", bio.isEmpty() ? QVariant() : QVariant(bio));
                update.bindValue(":id", QVariant::fromValue(row.id));
                if (!update.exec()) {
                    error = update.lastError().text().toStdString();
                    db.rollback();
                    return false;
                }
            }
            if (!db.commit()) {
                error = db.lastError().text().toStdString();
                db.rollback();
                return false;
            }
            return true;
        }
    }

    const std::vector<Migration> &schemaMigrations() {
        // APPEND ONLY. Editing a migration that has already run leaves
        // deployed schemas diverged, because they will not run it again.
        // Every statement must also be idempotent: DDL commits implicitly, so
        // a corrected migration re-runs from its first statement.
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

                    // Backfill. SHA2(x, 256) over the base64 matches
                    // User::avatarHashOf, so old rows name their avatars the
                    // same way new ones do.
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
                    // Routing metadata, not content: handed back unchanged so
                    // an offline recipient can still decrypt. Defaulted so the
                    // ALTER succeeds on a table that already holds rows.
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


            {
                4,
                "recovery salt, forced password change, dm sessions",
                {
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS recovery_salt VARCHAR(32) DEFAULT NULL
                    )SQL",
                    // The salt used to be the username, as UTF-8 bytes cut or
                    // zero-padded to sixteen. Frozen here, so a later rename no
                    // longer breaks seed-phrase recovery.
                    R"SQL(
                        UPDATE users
                        SET recovery_salt = RPAD(LEFT(HEX(username), 32), 32, '0')
                        WHERE recovery_salt IS NULL
                          AND recovery_public_key IS NOT NULL
                    )SQL",
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS must_change_password TINYINT(1) NOT NULL DEFAULT 0
                    )SQL",
                    // One row per pair, lower id first. The server relays DM
                    // traffic only for a pair whose request was accepted.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS dm_sessions (
                            user_lo       BIGINT UNSIGNED NOT NULL,
                            user_hi       BIGINT UNSIGNED NOT NULL,
                            state         VARCHAR(16)     NOT NULL,
                            requested_by  BIGINT UNSIGNED NOT NULL,
                            updated_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP
                                                         ON UPDATE CURRENT_TIMESTAMP,

                            PRIMARY KEY (user_lo, user_hi),

                            CONSTRAINT fk_dm_sessions_lo
                                FOREIGN KEY (user_lo) REFERENCES users(user_id) ON DELETE CASCADE,
                            CONSTRAINT fk_dm_sessions_hi
                                FOREIGN KEY (user_hi) REFERENCES users(user_id) ON DELETE CASCADE
                        ) ENGINE=InnoDB
                          DEFAULT CHARSET=utf8mb4
                          COLLATE=utf8mb4_general_ci
                    )SQL",
                }
            },

            {
                5,
                "mailbox columns sized to what the handlers accept",
                {
                    // TEXT holds 64 KiB; the DM handler takes 96 KiB of
                    // ciphertext, and a message past the column failed to
                    // queue without the sender hearing about it.
                    R"SQL(
                        ALTER TABLE dm_message_mailbox
                        MODIFY ciphertext MEDIUMTEXT NOT NULL
                    )SQL",
                    R"SQL(
                        ALTER TABLE dm_control_mailbox
                        MODIFY payload MEDIUMTEXT NOT NULL
                    )SQL",
                }
            },

            {
                6,
                "roles, assignments and channel permission overwrites",
                {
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
                    // target_kind: 0 a channel, 1 a category. Channels live in
                    // Mongo, so there is no key to reference; the server drops
                    // a deleted channel's rows itself.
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
                    // The two fixed roles (see Role.h for the bit values), and
                    // the two the old role column implied. @everyone: view,
                    // send, attach. Administrator: the administrator bit.
                    // Moderator: kick, ban, manage messages, mention everyone.
                    R"SQL(
                        INSERT IGNORE INTO roles (role_id, name, color, position, permissions, hoist) VALUES
                            (1, '@everyone',     0,        0,       458752,  0),
                            (2, 'Owner',         15251747, 1000000, 2032127, 1),
                            (3, 'Administrator', 5793266,  2,       1,       1),
                            (4, 'Moderator',     3908957,  1,       1572960, 1)
                    )SQL",
                    R"SQL(
                        INSERT IGNORE INTO user_roles (user_id, role_id)
                        SELECT user_id, 3 FROM users WHERE role = 'administrator'
                    )SQL",
                    R"SQL(
                        INSERT IGNORE INTO user_roles (user_id, role_id)
                        SELECT user_id, 4 FROM users WHERE role = 'moderator'
                    )SQL",
                    // The oldest administrator becomes the owner. Re-runnable:
                    // once an owner row exists this inserts nothing.
                    R"SQL(
                        INSERT IGNORE INTO user_roles (user_id, role_id)
                        SELECT user_id, 2 FROM users
                        WHERE role = 'administrator'
                          AND NOT EXISTS (SELECT 1 FROM user_roles WHERE role_id = 2)
                        ORDER BY user_id ASC
                        LIMIT 1
                    )SQL",
                }
            },

            {
                7,
                "member card: bio and banner",
                {
                    // The banner is stored and fetched exactly like the
                    // avatar: the roster carries its hash, the image comes
                    // through the avatar fetch.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS bio VARCHAR(190) DEFAULT NULL,
                        ADD COLUMN IF NOT EXISTS banner LONGTEXT,
                        ADD COLUMN IF NOT EXISTS banner_hash CHAR(64) DEFAULT NULL
                    )SQL",
                    R"SQL(
                        CREATE INDEX IF NOT EXISTS idx_users_banner_hash
                        ON users (banner_hash)
                    )SQL",
                }
            },

            {
                8,
                "seal usernames and bios",
                {
                    // Sealed text is longer than what it seals, and never
                    // repeats, so the old unique key on it would mean nothing:
                    // uniqueness moves to the index, in the next migration.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS username_index CHAR(64) DEFAULT NULL,
                        MODIFY COLUMN bio TEXT DEFAULT NULL
                    )SQL",
                    R"SQL(
                        ALTER TABLE users DROP INDEX IF EXISTS uq_users_username
                    )SQL",
                },
                sealUserColumns
            },

            {
                9,
                "username index is the unique key; roles replace users.role",
                {
                    R"SQL(
                        ALTER TABLE users
                        MODIFY COLUMN username_index CHAR(64) NOT NULL
                    )SQL",
                    R"SQL(
                        ALTER TABLE users
                        ADD UNIQUE KEY IF NOT EXISTS uq_users_username_index (username_index)
                    )SQL",
                    // What the role system decides, from user_roles. The name
                    // shown for an account is worked out from those at read time.
                    R"SQL(
                        ALTER TABLE users DROP COLUMN IF EXISTS role
                    )SQL",
                }
            },

            {
                10,
                "custom status",
                {
                    // Sealed like the bio, so TEXT: what is stored is longer
                    // than what the user typed.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS custom_status TEXT DEFAULT NULL
                    )SQL",
                }
            },

            {
                11,
                "seal recovery salts",
                {
                    // Sealed text is longer than the 32 hex characters it seals.
                    R"SQL(
                        ALTER TABLE users
                        MODIFY COLUMN recovery_salt TEXT DEFAULT NULL
                    )SQL",
                },
                sealRecoverySalts
            },

            {
                12,
                "audit log",
                {
                    // No key on the users table: an entry outlives the
                    // account it names, which is then simply nameless.
                    // Names are never stored here, only ids; see AuditEntry.h.
                    R"SQL(
                        CREATE TABLE IF NOT EXISTS audit_log (
                            entry_id     BIGINT UNSIGNED NOT NULL,
                            created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                            actor_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            action       VARCHAR(48)     NOT NULL,
                            target_kind  TINYINT         NOT NULL DEFAULT 0,
                            target_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
                            details      TEXT            DEFAULT NULL,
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
                13,
                "username look-alikes, exact account ids, forgotten audit actors",
                {
                    // A keyed index of the name's skeleton, as for the name
                    // itself: equal for names that pass for one another,
                    // meaningless without the key. Not unique: names taken
                    // before this may already collide, and may stay.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS username_skeleton CHAR(64) DEFAULT NULL
                    )SQL",
                    R"SQL(
                        CREATE INDEX IF NOT EXISTS idx_users_username_skeleton
                        ON users (username_skeleton)
                    )SQL",
                    // An account id is 32 hex digits and compared as such:
                    // the table's collation folded case and accents, so many
                    // spellings found the one row.
                    R"SQL(
                        ALTER TABLE users
                        MODIFY COLUMN account_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
                    )SQL",
                    // Who did what stays readable as one actor when that
                    // actor's account is deleted without its metadata.
                    R"SQL(
                        ALTER TABLE audit_log
                        ADD COLUMN IF NOT EXISTS actor_alias BIGINT UNSIGNED NOT NULL DEFAULT 0
                    )SQL",
                },
                fillUsernameSkeletons
            },

            {
                14,
                "login credentials bound to the server",
                {
                    // Every account from before has scheme 1, the SHA-256
                    // of the password, and moves to scheme 2 at its next
                    // login; see LoginCredential.h.
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS login_salt CHAR(32) CHARACTER SET ascii DEFAULT NULL
                    )SQL",
                    R"SQL(
                        ALTER TABLE users
                        ADD COLUMN IF NOT EXISTS password_scheme TINYINT UNSIGNED NOT NULL DEFAULT 1
                    )SQL",
                }
            },

            // Template for the next one. ADD COLUMN IF NOT EXISTS is what
            // makes a re-run after a partial failure safe.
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
