/**
* @file SchemaMigrations.h
 * @brief Ordered, versioned schema changes applied at server startup.
 * @author SashexSRB
 *
 * Replaces the previous approach, where initializeDatabase() issued a fixed
 * set of CREATE TABLE IF NOT EXISTS statements and the header told you to drop
 * the database if the schema had changed. That is viable exactly until someone
 * other than you is running an instance with data in it.
 *
 * Each migration is applied once, in version order, and recorded in the
 * schema_version table. See UserDatabase::runMigrations() for the runner and
 * for what happens when one fails partway.
 */

#pragma once

#include <string>
#include <vector>

class QSqlDatabase;

namespace synapsys::services {

    class FieldCipher;

    /**
     * @brief A migration step that needs code rather than SQL.
     * @param db The migrating connection.
     * @param cipher The users table's field cipher.
     * @param error Set to why it failed.
     * @return false on failure; the migration is then not recorded.
     */
    using MigrationTransform = bool (*)(QSqlDatabase& db, const FieldCipher& cipher, std::string& error);

    /**
     * @struct Migration
     * @brief One ordered schema change.
     *
     * Statements are applied in sequence. MySQL/MariaDB implicitly commits on
     * DDL, so a Migration is NOT atomic: if statement three of five fails, the
     * first two have already taken effect and cannot be undone.
     *
     * A transform, where there is one, runs after the statements, for changes
     * SQL cannot make such as sealing values under a key the database never
     * sees. Like the statements it must be safe to run again.
     */
    struct Migration {
        int version;                        ///< Strictly ascending, starting at 1.
        const char* name;                   ///< Short description, stored for the audit trail.
        std::vector<const char*> statements;///< Applied in order. Must each be idempotent.
        MigrationTransform transform = nullptr; ///< Runs after the statements, if set.
    };

    /**
     * @brief Every migration, ascending by version.
     *
     * Append only. Never edit a migration that has run against a real
     * database - deployed instances have already recorded it and will not
     * re-run it, so an edit changes new installs only and the schemas drift
     * apart silently.
     */
    const std::vector<Migration>& schemaMigrations();

}
