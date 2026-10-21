/**
 * @file SchemaMigrations.h
 * @brief Ordered, versioned schema changes applied at server startup.
 * @author SashexSRB
 *
 * Each migration is applied once, in version order, and recorded in the
 * schema_version table. The first is the baseline: the whole schema as it
 * stands. See UserDatabase::runMigrations() for the runner and for what
 * happens when one fails partway.
 */

#pragma once

#include <vector>

namespace synapsys::services {

    /**
     * @struct Migration
     * @brief One ordered schema change.
     *
     * Statements are applied in sequence. MySQL/MariaDB implicitly commits on
     * DDL, so a Migration is NOT atomic: if statement three of five fails, the
     * first two have already taken effect and cannot be undone.
     */
    struct Migration {
        int version;                        ///< Strictly ascending.
        const char* name;                   ///< Short description, stored for the audit trail.
        std::vector<const char*> statements;///< Applied in order. Must each be idempotent.
    };

    /**
     * @brief The baseline's version.
     *
     * A database recorded at kBaselineVersion - 1 holds the same schema with
     * one column more, which the baseline drops; one recorded lower than that
     * is refused. See UserDatabase::runMigrations().
     */
    inline constexpr int kBaselineVersion = 27;

    /**
     * @brief Every migration, ascending by version, the baseline first.
     *
     * Append only. Never edit a migration that has run against a real
     * database - deployed instances have already recorded it and will not
     * re-run it, so an edit changes new installs only and the schemas drift
     * apart silently.
     */
    const std::vector<Migration>& schemaMigrations();

}
