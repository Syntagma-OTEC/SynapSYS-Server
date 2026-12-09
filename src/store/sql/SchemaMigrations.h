/**
 * @file SchemaMigrations.h
 * @brief Ordered, versioned schema changes, each applied once at startup and recorded in schema_version.
 * @author SashexSRB
 *
 * The first is the baseline. UserDatabase::runMigrations() runs them; on a partial failure it stops without recording the version.
 */

#pragma once

#include <vector>

namespace synapsys::services {

    /**
     * @brief One ordered schema change.
     * NOT atomic: MySQL/MariaDB commit on DDL, so statements before a failed one stay applied.
     */
    struct Migration {
        int version;                        ///< Strictly ascending.
        const char* name;                   ///< Short description, stored for the audit trail.
        std::vector<const char*> statements;///< Applied in order. Must each be idempotent.
    };

    /** @brief The baseline's version: the whole schema for a new database (recorded 0); one recorded between 0 and this is refused. */
    inline constexpr int kBaselineVersion = 54;

    /**
     * @brief Every migration, ascending by version, the baseline first.
     * Append only: deployed databases never re-run an edited migration, so the schemas would drift apart silently.
     */
    const std::vector<Migration>& schemaMigrations();

}
