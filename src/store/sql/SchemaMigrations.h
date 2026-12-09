/**
 * @file SchemaMigrations.h
 * @brief Ordered, versioned schema changes, each applied once at startup and recorded in schema_version.
 * @author SashexSRB
 *
 * The first is the baseline. UserDatabase::runMigrations() runs them; on a partial failure it stops without recording the version.
 */

#pragma once

#include <string>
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

    inline constexpr int kBaselineVersion = 1;                   ///< The baseline: the whole schema for a new database.
    inline constexpr const char* kBaselineName = "1.0 baseline"; ///< Its ledger name, which tells a 1.0 ledger from an older one.
    inline constexpr int kLastBeforeOneZero = 54;                ///< The last schema before 1.0: the baseline under another number, so only its ledger is renumbered.

    /** @brief Whether a ledger at @p version whose version 1 is named @p first was written before 1.0. */
    inline bool beforeOneZero(int version, const std::string& first) { return version > 0 && first != kBaselineName; }

    /** @brief Why this server leaves alone a database whose ledger is at @p version with @p first as its version 1; empty when it opens it. */
    std::string schemaRefusal(int version, const std::string& first);

    /**
     * @brief Every migration, ascending by version, the baseline first.
     * Append only: deployed databases never re-run an edited migration, so the schemas would drift apart silently.
     */
    const std::vector<Migration>& schemaMigrations();

}
