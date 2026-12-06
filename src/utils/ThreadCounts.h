/** @file ThreadCounts.h @brief How many threads handle requests, and the database connections they may hold, as the .env sets them. */

#pragma once

#include "src/utils/AuthUtils.h"
#include "src/utils/dotenv.h"

#include <algorithm>

namespace synapsys::threads {

    /** @return Threads for logged-in members' requests, from WORKER_THREADS (16 by default). */
    inline int workers() {
        return std::max(1, dotenv::config.get<int>("WORKER_THREADS", 16));
    }

    /**
     * @return Threads for connections that have not logged in yet, from LOGIN_THREADS: by default
     *         one per password check that may run at once, and two for the quick steps around them.
     */
    inline int logins() {
        return std::clamp(dotenv::config.get<int>("LOGIN_THREADS", synapsys::auth_detail::HashGate::concurrency() + 2), 1, 64);
    }

    /** @return Database connections every handler thread may hold at once, and a few for the threads around them. */
    inline int databaseConnections() {
        return workers() + logins() + 4;
    }

    /** @return The MariaDB pool's size, DB_POOL_SIZE; checked where the pool opens. */
    inline int sqlConnections() { return dotenv::config.get<int>("DB_POOL_SIZE", databaseConnections()); }

    /** @return Each MongoDB pool's size, MONGO_POOL_SIZE, kept within 2 to 500. */
    inline int mongoConnections() { return std::clamp(dotenv::config.get<int>("MONGO_POOL_SIZE", databaseConnections()), 2, 500); }
}
