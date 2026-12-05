/**
 * @file MongoInstance.h
 * @brief The one process-wide mongocxx::instance.
 * @author SashexSRB
 */

#pragma once

#include <mongocxx/instance.hpp>

namespace synapsys::services {

    /**
     * @brief The process-wide mongocxx::instance; never construct another.
     * The driver aborts the process if two are alive, and StorageEraser needs it before any MessageDatabase exists.
     */
    mongocxx::instance& mongoInstance();

}