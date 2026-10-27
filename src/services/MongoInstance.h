/**
* @file MongoInstance.h
 * @brief The one process-wide mongocxx::instance.
 * @author SashexSRB
 */

#pragma once

#include <mongocxx/instance.hpp>

namespace synapsys::services {

    /**
     * @brief The process-wide mongocxx::instance, shared by everything that touches Mongo.
     *
     * mongocxx allows exactly one of these alive at a time; the driver aborts
     * the process otherwise. MessageDatabase used to keep its own as a
     * function-local static. Once StorageEraser needs the driver too - at the
     * start prompt, before any MessageDatabase exists - a second local static
     * would be a second instance. Call this instead of constructing one
     * anywhere else.
     */
    mongocxx::instance& mongoInstance();

}