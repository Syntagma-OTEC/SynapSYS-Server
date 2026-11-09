/**
 * @file RoleMenus.h
 * @brief Every Roles channel's page, kept in memory and in the database.
 * @author SashexSRB
 *
 * The pages are few and small, and read at every pick: they are loaded once
 * and served from memory. A save replaces a channel's whole page in one
 * transaction. A role deleted goes from every page through the database's
 * foreign key; memory may still name it until the next save, so every
 * reader checks the roles it finds against the roles there are.
 */
#pragma once

#include "../model/RoleMenu.h"
#include "UserDatabase.h"

#include <QHash>
#include <QString>

#include <optional>
#include <mutex>
#include <shared_mutex>
#include <vector>

namespace synapsys::services {

    /**
     * @class RoleMenus
     * @brief The Roles channels' pages. Thread-safe.
     */
    class RoleMenus {
    public:
        /** @brief Loads every page; throws std::runtime_error when the tables cannot be read. */
        explicit RoleMenus(UserDatabase& db);

        RoleMenus(const RoleMenus&) = delete;
        RoleMenus& operator=(const RoleMenus&) = delete;

        /** @return A channel's page; an empty one for a channel never saved. */
        model::RoleMenu menu(uint64_t channelId) const;

        /**
         * @brief Replaces a channel's page.
         * @return Empty, or SERVER_ERROR.
         */
        QString save(uint64_t channelId, const model::RoleMenu& menu);

        /** @brief Removes the pages of channels that are gone. */
        void remove(const std::vector<uint64_t>& channelIds);

    private:
        void load();

        UserDatabase& db_;
        std::mutex writeMutex_;            ///< One save or removal at a time, held across the database work.
        mutable std::shared_mutex mutex_;  ///< Guards menus_ alone, and only for the instant it is read or changed.
        QHash<uint64_t, model::RoleMenu> menus_;
    };
}
