/**
 * @file BlockList.h
 * @brief Who has blocked whom.
 * @author SashexSRB
 *
 * A block hides the other person on the blocker's devices; the clients do that. The server enforces the DM guard:
 * if either of two people blocked the other, neither can start, send or answer a DM. Moderation never looks here.
 */
#pragma once

#include "src/services/BlockSet.h"
#include "src/store/sql/SqlStore.h"
#include "src/store/sql/UserDatabase.h"

#include <QJsonArray>
#include <QString>

#include <cstdint>
#include <mutex>
#include <shared_mutex>

namespace synapsys::services {

    /**
     * @brief The blocks, read once at start and written through to user_blocks; memory changes only once the row has.
     * Read on every DM and written rarely: a shared lock guards the set, a second mutex keeps writes in order while the row is written.
     */
    class BlockList : SqlStore {
    public:
        /** @brief Which of two people blocked the other. */
        enum class Between { None, First, Second };

        /** @brief Reads every block. Throws if the table cannot be read. */
        explicit BlockList(UserDatabase& db);

        /**
         * @brief Blocks @p who; blocking again succeeds and changes nothing. @param atMs Set to when, the old time if already blocked.
         * @return An error code (CANNOT_BLOCK_SELF, INVALID_USER_ID, BLOCK_LIMIT, SERVER_ERROR), empty on success.
         */
        QString block(uint64_t by, uint64_t who, qint64& atMs);

        /** @brief Unblocks someone. @return An error code (SERVER_ERROR), empty on success, also when there was no block. */
        QString unblock(uint64_t by, uint64_t who);

        /** @return Which of @p first and @p second blocked the other; First if both did. */
        Between between(uint64_t first, uint64_t second) const;

        /** @return [{userId, at}] for everyone @p by blocked, newest first, as their sessions get it at login. */
        QJsonArray json(uint64_t by) const;

        /** @return Everyone @p by blocked, in no order. */
        std::vector<uint64_t> blockedBy(uint64_t by) const;

        /** @brief Takes a deleted account out of memory; the rows went with it by cascade. */
        void forgetUser(uint64_t userId);

        /** @brief Takes whom an account blocked out of memory, once its rows are gone; see UserDatabase::eraseAccountData(). */
        void forgetBlocksBy(uint64_t userId);

    private:
        std::mutex writeMutex_;
        mutable std::shared_mutex mutex_;
        BlockSet set_;
    };
}
