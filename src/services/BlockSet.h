/**
 * @file BlockSet.h
 * @brief Who has blocked whom, in memory. BlockList keeps it and writes it to the database.
 * @author SashexSRB
 */
#pragma once

#include <QtGlobal>

#include <algorithm>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace synapsys::services {

    /**
     * @class BlockSet
     * @brief The blocks themselves, in memory, without locking or storage.
     *
     * One hash map per blocker, so the question every DM asks, whether
     * either of two people blocked the other, is two hash lookups.
     */
    class BlockSet {
    public:
        /** @brief Most people one account may block. */
        static constexpr int kMaxPerUser = 1000;

        /** @brief What adding a block did. */
        enum class Added { New, Already, Full, Invalid };

        /** @brief One block as its blocker sees it. */
        struct Entry {
            uint64_t userId = 0;
            qint64 atMs = 0;
        };

        /**
         * @brief Records that @p by blocked @p who at @p atMs.
         * @return New, Already (nothing changed), Full (at kMaxPerUser) or Invalid (an id 0 or oneself).
         */
        Added add(uint64_t by, uint64_t who, qint64 atMs) {
            if (by == 0 || who == 0 || by == who) return Added::Invalid;

            auto& theirs = byBlocker_[by];
            if (theirs.count(who)) return Added::Already;
            if (static_cast<int>(theirs.size()) >= kMaxPerUser) return Added::Full;

            theirs.emplace(who, atMs);
            return Added::New;
        }

        /** @return Whether there was such a block to remove. */
        bool remove(uint64_t by, uint64_t who) {
            const auto it = byBlocker_.find(by);
            if (it == byBlocker_.end() || it->second.erase(who) == 0) return false;

            if (it->second.empty()) byBlocker_.erase(it);
            return true;
        }

        /** @return Whether @p by blocked @p who. */
        bool blocks(uint64_t by, uint64_t who) const {
            const auto it = byBlocker_.find(by);
            return it != byBlocker_.end() && it->second.count(who) != 0;
        }

        /** @return When @p by blocked @p who, 0 if they did not. */
        qint64 since(uint64_t by, uint64_t who) const {
            const auto it = byBlocker_.find(by);
            if (it == byBlocker_.end()) return 0;

            const auto block = it->second.find(who);
            return block == it->second.end() ? 0 : block->second;
        }

        /** @return How many people @p by blocked. */
        int countOf(uint64_t by) const {
            const auto it = byBlocker_.find(by);
            return it == byBlocker_.end() ? 0 : static_cast<int>(it->second.size());
        }

        /** @return Everyone @p by blocked, newest first. */
        std::vector<Entry> of(uint64_t by) const {
            std::vector<Entry> out;
            const auto it = byBlocker_.find(by);
            if (it == byBlocker_.end()) return out;

            out.reserve(it->second.size());
            for (const auto& [who, at] : it->second) out.push_back({ who, at });

            std::sort(out.begin(), out.end(), [](const Entry& a, const Entry& b) {
                return a.atMs != b.atMs ? a.atMs > b.atMs : a.userId < b.userId;
            });
            return out;
        }

        /**
         * @brief Forgets an account on both sides: whom it blocked, and who blocked it.
         *
         * Walks every blocker, which only an account deletion does.
         */
        void forget(uint64_t userId) {
            byBlocker_.erase(userId);

            for (auto it = byBlocker_.begin(); it != byBlocker_.end();) {
                it->second.erase(userId);
                it = it->second.empty() ? byBlocker_.erase(it) : std::next(it);
            }
        }

        /** @brief Forgets whom an account blocked, and nothing else: who blocked it is theirs. */
        void forgetBlocker(uint64_t userId) { byBlocker_.erase(userId); }

    private:
        std::unordered_map<uint64_t, std::unordered_map<uint64_t, qint64>> byBlocker_;
    };
}
