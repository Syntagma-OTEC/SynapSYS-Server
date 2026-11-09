/**
 * @file KeyedMutex.h
 * @brief One mutex per key, so work on one channel waits only for work on that channel.
 *
 * A key's mutex is made when first asked for and kept: the keys are channels
 * (a few thousand at most), each mutex a few dozen bytes.
 */

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace synapsys::utils {

    class KeyedMutex {
    public:
        /**
         * @return The mutex of @p key. Lock it as usual; the shared pointer keeps it alive
         *         for as long as the caller holds it.
         */
        std::shared_ptr<std::mutex> of(uint64_t key) {
            std::lock_guard<std::mutex> guard(mutex_);

            std::shared_ptr<std::mutex>& slot = mutexes_[key];
            if (!slot) slot = std::make_shared<std::mutex>();
            return slot;
        }

        /** @return How many keys have a mutex. */
        size_t size() const {
            std::lock_guard<std::mutex> guard(mutex_);
            return mutexes_.size();
        }

    private:
        mutable std::mutex mutex_;
        std::unordered_map<uint64_t, std::shared_ptr<std::mutex>> mutexes_;
    };
}
