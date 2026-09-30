/**
 * @file RateLimiter.h
 * @brief Simple sliding-window attempt limiter with lockout, keyed by an arbitrary string (username, IP, etc.). Thread-safe.
 * @author SashexSRB
 */

#pragma once

#include <QString>
#include <QHash>
#include <QDateTime>
#include <QVector>
#include <QPair>
#include <mutex>

namespace synapsys::services {
    class RateLimiter {
    public:
        /**
         * @param maxAttempts   Failures allowed within windowSeconds before lockout.
         * @param windowSeconds Rolling window during which failures count toward the limit.
         * @param lockoutSeconds How long a key stays locked out once the limit is hit.
         */
        RateLimiter(int maxAttempts, int windowSeconds, int lockoutSeconds)
            : maxAttempts_(maxAttempts), windowSeconds_(windowSeconds), lockoutSeconds_(lockoutSeconds) {
        }

        /**
         * @return true if `key` is currently allowed to attempt (not locked out).
         */
        bool isAllowed(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            prune(key);

            auto it = entries_.find(key);
            if (it == entries_.end()) return true;

            if (it->lockedUntil.isValid() && QDateTime::currentDateTimeUtc() < it->lockedUntil)
                return false;

            return true;
        }

        /** Records a failed attempt for `key`. Locks the key out if the threshold is now reached. */
        void recordFailure(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            auto& entry = entries_[key];
            auto now = QDateTime::currentDateTimeUtc();

            // Reset the window if it's expired since the first failure
            if (!entry.windowStart.isValid() || entry.windowStart.secsTo(now) > windowSeconds_) {
                entry.windowStart = now;
                entry.failureCount = 0;
            }

            entry.failureCount++;

            if (entry.failureCount >= maxAttempts_) {
                entry.lockedUntil = now.addSecs(lockoutSeconds_);
            }

            // Keys are whatever peers send, names and addresses among them, and
            // an entry is otherwise only dropped when its own key comes round
            // again. Past a size nobody legitimate reaches, the expired go.
            if (entries_.size() > kMaxEntries) sweepLocked(now);
        }

        /** Clears any tracked failures for `key`, call on a successful attempt. */
        void recordSuccess(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            entries_.remove(key);
        }

        /** @return seconds remaining until `key` is unlocked, or 0 if not locked.*/
        int secondsUntilUnlocked(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = entries_.find(key);
            if (it == entries_.end() || !it->lockedUntil.isValid()) return 0;

            auto now = QDateTime::currentDateTimeUtc();
            if (now >= it->lockedUntil) return 0;
            return static_cast<int>(now.secsTo(it->lockedUntil));
        }

        /**
         * @brief Every key currently locked out, for the console.
         * @return Each key with the seconds left on its lockout.
         */
        QVector<QPair<QString, int>> lockouts() {
            std::lock_guard<std::mutex> lock(mutex_);
            QVector<QPair<QString, int>> out;
            const auto now = QDateTime::currentDateTimeUtc();
            for (auto it = entries_.cbegin(); it != entries_.cend(); ++it) {
                if (it->lockedUntil.isValid() && now < it->lockedUntil)
                    out.append({ it.key(), static_cast<int>(now.secsTo(it->lockedUntil)) });
            }
            return out;
        }

    private:
        /** @brief Entries past which a failure also sweeps out every expired one. */
        static constexpr int kMaxEntries = 50000;

        struct Entry {
            QDateTime windowStart;
            int       failureCount = 0;
            QDateTime lockedUntil;
        };

        /** @brief Drops every entry whose lockout and window have both passed. Caller holds the lock. */
        void sweepLocked(const QDateTime& now) {
            for (auto it = entries_.begin(); it != entries_.end();) {
                const bool lockExpired = !it->lockedUntil.isValid() || now >= it->lockedUntil;
                const bool windowExpired = !it->windowStart.isValid() || it->windowStart.secsTo(now) > windowSeconds_;
                if (lockExpired && windowExpired) it = entries_.erase(it);
                else ++it;
            }
        }

        /**
         * @brief Forgets an entry once it has expired and is not locked out.
         *
         * Without this the map grows without bound under sustained attempts
         * against made-up keys, such as spoofed usernames.
         *
         * @param key The entry to consider dropping.
         */
        void prune(const QString& key) {
            auto it = entries_.find(key);
            if (it == entries_.end()) return;

            auto now = QDateTime::currentDateTime();
            bool lockExpired = !it->lockedUntil.isValid() || now >= it->lockedUntil;
            bool windowExpired = !it->windowStart.isValid() || it->windowStart.secsTo(now) > windowSeconds_;

            if (lockExpired && windowExpired) {
                entries_.remove(key);
            }
        }

        int maxAttempts_;
        int windowSeconds_;
        int lockoutSeconds_;

        QHash<QString, Entry> entries_;
        std::mutex mutex_;
    };
}
