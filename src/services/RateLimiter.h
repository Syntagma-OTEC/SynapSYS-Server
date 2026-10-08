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
#include <map>
#include <mutex>

namespace synapsys::services {
    class RateLimiter {
    public:
        /**
         * @param maxAttempts   Failures allowed within windowSeconds before lockout.
         * @param windowSeconds Rolling window during which failures count toward the limit.
         * @param lockoutSeconds How long a key stays locked out once the limit is hit.
         * @param maxEntries    Most keys tracked at once; past it the one that failed longest ago is forgotten.
         */
        RateLimiter(int maxAttempts, int windowSeconds, int lockoutSeconds, int maxEntries)
            : maxAttempts_(maxAttempts), windowSeconds_(windowSeconds), lockoutSeconds_(lockoutSeconds),
              maxEntries_(maxEntries > 0 ? maxEntries : kMaxEntries) {
        }

        /** @brief As above, with the default cap on tracked keys. */
        RateLimiter(int maxAttempts, int windowSeconds, int lockoutSeconds)
            : RateLimiter(maxAttempts, windowSeconds, lockoutSeconds, kMaxEntries) {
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
            auto now = QDateTime::currentDateTimeUtc();

            // Keys are whatever peers send, names and addresses among them, so
            // their number is the peers' to choose. Bounded here: the key that
            // failed longest ago makes room, which is nearly always one whose
            // window and lockout are long over.
            auto it = entries_.find(key);
            if (it == entries_.end()) {
                while (entries_.size() >= maxEntries_ && !order_.empty())
                    eraseLocked(entries_.find(order_.begin()->second));
                it = entries_.insert(key, Entry{});
            } else {
                order_.erase(it->seq);
            }
            it->seq = nextSeq_++;
            order_.emplace(it->seq, key);

            Entry& entry = *it;

            // Reset the window if it's expired since the first failure
            if (!entry.windowStart.isValid() || entry.windowStart.secsTo(now) > windowSeconds_) {
                entry.windowStart = now;
                entry.failureCount = 0;
            }

            entry.failureCount++;

            if (entry.failureCount >= maxAttempts_) {
                entry.lockedUntil = now.addSecs(lockoutSeconds_);
            }
        }

        /** Clears any tracked failures for `key`, call on a successful attempt. */
        void recordSuccess(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            eraseLocked(entries_.find(key));
        }

        /**
         * @brief How many keys are tracked right now.
         * @return The count.
         */
        int size() {
            std::lock_guard<std::mutex> lock(mutex_);
            return static_cast<int>(entries_.size());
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
        /** @brief Most keys tracked at once unless the constructor says otherwise. */
        static constexpr int kMaxEntries = 50000;

        struct Entry {
            QDateTime windowStart;
            int       failureCount = 0;
            QDateTime lockedUntil;
            quint64   seq = 0;      ///< When it last failed, as a position in order_.
        };

        /**
         * @brief Forgets one entry and its place in the age order. Caller holds the lock.
         * @param it The entry, or end() for none.
         */
        void eraseLocked(QHash<QString, Entry>::iterator it) {
            if (it == entries_.end()) return;
            order_.erase(it->seq);
            entries_.erase(it);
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

            auto now = QDateTime::currentDateTimeUtc();
            bool lockExpired = !it->lockedUntil.isValid() || now >= it->lockedUntil;
            bool windowExpired = !it->windowStart.isValid() || it->windowStart.secsTo(now) > windowSeconds_;

            if (lockExpired && windowExpired) {
                eraseLocked(it);
            }
        }

        int maxAttempts_;
        int windowSeconds_;
        int lockoutSeconds_;

        /** @brief See the constructor. */
        qsizetype maxEntries_;

        QHash<QString, Entry> entries_;

        /** @brief Every tracked key by when it last failed, oldest first, so the oldest is found without a scan. */
        std::map<quint64, QString> order_;

        /** @brief The next value of Entry::seq. */
        quint64 nextSeq_ = 0;

        std::mutex mutex_;
    };
}
