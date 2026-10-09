/**
 * @file RateLimiter.h
 * @brief Attempt limiter keyed by an arbitrary string (username, IP, etc.). Thread-safe.
 *
 * Two kinds. A failure counter with lockout, for guessing: so many failures
 * in a window lock the key out for a while. And a refilling budget, for
 * requests (see refilling()): a burst of them, then a steady rate, with no
 * lockout, so a busy member is slowed down to the rate rather than shut out.
 *
 * @author SashexSRB
 */

#pragma once

#include <QString>
#include <QHash>
#include <QDateTime>
#include <QVector>
#include <QPair>
#include <algorithm>
#include <chrono>
#include <cmath>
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
         * @brief A refilling budget: @p perWindow requests at once, then @p perWindow every @p windowSeconds.
         *
         * Each key holds up to @p perWindow requests and gets them back
         * steadily, one every windowSeconds / perWindow seconds. Asking past
         * an empty budget is refused until the next one is back; nothing
         * locks the key out. recordFailure() spends one request.
         */
        static RateLimiter refilling(int perWindow, int windowSeconds) {
            RateLimiter limiter(std::max(1, perWindow), std::max(1, windowSeconds), 0);
            limiter.refilling_ = true;
            return limiter;
        }

        RateLimiter(RateLimiter&& other) noexcept
            : maxAttempts_(other.maxAttempts_), windowSeconds_(other.windowSeconds_), lockoutSeconds_(other.lockoutSeconds_),
              maxEntries_(other.maxEntries_), refilling_(other.refilling_), maxLockoutSeconds_(other.maxLockoutSeconds_) {}

        /**
         * @brief Makes each lockout twice the one before, up to @p maxLockoutSeconds.
         *
         * For guessing that never stops: without it, a key yields a guess
         * every lockout for ever. The count is forgotten a day after the
         * last lockout, or at a success. Call before the limiter is shared.
         */
        void escalateUpTo(int maxLockoutSeconds) {
            maxLockoutSeconds_ = std::max(lockoutSeconds_, maxLockoutSeconds);
        }

        /**
         * @return true if `key` is currently allowed to attempt (not locked out).
         */
        bool isAllowed(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            prune(key);

            auto it = entries_.find(key);
            if (it == entries_.end()) return true;

            if (refilling_) {
                refill(*it);
                return it->tokens >= 1.0;
            }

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

            // A budget spends one request; a new key starts full.
            if (refilling_) {
                if (!entry.refilled) {
                    entry.tokens = maxAttempts_;
                    entry.refilled = steadyMs();
                }
                refill(entry);
                entry.tokens = std::max(0.0, entry.tokens - 1.0);
                return;
            }

            // Reset the window if it's expired since the first failure
            if (!entry.windowStart.isValid() || entry.windowStart.secsTo(now) > windowSeconds_) {
                entry.windowStart = now;
                entry.failureCount = 0;
            }

            entry.failureCount++;

            if (entry.failureCount >= maxAttempts_) {
                const qint64 doubled = static_cast<qint64>(lockoutSeconds_) << std::min(entry.lockouts, 20);
                entry.lockedUntil = now.addSecs(std::min<qint64>(doubled, maxLockoutSeconds_));
                ++entry.lockouts;
                entry.lastLockout = now;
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
            if (it == entries_.end()) return 0;
            if (refilling_) return secondsUntilNext(*it);
            if (!it->lockedUntil.isValid()) return 0;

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
            if (refilling_) {
                for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                    refill(*it);
                    if (it->tokens < 1.0) out.append({ it.key(), secondsUntilNext(*it) });
                }
                return out;
            }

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
            double    tokens = 0;   ///< A budget's requests left; see refilling().
            qint64    refilled = 0; ///< When they were last counted, in steady milliseconds; 0 before the first.
            int       lockouts = 0; ///< Lockouts in a row, for escalateUpTo().
            QDateTime lastLockout;
        };

        /** @brief How long after its last lockout a key's count of them is forgotten. */
        static constexpr qint64 kForgetLockoutsAfterSeconds = 24 * 60 * 60;

        /** @return Milliseconds on a clock that only goes forward. */
        static qint64 steadyMs() {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        }

        /** @return Requests a budget gets back in a second. */
        double perSecond() const { return static_cast<double>(maxAttempts_) / windowSeconds_; }

        /** @brief Gives a budget back what the time since it was last counted is worth, up to full. */
        void refill(Entry& entry) const {
            const qint64 now = steadyMs();
            if (entry.refilled == 0) {
                entry.tokens = maxAttempts_;
            } else {
                entry.tokens = std::min<double>(maxAttempts_, entry.tokens + (now - entry.refilled) / 1000.0 * perSecond());
            }
            entry.refilled = now;
        }

        /** @return Whole seconds until a budget has a request again; 0 if it has one now. */
        int secondsUntilNext(Entry& entry) const {
            refill(entry);
            if (entry.tokens >= 1.0) return 0;
            return std::max(1, static_cast<int>(std::ceil((1.0 - entry.tokens) / perSecond())));
        }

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

            // A budget back to full holds nothing worth keeping.
            if (refilling_) {
                refill(*it);
                if (it->tokens >= maxAttempts_) eraseLocked(it);
                return;
            }

            auto now = QDateTime::currentDateTimeUtc();
            bool lockExpired = !it->lockedUntil.isValid() || now >= it->lockedUntil;
            bool windowExpired = !it->windowStart.isValid() || it->windowStart.secsTo(now) > windowSeconds_;

            // An escalating count is kept for a while after the lockout itself is over.
            const bool remembered = maxLockoutSeconds_ > lockoutSeconds_ && it->lockouts > 0
                                    && it->lastLockout.secsTo(now) < kForgetLockoutsAfterSeconds;

            if (lockExpired && windowExpired && !remembered) {
                eraseLocked(it);
            }
        }

        int maxAttempts_;
        int windowSeconds_;
        int lockoutSeconds_;

        /** @brief See the constructor. */
        qsizetype maxEntries_;

        /** @brief A refilling budget rather than a failure counter; see refilling(). */
        bool refilling_ = false;

        /** @brief The longest lockout escalateUpTo() lets one grow to; lockoutSeconds_ for none. */
        int maxLockoutSeconds_ = lockoutSeconds_;

        QHash<QString, Entry> entries_;

        /** @brief Every tracked key by when it last failed, oldest first, so the oldest is found without a scan. */
        std::map<quint64, QString> order_;

        /** @brief The next value of Entry::seq. */
        quint64 nextSeq_ = 0;

        std::mutex mutex_;
    };
}
