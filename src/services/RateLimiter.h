/**
 * @file RateLimiter.h
 * @brief Attempt limiter keyed by any string (username, address, ...); thread-safe.
 * @author SashexSRB
 *
 * Two kinds: a failure counter, for guessing, where so many failures in a window lock the key out a while;
 * and a refilling budget (refilling()), a burst then a steady rate, so a busy member is slowed, never shut out.
 */

#pragma once

#include <QString>
#include <QHash>
#include <QDateTime>
#include <QVector>
#include <QPair>
#include <QRandomGenerator>
#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <cmath>
#include <map>
#include <mutex>
#include "src/utils/Clock.h"

namespace synapsys::services {
    class RateLimiter {
    public:
        /**
         * @brief A failure counter: @p maxAttempts failures within @p windowSeconds lock a key out for @p lockoutSeconds.
         * @param maxEntries Most keys tracked; past it a spent key makes room, or the new key counts in a shared overflow count (recordFailure()).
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
         * @brief A refilling budget: @p perWindow requests at once, then one back every windowSeconds / perWindow seconds.
         *
         * An empty budget refuses until the next one is back; nothing locks the key out. recordFailure() spends one.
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
         * @brief Makes each lockout twice the one before, up to @p maxLockoutSeconds; call before the limiter is shared.
         *
         * Else guessing that never stops gets a guess every lockout for ever. The count is forgotten a day after the
         * last lockout, or at a success.
         */
        void escalateUpTo(int maxLockoutSeconds) {
            maxLockoutSeconds_ = std::max(lockoutSeconds_, maxLockoutSeconds);
        }

        /** @return Whether @p key may try now: not locked out, or a request left in its budget. */
        bool isAllowed(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            return allowedLocked(key);
        }

        /** @brief Spends one request, checked and counted under one lock so racing requests cannot both pass. @return false when none is left. */
        bool take(const QString& key) {
            return refilling_ ? trySpend(key, 1.0) : takeAll({ key });
        }

        /** @brief Spends one from every key (distinct) under one lock: all of them, or none when one has none left. */
        bool takeAll(std::initializer_list<QString> keys) {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const QString& key : keys)
                if (!allowedLocked(key)) return false;
            for (const QString& key : keys) countLocked(key);
            return true;
        }

        /** @brief Counts a failure for @p key and locks it out once the threshold is reached; a budget spends one. */
        void recordFailure(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            countLocked(key);
        }

    private:
        /** @brief isAllowed()'s body. Caller holds the lock. */
        bool allowedLocked(const QString& key) {
            prune(key);

            auto it = entries_.find(key);
            if (it == entries_.end()) {
                // Untracked with the table full: it answers as its overflow share does.
                if (refilling_ || entries_.size() < maxEntries_) return true;
                const auto shared = entries_.find(overflowKeyFor(key));
                if (shared == entries_.end() || !lockedNow(*shared)) return true;
                return makeRoomLocked();
            }

            if (refilling_) {
                refill(*it);
                return it->tokens >= 1.0;
            }

            if (it->lockedUntil.isValid() && QDateTime::currentDateTimeUtc() < it->lockedUntil)
                return false;

            return true;
        }

        /** @brief recordFailure()'s body. Caller holds the lock. */
        void countLocked(const QString& key) {
            auto now = QDateTime::currentDateTimeUtc();

            // Peers choose the keys: a spent key makes room, a lockout or its memory never does; else a newcomer counts in its share.
            auto it = trackLocked(key, false);
            if (it == entries_.end()) it = trackLocked(overflowKeyFor(key), true);

            // A shared count never escalates: it speaks for many keys, and only while the table is full.
            const bool shared = isOverflowKey(it.key());
            Entry& entry = *it;

            // A budget spends one request; a new key starts full.
            if (refilling_) {
                if (!entry.refilled) {
                    entry.tokens = maxAttempts_;
                    entry.refilled = utils::steadyMs();
                }
                refill(entry);
                entry.tokens = std::max(0.0, entry.tokens - 1.0);
                return;
            }

            if (!entry.windowStart.isValid() || entry.windowStart.secsTo(now) > windowSeconds_) {
                entry.windowStart = now;
                entry.failureCount = 0;
            }

            entry.failureCount++;

            if (entry.failureCount >= maxAttempts_) {
                const qint64 doubled = static_cast<qint64>(lockoutSeconds_) << (shared ? 0 : std::min(entry.lockouts, 20));
                entry.lockedUntil = now.addSecs(std::min<qint64>(doubled, maxLockoutSeconds_));
                // Nor is one remembered: a spent share makes room like any key.
                if (!shared) {
                    ++entry.lockouts;
                    entry.lastLockout = now;
                }
            }
        }

    public:
        /**
         * @brief Spends @p amount of a refilling budget at once, for budgets in other units such as characters written.
         * @param retryAfterSeconds Set, when refused, to how long until it would fit; more than the whole budget never fits.
         * @return false, spending nothing, if it does not hold that much now, or for a failure counter.
         */
        bool trySpend(const QString& key, double amount, int* retryAfterSeconds = nullptr) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!refilling_) return false;

            auto it = trackLocked(key, false);
            Entry& entry = *it;
            if (!entry.refilled) {
                entry.tokens = maxAttempts_;
                entry.refilled = utils::steadyMs();
            }
            refill(entry);

            if (entry.tokens >= amount) {
                entry.tokens -= amount;
                return true;
            }
            if (retryAfterSeconds) {
                const double wait = amount > maxAttempts_ ? windowSeconds_ : (amount - entry.tokens) / perSecond();
                *retryAfterSeconds = std::max(1, static_cast<int>(std::ceil(wait)));
            }
            return false;
        }

        /** @brief Forgets @p key's failures; call on a successful attempt. */
        void recordSuccess(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            eraseLocked(entries_.find(key));
        }

        /** @brief recordSuccess() for every key @p matches accepts, to clear keys made of parts (address and name) by one part. */
        template <typename Match>
        void recordSuccessWhere(Match matches) {
            std::lock_guard<std::mutex> lock(mutex_);
            QStringList gone;
            for (auto it = entries_.cbegin(); it != entries_.cend(); ++it)
                if (matches(it.key())) gone << it.key();
            for (const QString& key : std::as_const(gone)) eraseLocked(entries_.find(key));
        }

        /** @return How many keys are tracked now. */
        int size() {
            std::lock_guard<std::mutex> lock(mutex_);
            return static_cast<int>(entries_.size());
        }

        /** @return Seconds until @p key (or its overflow share) may try again; 0 if it may now. */
        int secondsUntilUnlocked(const QString& key) {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = entries_.find(key);
            if (it == entries_.end() && !refilling_ && entries_.size() >= maxEntries_) it = entries_.find(overflowKeyFor(key));
            if (it == entries_.end()) return 0;
            if (refilling_) return secondsUntilNext(*it);
            if (!it->lockedUntil.isValid()) return 0;

            auto now = QDateTime::currentDateTimeUtc();
            if (now >= it->lockedUntil) return 0;
            return static_cast<int>(now.secsTo(it->lockedUntil));
        }

        /** @return Every key locked out (or out of budget) now, with the seconds left, for the console. */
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
        /** @brief Default cap on tracked keys. */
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

        /** @return Requests a budget gets back in a second. */
        double perSecond() const { return static_cast<double>(maxAttempts_) / windowSeconds_; }

        /** @brief Gives a budget back what the time since it was last counted is worth, up to full. */
        void refill(Entry& entry) const {
            const qint64 now = utils::steadyMs();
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

        /** @brief How many shares the keys that find no room are counted in. */
        static constexpr uint kOverflowBuckets = 64;

        /**
         * @brief The shared count a key that found no room falls in; no peer can send such a key.
         *
         * The hash is seeded per limiter at random, so nobody can aim keys at the share a given name or address falls in.
         */
        QString overflowKeyFor(const QString& key) const {
            return QStringLiteral("\x01overflow:") + QString::number(qHash(key, overflowSeed_) % kOverflowBuckets);
        }

        /** @return Whether a key is one of the shared counts. */
        static bool isOverflowKey(const QString& key) {
            return key.startsWith(QLatin1Char('\x01'));
        }

        /** @brief Most of the oldest keys looked at for one that may go, per new key. */
        static constexpr int kEvictionScan = 16;

        /** @return Whether an entry is locked out now. Caller holds the lock. */
        static bool lockedNow(const Entry& entry) {
            return entry.lockedUntil.isValid() && QDateTime::currentDateTimeUtc() < entry.lockedUntil;
        }

        /** @return Whether an entry holds nothing worth keeping: window and lockout over, no lockout remembered. */
        bool spentLocked(const Entry& entry, const QDateTime& now) const {
            const bool lockExpired = !entry.lockedUntil.isValid() || now >= entry.lockedUntil;
            const bool windowExpired = !entry.windowStart.isValid() || entry.windowStart.secsTo(now) > windowSeconds_;

            // An escalating count is kept for a while after the lockout itself is over.
            const bool remembered = maxLockoutSeconds_ > lockoutSeconds_ && entry.lockouts > 0
                                    && entry.lastLockout.secsTo(now) < kForgetLockoutsAfterSeconds;
            return lockExpired && windowExpired && !remembered;
        }

        /**
         * @brief Frees a place for one more key if one may go; caller holds the lock. @return false if every key looked at counts.
         *
         * A budget drops the key that spent longest ago, nearly always full again. A failure counter drops only a spent key
         * (spentLocked()) among the few oldest, so each new key costs the same.
         */
        bool makeRoomLocked() {
            if (refilling_) {
                while (entries_.size() >= maxEntries_ && !order_.empty())
                    eraseLocked(entries_.find(order_.begin()->second));
                return true;
            }

            const auto now = QDateTime::currentDateTimeUtc();
            int looked = 0;
            for (auto o = order_.begin(); o != order_.end() && looked < kEvictionScan; ++o, ++looked) {
                const auto it = entries_.find(o->second);
                if (it != entries_.end() && spentLocked(*it, now)) {
                    eraseLocked(it);
                    return true;
                }
            }
            return false;
        }

        /**
         * @brief The entry for @p key, moved to the young end of the age order; made if there is room, else end().
         * @param overCap Make it even past the cap; only for a shared count, so the cap grows by kOverflowBuckets at most.
         */
        QHash<QString, Entry>::iterator trackLocked(const QString& key, bool overCap) {
            auto it = entries_.find(key);
            if (it == entries_.end()) {
                if (!overCap && entries_.size() >= maxEntries_ && !makeRoomLocked()) return entries_.end();
                it = entries_.insert(key, Entry{});
            } else {
                order_.erase(it->seq);
            }
            it->seq = nextSeq_++;
            order_.emplace(it->seq, key);
            return it;
        }

        /** @brief Forgets an entry (end() for none) and its place in the age order. Caller holds the lock. */
        void eraseLocked(QHash<QString, Entry>::iterator it) {
            if (it == entries_.end()) return;
            order_.erase(it->seq);
            entries_.erase(it);
        }

        /** @brief Drops @p key once it holds nothing, else made-up keys (spoofed usernames) grow the map without bound. */
        void prune(const QString& key) {
            auto it = entries_.find(key);
            if (it == entries_.end()) return;

            // A budget back to full holds nothing worth keeping.
            if (refilling_) {
                refill(*it);
                if (it->tokens >= maxAttempts_) eraseLocked(it);
                return;
            }

            if (spentLocked(*it, QDateTime::currentDateTimeUtc())) eraseLocked(it);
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

        /** @brief Seeds overflowKeyFor(); see there. */
        size_t overflowSeed_ = static_cast<size_t>(QRandomGenerator::system()->generate64());

        /** @brief Every tracked key by when it last failed, oldest first, so the oldest is found without a scan. */
        std::map<quint64, QString> order_;

        /** @brief The next value of Entry::seq. */
        quint64 nextSeq_ = 0;

        std::mutex mutex_;
    };
}
