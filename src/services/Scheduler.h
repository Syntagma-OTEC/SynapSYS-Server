/**
 * @file Scheduler.h
 * @brief Runs a job at a time or every so often: one thread, one heap, for everything that ends by itself.
 * @author SashexSRB
 *
 * Time-outs, channel locks and the invite pause hold by the clock, so a late job is harmless: it only tells the
 * clients and clears the record. Scheduling a key again replaces its job, so a changed time-out never ends twice.
 * A replaced or cancelled job's heap entry stays and is skipped when it comes up, so every operation is O(log n).
 */
#pragma once

#include <QHash>
#include <QString>
#include <QThreadPool>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace synapsys::services {

    /**
     * @brief Runs keyed jobs one at a time on a thread of its own, outside its lock, so a job may schedule or cancel others.
     * A job that throws is logged and dropped; a repeating one still runs again.
     */
    class Scheduler {
    public:
        using Job = std::function<void()>;

        /** @brief Starts the thread. */
        Scheduler();

        /** @brief Stops the thread; jobs not yet due are dropped. */
        ~Scheduler();

        Scheduler(const Scheduler&) = delete;
        Scheduler& operator=(const Scheduler&) = delete;

        /** @brief Runs @p job at @p dueMs (epoch ms; a past time runs it at once), replacing any job with @p key, e.g. "timeout:42". */
        void at(qint64 dueMs, const QString& key, Job job);

        /** @brief Runs a job every @p everyMs, the first in @p firstInMs, until its key is cancelled or replaced. */
        void every(const QString& key, qint64 firstInMs, qint64 everyMs, Job job);

        /** @brief Drops the job with a key, if one waits. */
        void cancel(const QString& key);

        /** @return Whether a job with this key waits. */
        bool has(const QString& key) const;

        /** @return How many jobs wait. */
        int pending() const;

        /** @brief Stops the thread now. Safe to call twice; the destructor calls it. */
        void stop();

    private:
        struct Entry {
            qint64 dueMs;
            uint64_t seq;   ///< Which scheduling of the key this is; an older one is skipped.
            QString key;
        };

        struct Later {
            bool operator()(const Entry& a, const Entry& b) const {
                return a.dueMs != b.dueMs ? a.dueMs > b.dueMs : a.seq > b.seq;
            }
        };

        struct Waiting {
            uint64_t seq;
            Job job;
            qint64 everyMs = 0;   ///< 0 for a job that runs once.
        };

        void put(qint64 dueMs, const QString& key, Job job, qint64 everyMs);
        void push(qint64 dueMs, const QString& key, Waiting& waiting);
        void run();

        mutable std::mutex mutex_;
        std::condition_variable wake_;
        std::priority_queue<Entry, std::vector<Entry>, Later> heap_;
        QHash<QString, Waiting> jobs_;
        uint64_t nextSeq_ = 1;
        bool stopping_ = false;
        std::thread thread_;
    };

    /** @brief Starts @p job on @p pool unless the last one started with @p busy is still running. */
    template <typename Job>
    void startAlone(QThreadPool& pool, std::atomic<bool>& busy, Job job) {
        if (busy.exchange(true)) return;
        pool.start([&busy, job = std::move(job)] {
            job();
            busy.store(false);
        });
    }

}
