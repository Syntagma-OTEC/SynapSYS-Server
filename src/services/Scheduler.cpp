#include "src/services/Scheduler.h"
#include "src/utils/Clock.h"

#include <QDateTime>
#include <QDebug>

#include <algorithm>
#include <chrono>
#include <exception>

using synapsys::services::Scheduler;

namespace {
    using synapsys::utils::nowMs;
}

Scheduler::Scheduler() : thread_([this] { run(); }) {}

Scheduler::~Scheduler() {
    stop();
}

void Scheduler::stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
        jobs_.clear();
    }
    wake_.notify_all();
    if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) thread_.join();
}

void Scheduler::at(qint64 dueMs, const QString& key, Job job) {
    put(dueMs, key, std::move(job), 0);
}

void Scheduler::every(const QString& key, qint64 firstInMs, qint64 everyMs, Job job) {
    put(nowMs() + firstInMs, key, std::move(job), std::max<qint64>(everyMs, 1));
}

void Scheduler::put(qint64 dueMs, const QString& key, Job job, qint64 everyMs) {
    if (!job) return;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return;

        Waiting& waiting = jobs_[key];
        waiting.job = std::move(job);
        waiting.everyMs = everyMs;
        push(dueMs, key, waiting);
    }
    wake_.notify_all();
}

void Scheduler::push(qint64 dueMs, const QString& key, Waiting& waiting) {
    waiting.seq = nextSeq_++;
    heap_.push(Entry{ dueMs, waiting.seq, key });

    // Entries of replaced jobs stay until they come up. Keep the heap
    // from growing past what is waiting when the same keys keep moving.
    if (heap_.size() > 4 * static_cast<size_t>(jobs_.size()) + 64) {
        std::priority_queue<Entry, std::vector<Entry>, Later> live;
        while (!heap_.empty()) {
            const Entry e = heap_.top();
            heap_.pop();
            const auto it = jobs_.constFind(e.key);
            if (it != jobs_.constEnd() && it->seq == e.seq) live.push(e);
        }
        heap_.swap(live);
    }
}

void Scheduler::cancel(const QString& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    jobs_.remove(key);
}

bool Scheduler::has(const QString& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return jobs_.contains(key);
}

int Scheduler::pending() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int>(jobs_.size());
}

void Scheduler::run() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (!stopping_) {
        if (heap_.empty()) {
            wake_.wait(lock, [this] { return stopping_ || !heap_.empty(); });
            continue;
        }

        const Entry next = heap_.top();
        const auto it = jobs_.find(next.key);
        if (it == jobs_.end() || it->seq != next.seq) {
            heap_.pop();
            continue;
        }

        const qint64 wait = next.dueMs - nowMs();
        if (wait > 0) {
            // Woken early by anything scheduled meanwhile, which may be sooner.
            wake_.wait_for(lock, std::chrono::milliseconds(std::min<qint64>(wait, 60'000)));
            continue;
        }

        heap_.pop();
        Job job;
        if (it->everyMs > 0) {
            // Re-armed before it runs, under the lock: a cancel meanwhile drops the next run too.
            job = it->job;
            push(nowMs() + it->everyMs, next.key, *it);
        } else {
            job = std::move(it->job);
            jobs_.erase(it);
        }

        lock.unlock();
        try {
            job();
        } catch (const std::exception& e) {
            qWarning() << "Scheduled job" << next.key << "failed:" << e.what();
        } catch (...) {
            qWarning() << "Scheduled job" << next.key << "failed";
        }
        lock.lock();
    }
}
