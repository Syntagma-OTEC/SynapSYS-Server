#include "src/services/SlowMode.h"

using synapsys::services::SlowModeTracker;

int SlowModeTracker::take(uint64_t channelId, uint64_t userId, int slowSeconds, qint64 now) {
    if (slowSeconds <= 0) return 0;

    std::lock_guard<std::mutex> lock(mutex_);
    const QPair<quint64, quint64> key{ channelId, userId };
    const auto it = last_.constFind(key);
    if (it != last_.constEnd()) {
        const qint64 readyAt = *it + static_cast<qint64>(slowSeconds) * 1000;
        if (readyAt > now) return static_cast<int>((readyAt - now + 999) / 1000);
    }

    last_.insert(key, now);
    return 0;
}

void SlowModeTracker::sweep(qint64 now, qint64 maxAgeMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = last_.begin(); it != last_.end();)
        it = now - it.value() > maxAgeMs ? last_.erase(it) : std::next(it);
}

int SlowModeTracker::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int>(last_.size());
}
