#include "WatchSessions.h"

#include <algorithm>

namespace synapsys::services {

qint64 WatchSessions::Session::positionAt(qint64 nowMs) const {
    qint64 at = positionMs + (playing ? std::max<qint64>(0, nowMs - atMs) : 0);
    if (durationMs > 0) at = std::min(at, durationMs);
    return std::max<qint64>(0, at);
}

std::optional<WatchSessions::Session> WatchSessions::session(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.constFind(channelId);
    if (it == sessions_.constEnd()) return std::nullopt;
    return *it;
}

void WatchSessions::start(const Session& session) {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.insert(session.channelId, session);
}

std::optional<WatchSessions::Session> WatchSessions::control(uint64_t channelId, std::optional<bool> playing, qint64 positionMs,
                                                             qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(channelId);
    if (it == sessions_.end()) return std::nullopt;

    // From where it is now, so a pause stops it there and a play goes on from there.
    it->positionMs = positionMs >= 0 ? positionMs : it->positionAt(nowMs);
    if (it->durationMs > 0) it->positionMs = std::min(it->positionMs, it->durationMs);
    it->atMs = nowMs;
    if (playing) it->playing = *playing;
    return *it;
}

std::optional<WatchSessions::Session> WatchSessions::setEveryonePause(uint64_t channelId, bool on) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(channelId);
    if (it == sessions_.end()) return std::nullopt;
    it->everyonePause = on;
    return *it;
}

std::optional<WatchSessions::Session> WatchSessions::setViewer(uint64_t channelId, uint64_t userId, const Viewer& viewer) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(channelId);
    if (it == sessions_.end()) return std::nullopt;
    it->viewers.insert(userId, viewer);
    return *it;
}

bool WatchSessions::end(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.remove(channelId) > 0;
}

std::pair<bool, bool> WatchSessions::left(uint64_t channelId, uint64_t userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(channelId);
    if (it == sessions_.end()) return { false, false };
    if (it->hostId == userId) {
        sessions_.erase(it);
        return { true, true };
    }
    return { it->viewers.remove(userId) > 0, false };
}

std::vector<uint64_t> WatchSessions::endShowing(const std::vector<uint64_t>& itemIds) {
    std::vector<uint64_t> ended;
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (std::find(itemIds.cbegin(), itemIds.cend(), it->itemId) == itemIds.cend()) {
            ++it;
            continue;
        }
        ended.push_back(it->channelId);
        it = sessions_.erase(it);
    }
    return ended;
}

}
