#include "src/services/VoiceRooms.h"

#include <algorithm>

using synapsys::services::VoiceRooms;

bool VoiceRooms::validBitrate(int kbps) {
    return kbps == 64 || kbps == 96 || kbps == 128 || kbps == 256;
}

bool VoiceRooms::validSettings(const Settings& s) {
    return validBitrate(s.bitrateKbps) && s.maxRooms >= 1 && s.maxRooms <= kMaxRooms
        && s.defaultLimit >= 0 && s.defaultLimit <= kMaxLimit && s.videoCap >= Video720p30 && s.videoCap <= Video1080p60
        && s.maxStreams >= 1 && s.maxStreams <= kMaxStreams;
}

QString VoiceRooms::checkRoom(const Room& room) {
    if (room.name.isEmpty() || room.name.size() > kMaxNameLength) return QStringLiteral("INVALID_NAME");
    if (room.roles.size() > kMaxRoles || room.speakerRoles.size() > kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");

    // A stage always has a bounded audience; an open room may have none at all.
    if (room.stage) {
        if (room.limit < 1 || room.limit > kMaxAudience) return QStringLiteral("INVALID_LIMIT");
        if (room.maxSpeakers < 1 || room.maxSpeakers > kMaxSpeakers) return QStringLiteral("INVALID_SPEAKERS");
    } else if (room.limit < 0 || room.limit > kMaxLimit) {
        return QStringLiteral("INVALID_LIMIT");
    }
    return {};
}

VoiceRooms::Settings VoiceRooms::settings(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return channels_.value(channelId).settings;
}

void VoiceRooms::setSettings(uint64_t channelId, const Settings& s) {
    std::lock_guard<std::mutex> lock(mutex_);
    Channel& c = channels_[channelId];
    c.settings = s;
    c.ownSettings = true;
}

std::vector<VoiceRooms::Room> VoiceRooms::rooms(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Room> out = channels_.value(channelId).rooms;

    // Snowflake ids grow with time, so a lower one is older.
    std::stable_sort(out.begin(), out.end(), [](const Room& a, const Room& b) {
        if (a.temporary != b.temporary) return !a.temporary;
        return a.temporary ? a.id < b.id : a.position < b.position;
    });
    return out;
}

std::optional<VoiceRooms::Room> VoiceRooms::room(uint64_t channelId, uint64_t roomId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = channels_.constFind(channelId);
    if (it == channels_.cend()) return std::nullopt;

    for (const Room& r : it->rooms)
        if (r.id == roomId) return r;
    return std::nullopt;
}

int VoiceRooms::count(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = channels_.constFind(channelId);
    return it == channels_.cend() ? 0 : static_cast<int>(it->rooms.size());
}

int VoiceRooms::nextPosition(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    int next = 0;
    for (const Room& r : channels_.value(channelId).rooms)
        if (!r.temporary) next = std::max(next, r.position + 1);
    return next;
}

void VoiceRooms::put(const Room& room, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Room>& rooms = channels_[room.channelId].rooms;
    for (Room& r : rooms) {
        if (r.id == room.id) {
            r = room;
            return;
        }
    }

    rooms.push_back(room);
    if (room.temporary) emptySince_.insert(room.id, nowMs);
}

bool VoiceRooms::remove(uint64_t channelId, uint64_t roomId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = channels_.find(channelId);
    if (it == channels_.end()) return false;

    std::vector<Room>& rooms = it->rooms;
    const auto gone = std::remove_if(rooms.begin(), rooms.end(), [roomId](const Room& r) { return r.id == roomId; });
    if (gone == rooms.end()) return false;

    rooms.erase(gone, rooms.end());
    emptySince_.remove(roomId);
    if (rooms.empty() && !it->ownSettings) channels_.erase(it);
    return true;
}

void VoiceRooms::dropChannel(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = channels_.constFind(channelId);
    if (it == channels_.cend()) return;

    for (const Room& r : it->rooms) emptySince_.remove(r.id);
    channels_.erase(it);
}

std::vector<uint64_t> VoiceRooms::channels() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint64_t> out;
    out.reserve(channels_.size());
    for (auto it = channels_.cbegin(); it != channels_.cend(); ++it) out.push_back(it.key());
    return out;
}

void VoiceRooms::noteOccupied(uint64_t channelId, const QSet<uint64_t>& occupied, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = channels_.constFind(channelId);
    if (it == channels_.cend()) return;

    for (const Room& r : it->rooms) {
        if (!r.temporary) continue;
        if (occupied.contains(r.id)) emptySince_.remove(r.id);
        else if (!emptySince_.contains(r.id)) emptySince_.insert(r.id, nowMs);
    }
}

std::vector<VoiceRooms::Room> VoiceRooms::expired(qint64 nowMs) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Room> out;
    for (auto c = channels_.cbegin(); c != channels_.cend(); ++c) {
        for (const Room& r : c->rooms) {
            const auto since = emptySince_.constFind(r.id);
            if (r.temporary && since != emptySince_.cend() && nowMs - *since >= kTemporaryGraceMs) out.push_back(r);
        }
    }
    return out;
}
