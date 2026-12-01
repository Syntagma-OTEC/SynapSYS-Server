#include "src/services/CallRegistry.h"

#include <QRandomGenerator>

#include <algorithm>

using synapsys::services::CallRegistry;

CallRegistry::Key CallRegistry::freshKey(int index) {
    Key key;
    key.bytes.resize(kKeyBytes);
    QRandomGenerator::system()->fillRange(reinterpret_cast<quint32*>(key.bytes.data()), kKeyBytes / 4);
    key.index = index;
    return key;
}

void CallRegistry::issueTicket(uint64_t userId, uint64_t channelId, const Grant& grant, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    tickets_.insert(userId, Ticket{ channelId, nowMs, grant });
}

std::optional<CallRegistry::Grant> CallRegistry::takeTicket(uint64_t userId, uint64_t channelId, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = tickets_.constFind(userId);
    if (it == tickets_.cend()) return std::nullopt;

    const Ticket ticket = *it;
    tickets_.erase(it);
    if (ticket.channelId != channelId || nowMs < ticket.issuedMs || nowMs - ticket.issuedMs > kTicketGraceMs)
        return std::nullopt;
    return ticket.grant;
}

int CallRegistry::size(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    return it == calls_.cend() ? 0 : static_cast<int>(it->members.size());
}

uint64_t CallRegistry::callOf(uint64_t userId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return callOf_.value(userId, 0);
}

bool CallRegistry::join(uint64_t channelId, const Member& member, Key& key, Departure& left) {
    std::lock_guard<std::mutex> lock(mutex_);
    left = {};

    // Already there: a second connection of theirs takes the place over, as at
    // LiveKit, in the room they were in. The new one has had no route yet.
    if (callOf_.value(member.userId, 0) == channelId) {
        Call& call = calls_[channelId];
        for (Member& m : call.members) {
            if (m.userId != member.userId) continue;
            const uint64_t roomId = m.roomId;
            m = member;
            m.roomId = roomId;
        }
        key = call.key;
        return true;
    }

    const auto existing = calls_.constFind(channelId);
    if (existing != calls_.cend() && static_cast<int>(existing->members.size()) >= kMaxMembers) return false;

    // Out of the call they were in, which then goes on under a new key.
    left = leaveLocked(member.userId, -1);

    Call& call = calls_[channelId];
    if (call.members.empty()) call.key = freshKey(0);
    call.members.push_back(member);
    callOf_.insert(member.userId, channelId);
    key = call.key;
    return true;
}

CallRegistry::Departure CallRegistry::leave(uint64_t userId, CallSocket onlySocket) {
    std::lock_guard<std::mutex> lock(mutex_);
    return leaveLocked(userId, onlySocket);
}

CallRegistry::Departure CallRegistry::leaveLocked(uint64_t userId, CallSocket onlySocket) {
    Departure out;
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return out;

    auto it = calls_.find(channelId);
    if (it == calls_.end()) {
        callOf_.remove(userId);
        return out;
    }

    auto& members = it->members;
    const auto who = std::find_if(members.begin(), members.end(), [userId](const Member& m) { return m.userId == userId; });
    if (who == members.end() || (onlySocket != -1 && who->socket != onlySocket)) return out;

    members.erase(who);
    callOf_.remove(userId);
    out.channelId = channelId;

    // The last one out ends the call, key and all.
    if (members.empty()) {
        calls_.erase(it);
        return out;
    }

    it->key = freshKey((it->key.index + 1) % kKeyRingSize);
    out.key = it->key;
    out.remaining.reserve(members.size());
    for (const Member& m : members) out.remaining.push_back(m.userId);
    return out;
}

uint64_t CallRegistry::setSelf(uint64_t userId, bool muted, bool deafened) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return 0;

    for (Member& m : calls_[channelId].members)
        if (m.userId == userId) {
            m.muted = muted;
            m.deafened = deafened;
        }
    return channelId;
}

uint64_t CallRegistry::setVoice(uint64_t userId, bool voice) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return 0;

    for (Member& m : calls_[channelId].members)
        if (m.userId == userId) m.voice = voice;
    return channelId;
}

uint64_t CallRegistry::setStream(uint64_t userId, bool screen, bool camera, const QString& title, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return 0;

    for (Member& m : calls_[channelId].members) {
        if (m.userId != userId) continue;

        // Live since the first picture; a change of what is shown keeps the time.
        const bool wasLive = m.live();
        m.screen = screen;
        m.camera = camera;
        m.title = m.live() ? title : QString();
        if (!m.live()) m.liveSinceMs = 0;
        else if (!wasLive) m.liveSinceMs = nowMs;
    }
    return channelId;
}

int CallRegistry::liveCount(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    if (it == calls_.cend()) return 0;
    return static_cast<int>(std::count_if(it->members.cbegin(), it->members.cend(), [](const Member& m) { return m.live(); }));
}

void CallRegistry::setGrants(uint64_t userId, quint8 sources, bool canSubscribe) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return;

    for (Member& m : calls_[channelId].members)
        if (m.userId == userId) {
            m.sources = sources;
            m.canSubscribe = canSubscribe;
        }
}

CallRegistry::Move CallRegistry::move(uint64_t userId, uint64_t channelId, uint64_t roomId, int limit, bool audienceOnly) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (callOf_.value(userId, 0) != channelId) return Move::NotInCall;

    Call& call = calls_[channelId];
    Member* who = nullptr;
    int there = 0;
    for (Member& m : call.members) {
        if (m.userId == userId) who = &m;
        else if (m.roomId == roomId && !(audienceOnly && m.onStage)) ++there;
    }
    if (!who) return Move::NotInCall;
    if (who->roomId == roomId) return Move::AlreadyThere;
    if (limit > 0 && there >= limit) return Move::Full;

    who->roomId = roomId;
    clearStage(*who);
    leaveRoomShare(*who);
    return Move::Moved;
}

int CallRegistry::roomSize(uint64_t channelId, uint64_t roomId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    if (it == calls_.cend()) return 0;
    return static_cast<int>(std::count_if(it->members.cbegin(), it->members.cend(),
                                          [roomId](const Member& m) { return m.roomId == roomId; }));
}

std::vector<uint64_t> CallRegistry::emptyRoom(uint64_t channelId, uint64_t roomId) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint64_t> moved;
    const auto it = calls_.find(channelId);
    if (it == calls_.end() || roomId == 0) return moved;

    for (Member& m : it->members) {
        if (m.roomId != roomId) continue;
        m.roomId = 0;
        clearStage(m);
        leaveRoomShare(m);
        moved.push_back(m.userId);
    }
    return moved;
}

uint64_t CallRegistry::setTalk(uint64_t userId, Talk talk, const std::vector<uint64_t>& users, const std::vector<uint64_t>& rooms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return 0;

    for (Member& m : calls_[channelId].members) {
        if (m.userId != userId) continue;
        m.talk = talk;
        m.whisperUsers = talk == Talk::Whisper ? users : std::vector<uint64_t>{};
        m.whisperRooms = talk == Talk::Whisper ? rooms : std::vector<uint64_t>{};
    }
    return channelId;
}

std::vector<std::pair<uint64_t, CallRegistry::Route>> CallRegistry::reroute(uint64_t channelId,
                                                                           const std::function<bool(uint64_t, uint64_t)>& blocked) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::pair<uint64_t, Route>> changed;
    const auto it = calls_.find(channelId);
    if (it == calls_.end()) return changed;

    auto has = [](const std::vector<uint64_t>& list, uint64_t id) { return std::find(list.cbegin(), list.cend(), id) != list.cend(); };

    // Who hears whom: a broadcast reaches the whole call, a whisper its
    // targets alone, anything else the speaker's own room. A whisper skips
    // whoever blocked the whisperer or was blocked by them, without a word.
    // Routes sit in a vector by member position, made whole before any
    // reference is taken: a hash that grows moves its values, and the speaker's
    // own route would dangle.
    std::vector<Member>& members = it->members;
    std::vector<Route> routes(members.size());
    for (size_t s = 0; s < members.size(); ++s) {
        const Member& speaker = members[s];
        Route& own = routes[s];
        for (size_t l = 0; l < members.size(); ++l) {
            const Member& listener = members[l];
            if (l == s || listener.userId == speaker.userId) continue;

            bool hears = false;
            switch (speaker.talk) {
                case Talk::Broadcast: hears = true; break;
                case Talk::Whisper:
                    hears = (has(speaker.whisperUsers, listener.userId) || has(speaker.whisperRooms, listener.roomId))
                            && !(blocked && blocked(speaker.userId, listener.userId));
                    break;
                default:              hears = listener.roomId == speaker.roomId; break;
            }

            Route& theirs = routes[l];
            if (hears) {
                own.audience.push_back(listener.userId);
                theirs.sources.push_back(speaker.userId);
                if (speaker.talk == Talk::Whisper) theirs.whisperers.push_back(speaker.userId);
            }
            if (speaker.talk == Talk::Priority && listener.roomId == speaker.roomId) theirs.priority.push_back(speaker.userId);
        }
    }

    for (size_t i = 0; i < members.size(); ++i) {
        Member& m = members[i];
        Route route = std::move(routes[i]);
        for (std::vector<uint64_t>* list : { &route.audience, &route.sources, &route.whisperers, &route.priority })
            std::sort(list->begin(), list->end());

        if (m.routed && route == m.route) continue;
        m.route = route;
        m.routed = true;
        changed.emplace_back(m.userId, route);
    }
    return changed;
}

std::vector<CallRegistry::Member> CallRegistry::members(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    return it == calls_.cend() ? std::vector<Member>{} : it->members;
}

std::optional<CallRegistry::Member> CallRegistry::member(uint64_t userId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    const auto it = calls_.constFind(channelId);
    if (it == calls_.cend()) return std::nullopt;

    for (const Member& m : it->members)
        if (m.userId == userId) return m;
    return std::nullopt;
}

std::vector<std::pair<uint64_t, std::vector<CallRegistry::Member>>> CallRegistry::calls() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::pair<uint64_t, std::vector<Member>>> out;
    out.reserve(calls_.size());
    for (auto it = calls_.cbegin(); it != calls_.cend(); ++it) out.emplace_back(it.key(), it->members);
    return out;
}

CallRegistry::Key CallRegistry::key(uint64_t channelId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    return it == calls_.cend() ? Key{} : it->key;
}

CallRegistry::Moderation CallRegistry::moderation(uint64_t userId) const {
    std::lock_guard<std::mutex> lock(moderationMutex_);
    return moderation_.value(userId);
}

void CallRegistry::setModeration(uint64_t userId, const Moderation& m) {
    std::lock_guard<std::mutex> lock(moderationMutex_);
    if (m.muted || m.deafened) moderation_.insert(userId, m);
    else moderation_.remove(userId);
}

void CallRegistry::forget(uint64_t userId) {
    {
        std::lock_guard<std::mutex> lock(moderationMutex_);
        moderation_.remove(userId);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    tickets_.remove(userId);
}

void CallRegistry::leaveRoomShare(Member& m) {
    // A room's screen is for that room; the caller has the grant taken back (refreshGrants()).
    m.watching = 0;
    if (!m.screen) return;
    m.screen = false;
    if (!m.live()) {
        m.title.clear();
        m.liveSinceMs = 0;
    }
}

bool CallRegistry::setWatching(uint64_t userId, uint64_t watched) {
    std::lock_guard<std::mutex> lock(mutex_);
    Member* m = memberLocked(userId);
    if (!m || m->watching == watched) return false;
    m->watching = watched;
    return true;
}

bool CallRegistry::startRoomScreen(uint64_t userId, uint64_t roomId, qint64 nowMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return false;

    Member* me = nullptr;
    for (Member& m : calls_[channelId].members) {
        if (m.userId == userId) me = &m;
        else if (m.roomId == roomId && m.screen) return false;
    }
    if (!me || me->roomId != roomId) return false;

    if (!me->live()) me->liveSinceMs = nowMs;
    me->screen = true;
    return true;
}

uint64_t CallRegistry::roomSharer(uint64_t channelId, uint64_t roomId, uint64_t except) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    if (it == calls_.cend()) return 0;
    for (const Member& m : it->members)
        if (m.userId != except && m.roomId == roomId && m.screen) return m.userId;
    return 0;
}

void CallRegistry::clearStage(Member& m) {
    m.onStage = false;
    m.stageByRole = false;
    m.keptDown = false;
    m.handSinceMs = 0;
}

CallRegistry::Member* CallRegistry::memberLocked(uint64_t userId) {
    const uint64_t channelId = callOf_.value(userId, 0);
    if (channelId == 0) return nullptr;
    for (Member& m : calls_[channelId].members)
        if (m.userId == userId) return &m;
    return nullptr;
}

uint64_t CallRegistry::setStage(uint64_t userId, bool onStage, bool byRole, bool keptDown) {
    std::lock_guard<std::mutex> lock(mutex_);
    Member* m = memberLocked(userId);
    if (!m) return 0;

    m->onStage = onStage;
    m->stageByRole = onStage && byRole;
    m->keptDown = !onStage && keptDown;
    m->handSinceMs = 0;
    return callOf_.value(userId, 0);
}

bool CallRegistry::trySetStage(uint64_t userId, uint64_t channelId, uint64_t roomId, int maxSpeakers, bool byRole, bool bypass) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (callOf_.value(userId, 0) != channelId) return false;

    const auto it = calls_.find(channelId);
    if (it == calls_.end()) return false;

    Member* who = nullptr;
    int up = 0;
    for (Member& m : it->members) {
        if (m.userId == userId) who = &m;
        else if (m.roomId == roomId && m.onStage) ++up;
    }
    if (!who || who->roomId != roomId) return false;
    if (!bypass && !who->onStage && up >= maxSpeakers) return false;

    who->onStage = true;
    who->stageByRole = byRole;
    who->keptDown = false;
    who->handSinceMs = 0;
    return true;
}

uint64_t CallRegistry::setHand(uint64_t userId, qint64 sinceMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    Member* m = memberLocked(userId);
    if (!m) return 0;

    m->handSinceMs = sinceMs;
    return callOf_.value(userId, 0);
}

int CallRegistry::stageCount(uint64_t channelId, uint64_t roomId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = calls_.constFind(channelId);
    if (it == calls_.cend()) return 0;
    return static_cast<int>(std::count_if(it->members.cbegin(), it->members.cend(),
                                          [roomId](const Member& m) { return m.roomId == roomId && m.onStage; }));
}
