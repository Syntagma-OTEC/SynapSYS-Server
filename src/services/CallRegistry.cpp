#include "CallRegistry.h"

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

    // Already there: a second connection of theirs takes the place over, as at LiveKit.
    if (callOf_.value(member.userId, 0) == channelId) {
        Call& call = calls_[channelId];
        for (Member& m : call.members)
            if (m.userId == member.userId) m = member;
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
