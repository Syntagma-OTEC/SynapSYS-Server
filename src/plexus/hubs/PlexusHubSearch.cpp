#include "src/plexus/hubs/PlexusHubSearch.h"

#include <QDebug>

#include <algorithm>
#include <chrono>
#include <climits>

namespace synapsys::services::plexushub {

namespace {
    qint64 steadyNowMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    /** @brief Changes kept while an index is being built; past it, it is built again on the next search. */
    constexpr size_t kMaxPending = 20000;

    QString authorKey(const QString& fp, uint64_t userId) { return fp + QLatin1Char(':') + QString::number(userId); }
}

std::shared_ptr<HubSearch::Index> HubSearch::find(const QString& hub) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = hubs_.find(hub);
    return it == hubs_.end() ? nullptr : it->second;
}

uint64_t HubSearch::numberIn(std::unordered_map<QString, uint64_t>& map, const QString& key) {
    const auto it = map.find(key);
    if (it != map.end()) return it->second;
    const uint64_t n = static_cast<uint64_t>(map.size()) + 1;
    map.emplace(key, n);
    return n;
}

SearchIndex::Entry HubSearch::entryOf(uint64_t number, const Doc& doc, uint64_t channel, uint64_t author) {
    SearchIndex::Entry e;
    e.id = number;
    e.channelId = channel;
    e.authorId = author;
    e.timestampMs = doc.stored;
    e.content = doc.text;
    return e;
}

// --- Searching ----------------------------------------------------------------------------------------------

HubSearch::~HubSearch() { stop(); }

void HubSearch::stop() {
    // The builder is taken out under the lock (a search may start one at the same moment) and joined after it.
    std::thread builder;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
        queue_.clear();
        if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) builder = std::move(thread_);
    }
    wake_.notify_all();
    if (builder.joinable()) builder.join();
}

void HubSearch::builder() {
    for (;;) {
        QString hub;
        std::shared_ptr<Index> idx;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            wake_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
            if (stopping_) return;
            hub = queue_.front();
            queue_.pop_front();
            const auto it = hubs_.find(hub);
            if (it == hubs_.end()) continue;   // Dropped while it waited.
            idx = it->second;
            lastBuild_[hub] = steadyNowMs();
        }
        {
            std::lock_guard<std::mutex> lock(idx->mutex);
            idx->queued = false;
        }
        build(hub, *idx);
        evict(hub);
    }
}

HubSearch::Found HubSearch::search(const QString& hub, const SearchQuery& query, const std::vector<QString>& channels) {
    Found out;
    std::shared_ptr<Index> idx;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return out;
        auto& slot = hubs_[hub];
        if (!slot) {
            slot = std::make_shared<Index>();
            slot->lastUsed = steadyNowMs();
        }
        idx = slot;
    }

    // Not ready: built by the builder (never here), at most every kRebuildGapMs per hub; asked again meanwhile.
    bool ready = false;
    {
        std::lock_guard<std::mutex> lock(idx->mutex);
        ready = idx->built && !idx->failed && idx->index;
        if (ready) idx->lastUsed = steadyNowMs();
    }
    if (!ready) {
        out.building = true;
        out.retryAfterSeconds = 2;
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return out;   // Stopped since it was looked at above: no builder starts after stop().
        bool waiting = false;
        {
            std::lock_guard<std::mutex> one(idx->mutex);
            waiting = idx->building || idx->queued;
        }
        if (waiting) return out;
        const qint64 now = steadyNowMs();
        const auto last = lastBuild_.find(hub);
        if (last != lastBuild_.end() && now - last->second < kRebuildGapMs) {
            out.retryAfterSeconds = static_cast<int>((kRebuildGapMs - (now - last->second)) / 1000) + 1;
            return out;
        }
        if (queue_.size() >= kMaxQueued) return out;
        {
            std::lock_guard<std::mutex> one(idx->mutex);
            idx->queued = true;
        }
        queue_.push_back(hub);
        if (!thread_.joinable()) thread_ = std::thread([this] { builder(); });
        wake_.notify_one();
        return out;
    }

    std::lock_guard<std::mutex> lock(idx->mutex);
    if (!idx->built || !idx->index) {
        out.building = true;
        out.retryAfterSeconds = 2;
        return out;
    }
    out.ok = true;

    // Where: one channel, or every channel the hub has now; by whom; what it holds; when.
    SearchIndex::Query q;
    q.text = query.text;
    for (const QString& c : channels) {
        if (!query.channel.isEmpty() && c != query.channel) continue;
        if (const auto it = idx->channelOf.find(c); it != idx->channelOf.end()) q.channels.insert(it->second);
    }
    if (q.channels.empty()) return out;
    if (query.hasAuthor()) {
        const auto it = idx->authorOf.find(authorKey(query.authorFp, query.authorUserId));
        if (it == idx->authorOf.end()) return out;
        q.authors.push_back(it->second);
    }
    q.has = query.hasBit();
    q.afterMs = query.after > 0 ? query.after : INT64_MIN;
    q.beforeMs = query.before > 0 ? query.before : INT64_MAX;

    // The pages up to this one in one pass, then this one cut out of them (never past kMaxSearchReach).
    const int reach = std::min(kMaxSearchReach, query.offset + query.limit);
    q.limit = std::max(1, reach);
    q.wide = true;
    const auto found = idx->index->search(q);
    if (!found) {
        out.ok = false;
        return out;
    }
    out.total = found->total;
    for (int i = query.offset; i < static_cast<int>(found->ids.size()) && i < reach; ++i)
        if (const auto it = idx->postOf.find(found->ids[static_cast<size_t>(i)]); it != idx->postOf.end()) out.postIds.push_back(it->second);
    const qint64 shownTo = static_cast<qint64>(query.offset) + static_cast<qint64>(out.postIds.size());
    out.more = out.total > shownTo && shownTo < kMaxSearchReach;
    return out;
}

bool HubSearch::build(const QString& hub, Index& idx) {
    {
        std::lock_guard<std::mutex> lock(idx.mutex);
        idx.building = true;
        idx.failed = false;
        idx.pending.clear();
    }

    // Read and numbered without the lock: changes meanwhile are noted, and played back below.
    Built b;
    b.index = std::make_unique<SearchIndex>(SearchIndex::KeyLookup(), kMaxDictionary);
    b.index->beginBuild(0);
    const bool read = loader_(hub, kMaxPostsTotal, [&](const Doc& d) {
        if (b.numberOf.count(d.postId)) return;
        const uint64_t n = b.next++;
        b.numberOf.emplace(d.postId, n);
        b.postOf.emplace(n, d.postId);
        b.index->buildAdd(entryOf(n, d, numberIn(b.channelOf, d.channel), numberIn(b.authorOf, authorKey(d.fp, d.userId))));
    });
    if (read) b.index->finishBuild();

    std::lock_guard<std::mutex> lock(idx.mutex);
    idx.building = false;
    if (!read || idx.failed) {
        if (!read) qWarning() << "plexus hub: a hub's search index could not be built: its posts could not be read";
        idx.built = false;
        idx.pending.clear();
        return false;
    }
    idx.index = std::move(b.index);
    idx.numberOf = std::move(b.numberOf);
    idx.postOf = std::move(b.postOf);
    idx.channelOf = std::move(b.channelOf);
    idx.authorOf = std::move(b.authorOf);
    idx.next = b.next;
    idx.built = true;
    for (const Change& c : idx.pending) apply(idx, c);
    idx.pending.clear();
    idx.lastUsed = steadyNowMs();
    return true;
}

// --- Changes ------------------------------------------------------------------------------------------------

void HubSearch::apply(Index& idx, const Change& change) {
    const auto known = idx.numberOf.find(change.doc.postId);
    if (change.kind == Change::Remove) {
        if (known == idx.numberOf.end()) return;
        idx.index->remove(known->second);
        idx.postOf.erase(known->second);
        idx.numberOf.erase(known);
        return;
    }

    // An edit of a post the index holds takes its new words; a post it does not hold yet comes in as the newest (an edit
    // of one older than what is indexed is not: it was left out with its age).
    if (known != idx.numberOf.end()) {
        idx.index->edit(known->second, change.doc.text);
        return;
    }
    if (change.kind == Change::Edit) return;
    const uint64_t n = idx.next++;
    idx.numberOf.emplace(change.doc.postId, n);
    idx.postOf.emplace(n, change.doc.postId);
    idx.index->add(entryOf(n, change.doc, numberIn(idx.channelOf, change.doc.channel),
                           numberIn(idx.authorOf, authorKey(change.doc.fp, change.doc.userId))));
}

void HubSearch::added(const QString& hub, const Doc& doc) {
    const auto idx = find(hub);
    if (!idx) return;
    {
        std::lock_guard<std::mutex> lock(idx->mutex);
        const Change change{ Change::Add, doc };
        if (idx->building) {
            if (idx->pending.size() >= kMaxPending) idx->failed = true;
            else idx->pending.push_back(change);
            return;
        }
        if (!idx->built) return;
        apply(*idx, change);
    }
    evict(hub);
}

void HubSearch::edited(const QString& hub, const Doc& doc) {
    const auto idx = find(hub);
    if (!idx) return;
    std::lock_guard<std::mutex> lock(idx->mutex);
    const Change change{ Change::Edit, doc };
    if (idx->building) {
        if (idx->pending.size() >= kMaxPending) idx->failed = true;
        else idx->pending.push_back(change);
        return;
    }
    if (idx->built) apply(*idx, change);
}

void HubSearch::removed(const QString& hub, const QString& postId) {
    const auto idx = find(hub);
    if (!idx) return;
    std::lock_guard<std::mutex> lock(idx->mutex);
    Change change{ Change::Remove, Doc{} };
    change.doc.postId = postId;
    if (idx->building) {
        if (idx->pending.size() >= kMaxPending) idx->failed = true;
        else idx->pending.push_back(change);
        return;
    }
    if (idx->built) apply(*idx, change);
}

void HubSearch::drop(const QString& hub) {
    std::shared_ptr<Index> idx;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = hubs_.find(hub);
        if (it == hubs_.end()) return;
        idx = it->second;
        hubs_.erase(it);
    }

    // A build on its way finishes into nothing anyone finds again.
    std::lock_guard<std::mutex> lock(idx->mutex);
    idx->failed = true;
}

void HubSearch::dropAll() {
    std::map<QString, std::shared_ptr<Index>> gone;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        gone.swap(hubs_);
    }
    for (auto& [hub, idx] : gone) {
        std::lock_guard<std::mutex> lock(idx->mutex);
        idx->failed = true;
    }
}

qint64 HubSearch::indexedPosts() const {
    std::vector<std::shared_ptr<Index>> all;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [hub, idx] : hubs_) all.push_back(idx);
    }
    qint64 n = 0;
    for (const auto& idx : all) {
        std::lock_guard<std::mutex> lock(idx->mutex);
        if (idx->built && idx->index) n += idx->index->size();
    }
    return n;
}

void HubSearch::evict(const QString& keep) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (;;) {
        // The indexes there are, with their sizes and when each was last searched.
        struct Seen {
            QString hub;
            qint64 lastUsed = 0;
            qint64 size = 0;
        };
        std::vector<Seen> seen;
        qint64 total = 0;
        for (const auto& [hub, idx] : hubs_) {
            std::lock_guard<std::mutex> one(idx->mutex);
            const qint64 size = idx->built && idx->index ? idx->index->size() : 0;
            total += size;
            // A building or waiting index is never the one to go: it is about to be searched.
            if (idx->building || idx->queued || !idx->built) continue;
            seen.push_back(Seen{ hub, idx->lastUsed, size });
        }
        if (static_cast<int>(hubs_.size()) <= kMaxHubs && total <= kMaxPostsTotal) {
            // One hub alone grown far past the bound by new posts: built again over its newest when searched next.
            for (const Seen& s : seen)
                if (s.size > kMaxPostsTotal + kMaxPostsTotal / 4) hubs_.erase(s.hub);
            return;
        }

        // The one searched least recently goes first; the one in use only when nothing else is left.
        const Seen* victim = nullptr;
        for (const Seen& s : seen)
            if (s.hub != keep && (!victim || s.lastUsed < victim->lastUsed)) victim = &s;
        if (!victim) return;
        hubs_.erase(victim->hub);
    }
}

}
