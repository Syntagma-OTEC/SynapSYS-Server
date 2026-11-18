#include "SearchIndex.h"
#include "../model/Card.h"
#include "../model/Post.h"

#include <QJsonDocument>
#include <QJsonObject>

#include "../model/SearchText.h"
#include "../shared/NCCrypt.h"

#include <QDebug>

#include <algorithm>
#include <climits>
#include <cmath>
#include <queue>
#include <unordered_set>

using synapsys::services::SearchIndex;
namespace search = synapsys::model::search;

namespace {
    constexpr int64_t kDayMs = 24LL * 60 * 60 * 1000;

    // Words nobody can type: what is not text, kept in the same dictionary.
    // Typed words never start with a control character.
    std::string authorWord(uint64_t id)  { return "\x01" "a" + std::to_string(id); }
    std::string mentionWord(uint64_t id) { return "\x01" "m" + std::to_string(id); }
    std::string hasWord(int bit)         { return "\x01" "h" + std::to_string(bit); }
    std::string replyWord(uint64_t id)   { return "\x01" "p" + std::to_string(id); }
    std::string roleWord(uint64_t id)    { return "\x01" "r" + std::to_string(id); }
    const std::string kEveryoneWord = "\x01" "e";

    /** @brief A list of message numbers, or the union of several as bits. */
    struct Set {
        const std::vector<uint32_t>* list = nullptr;
        std::vector<uint64_t> bits;
        size_t size = 0;
        size_t pos = 0; // where the last gallop through list stopped
    };

    /** @brief Whether @p x is in @p v, searching on from @p pos; every x asked must be larger than the last. */
    bool gallop(const std::vector<uint32_t>& v, size_t& pos, uint32_t x) {
        const size_t n = v.size();
        if (pos >= n) return false;
        if (v[pos] >= x) return v[pos] == x;

        // v[lo] < x: double the step until it overshoots, then halve back in.
        size_t lo = pos, bound = 1;
        while (lo + bound < n && v[lo + bound] < x) { lo += bound; bound <<= 1; }
        const size_t hi = std::min(n, lo + bound + 1);
        pos = static_cast<size_t>(std::lower_bound(v.begin() + static_cast<std::ptrdiff_t>(lo) + 1,
                                                   v.begin() + static_cast<std::ptrdiff_t>(hi), x) - v.begin());
        return pos < n && v[pos] == x;
    }

    /**
     * @brief The union of some lists: the list itself if there is one.
     * @return false if there are none, which no message can match.
     */
    bool unite(const std::vector<const std::vector<uint32_t>*>& lists, size_t universe, Set& out) {
        if (lists.empty()) return false;
        if (lists.size() == 1) {
            out.list = lists.front();
            out.size = out.list->size();
            return true;
        }

        out.bits.assign((universe + 63) / 64, 0);
        for (const auto* l : lists)
            for (uint32_t n : *l) out.bits[n >> 6] |= uint64_t{1} << (n & 63);
        for (uint64_t w : out.bits) out.size += static_cast<size_t>(__builtin_popcountll(w));
        return true;
    }

    bool contains(Set& s, uint32_t n) {
        if (s.list) return gallop(*s.list, s.pos, n);
        return (s.bits[n >> 6] >> (n & 63)) & 1;
    }
}

SearchIndex::SearchIndex(KeyLookup keys, size_t maxDictionary) : keys_(std::move(keys)), maxDictionary_(std::max<size_t>(1, maxDictionary)) {}

uint32_t SearchIndex::keyFor(uint64_t channelId) const {
    {
        std::lock_guard<std::mutex> lock(keysMutex_);
        if (auto it = keyCache_.find(channelId); it != keyCache_.end()) return it->second;
    }

    // A channel keeps its key for life, so asking once is enough.
    const uint32_t key = keys_(channelId);
    std::lock_guard<std::mutex> lock(keysMutex_);
    keyCache_[channelId] = key;
    return key;
}

SearchIndex::Prepared SearchIndex::prepare(const Entry& entry) const {
    Prepared p{ entry, {} };
    p.entry.content.clear();   // the words are what is kept, not the text
    QString plain;
    if (!keys_) {
        // Words in the clear (a hub's posts, opened by its store).
        plain = entry.content;
    } else {
        try {
            plain = QString::fromStdString(NCCrypt(keyFor(entry.channelId)).msgDecrypt(entry.content.toStdString()));
        } catch (const std::exception& e) {
            // Found by its author and place still, just not by its words.
            qWarning() << "Search: message" << entry.id << "could not be read:" << e.what();
            return p;
        }
    }

    // A card is found by what it asks and offers, a post by its title and
    // body, not by the shape their words are kept in. An edit says nothing
    // of its kind: words kept that way are known by their shape.
    if (entry.card || plain.startsWith(QLatin1Char('{'))) {
        const QJsonObject words = QJsonDocument::fromJson(plain.toUtf8()).object();
        QStringList parts;
        if (words.contains(QStringLiteral("question")) && words.contains(QStringLiteral("options"))) {
            const model::cards::PollText t = model::cards::PollText::fromJson(words);
            parts << t.question << t.options;
        } else if (words.contains(QStringLiteral("questions")) && words.contains(QStringLiteral("title"))) {
            const model::cards::FormText t = model::cards::FormText::fromJson(words);
            parts << t.title << t.description;
            for (const auto& q : t.questions) parts << q.label << q.choices;
        } else if (words.contains(QStringLiteral("title")) && words.contains(QStringLiteral("body"))) {
            const model::posts::PostText t = model::posts::PostText::fromJson(words);
            parts << t.title << t.body;
        }
        if (!parts.isEmpty()) plain = parts.join(QLatin1Char('\n'));
    }

    const search::Searchable s = search::searchable(plain);
    // However much text there is, a message adds only so many keys to the
    // dictionary: taken in the order written, so what stays is the same
    // after every start. Words past that are not found by their words.
    std::unordered_set<std::string> seen;
    p.words.reserve(std::min<size_t>(static_cast<size_t>(s.text.size() / 4) + 1, kMaxWordsPerMessage) + 12);
    search::eachWord(s.text, [&](int start, int length) {
        if (seen.size() >= kMaxWordsPerMessage) return;
        const QString w = search::fold(s.text.mid(start, length));
        if (!w.isEmpty() && seen.insert(w.toStdString()).second) p.words.push_back(w.toStdString());
    });
    for (qsizetype i = 0; i < s.mentions.size() && static_cast<size_t>(i) < kMaxMentionsPerMessage; ++i)
        p.words.push_back(mentionWord(s.mentions[i]));

    // Pings, as the inbox finds them: a reply's, and only the roles and the
    // @everyone the server let its author ping when it was sent.
    if (s.replyTo != 0) p.words.push_back(replyWord(s.replyTo));
    for (quint64 r : s.roles)
        if (std::find(entry.mentionRoles.begin(), entry.mentionRoles.end(), r) != entry.mentionRoles.end())
            p.words.push_back(roleWord(r));
    if (s.everyone && entry.mayPingAny) p.words.push_back(kEveryoneWord);
    for (int bit = 0; bit < 8; ++bit)
        if (s.has & (1 << bit)) p.words.push_back(hasWord(bit));
    return p;
}

// --- Building ---

void SearchIndex::beginBuild(int64_t expected) {
    std::unique_lock lock(mutex_);
    building_ = true;
    ready_.store(false, std::memory_order_release);
    docs_.clear();
    numberOf_.clear();
    postings_.clear();
    stampedRoles_.clear();
    newWordsBy_.clear();
    quotaLogged_.clear();
    retired_ = 0;
    expected_ = std::max<int64_t>(expected, 0);
    built_ = 0;
}

void SearchIndex::buildAdd(const Entry& entry) {
    const Prepared p = prepare(entry);
    std::unique_lock lock(mutex_);
    insertLocked(p);
    ++built_;
}

void SearchIndex::finishBuild() {
    // Played back in the order they happened. More may be noted while the
    // last of them are played, so this goes round until there are none.
    for (;;) {
        std::vector<Op> ops;
        {
            std::unique_lock lock(mutex_);
            if (journal_.empty()) {
                building_ = false;
                compactLocked(true);
                ready_.store(true, std::memory_order_release);
                return;
            }
            ops.swap(journal_);
        }

        for (const Op& op : ops) apply(op);
    }
}

int SearchIndex::progress() const {
    if (ready()) return 100;
    const int64_t expected = expected_.load();
    if (expected <= 0) return 0;
    return static_cast<int>(std::min<int64_t>(99, built_.load() * 100 / expected));
}

// --- Changes ---

bool SearchIndex::noted(Op op) {
    std::unique_lock lock(mutex_);
    if (!building_) return false;
    journal_.push_back(std::move(op));
    return true;
}

void SearchIndex::add(const Entry& entry) {
    if (noted(Op{ Op::Add, entry, {}, 0, 0, false })) return;
    applyAdd(prepare(entry));
}

void SearchIndex::edit(uint64_t id, const QString& content) {
    Entry e; e.id = id; e.content = content;
    if (noted(Op{ Op::Edit, e, {}, 0, 0, false })) return;
    applyEdit(id, content);
}

void SearchIndex::remove(uint64_t id) {
    remove(std::vector<uint64_t>{ id });
}

void SearchIndex::remove(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return;
    if (noted(Op{ Op::Remove, {}, ids, 0, 0, false })) return;
    applyRemove(ids);
}

void SearchIndex::move(uint64_t id, uint64_t channelId) {
    Entry e; e.id = id; e.channelId = channelId;
    if (noted(Op{ Op::Move, e, {}, 0, 0, false })) return;
    applyMove(id, channelId);
}

void SearchIndex::setPinned(uint64_t id, bool pinned) {
    Entry e; e.id = id;
    if (noted(Op{ Op::Pin, e, {}, 0, 0, pinned })) return;
    applySetPinned(id, pinned);
}

void SearchIndex::reassignAuthor(uint64_t from, uint64_t to) {
    if (from == to) return;
    if (noted(Op{ Op::Reassign, {}, {}, from, to, false })) return;
    applyReassign(from, to);
}

void SearchIndex::apply(const Op& op) {
    switch (op.kind) {
    case Op::Add:      applyAdd(prepare(op.entry)); break;
    case Op::Edit:     applyEdit(op.entry.id, op.entry.content); break;
    case Op::Remove:   applyRemove(op.ids); break;
    case Op::Move:     applyMove(op.entry.id, op.entry.channelId); break;
    case Op::Pin:      applySetPinned(op.entry.id, op.flag); break;
    case Op::Reassign: applyReassign(op.a, op.b); break;
    }
}

void SearchIndex::applyAdd(const Prepared& p) {
    std::unique_lock lock(mutex_);
    insertLocked(p);
    compactLocked();
}

void SearchIndex::applyEdit(uint64_t id, const QString& content) {
    Entry e;
    {
        std::shared_lock lock(mutex_);
        const auto it = numberOf_.find(id);
        if (it == numberOf_.end()) return;   // deleted meanwhile, or never a channel message
        const Doc& d = docs_[it->second];
        e.id = d.id;
        e.channelId = d.channelId;
        e.authorId = d.authorId;
        e.timestampMs = d.timestampMs;
        e.pinned = d.pinned;
        e.content = content;

        // What it was let ping when sent holds for the edit's words too.
        e.mayPingAny = d.mayPingAny;
        if (const auto roles = stampedRoles_.find(id); roles != stampedRoles_.end()) e.mentionRoles = roles->second;
    }

    Prepared p = prepare(e);
    std::unique_lock lock(mutex_);
    const auto it = numberOf_.find(id);
    if (it == numberOf_.end()) return;

    // Where it is and whether it is pinned now, should either have changed meanwhile.
    const Doc& d = docs_[it->second];
    p.entry.channelId = d.channelId;
    p.entry.authorId = d.authorId;
    p.entry.pinned = d.pinned;
    insertLocked(p);
    compactLocked();
}

void SearchIndex::applyRemove(const std::vector<uint64_t>& ids) {
    std::unique_lock lock(mutex_);
    for (uint64_t id : ids) retireLocked(id);
    compactLocked();
}

void SearchIndex::applyMove(uint64_t id, uint64_t channelId) {
    std::unique_lock lock(mutex_);
    if (const auto it = numberOf_.find(id); it != numberOf_.end()) docs_[it->second].channelId = channelId;
}

void SearchIndex::applySetPinned(uint64_t id, bool pinned) {
    std::unique_lock lock(mutex_);
    if (const auto it = numberOf_.find(id); it != numberOf_.end()) docs_[it->second].pinned = pinned;
}

void SearchIndex::applyReassign(uint64_t from, uint64_t to) {
    std::unique_lock lock(mutex_);
    for (Doc& d : docs_)
        if (d.alive && d.authorId == from) d.authorId = to;

    const auto it = postings_.find(authorWord(from));
    if (it == postings_.end()) return;

    std::vector<uint32_t> moved = std::move(it->second);
    postings_.erase(it);
    std::vector<uint32_t>& target = postings_[authorWord(to)];
    std::vector<uint32_t> merged;
    merged.reserve(target.size() + moved.size());
    std::merge(target.begin(), target.end(), moved.begin(), moved.end(), std::back_inserter(merged));
    target.swap(merged);
}

// --- Under the lock ---

void SearchIndex::insertLocked(const Prepared& p) {
    // Already there: its new words replace the old.
    retireLocked(p.entry.id);
    if (docs_.size() >= UINT32_MAX - 1) compactLocked(true);
    const auto n = static_cast<uint32_t>(docs_.size());
    docs_.push_back(Doc{ p.entry.id, p.entry.channelId, p.entry.authorId, p.entry.timestampMs, true, p.entry.pinned,
                         p.entry.mayPingAny });
    numberOf_[p.entry.id] = n;
    if (!p.entry.mentionRoles.empty()) stampedRoles_[p.entry.id] = p.entry.mentionRoles;

    // The newest number there is, so it goes on the end of every list. A
    // word the dictionary has no room for is skipped, so the memory is
    // bounded however much is written; its list is only started while there is room.
    // The words are everyone's, so how many new ones one author can add in a
    // day is bounded too: a member filling the dictionary with junk would
    // otherwise leave nobody's new words searchable. Counted by the day of
    // the message, so a rebuild reads the same days as they were written.
    const int64_t day = p.entry.timestampMs / kDayMs;
    for (const std::string& w : p.words) {
        auto it = postings_.find(w);
        if (it == postings_.end()) {
            if (postings_.size() >= maxDictionary_) {
                if (!dictionaryFullLogged_) {
                    dictionaryFullLogged_ = true;
                    qWarning() << "Search: the word dictionary is full; new words are not indexed until some are freed";
                }
                continue;
            }

            // Past an author's share the word is not indexed: the message
            // is still found by its author and by the words already known.
            NewWords& spent = newWordsBy_[p.entry.authorId];
            if (spent.day != day) spent = NewWords{ day, 0 };
            if (spent.count >= kNewWordsPerAuthorPerDay) {
                if (quotaLogged_.insert(p.entry.authorId).second)
                    qWarning() << "Search: an author passed the daily limit of new words; the rest of theirs are not indexed";
                continue;
            }
            ++spent.count;
            it = postings_.emplace(w, std::vector<uint32_t>{}).first;
        }
        it->second.push_back(n);
    }
    postings_[authorWord(p.entry.authorId)].push_back(n);
}

void SearchIndex::retireLocked(uint64_t id) {
    const auto it = numberOf_.find(id);
    if (it == numberOf_.end()) return;
    docs_[it->second].alive = false;
    numberOf_.erase(it);
    stampedRoles_.erase(id);
    ++retired_;
}

void SearchIndex::compactLocked(bool force) {
    if (retired_ == 0) return;
    // Once a quarter of the numbers are retired, and not for a handful.
    if (!force && (retired_ < 1024 || retired_ * 4 < static_cast<int64_t>(docs_.size()))) return;

    std::vector<uint32_t> renumbered(docs_.size(), UINT32_MAX);
    std::vector<Doc> kept;
    kept.reserve(docs_.size() - static_cast<size_t>(retired_));

    for (size_t i = 0; i < docs_.size(); ++i) {
        if (!docs_[i].alive) continue;
        renumbered[i] = static_cast<uint32_t>(kept.size());
        kept.push_back(docs_[i]);
    }

    for (auto it = postings_.begin(); it != postings_.end();) {
        std::vector<uint32_t>& list = it->second;
        size_t out = 0;
        for (uint32_t n : list)
            if (renumbered[n] != UINT32_MAX) list[out++] = renumbered[n];   // order is kept
        list.resize(out);
        list.shrink_to_fit();
        it = list.empty() ? postings_.erase(it) : std::next(it);
    }

    if (postings_.size() < maxDictionary_) dictionaryFullLogged_ = false;

    docs_.swap(kept);
    numberOf_.clear();
    numberOf_.reserve(docs_.size());
    for (size_t i = 0; i < docs_.size(); ++i) numberOf_[docs_[i].id] = static_cast<uint32_t>(i);
    retired_ = 0;
}

// --- Queries ---

std::optional<SearchIndex::Result> SearchIndex::search(const Query& query) const {
    if (!ready()) return std::nullopt;
    Result result;
    if (query.channels.empty()) return result;
    const int limit = std::clamp(query.limit, 1, query.wide ? kMaxWideLimit : 100);

    std::shared_lock lock(mutex_);
    const size_t universe = docs_.size();
    std::vector<Set> sets;

    // A word must be there; a word's start may be the start of many.
    for (const search::Term& term : search::terms(query.text)) {
        const std::string word = term.word.toStdString();
        std::vector<const std::vector<uint32_t>*> lists;
        if (term.exact) {
            if (const auto it = postings_.find(word); it != postings_.end()) lists.push_back(&it->second);
        } else {
            // A short start can be the start of most of the dictionary; the
            // words read and their lists are bounded, so one query costs a bounded amount.
            size_t entries = 0;
            for (auto it = postings_.lower_bound(word);
                 it != postings_.end() && it->first.compare(0, word.size(), word) == 0; ++it) {
                if (lists.size() >= kMaxPrefixWords || entries >= kMaxPrefixPostings) break;
                entries += it->second.size();
                lists.push_back(&it->second);
            }
        }
        Set s;
        if (!unite(lists, universe, s)) return result;
        sets.push_back(std::move(s));
    }

    auto anyOf = [&](const std::vector<uint64_t>& ids, std::string (*wordFor)(uint64_t)) {
        if (ids.empty()) return true;
        std::vector<const std::vector<uint32_t>*> lists;
        for (uint64_t id : ids)
            if (const auto it = postings_.find(wordFor(id)); it != postings_.end()) lists.push_back(&it->second);
        Set s;
        if (!unite(lists, universe, s)) return false;
        sets.push_back(std::move(s));
        return true;
    };

    if (!anyOf(query.authors, authorWord) || !anyOf(query.mentions, mentionWord)) return result;

    // The inbox: pinging the asker in any of the ways asked for, as one set.
    if (query.pings) {
        std::vector<std::string> words;
        if (query.pings->user != 0) {
            words.push_back(mentionWord(query.pings->user));
            words.push_back(replyWord(query.pings->user));
        }
        for (uint64_t role : query.pings->roles) words.push_back(roleWord(role));
        if (query.pings->everyone) words.push_back(kEveryoneWord);

        std::vector<const std::vector<uint32_t>*> lists;
        for (const std::string& w : words)
            if (const auto it = postings_.find(w); it != postings_.end()) lists.push_back(&it->second);
        Set s;
        if (!unite(lists, universe, s)) return result;
        sets.push_back(std::move(s));
    }

    for (int bit = 0; bit < 8; ++bit) {
        if (!(query.has & (1 << bit))) continue;
        const auto it = postings_.find(hasWord(bit));
        if (it == postings_.end()) return result;
        Set s;
        s.list = &it->second;
        s.size = s.list->size();
        sets.push_back(std::move(s));
    }

    // The smallest set leads; every other is only asked about what it offers.
    Set* lead = nullptr;
    for (Set& s : sets)
        if (!lead || s.size < lead->size) lead = &s;

    // The newest `limit` below the cursor, kept smallest on top.
    std::priority_queue<uint64_t, std::vector<uint64_t>, std::greater<uint64_t>> page;
    int64_t onwards = 0;
    std::unordered_map<uint64_t, bool> readable;   // per channel, so a thread is looked up once
    auto consider = [&](uint32_t n) {
        const Doc& d = docs_[n];
        if (!d.alive || d.timestampMs <= query.afterMs || d.timestampMs >= query.beforeMs) return;
        if (query.pinned && d.pinned != *query.pinned) return;
        auto known = readable.find(d.channelId);
        if (known == readable.end()) known = readable.emplace(d.channelId, query.reads(d.channelId)).first;
        if (!known->second) return;
        if (!query.skipAuthors.empty() && query.skipAuthors.count(d.authorId)) return;
        for (Set& s : sets)
            if (&s != lead && !contains(s, n)) return;
        ++result.total;
        if (query.olderThan != 0 && d.id >= query.olderThan) return;
        ++onwards;
        if (static_cast<int>(page.size()) < limit) page.push(d.id);
        else if (d.id > page.top()) { page.pop(); page.push(d.id); }
    };

    if (!lead) {
        // Nothing to look up by, so the newest are walked: the page is exact,
        // the total counts the ones walked, and the work is bounded.
        const size_t stop = universe > kMaxFilterScan ? universe - kMaxFilterScan : 0;
        for (size_t n = universe; n-- > stop;) consider(static_cast<uint32_t>(n));
    } else if (lead->list) {
        for (uint32_t n : *lead->list) consider(n);
    } else {
        for (size_t w = 0; w < lead->bits.size(); ++w)
            for (uint64_t bits = lead->bits[w]; bits; bits &= bits - 1)
                consider(static_cast<uint32_t>(w * 64 + static_cast<size_t>(__builtin_ctzll(bits))));
    }

    result.more = onwards > limit;
    result.ids.reserve(page.size());
    while (!page.empty()) { result.ids.push_back(page.top()); page.pop(); }
    std::reverse(result.ids.begin(), result.ids.end());
    return result;
}

std::optional<std::vector<uint64_t>> SearchIndex::similar(const QString& text, uint64_t channel, int limit) const {
    if (!ready()) return std::nullopt;
    std::vector<uint64_t> out;
    limit = std::clamp(limit, 1, 25);

    // Each word once, at most so many.
    QVector<search::Term> terms;
    QSet<QString> seen;
    for (const search::Term& t : search::terms(text)) {
        if (seen.contains(t.word)) continue;
        seen.insert(t.word);
        terms.append(t);
        if (terms.size() >= kMaxSimilarWords) break;
    }
    if (terms.isEmpty()) return out;

    std::shared_lock lock(mutex_);
    const double universe = static_cast<double>(docs_.size()) + 1.0;

    struct Score {
        double weight = 0;
        int words = 0;
    };
    std::unordered_map<uint32_t, Score> scores;
    int counted = 0;
    for (qsizetype i = 0; i < terms.size(); ++i) {
        const std::string word = terms[i].word.toStdString();

        // The word itself; the last, unless quoted, also as the start of longer ones.
        std::vector<const std::vector<uint32_t>*> lists;
        size_t entries = 0;
        if (i + 1 < terms.size() || terms[i].exact) {
            if (const auto it = postings_.find(word); it != postings_.end()) {
                lists.push_back(&it->second);
                entries = it->second.size();
            }
        } else {
            for (auto it = postings_.lower_bound(word);
                 it != postings_.end() && it->first.compare(0, word.size(), word) == 0; ++it) {
                if (lists.size() >= kMaxPrefixWords) break;
                entries += it->second.size();
                lists.push_back(&it->second);
            }
        }
        // Found nowhere, or nearly everywhere: it tells nothing apart.
        if (lists.empty() || entries > kMaxSimilarPostings) continue;
        ++counted;

        const double weight = std::log(universe / (static_cast<double>(entries) + 1.0)) + 1.0;
        std::unordered_set<uint32_t> once;
        for (const std::vector<uint32_t>* list : lists)
            for (uint32_t n : *list) {
                const Doc& d = docs_[n];
                if (!d.alive || d.channelId != channel || !once.insert(n).second) continue;
                Score& s = scores[n];
                s.weight += weight;
                ++s.words;
            }
    }

    // Two words in common at least, or the one there is.
    const int needed = std::min(2, counted);
    std::vector<std::pair<double, uint32_t>> ranked;
    for (const auto& [n, s] : scores)
        if (s.words >= needed && needed > 0) ranked.push_back({ s.weight, n });
    std::sort(ranked.begin(), ranked.end(), [this](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return docs_[a.second].id > docs_[b.second].id;
    });

    for (const auto& [weight, n] : ranked) {
        out.push_back(docs_[n].id);
        if (static_cast<int>(out.size()) >= limit) break;
    }
    return out;
}

int64_t SearchIndex::size() const {
    std::shared_lock lock(mutex_);
    return static_cast<int64_t>(docs_.size()) - retired_;
}
