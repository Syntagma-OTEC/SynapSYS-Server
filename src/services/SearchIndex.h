/**
 * @file SearchIndex.h
 * @brief Finds channel messages by their words, author, mentions and attachments.
 * @author SashexSRB
 *
 * An in-memory inverted index: each word points to a sorted list of message numbers. A query intersects the lists,
 * smallest first, galloping through the rest, so it costs what the shortest list costs. A typed word's start reads
 * its range of the sorted dictionary. Authors, mentions and attachments are words nobody can type; channel, time and
 * pinned are checked per candidate.
 *
 * Numbers rise as messages arrive, so a new one only goes on the ends of lists. An edit retires its number and takes a
 * new one, a deletion retires it, and retired numbers are swept out in bulk. Results are sorted by message id.
 *
 * Words are held in the clear, as the server holds every channel's obfuscation key and reads them anyway. They are
 * never written anywhere: the index is rebuilt from the database at every start, answers not ready until then, and
 * plays back the changes noted meanwhile. Every channel is indexed; Query::channels limits a query to what the asker
 * may read.
 *
 * Thread-safe: queries share the lock, changes take it alone, and decrypting and splitting run before it is taken.
 * Plexus Hubs use one per hosted hub, made without a KeyLookup (content in the clear) and with a smaller dictionary
 * bound (PlexusHubSearch.h).
 */

#pragma once

#include <QString>
#include <QVector>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace synapsys::services {

    /** @brief The searchable words of every channel message, by message. */
    class SearchIndex {
    public:
        /** @brief Gives the key a channel's messages are obfuscated under. Throws if there is none. */
        using KeyLookup = std::function<uint32_t(uint64_t channelId)>;

        /** @brief A message as it is stored. */
        struct Entry {
            uint64_t id = 0;
            uint64_t channelId = 0;
            uint64_t authorId = 0;
            int64_t  timestampMs = 0;
            bool     pinned = false;
            QString  content;         ///< Its text as stored, obfuscated under the channel's key.
            bool     card = false;    ///< A poll or a form: its words are a card's, not text (model/Card.h).
            bool     mayPingAny = false;             ///< Stamped when sent: its author could ping everyone here.
            std::vector<uint64_t> mentionRoles;      ///< Stamped when sent: the roles it was let ping.
        };

        /** @brief Whom a message pings, for the inbox: any of these. */
        struct Pings {
            uint64_t user = 0;            ///< The asker: mentioned, or replied to with a ping.
            std::vector<uint64_t> roles;  ///< Roles of theirs, pinged where the server let the author.
            bool everyone = false;        ///< @everyone or @here, from authors who could ping everyone.
        };

        /** @brief What to look for. */
        struct Query {
            QString text;                          ///< Words, as typed; quoted ones whole.
            std::unordered_set<uint64_t> channels; ///< Where to look: only channels the asker may read.
            std::vector<uint64_t> authors;         ///< Written by any of these; empty for anybody.
            std::vector<uint64_t> mentions;        ///< Mentioning any of these; empty for no matter.
            uint8_t has = 0;                       ///< search::Has bits it must all have.
            std::optional<bool> pinned;            ///< Pinned or not; unset for either.
            int64_t afterMs = INT64_MIN;           ///< Sent after this moment.
            int64_t beforeMs = INT64_MAX;          ///< Sent before this moment.
            uint64_t olderThan = 0;                ///< A page further on: only ids below this one; 0 for the first.
            int limit = 25;                        ///< The most ids to give: up to 100, or kMaxWideLimit with `wide`.
            bool wide = false;                     ///< Lets `limit` go to kMaxWideLimit: one pass for a whole result list.
            std::optional<Pings> pings;            ///< Pinging any of these; unset for no matter.
            std::unordered_set<uint64_t> skipAuthors; ///< Not written by any of these.

            /** @brief A thread's channel, 0 for a channel; set, threads are read wherever their channel is listed. */
            std::function<uint64_t(uint64_t)> parentOf;
            std::unordered_set<uint64_t> notChannels; ///< Left out although their channel is listed: muted threads.

            /** @brief Whether messages in @p channel may be found: listed, or a thread of one that is, and not left out. */
            bool reads(uint64_t channel) const {
                if (!notChannels.empty() && notChannels.count(channel)) return false;
                if (channels.count(channel)) return true;
                if (!parentOf) return false;
                const uint64_t parent = parentOf(channel);
                return parent != 0 && channels.count(parent);
            }
        };

        /** @brief Distinct words indexed per message; the rest do not find it. */
        static constexpr size_t kMaxWordsPerMessage = 200;
        /** @brief Mentioned accounts indexed per message. */
        static constexpr size_t kMaxMentionsPerMessage = 20;
        /** @brief Distinct words and mentions kept, so memory is bounded; past it new ones are not indexed. */
        static constexpr size_t kMaxDictionary = 2'000'000;
        /** @brief New dictionary words per author per day, so one member's junk cannot fill it for everyone. */
        static constexpr int kNewWordsPerAuthorPerDay = 5000;
        static constexpr int kMaxWideLimit = 500;
        /** @brief Bounds on one typed word's prefix expansion (words, then list entries), so a query's cost is bounded. */
        static constexpr size_t kMaxPrefixWords = 50'000;
        static constexpr size_t kMaxPrefixPostings = 5'000'000;
        /** @brief The newest messages walked by a query with nothing to look up by (only dates or pinned). */
        static constexpr size_t kMaxFilterScan = 400'000;

        /** @brief What a query found. */
        struct Result {
            std::vector<uint64_t> ids; ///< Newest first.
            int64_t total = 0;         ///< Everything that matches, on every page.
            bool more = false;         ///< Whether there is a page after this one.
        };

        /** @brief @p keys is asked once per channel; without it, contents are text in the clear. */
        explicit SearchIndex(KeyLookup keys, size_t maxDictionary = kMaxDictionary);

        SearchIndex(const SearchIndex&) = delete;
        SearchIndex& operator=(const SearchIndex&) = delete;

        /** @name Building, once, from what is stored */
        ///@{
        /** @brief From now on changes are noted, not applied, until finishBuild(). */
        void beginBuild(int64_t expected);
        /** @brief Adds one stored message while building. */
        void buildAdd(const Entry& entry);
        /** @brief Plays back what changed meanwhile and starts answering. */
        void finishBuild();
        /** @brief Whether queries are answered yet. */
        bool ready() const { return ready_.load(std::memory_order_acquire); }
        /** @brief How far the build is, 0 to 100. */
        int progress() const;
        ///@}

        /** @name Changes, as the database makes them */
        ///@{
        void add(const Entry& entry);
        void edit(uint64_t id, const QString& content);
        void remove(uint64_t id);
        void remove(const std::vector<uint64_t>& ids);
        void move(uint64_t id, uint64_t channelId);
        void setPinned(uint64_t id, bool pinned);
        void reassignAuthor(uint64_t from, uint64_t to);
        ///@}

        /** @brief Finds messages. @return Nothing if the index is not built yet. */
        std::optional<Result> search(const Query& query) const;

        /** @brief The most list entries one word of similar() reads: a word that common says little. */
        static constexpr size_t kMaxSimilarPostings = 200'000;
        static constexpr int kMaxSimilarWords = 12;

        /**
         * @brief Up to @p limit messages of @p channel itself (not its threads) most like @p text, best first.
         *
         * Shared words weigh by their rarity; one shared word with a longer text is no match; the last word counts as
         * a prefix, as it may still be typed. @return Nothing while the index is not ready.
         */
        std::optional<std::vector<uint64_t>> similar(const QString& text, uint64_t channel, int limit) const;

        /** @brief Messages indexed, retired ones aside. */
        int64_t size() const;

    private:
        /** @brief A message, by its number. */
        struct Doc {
            uint64_t id;
            uint64_t channelId;
            uint64_t authorId;
            int64_t  timestampMs;
            bool     alive;
            bool     pinned;
            bool     mayPingAny;
        };

        /** @brief A message split into the words it is found by, its author's aside. */
        struct Prepared {
            Entry entry;
            std::vector<std::string> words;
        };

        /** @brief A change noted while building. */
        struct Op {
            enum Kind { Add, Edit, Remove, Move, Pin, Reassign } kind;
            Entry entry;               ///< Add; Edit uses id and content, Move id and channelId.
            std::vector<uint64_t> ids; ///< Remove.
            uint64_t a = 0, b = 0;     ///< Reassign: from, to.
            bool flag = false;         ///< Pin.
        };

        /** @brief Decrypts and splits a message, outside the lock. Empty words if it cannot be read. */
        Prepared prepare(const Entry& entry) const;
        uint32_t keyFor(uint64_t channelId) const;

        /** @brief Whether to note @p op rather than apply it. Takes the lock. */
        bool noted(Op op);

        void applyAdd(const Prepared& p);
        void applyEdit(uint64_t id, const QString& content);
        void applyRemove(const std::vector<uint64_t>& ids);
        void applyMove(uint64_t id, uint64_t channelId);
        void applySetPinned(uint64_t id, bool pinned);
        void applyReassign(uint64_t from, uint64_t to);
        void apply(const Op& op);

        /** @brief Under the lock: a new number for a prepared message. */
        void insertLocked(const Prepared& p);
        /** @brief Under the lock: retires a number. */
        void retireLocked(uint64_t id);
        /** @brief Under the lock: sweeps out retired numbers once they are a quarter of all. */
        void compactLocked(bool force = false);

        KeyLookup keys_;
        const size_t maxDictionary_;
        mutable std::mutex keysMutex_;
        mutable std::unordered_map<uint64_t, uint32_t> keyCache_;

        mutable std::shared_mutex mutex_;
        std::vector<Doc> docs_;
        std::unordered_map<uint64_t, uint32_t> numberOf_;
        std::map<std::string, std::vector<uint32_t>> postings_;
        /** @brief Roles a message was let ping, by id, so an edit keeps them; only messages that have any. */
        std::unordered_map<uint64_t, std::vector<uint64_t>> stampedRoles_;
        int64_t retired_ = 0;
        bool dictionaryFullLogged_ = false;

        /** @brief What an author has added to the dictionary on one day. */
        struct NewWords {
            int64_t day = 0;
            int count = 0;
        };
        std::unordered_map<uint64_t, NewWords> newWordsBy_;
        std::unordered_set<uint64_t> quotaLogged_;   ///< Authors the limit was reported for, once each.

        bool building_ = false;
        std::vector<Op> journal_;
        std::atomic<bool> ready_{false};
        std::atomic<int64_t> expected_{0};
        std::atomic<int64_t> built_{0};
    };
}
