/**
 * @file PlexusHubSearch.h
 * @brief Search in Plexus Hubs (17g-6b, F6): one in-memory word index per hosted hub, built when it is first searched.
 *
 * The host searches its hubs' posts and replies the way the server searches
 * its channels: the same SearchIndex (an inverted index), the same words
 * (model/SearchText.h), the same has bits. Each hosted hub gets its own index
 * with the words in the clear (the host reads its hubs, as it reads its own
 * channels), built from the store the first time someone searches it and
 * kept up to date as posts come, change and go; a deleted or removed post is
 * taken out at once, so it never matches.
 *
 * Memory is bounded: at most kMaxHubs indexes and kMaxPostsTotal posts in
 * them all (a hub with more is searched over its newest kMaxPostsTotal), each
 * index's dictionary at most kMaxDictionary words; past that the hub searched
 * least recently is dropped whole and built again when it is searched next.
 * What it costs at the bound: about 64 bytes a post plus 4 bytes a word of it
 * (at most 200 words a post are indexed) plus about 100 bytes a dictionary
 * word, so ~30 MB for 100,000 posts of 30 words, ~125 MB at worst. Nothing of
 * it is ever written anywhere.
 *
 * Posts are numbered in the index in the order they were stored, so the
 * index's newest-first order is the hub's. Channels and authors are numbered
 * too, per hub.
 *
 * Builds run on one worker thread of the index's own, one at a time, never
 * on the thread that asked (a link's receiving worker must not block): a
 * search of a hub whose index is not ready yet is answered "building" with
 * a time to ask again, and a hub's index is built again at most every
 * kRebuildGapMs. A building index is never evicted.
 *
 * Thread-safe: each hub's index has a lock of its own; a build reads the
 * store without holding it, and changes that arrive meanwhile are played
 * back once it is done.
 */

#pragma once

#include "../rules/PlexusHubRules.h"
#include "SearchIndex.h"

#include <QString>

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <thread>
#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace synapsys::services::plexushub {

    /**
     * @class HubSearch
     * @brief The search indexes of the hubs this server hosts.
     */
    class HubSearch {
    public:
        /** @brief Most hubs indexed at once, posts in all of them, and distinct words in one. */
        static constexpr int kMaxHubs = 4;
        static constexpr int kMaxPostsTotal = 100000;
        static constexpr size_t kMaxDictionary = 100000;

        /** @brief How soon a hub's index may be built again after the last build began, and the most builds waiting. */
        static constexpr qint64 kRebuildGapMs = 10000;
        static constexpr size_t kMaxQueued = 16;

        /** @brief A post or reply as the index takes it. */
        struct Doc {
            QString postId;
            QString channel;
            QString fp;
            uint64_t userId = 0;
            qint64 stored = 0;
            QString text;     ///< The words shown now (the edit's, if any).
        };

        /** @brief Reads the newest @p limit posts of @p hub still there, oldest first, into @p visit; false when the store fails. */
        using Loader = std::function<bool(const QString& hub, int limit, const std::function<void(const Doc&)>& visit)>;

        /** @brief What a search found. */
        struct Found {
            bool ok = false;                  ///< false: the index could not be built (the store failed), or is being built.
            bool building = false;            ///< Being built (or waiting to be): ask again in retryAfterSeconds.
            int retryAfterSeconds = 0;
            std::vector<QString> postIds;     ///< The page, newest first.
            qint64 total = 0;                 ///< Every match, on every page.
            bool more = false;
        };

        explicit HubSearch(Loader loader) : loader_(std::move(loader)) {}

        /** @brief Stops the builder (a build on its way finishes into nothing). */
        ~HubSearch();

        HubSearch(const HubSearch&) = delete;
        HubSearch& operator=(const HubSearch&) = delete;

        /** @brief Searches @p hub, building its index first if it has none; @p channels are the hub's channels now. */
        Found search(const QString& hub, const SearchQuery& query, const std::vector<QString>& channels);

        /** @name Changes, as the host applies them (nothing happens for a hub that is not indexed) */
        ///@{
        void added(const QString& hub, const Doc& doc);
        void edited(const QString& hub, const Doc& doc);
        void removed(const QString& hub, const QString& postId);
        /** @brief Many changed at once (a ban's removals, a channel gone, an account's posts gone): built again when searched. */
        void drop(const QString& hub);
        /** @brief Every index goes (a server's fingerprint changed, Apoptosis, stop). */
        void dropAll();
        ///@}

        /** @return How many posts the indexes hold now, for tests and the console. */
        qint64 indexedPosts() const;

        /** @brief No more builds (Second Apoptosis, shutdown): the builder ends. */
        void stop();

    private:
        /** @brief A change noted while an index is being built. */
        struct Change {
            enum Kind { Add, Edit, Remove } kind;
            Doc doc;
        };

        /** @brief One hub's index, its numbering, and what changed while it was built. */
        struct Index {
            std::mutex mutex;                               ///< Everything below.
            bool built = false;
            bool building = false;
            bool queued = false;                            ///< Waiting for the builder.
            bool failed = false;                            ///< Changes came faster than kept while building: built again.
            std::vector<Change> pending;
            std::unique_ptr<SearchIndex> index;
            std::unordered_map<QString, uint64_t> numberOf; ///< postId -> number.
            std::unordered_map<uint64_t, QString> postOf;
            std::unordered_map<QString, uint64_t> channelOf;
            std::unordered_map<QString, uint64_t> authorOf; ///< "fp:userId" -> number.
            uint64_t next = 1;
            qint64 lastUsed = 0;
        };

        /** @brief The numbering and the index of a hub, built anew (outside any lock) from @p loader_. */
        struct Built {
            std::unique_ptr<SearchIndex> index;
            std::unordered_map<QString, uint64_t> numberOf;
            std::unordered_map<uint64_t, QString> postOf;
            std::unordered_map<QString, uint64_t> channelOf;
            std::unordered_map<QString, uint64_t> authorOf;
            uint64_t next = 1;
        };

        std::shared_ptr<Index> find(const QString& hub) const;
        bool build(const QString& hub, Index& index);

        /** @brief Applies one change to an index that is built; the caller holds its mutex. */
        static void apply(Index& index, const Change& change);
        static uint64_t numberIn(std::unordered_map<QString, uint64_t>& map, const QString& key);
        static SearchIndex::Entry entryOf(uint64_t number, const Doc& doc, uint64_t channel, uint64_t author);

        /** @brief Drops indexes searched least recently until they fit the bounds; @p keep and building ones stay. */
        void evict(const QString& keep);

        /** @brief The builder thread: one hub at a time from queue_. */
        void builder();

        Loader loader_;
        mutable std::mutex mutex_;
        std::map<QString, std::shared_ptr<Index>> hubs_;
        std::map<QString, qint64> lastBuild_;   ///< Hub -> steady ms its last build began.
        std::deque<QString> queue_;
        std::condition_variable wake_;
        std::thread thread_;
        bool stopping_ = false;
    };

}
