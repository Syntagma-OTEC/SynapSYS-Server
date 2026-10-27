/**
 * @file GifSearch.h
 * @brief Searches KLIPY for GIFs on the clients' behalf.
 * @author SashexSRB
 *
 * The server holds the API key and makes every request, so the provider
 * never learns which user searched for what, or from where, and the key is
 * not something shipped inside the client.
 *
 * Files are only ever fetched from addresses KLIPY itself returned in a
 * result, looked up by the GIF's id. A client cannot name a URL, so the
 * server cannot be steered into fetching anything else on the network.
 *
 * Results and files are cached for a while: GIF search is bursty, a page of
 * results is two dozen previews, and a test key allows a hundred calls an hour.
 * Sponsored items KLIPY mixes into results are left out.
 */

#pragma once

#include <QByteArray>
#include <QCache>
#include <QDateTime>
#include <QHash>
#include <QSize>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>
#include <mutex>

namespace synapsys::services {

    /**
     * @class GifSearch
     * @brief KLIPY search and media, cached and fetched only from what KLIPY listed.
     *
     * Safe to call from any worker thread; each call makes its own network
     * requests and waits for them.
     */
    class GifSearch {
    public:
        /**
         * @struct Item
         * @brief One GIF from a result, with where its two sizes live.
         */
        struct Item {
            QString id;           ///< KLIPY's slug.
            QString title;        ///< What KLIPY calls it.
            QUrl    previewUrl;   ///< The small file, for the picker.
            QSize   previewSize;
            QUrl    fullUrl;      ///< The file that is sent.
            QSize   fullSize;
            qint64  fullBytes = 0;
        };

        /**
         * @struct Page
         * @brief One page of results, or why there is none.
         */
        struct Page {
            QVector<Item> items;
            bool    hasNext = false;
            QString error;        ///< Empty on success.
        };

        /**
         * @struct Media
         * @brief One file, or why there is none.
         */
        struct Media {
            QString    id;
            QByteArray bytes;
            QString    error;     ///< Empty on success.
        };

        /** @brief Largest file sent on, the same as the largest attachment. */
        static constexpr qint64 kMaxFileBytes = 10ll * 1024 * 1024;

        /** @brief Reads the key and settings from the .env. */
        GifSearch();

        /** @return Whether a key is configured, and so whether searching works at all. */
        bool enabled() const { return !key_.isEmpty(); }

        /**
         * @brief One page of search results.
         * @param query What to search for; empty for trending.
         * @param page From 1.
         * @param owner Who asks, to bound how many fetches one account holds open; empty for no bound.
         * @return The page, or RATE_LIMITED when the fetch slots are taken.
         */
        Page search(const QString& query, int page, const QString& owner = {});

        /**
         * @brief GIF files by id, fetched side by side.
         * @param ids GIFs that appeared in a result.
         * @param full The file to send rather than the preview.
         * @param owner Who asks, to bound how many fetches one account holds open; empty for no bound.
         * @return One entry per id, in order; RATE_LIMITED for files not cached when the fetch slots are taken.
         */
        QVector<Media> media(const QStringList& ids, bool full, const QString& owner = {});

    private:
        /**
         * @brief Takes a slot for a fetch that waits on the network.
         *
         * A fetch parks a request worker for up to twenty seconds, so only one
         * per account and two in all run at a time; the rest are refused
         * instead of queueing behind them and stalling every other member.
         */
        bool beginFetch(const QString& owner);

        /** @brief Gives the slot back. */
        void endFetch(const QString& owner);

        /** @brief Whether an address KLIPY gave is one to fetch from. */
        bool isProviderUrl(const QUrl& url) const;

        /** @brief Makes sense of one result page's JSON, remembering its items. */
        Page parsePage(const QByteArray& json);

        QString key_;
        QUrl    base_;
        QString contentFilter_;
        QString locale_;

        std::mutex mutex_;
        struct CachedPage { Page page; QDateTime expires; };
        QHash<QString, CachedPage> pages_;      ///< By query and page number.
        QHash<QString, Item> items_;            ///< Every GIF seen in a result lately, by id.
        QCache<QString, QByteArray> files_;     ///< Fetched files by id and size, cost in KiB.

        std::mutex fetchMutex_;
        QHash<QString, int> fetchingBy_;        ///< Fetches in flight per account.
        int fetching_ = 0;                      ///< Fetches in flight in all.
    };

}
