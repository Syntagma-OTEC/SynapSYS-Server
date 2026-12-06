/**
 * @file GifSearch.h
 * @brief Searches KLIPY for GIFs on the clients' behalf.
 * @author SashexSRB
 *
 * The server holds the API key, which no client ships, and makes every request, so the provider never learns which
 * user searched for what, or from where: it gets the query, page, content filter and locale. Files come only from
 * addresses the provider returned in a result, looked up by id; a client cannot name a URL, so the server cannot be
 * steered to fetch anything else. Every fetch has a transfer timeout and a byte cap enforced as the bytes arrive.
 *
 * Results and files are cached for a while: search is bursty, a page is two dozen previews, and a test key allows a
 * hundred calls an hour. Sponsored items are left out.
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

    /** @brief Cached GIF search and media; safe from any worker thread, each call waits on its own requests. */
    class GifSearch {
    public:
        /** @brief One GIF from a result, with where its two sizes live. */
        struct Item {
            QString id;           ///< The provider's slug.
            QString title;
            QUrl    previewUrl;   ///< The small file, for the picker.
            QSize   previewSize;
            QUrl    fullUrl;      ///< The file that is sent.
            QSize   fullSize;
            qint64  fullBytes = 0;
        };

        /** @brief One page of results, or why there is none. */
        struct Page {
            QVector<Item> items;
            bool    hasNext = false;
            QString error;        ///< Empty on success.
        };

        /** @brief One file, or why there is none. */
        struct Media {
            QString    id;
            QByteArray bytes;
            QString    error;     ///< Empty on success.
        };

        /** @brief Largest file sent on, the same as the largest attachment. */
        static constexpr qint64 kMaxFileBytes = 10ll * 1024 * 1024;

        /** @brief Reads the key and settings from the .env. */
        GifSearch();

        /** @brief Whether a key is configured; without one, searching is off. */
        bool enabled() const { return !key_.isEmpty(); }

        /**
         * @brief Page @p page (from 1) of results for @p query, empty for trending.
         * @param owner Bounds the fetches one account holds open; empty for no bound.
         * @return The page, or RATE_LIMITED when the fetch slots are taken.
         */
        Page search(const QString& query, int page, const QString& owner = {});

        /**
         * @brief Files of GIFs seen in a result, fetched side by side; @p full for the file sent, not the preview.
         * @param owner As for search().
         * @return One entry per id, in order; RATE_LIMITED for uncached files when the fetch slots are taken.
         */
        QVector<Media> media(const QStringList& ids, bool full, const QString& owner = {});

    private:
        /**
         * @brief Takes a fetch slot. A fetch parks a request worker for up to twenty seconds, so one per account and
         * two in all run at once; the rest are refused rather than queued, so other members never stall behind them.
         */
        bool beginFetch(const QString& owner);

        /** @brief Gives the slot back. */
        void endFetch(const QString& owner);

        /** @brief Whether an address is the provider's, and so one to fetch from. */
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
