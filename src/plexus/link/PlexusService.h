/** @file PlexusService.h @brief What the Plexus services on the links share: the hooks, kind handlers, enqueue codes and refused files. */
#pragma once

#include "src/plexus/link/PlexusLinks.h"
#include "src/utils/Clock.h"

#include <QHash>
#include <QString>

#include <array>
#include <atomic>
#include <cstddef>
#include <deque>
#include <mutex>
#include <utility>

namespace synapsys::services {

    /** @brief A service told of the links' hooks, in the order PlexusLinks::addService() added it; each outside every lock. */
    class PlexusService {
    public:
        virtual ~PlexusService() = default;

        /** @brief Every tick, after sending; on the tick thread. */
        virtual void onTick() {}
        /** @brief At most once a tick, after what members see of the links changed; on the tick thread. */
        virtual void onPeersChanged() {}
        /** @brief Just before a link is removed or takes a new key, while what is kept for it is still there; may still be refused. */
        virtual void onLinkDropping(quint64 /*linkId*/) {}
        /** @brief After a link went (@p removed) or took a new key: what was kept for the server behind it is no longer its. */
        virtual void onLinkDropped(quint64 /*linkId*/, bool /*removed*/) {}
        /** @brief After a link was removed, blocked, paused or took another key. */
        virtual void onLinkCut(quint64 /*linkId*/) {}
        /** @brief An item that expired before its link took it; on the tick thread. */
        virtual void onExpired(const PlexusLinks::Expired& /*expired*/) {}
    };

    /** @brief @p handler of @p service as a kind handler that answers Retry once @p stopped is set. */
    template <class S>
    PlexusLinks::Handler whileRunning(S* service, PlexusLinks::Handled (S::*handler)(const PlexusLinks::Item&),
                                      const std::atomic<bool>& stopped) {
        return [service, handler, &stopped](const PlexusLinks::Item& item) {
            return stopped.load() ? PlexusLinks::Handled::Retry : (service->*handler)(item);
        };
    }

    /** @brief The error a client is told for each enqueue result, in PlexusLinks::Enqueued's order; null for none. */
    using EnqueueCodes = std::array<const char*, 8>;
    static_assert(static_cast<std::size_t>(PlexusLinks::Enqueued::StorageError) == 7, "EnqueueCodes follows PlexusLinks::Enqueued");

    /** @brief The code @p codes gives @p e; empty for Ok. */
    inline QString enqueueError(PlexusLinks::Enqueued e, const EnqueueCodes& codes) {
        const char* code = codes[static_cast<std::size_t>(e)];
        return code ? QString::fromLatin1(code) : QString();
    }

    /** @brief Why parked files were refused, for the item that names them: 4096 at most, each for half an hour. */
    class RefusedFiles {
    public:
        /** @brief Notes why @p id was refused; the first reason stays. */
        void note(const QString& id, const QString& why) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (whys_.contains(id)) return;
            whys_.insert(id, { why, utils::steadyMs() });
            order_.push_back(id);
            while (order_.size() > kKept) {
                whys_.remove(order_.front());
                order_.pop_front();
            }
        }

        /** @return Why @p id was refused; empty for none or past its half hour (the budget refilled). @p take forgets it. */
        QString why(const QString& id, bool take = false) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = whys_.find(id);
            if (it == whys_.end()) return {};

            const QString why = it->first;
            const bool stale = utils::steadyMs() - it->second >= kKeptMs;
            if (stale || take) whys_.erase(it);
            return stale ? QString() : why;
        }

    private:
        static constexpr std::size_t kKept = 4096;
        static constexpr qint64 kKeptMs = 30 * 60 * 1000;

        std::mutex mutex_;
        QHash<QString, std::pair<QString, qint64>> whys_;   ///< Parked id -> (why, steady ms).
        std::deque<QString> order_;
    };

}
