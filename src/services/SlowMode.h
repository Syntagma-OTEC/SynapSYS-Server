/**
 * @file SlowMode.h
 * @brief When each member last wrote in a slow channel: spaces out writes that are allowed anyway.
 * @author SashexSRB
 */
#pragma once

#include <QHash>
#include <QPair>

#include <cstdint>
#include <mutex>

namespace synapsys::services {

    /** @brief When each member last wrote in each slow channel; memory only, so a restart allows one early write. */
    class SlowModeTracker {
    public:
        /** @brief Takes a turn to write if it has come; @p slowSeconds 0 always allows. @return 0, or seconds to wait. */
        int take(uint64_t channelId, uint64_t userId, int slowSeconds, qint64 nowMs);

        /** @brief Forgets writes older than @p maxAgeMs. */
        void sweep(qint64 nowMs, qint64 maxAgeMs);

        /** @return How many entries there are. */
        int size() const;

    private:
        mutable std::mutex mutex_;
        QHash<QPair<quint64, quint64>, qint64> last_;
    };

}
