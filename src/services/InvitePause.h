/**
 * @file InvitePause.h
 * @brief The invite pause: one sealed row that stops registration, not what members may do.
 * @author SashexSRB
 */
#pragma once

#include "src/store/sql/SqlStore.h"
#include "src/store/sql/UserDatabase.h"

#include <QJsonObject>
#include <QString>

#include <cstdint>
#include <mutex>
#include <optional>

namespace synapsys::services {

    /** @brief Whether invites register accounts now (one row); paused invites stay unused and can still be made. */
    class InvitePause : SqlStore {
    public:
        /** @brief What is set. */
        struct State {
            qint64 untilMs = 0;   ///< When it ends by itself; ignored when indefinite.
            bool indefinite = false; ///< Until someone resumes it.
            uint64_t by = 0;      ///< Who paused.

            /** @return Whether invites are paused at a moment. */
            bool active(qint64 nowMs) const { return indefinite || untilMs > nowMs; }
        };

        /** @brief Reads the row. Throws if the table cannot be read. */
        explicit InvitePause(UserDatabase& db);

        /** @return What is set, active or not. */
        State state() const;

        /** @return Whether invites are paused now. */
        bool paused() const;

        /** @brief Pauses invites until @p untilMs (ahead unless @p indefinite). @return An error code, or empty. */
        QString pause(qint64 untilMs, bool indefinite, uint64_t by);

        /** @brief Takes a deleted account's id off the pause it set, for one that leaves no trace. */
        void forgetBy(uint64_t userId);

        /** @brief Resumes invites; with @p onlyIfUntil, only a pause that still ends then. @return Whether one ended. */
        bool resume(std::optional<qint64> onlyIfUntil = std::nullopt);

        /** @return {paused, until, indefinite, by} as the clients get it. */
        QJsonObject json() const;

    private:
        bool write(const State& s);

        mutable std::mutex mutex_;
        State state_;
    };

}
