/**
 * @file ModerationState.h
 * @brief The invite pause, and when each member last wrote in a slow channel.
 * @author SashexSRB
 *
 * Time-outs and channel locks change what a member may do and live in
 * RoleService. These two do not: the invite pause stops registration, and
 * slow mode only spaces out writes that are allowed anyway.
 */
#pragma once

#include "UserDatabase.h"

#include <QHash>
#include <QJsonObject>
#include <QPair>
#include <QString>

#include <cstdint>
#include <mutex>
#include <optional>

namespace synapsys::services {

    /**
     * @class InvitePause
     * @brief Whether invites register accounts right now. One row in the database.
     *
     * While paused no invite registers an account; invites themselves are
     * neither used up nor changed, and can still be created to hand out later.
     */
    class InvitePause {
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

        /**
         * @brief Pauses invites.
         * @param untilMs When it ends; must lie ahead unless indefinite.
         * @param indefinite Until someone resumes it.
         * @param by Who paused.
         * @return An error code, empty on success.
         */
        QString pause(qint64 untilMs, bool indefinite, uint64_t by);

        /**
         * @brief Takes a deleted account's id off the pause it set, for one that leaves no trace.
         * @param userId The account that is gone.
         */
        void forgetBy(uint64_t userId);

        /**
         * @brief Resumes invites.
         * @param onlyIfUntil Only if the pause still ends then: an expiry that raced a new pause leaves the new one.
         * @return true if a pause was lifted.
         */
        bool resume(std::optional<qint64> onlyIfUntil = std::nullopt);

        /** @return {paused, until, indefinite, by} as the clients get it. */
        QJsonObject json() const;

    private:
        bool write(const State& s);

        UserDatabase& db_;
        mutable std::mutex mutex_;
        State state_;
    };

    /**
     * @class SlowModeTracker
     * @brief When each member last wrote in each slow channel. Memory only.
     *
     * Lost at a restart, which at worst lets someone write once early. Old
     * entries are swept by a scheduled job, so it stays as large as the
     * members who wrote in a slow channel within the longest slow mode.
     */
    class SlowModeTracker {
    public:
        /**
         * @brief Takes a member's turn to write, if it has come.
         * @param slowSeconds The channel's slow mode; 0 always allows.
         * @return 0 if they may write now (and the turn is taken), else the seconds left to wait.
         */
        int take(uint64_t channelId, uint64_t userId, int slowSeconds, qint64 nowMs);

        /** @brief Forgets writes older than an age. */
        void sweep(qint64 nowMs, qint64 maxAgeMs);

        /** @return How many entries there are. */
        int size() const;

    private:
        mutable std::mutex mutex_;
        QHash<QPair<quint64, quint64>, qint64> last_;
    };

}
