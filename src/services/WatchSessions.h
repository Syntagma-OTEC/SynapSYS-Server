/**
 * @file WatchSessions.h
 * @brief Watch together: a video from a media channel played in step in a streaming channel's call.
 * @author SashexSRB
 *
 * The server holds only where the video is, never the video: which item, from
 * which media channel, who hosts it, the position it was at when last set,
 * when that was, and whether it plays. Every viewer downloads its own copy
 * and plays it there. One session a channel, in memory only: a restart ends
 * them all, as it ends the calls they are in.
 */
#pragma once

#include <QHash>
#include <QString>

#include <cstdint>
#include <mutex>
#include <optional>
#include <vector>

namespace synapsys::services {

    /**
     * @class WatchSessions
     * @brief The streaming channels' Watch together sessions. Thread-safe.
     */
    class WatchSessions {
    public:
        /** @brief How far along a viewer's copy is. */
        enum class Load { Loading, Ready, Failed };

        struct Viewer {
            Load load = Load::Loading;
            int percent = 0;
        };

        struct Session {
            uint64_t channelId = 0;
            uint64_t sourceChannelId = 0;   ///< The media channel the item is in.
            uint64_t itemId = 0;
            uint64_t hostId = 0;
            qint64 durationMs = 0;          ///< As the host's client said; only bounds seeking.
            qint64 positionMs = 0;          ///< Where it was at atMs.
            qint64 atMs = 0;                ///< Server time of the last change.
            bool playing = true;
            bool everyonePause = false;     ///< Whether anyone watching may pause and play, not only the host.
            QHash<uint64_t, Viewer> viewers;

            /** @return Where it is at server time @p nowMs: on from the last change while it plays, never past its end. */
            qint64 positionAt(qint64 nowMs) const;
        };

        /** @brief The longest video a session takes, as its host says: a day. */
        static constexpr qint64 kMaxDurationMs = 24ll * 60 * 60 * 1000;

        /** @return The channel's session; nothing for none. */
        std::optional<Session> session(uint64_t channelId) const;

        /**
         * @brief Starts a session, or replaces the one there is with what its host picked.
         * @return false when another host's session is there: nobody takes one over. Checked and set in one step.
         */
        bool start(const Session& session);

        /**
         * @brief Plays, pauses or moves the session, from where it is now.
         * @param positionMs Where to, for a seek; -1 to stay where it is.
         * @return The session as it is now; nothing for none.
         */
        std::optional<Session> control(uint64_t channelId, std::optional<bool> playing, qint64 positionMs, qint64 nowMs);

        /** @return The session after the change; nothing for none. */
        std::optional<Session> setEveryonePause(uint64_t channelId, bool on);

        /** @return The session after the change; nothing for none. */
        std::optional<Session> setViewer(uint64_t channelId, uint64_t userId, const Viewer& viewer);

        /** @brief Ends a session. @return Whether there was one. */
        bool end(uint64_t channelId);

        /**
         * @brief Someone left a call: their place in its session goes; the host leaving ends it.
         * @return Whether the session changed, and whether it ended.
         */
        std::pair<bool, bool> left(uint64_t channelId, uint64_t userId);

        /** @return The channels whose sessions showed one of these items, those sessions ended. */
        std::vector<uint64_t> endShowing(const std::vector<uint64_t>& itemIds);

    private:
        mutable std::mutex mutex_;
        QHash<uint64_t, Session> sessions_;
    };
}
