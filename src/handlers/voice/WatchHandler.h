/**
 * @file WatchHandler.h
 * @brief Watch together in a streaming channel's call: MAGIC_WATCH_*.
 * @author SashexSRB
 *
 * The server never has the video: it checks that what is picked is a video
 * of a media channel its host sees, keeps where it is, and tells everyone in
 * the call. Each of them is sent the item only if they see its channel, and
 * fetch it as they would any file there. Only those in the call take part,
 * and the host's own leaving ends it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>
#include <vector>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Starts, steers and ends a streaming channel's Watch together session. */
    class WatchHandler : public FramesOf<WatchHandler> {
    public:
        using FramesOf::FramesOf;

        void handleStart(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleControl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleSettings(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStop(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // Watch together: a channel, an item and a position or a word.
            { MAGIC_WATCH_START,    MAGIC_WATCH_START_RESPONSE,    4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStart> },
            { MAGIC_WATCH_CONTROL,  MAGIC_WATCH_CONTROL_RESPONSE,  4 * KiB, Access::LoggedIn, on<&WatchHandler::handleControl> },
            { MAGIC_WATCH_SETTINGS, MAGIC_WATCH_SETTINGS_RESPONSE, 4 * KiB, Access::LoggedIn, on<&WatchHandler::handleSettings> },
            { MAGIC_WATCH_STATUS,   MAGIC_WATCH_STATUS_RESPONSE,   4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStatus> },
            { MAGIC_WATCH_STOP,     MAGIC_WATCH_STOP_RESPONSE,     4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStop> },
            { MAGIC_WATCH_GET,      MAGIC_WATCH_GET_RESPONSE,      4 * KiB, Access::LoggedIn, on<&WatchHandler::handleGet> },
        };
    };

    namespace watch {
        /**
         * @brief Tells everyone in @p channelId's call how its session stands, or that there is none.
         * @param viewersOnly Only who has loaded how much changed: the push is {channelId, viewers, viewersOnly: true}.
         */
        void broadcast(ServerContext& ctx, uint64_t channelId, bool viewersOnly = false);

        /** @brief Who has loaded how much changed: told to the call at most once a second. */
        void viewersChanged(ServerContext& ctx, uint64_t channelId);

        /** @brief Someone left a call: their place in its session goes, and the host's leaving ends it. */
        void departed(ServerContext& ctx, uint64_t channelId, uint64_t userId);

        /** @brief Items deleted: the sessions showing one of them end. */
        void itemsGone(ServerContext& ctx, const std::vector<uint64_t>& itemIds);
    }
}
