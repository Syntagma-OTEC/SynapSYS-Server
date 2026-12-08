/**
 * @file WatchHandler.h
 * @brief Watch together in a streaming channel's call: Magic::Watch*.
 * @author SashexSRB
 *
 * The server never has the video: it checks the pick is a video the host sees and keeps the position. Each viewer
 * gets the item only if they see its channel, and fetches it like any file there; the host leaving ends it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <vector>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Starts, steers and ends a streaming channel's Watch together session. */
    class WatchHandler : public FramesOf<WatchHandler> {
    public:
        using FramesOf::FramesOf;

        void handleStart(ClientRequest& r);
        void handleControl(ClientRequest& r);
        void handleSettings(ClientRequest& r);
        void handleStatus(ClientRequest& r);
        void handleStop(ClientRequest& r);
        void handleGet(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // Watch together: a channel, an item and a position or a word.
            { Magic::WatchStart,    Magic::WatchStartResponse,    4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStart> },
            { Magic::WatchControl,  Magic::WatchControlResponse,  4 * KiB, Access::LoggedIn, on<&WatchHandler::handleControl> },
            { Magic::WatchSettings, Magic::WatchSettingsResponse, 4 * KiB, Access::LoggedIn, on<&WatchHandler::handleSettings> },
            { Magic::WatchStatus,   Magic::WatchStatusResponse,   4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStatus> },
            { Magic::WatchStop,     Magic::WatchStopResponse,     4 * KiB, Access::LoggedIn, on<&WatchHandler::handleStop> },
            { Magic::WatchGet,      Magic::WatchGetResponse,      4 * KiB, Access::LoggedIn, on<&WatchHandler::handleGet> },
        };
    };

    namespace watch {
        /** @brief Tells everyone in @p channelId's call how its session stands; @p viewersOnly: pushes only {channelId, viewers, viewersOnly}. */
        void broadcast(ServerContext& ctx, uint64_t channelId, bool viewersOnly = false);

        /** @brief Who has loaded how much changed: told to the call at most once a second. */
        void viewersChanged(ServerContext& ctx, uint64_t channelId);

        /** @brief Someone left a call: their place in its session goes, and the host's leaving ends it. */
        void departed(ServerContext& ctx, uint64_t channelId, uint64_t userId);

        /** @brief Items deleted: the sessions showing one of them end. */
        void itemsGone(ServerContext& ctx, const std::vector<uint64_t>& itemIds);
    }
}
