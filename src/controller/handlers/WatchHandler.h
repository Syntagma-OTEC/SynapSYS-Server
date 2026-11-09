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

#include "../../model/ServerContext.h"

#include <string>
#include <vector>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class WatchHandler
     * @brief Starts, steers and ends a streaming channel's Watch together session.
     */
    class WatchHandler {
    public:
        explicit WatchHandler(ServerContext& context);

        void handleStart(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleControl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleSettings(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStop(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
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
