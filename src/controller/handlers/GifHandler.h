/**
 * @file GifHandler.h
 * @brief GIF search and GIF files, fetched from KLIPY for the client.
 * @author SashexSRB
 *
 * A thin layer over services::GifSearch: logged in, within the rate limit,
 * and within the bounds of one request. See GifSearch.h for why this goes
 * through the server at all.
 */

#pragma once

#include "../../model/ServerContext.h"
#include "../../network/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class GifHandler
     * @brief Answers GIF searches and requests for their files.
     */
    class GifHandler {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit GifHandler(ServerContext& context);

        /** @brief One page of search results, or of trending ones for an empty query. */
        void handleSearch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Files for GIFs from a result: a page's previews at once, or the one being sent.
         *
         * Answered with one frame per GIF, so each can be shown as it arrives.
         */
        void handleMedia(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /** @brief Shared server context. */
        ServerContext& ctx;
    };

}
