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

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Answers GIF searches and requests for their files. */
    class GifHandler : public FramesOf<GifHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief One page of search results, or of trending ones for an empty query. */
        void handleSearch(ClientRequest& r);

        /** @brief Files for GIFs from a result, a page's previews or the one being sent: one frame per GIF as it arrives. */
        void handleMedia(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_GIF_SEARCH, MAGIC_GIF_SEARCH_RESPONSE, kAnyBody, Access::LoggedIn, on<&GifHandler::handleSearch> },
            { MAGIC_GIF_MEDIA,  0,                         kAnyBody, Access::LoggedIn, on<&GifHandler::handleMedia> },
        };
    };

}
