/**
 * @file GifHandler.h
 * @brief GIF search and GIF files, fetched by the server for the client (GifSearch.h says why).
 * @author SashexSRB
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
            { Magic::GifSearch, Magic::GifSearchResponse, kAnyBody, Access::LoggedIn, on<&GifHandler::handleSearch> },
            { Magic::GifMedia,  Magic::None,              kAnyBody, Access::LoggedIn, on<&GifHandler::handleMedia> },
        };
    };

}
