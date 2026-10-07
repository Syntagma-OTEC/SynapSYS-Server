/**
 * @file MediaHandler.h
 * @brief Media channels: their galleries.
 * @author SashexSRB
 *
 * Whoever sees a media channel reads its gallery, all of it or one kind of
 * item, a page at a time. Items themselves are posted as messages
 * (ChatHandler, kind "media"), and edited, deleted and reacted to as any
 * message is; their comments are their threads' messages.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class MediaHandler
     * @brief A media channel's gallery: MAGIC_MEDIA_*.
     */
    class MediaHandler {
    public:
        explicit MediaHandler(ServerContext& context);

        /** @brief A page of a media channel's items, newest first, perhaps of one kind. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
