/**
 * @file MediaHandler.h
 * @brief Media channels: their galleries and albums.
 * @author SashexSRB
 *
 * Whoever sees a media channel reads its gallery, all of it or one kind of
 * item, a page at a time, and its albums. Items themselves are posted as
 * messages (ChatHandler, kind "media"), and edited, deleted and reacted to as
 * any message is; their comments are their threads' messages.
 *
 * An album holds only the channel's own items, each checked to be one when
 * it is put in. Whoever may add items there makes albums; their maker, or
 * whoever manages media there, changes or deletes them, the latter on the
 * record.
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

        /** @brief A media channel's albums: what each is called and holds, by count. */
        void handleAlbums(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One album, and its items as messages. */
        void handleAlbum(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Makes, changes or deletes an album. */
        void handleAlbumEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
