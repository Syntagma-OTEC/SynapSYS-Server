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

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A media channel's gallery: MAGIC_MEDIA_*. */
    class MediaHandler : public FramesOf<MediaHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A page of a media channel's items, newest first, perhaps of one kind. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A media channel's albums: what each is called and holds, by count. */
        void handleAlbums(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One album, and its items as messages. */
        void handleAlbum(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Makes, changes or deletes an album. */
        void handleAlbumEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A media channel, a kind and an item; an album.
            { MAGIC_MEDIA_LIST,       MAGIC_MEDIA_LIST_RESPONSE,       4 * KiB,  Access::LoggedIn, on<&MediaHandler::handleList> },
            { MAGIC_MEDIA_ALBUMS,     MAGIC_MEDIA_ALBUMS_RESPONSE,     4 * KiB,  Access::LoggedIn, on<&MediaHandler::handleAlbums> },
            { MAGIC_MEDIA_ALBUM,      MAGIC_MEDIA_ALBUM_RESPONSE,      4 * KiB,  Access::LoggedIn, on<&MediaHandler::handleAlbum> },
            // An album's sealed name and up to its whole list of items.
            { MAGIC_MEDIA_ALBUM_EDIT, MAGIC_MEDIA_ALBUM_EDIT_RESPONSE, 16 * KiB, Access::LoggedIn, on<&MediaHandler::handleAlbumEdit> },
        };
    };
}
