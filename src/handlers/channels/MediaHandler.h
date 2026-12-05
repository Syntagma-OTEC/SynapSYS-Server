/**
 * @file MediaHandler.h
 * @brief Media channels: their galleries and albums.
 * @author SashexSRB
 *
 * Items are posted as messages (ChatHandler). An album holds only the channel's own items, checked when put in;
 * its maker or a media manager (on the record) changes or deletes it.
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
        void handleList(ClientRequest& r);

        /** @brief A media channel's albums: what each is called and holds, by count. */
        void handleAlbums(ClientRequest& r);

        /** @brief One album, and its items as messages. */
        void handleAlbum(ClientRequest& r);

        /** @brief Makes, changes or deletes an album. */
        void handleAlbumEdit(ClientRequest& r);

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
