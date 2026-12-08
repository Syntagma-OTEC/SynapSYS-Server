/**
 * @file PlexusHandler.h
 * @brief Server Settings › Plexus: the links, as an Administrator or the owner sees and changes them.
 *
 * Only theirs (else NO_PERMISSION), within the query budget; every change is audited and followed by
 * Magic::PlexusLinksChanged. The test hook magics stay out of the shared header: without the hooks they are unknown.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only: {alias, kind, body (base64), ttlSeconds?} -> {status, seq} or {error}. */
    inline constexpr Magic kPlexusTestEnqueue = static_cast<Magic>(0x001C00F0);
    inline constexpr Magic kPlexusTestEnqueueResponse = static_cast<Magic>(0x101C00F0);

    /** @brief Test hooks only: {} -> {status, received: [...], expired: [...]}. */
    inline constexpr Magic kPlexusTestObserved = static_cast<Magic>(0x001C00F1);
    inline constexpr Magic kPlexusTestObservedResponse = static_cast<Magic>(0x101C00F1);

    /** @brief Magic::PlexusLinksFetch, _LINK_ADD, _LINK_REMOVE, _LINK_PAUSE, _LINK_APPROVE, _SERVER_BLOCK. */
    class PlexusHandler : public FramesOf<PlexusHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The page: the own fingerprint, the links, the blocked servers. */
        void handleFetch(ClientRequest& r);

        /** @brief Adds a link: {alias, address, fingerprint}. */
        void handleAdd(ClientRequest& r);

        /** @brief Removes a link, its queue with it: {alias}. */
        void handleRemove(ClientRequest& r);

        /** @brief Pauses or resumes a link: {alias, paused}. */
        void handlePause(ClientRequest& r);

        /** @brief Approves the key a link presented instead of its pin: {alias, fingerprint}. */
        void handleApprove(ClientRequest& r);

        /** @brief Blocks or unblocks a server, linked or not: {fingerprint, blocked}. */
        void handleBlock(ClientRequest& r);

        /** @brief PLEXUS_USER_BLOCK {fingerprint|alias, name|userId, blocked}: one person on another server. */
        void handleUserBlock(ClientRequest& r);

        /** @brief Test hooks: one of kPlexusTestEnqueue, kPlexusTestObserved. The caller checked the hooks are on. */
        void handleTest(ClientRequest& r);

    private:
        /** @brief Logged in, an Administrator or the owner, within the query budget, and links exist; else refused with the echo. */
        bool admit(ClientRequest& r);

    public:
        static constexpr FrameSpec kFrames[] = {
            { Magic::PlexusLinksFetch,  Magic::PlexusLinksFetchResponse,  kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleFetch> },
            { Magic::PlexusLinkAdd,     Magic::PlexusLinkAddResponse,     kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleAdd> },
            { Magic::PlexusLinkRemove,  Magic::PlexusLinkRemoveResponse,  kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleRemove> },
            { Magic::PlexusLinkPause,   Magic::PlexusLinkPauseResponse,   kAnyBody, Access::LoggedIn, on<&PlexusHandler::handlePause> },
            { Magic::PlexusLinkApprove, Magic::PlexusLinkApproveResponse, kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleApprove> },
            { Magic::PlexusServerBlock, Magic::PlexusServerBlockResponse, kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleBlock> },
            { Magic::PlexusUserBlock,   Magic::PlexusUserBlockResponse,   4 * KiB,  Access::LoggedIn, on<&PlexusHandler::handleUserBlock> },
        };
    };

    /** @brief Tells everyone online who may see the Plexus page that it changed (Magic::PlexusLinksChanged). */
    void plexusLinksChanged(ServerContext& ctx);

    /** @brief The operator blocked a person on another server (@p shown as PlexusDm::setUserBlock() names them): banned from every hub hosted here. */
    void hubsBlockUser(ServerContext& ctx, const QJsonObject& shown);

}
