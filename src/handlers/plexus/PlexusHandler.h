/**
 * @file PlexusHandler.h
 * @brief Server Settings › Plexus: the links, as an Administrator or the owner sees and changes them.
 *
 * Every request is the Administrator's or the owner's alone (anyone else is
 * told NO_PERMISSION), counted against the query budget, and every change is
 * audited under the account that made it (plexus/link/PlexusLinks.h records it)
 * and followed by MAGIC_PLEXUS_LINKS_CHANGED to everyone online who may see
 * the page. Errors: INVALID_FORMAT, NO_PERMISSION, ALIAS_TAKEN, ALIAS_INVALID,
 * ADDRESS_INVALID, FINGERPRINT_INVALID, OWN_SERVER, ALREADY_LINKED,
 * TOO_MANY_LINKS, BLOCKED, NOT_FOUND, NOT_KEY_CHANGED, FINGERPRINT_MISMATCH,
 * SERVER_ERROR.
 *
 * With PLEXUS_TEST_HOOKS=1 only, two more requests let a test queue an item
 * of a test/ kind and read what arrived and what expired. Their magics are
 * here and not in the shared protocol header: a server without the hooks
 * knows them as nothing, as it knows any magic it does not handle.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only: {alias, kind, body (base64), ttlSeconds?} -> {status, seq} or {error}. */
    inline constexpr quint32 kPlexusTestEnqueue = 0x001C00F0;
    inline constexpr quint32 kPlexusTestEnqueueResponse = 0x101C00F0;

    /** @brief Test hooks only: {} -> {status, received: [...], expired: [...]}. */
    inline constexpr quint32 kPlexusTestObserved = 0x001C00F1;
    inline constexpr quint32 kPlexusTestObservedResponse = 0x101C00F1;

    /** @brief MAGIC_PLEXUS_LINKS_FETCH, _LINK_ADD, _LINK_REMOVE, _LINK_PAUSE, _LINK_APPROVE, _SERVER_BLOCK. */
    class PlexusHandler : public FramesOf<PlexusHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The page: the own fingerprint, the links, the blocked servers. */
        void handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Adds a link: {alias, address, fingerprint}. */
        void handleAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Removes a link, its queue with it: {alias}. */
        void handleRemove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Pauses or resumes a link: {alias, paused}. */
        void handlePause(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Approves the key a link presented instead of its pin: {alias, fingerprint}. */
        void handleApprove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Blocks or unblocks a server, linked or not: {fingerprint, blocked}. */
        void handleBlock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief PLEXUS_USER_BLOCK {fingerprint|alias, name|userId, blocked}: one person on another server. */
        void handleUserBlock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Test hooks: one of kPlexusTestEnqueue, kPlexusTestObserved. The caller checked the hooks are on. */
        void handleTest(quint32 magic, const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /**
         * @brief Logged in, an Administrator or the owner, within the query budget, and links exist.
         *
         * Answers on @p responseMagic when not, with @p naming (the alias or
         * fingerprint asked about) beside the error.
         *
         * @return The account's id, or 0 when the request is refused.
         */
        uint64_t admit(SocketType clientSocket, Client& client, SecureLayer* secureLayer, quint32 responseMagic,
                       const QJsonObject& naming);

    public:
        static constexpr FrameSpec kFrames[] = {
            { MAGIC_PLEXUS_LINKS_FETCH,  MAGIC_PLEXUS_LINKS_FETCH_RESPONSE,  kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleFetch> },
            { MAGIC_PLEXUS_LINK_ADD,     MAGIC_PLEXUS_LINK_ADD_RESPONSE,     kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleAdd> },
            { MAGIC_PLEXUS_LINK_REMOVE,  MAGIC_PLEXUS_LINK_REMOVE_RESPONSE,  kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleRemove> },
            { MAGIC_PLEXUS_LINK_PAUSE,   MAGIC_PLEXUS_LINK_PAUSE_RESPONSE,   kAnyBody, Access::LoggedIn, on<&PlexusHandler::handlePause> },
            { MAGIC_PLEXUS_LINK_APPROVE, MAGIC_PLEXUS_LINK_APPROVE_RESPONSE, kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleApprove> },
            { MAGIC_PLEXUS_SERVER_BLOCK, MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE, kAnyBody, Access::LoggedIn, on<&PlexusHandler::handleBlock> },
            { MAGIC_PLEXUS_USER_BLOCK,   MAGIC_PLEXUS_USER_BLOCK_RESPONSE,   4 * KiB,  Access::LoggedIn, on<&PlexusHandler::handleUserBlock> },
        };
    };

    /** @brief Tells everyone online who may see the Plexus page that it changed (MAGIC_PLEXUS_LINKS_CHANGED). */
    void plexusLinksChanged(ServerContext& ctx);

    /**
     * @brief The operator blocked a person on another server (@p shown as PlexusDm::setUserBlock() names them): out of every
     *        hub hosted here, as a ban.
     */
    void hubsBlockUser(ServerContext& ctx, const QJsonObject& shown);

}
