/**
 * @file ServerContext.h
 * @brief Every long-lived server-wide dependency, as one reference.
 * @author SashexSRB
 *
 * Passed down through the reactor, ClientController, the command handlers and
 * PresenceController so none of them needs a parameter list that grows every
 * time something new is added.
 */
#pragma once

#include "ServerState.h"
#include "ServerServices.h"
#include "../services/UserDatabase.h"
#include "../services/RoleService.h"
#include "../controller/MessageController.h"

using synapsys::services::UserDatabase;
using synapsys::controller::MessageController;

namespace synapsys::controller { class PresenceController; class ReflexEngine; class CallService; }
namespace synapsys::services { class RoleMenus; class MediaAlbums; class WatchSessions; class KeyLog; class PlexusLinks; class PlexusDm; class PlexusCalls; class PlexusHubs; class PlexusHubCalls; }

namespace synapsys::model {
    /**
     * @struct ServerContext
     * @brief References to everything a request handler may need.
     */
    struct ServerContext {
        /** @brief Connected clients, their sockets and secure layers. */
        ServerState& state;

        /** @brief Accounts, keys and mailboxes. */
        UserDatabase& userDatabase;

        /** @brief Channel messages, and the broadcast paths. */
        MessageController& messageController;

        /** @brief Identity, invite codes, rate limiters and the icon. */
        ServerServices& services;

        /** @brief Roles, who holds them, and channel overwrites. */
        services::RoleService& roles;

        /**
         * @brief Rebuilds and sends the roster, for changes made outside a client request.
         *
         * Set once the presence controller exists; null until then and in
         * tests that build a context without one.
         */
        controller::PresenceController* presence = nullptr;
        controller::ReflexEngine* reflexes = nullptr;   ///< Set once at startup, before any connection; see ReflexEngine.
        controller::CallService* calls = nullptr;       ///< Set once at startup, before any connection; see CallService.
        services::RoleMenus* roleMenus = nullptr;       ///< The Roles channels' pages; set once at startup, before any connection.
        services::MediaAlbums* mediaAlbums = nullptr;   ///< The media channels' albums; set once at startup, before any connection.
        services::WatchSessions* watchSessions = nullptr; ///< Watch together in streaming channels; set once at startup, before any connection.
        services::KeyLog* keyLog = nullptr;             ///< The key log (17b-2); set once at startup, before any connection.
        services::PlexusLinks* plexus = nullptr;        ///< Plexus links (17g-1); set once at startup, before any connection.
        services::PlexusDm* plexusDm = nullptr;         ///< Cross-server DMs (17g-2a); set once at startup, before any connection.
        services::PlexusCalls* plexusCalls = nullptr;   ///< DM calls across links (17g-4a); set once at startup, before any connection.
        services::PlexusHubs* plexusHubs = nullptr;     ///< Plexus Hubs (17g-5); set once at startup, before any connection.
        services::PlexusHubCalls* plexusHubCalls = nullptr;   ///< Calls in hub voice and streaming channels (17g-6c); set once at startup.
    };
}