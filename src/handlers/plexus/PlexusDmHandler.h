/**
 * @file PlexusDmHandler.h
 * @brief Cross-server DMs: the client frames, read strictly, and handed to plexus/dm/PlexusDm.
 *
 * A DM frame naming a server (`toServer` or `server`) is this handler's alone and DMHandler refuses it, so a remote
 * id is never read as local; local frames keep their old shape. Answers echo the server as asked, plus a display-only
 * `alias`; sends are answered at once as queued, their outcome comes later as PLEXUS_DM_STATUS.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/plexus/dm/PlexusDm.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only (PLEXUS_TEST_HOOKS=1, an Administrator or the owner): {ttlSeconds} sets the life of DM items, 0 the queue's own. */
    inline constexpr Magic kPlexusTestDmTtl = static_cast<Magic>(0x001C00F2);
    inline constexpr Magic kPlexusTestDmTtlResponse = static_cast<Magic>(0x101C00F2);

    /** @brief One connection's cross-server DM frames. */
    class PlexusDmHandler : public FramesOf<PlexusDmHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Whether a body may name a server: without "erver" and without any \\u escape it cannot, else it is parsed. */
        static bool mayNameServer(const std::string& body);

        /** @brief A DM frame that names a server, as its row's request (the caller checked the row takes one and namesServer()). */
        void handleRemote(ClientRequest& r);

        /** @brief A local-only DM frame that names a server: refused, as a malformed one. */
        void refuseRemote(ClientRequest& r);

        /** @brief PLEXUS_PEERS_FETCH: the linked servers, their keys, whether each is up and takes DMs. */
        void handlePeersFetch(ClientRequest& r);

        /** @brief PLEXUS_DM_LOOKUP {server, name, knownSize}: a person by name on a linked server. */
        void handleLookup(ClientRequest& r);

        /** @brief PLEXUS_REQUESTS_SET {mode: linked|off}. */
        void handleRequestsSet(ClientRequest& r);

        /** @brief PLEXUS_PROFILES_FETCH {server, userIds}: kept profiles of people there one talks with. */
        void handleProfilesFetch(ClientRequest& r);

        /** @brief kPlexusTestDmTtl; the caller checked the test hooks are on. */
        void handleTestTtl(ClientRequest& r);

    private:
        void fetch(ClientRequest& r);
        void keyLogHead(ClientRequest& r);
        void keyLogConsistency(ClientRequest& r);
        void request(ClientRequest& r);
        void answerRequest(ClientRequest& r);
        void end(ClientRequest& r);
        void send(ClientRequest& r, bool edit);
        void blockSet(ClientRequest& r);

    public:
        static constexpr FrameSpec kFrames[] = {
            // A server and up to 100 ids; a server, a person and a flag.
            { Magic::PlexusProfilesFetch, Magic::PlexusProfilesFetchResponse, 8 * KiB, Access::LoggedIn, on<&PlexusDmHandler::handleProfilesFetch> },
            // Nothing; a server, a name and a size; a word (cross-server DMs).
            { Magic::PlexusPeersFetch,    Magic::PlexusPeersFetchResponse,    4 * KiB, Access::LoggedIn, on<&PlexusDmHandler::handlePeersFetch> },
            { Magic::PlexusDmLookup,      Magic::PlexusDmLookupResponse,      4 * KiB, Access::LoggedIn, on<&PlexusDmHandler::handleLookup> },
            { Magic::PlexusRequestsSet,   Magic::PlexusRequestsSetResponse,   4 * KiB, Access::LoggedIn, on<&PlexusDmHandler::handleRequestsSet> },
        };
    };

    /** @brief What plexus/dm/PlexusDm needs of the connections and the audit log: the server's wiring passes it in. */
    services::PlexusDm::Host plexusDmHost(ServerContext& ctx);

    /** @brief PLEXUS_PEERS_CHANGED to every member online. */
    void plexusPeersChanged(ServerContext& ctx);

}
