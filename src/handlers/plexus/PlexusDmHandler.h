/**
 * @file PlexusDmHandler.h
 * @brief Cross-server DMs: the client frames, read strictly, and handed to plexus/dm/PlexusDm.
 *
 * The existing DM frames (0xEE) take an optional `toServer` (sends, requests,
 * answers, endings), or `server` (key, list and key log fetches): a frame
 * that names a server is this handler's alone, and DMHandler refuses any
 * that does, so a remote id can never be read as a local one. A frame
 * without one is local and keeps its pre-60 shape exactly. New frames:
 * PLEXUS_PEERS_FETCH, PLEXUS_DM_LOOKUP, PLEXUS_REQUESTS_SET; with the dm/v2 feature
 * BLOCK_SET takes `server` too, and PLEXUS_PROFILES_FETCH is new.
 *
 * Answers to the client name the server as it was asked (`server`, or
 * `toServer` for sends) and add `alias`, the operator's name for it, for
 * display only. Sends are answered at once ({status: success, queued: true,
 * sendId}); what became of one comes later as PLEXUS_DM_STATUS.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/plexus/dm/PlexusDm.h"

#include <QJsonObject>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only (PLEXUS_TEST_HOOKS=1, an Administrator or the owner): {ttlSeconds} sets the life of DM items, 0 the queue's own. */
    inline constexpr quint32 kPlexusTestDmTtl = 0x001C00F2;
    inline constexpr quint32 kPlexusTestDmTtlResponse = 0x101C00F2;

    /** @brief One connection's cross-server DM frames. */
    class PlexusDmHandler : public FramesOf<PlexusDmHandler> {
    public:
        using FramesOf::FramesOf;

        static constexpr FrameSpec kFrames[] = {
            // A server and up to 100 ids; a server, a person and a flag.
            { MAGIC_PLEXUS_PROFILES_FETCH, MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE, 8 * KiB, Access::LoggedIn },
            // Nothing; a server, a name and a size; a word (cross-server DMs).
            { MAGIC_PLEXUS_PEERS_FETCH,    MAGIC_PLEXUS_PEERS_FETCH_RESPONSE,    4 * KiB, Access::LoggedIn },
            { MAGIC_PLEXUS_DM_LOOKUP,      MAGIC_PLEXUS_DM_LOOKUP_RESPONSE,      4 * KiB, Access::LoggedIn },
            { MAGIC_PLEXUS_REQUESTS_SET,   MAGIC_PLEXUS_REQUESTS_SET_RESPONSE,   4 * KiB, Access::LoggedIn },
        };

        /** @return Whether @p magic is one of the DM frames that take a remote form. */
        static bool takesRemote(quint32 magic);

        /** @return Whether @p magic is one of DMHandler's frames that never do: one naming a server is refused. */
        static bool localOnly(quint32 magic);

        /**
         * @brief Whether a request body may name a server: read whole only when it might.
         *
         * A body without "erver" and without any \\u escape cannot hold the
         * key toServer, fromServer or server; anything else is parsed.
         */
        static bool mayNameServer(const std::string& body);

        /** @brief A DM frame that names a server (the caller checked takesRemote() and namesServer()). */
        void handleRemote(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A local-only DM frame that names a server: refused, as a malformed one. */
        void refuseRemote(quint32 magic, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief PLEXUS_PEERS_FETCH: the linked servers, their keys, whether each is up and takes DMs. */
        void handlePeersFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief PLEXUS_DM_LOOKUP {server, name, knownSize}: a person by name on a linked server. */
        void handleLookup(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief PLEXUS_REQUESTS_SET {mode: linked|off}. */
        void handleRequestsSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief PLEXUS_PROFILES_FETCH {server, userIds}: kept profiles of people there one talks with. */
        void handleProfilesFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief kPlexusTestDmTtl; the caller checked the test hooks are on. */
        void handleTestTtl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        void fetch(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void keyLogHead(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void keyLogConsistency(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void request(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void answerRequest(quint32 magic, const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void end(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void send(const QJsonObject& request, bool edit, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void blockSet(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
    };

    /** @brief What plexus/dm/PlexusDm needs of the connections and the audit log: the server's wiring passes it in. */
    services::PlexusDm::Host plexusDmHost(ServerContext& ctx);

    /** @brief PLEXUS_PEERS_CHANGED to every member online. */
    void plexusPeersChanged(ServerContext& ctx);

}
