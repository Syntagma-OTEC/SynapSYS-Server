/**
 * @file HubHandler.h
 * @brief Plexus Hubs: every client frame of 0x1D, for members and for the operator.
 *
 * Members: HUB_LIST, HUB_JOIN, HUB_LEAVE, HUB_HISTORY, HUB_MEMBERS, HUB_OP,
 * HUB_UNSEND, HUB_AVATAR. A frame names a hub by (hostFp, hub): hostFp empty
 * for a hub hosted here (served from the host store at once), else the
 * host's fingerprint (forwarded over the link, plexus/hubs/PlexusHubs.h). A
 * member sees only hubs this server hosts or takes part in. Acts, joins and
 * leaves are held to the chat limiter as messages are; reads to the query
 * budget.
 *
 * Protocol 65: HUB_PINS, HUB_THREADS, HUB_ROLES (moderators and up;
 * the host's operator for a hub hosted here without joining it, as for
 * HUB_MEMBERS), HUB_HISTORY with a thread, and HUB_OP's new acts.
 *
 * Protocol 66: HUB_SEARCH (the query budget here, the host's own per
 * member); files come through AttachmentHandler (ATTACH_BEGIN scope hub,
 * ATTACH_FETCH with hostFp and hub).
 *
 * Protocol 67: HUB_CALL_TICKET, HUB_CALL_JOINED, HUB_CALL_LEAVE,
 * HUB_CALL_SET, HUB_CALL_MODERATE, HUB_CALL_LIST (plexus/calls/PlexusHubCalls.h);
 * a ticket and a join need a linked device (LiveKit knows each device as
 * itself), tickets are held to the chat limiter, the rest to the query budget.
 * HUB_CHANNEL takes op settings {channel, maxStreams} for a streaming channel.
 *
 * Server Settings › Plexus › Hubs: HUB_ADMIN_FETCH, HUB_NEW, HUB_INVITE,
 * HUB_ANSWER, HUB_WITHDRAW, HUB_REMOVE_SERVER, HUB_CLOSE, HUB_MAY_JOIN,
 * HUB_CHANNEL, HUB_ADMIN_ROLE, HUB_ADMIN_MOVE (protocol 68; the target is asked
 * first, so it is answered when it has said) and, on a move's target,
 * HUB_ADMIN_MOVE_ANSWER, for an Administrator or the owner only (NOT_ALLOWED
 * otherwise), every change audited under the account that made it and
 * followed by HUB_ADMIN_CHANGED to those allowed.
 *
 * With PLEXUS_TEST_HOOKS=1 only, kPlexusTestHubTtl sets the life of hub/op
 * items, as the DM one does for messages; its magic is here, not in the
 * shared header.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/plexus/hubs/PlexusHubs.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only: {ttlSeconds} -> {status, ttlSeconds} or {error}: the life of hub/op items, 0 for the queue's own. */
    inline constexpr quint32 kPlexusTestHubTtl = 0x001C00F3;
    inline constexpr quint32 kPlexusTestHubTtlResponse = 0x101C00F3;

    /**
     * @brief Test hooks only: {stallSeconds (0: 15 minutes), holdPull} -> {status, stallSeconds, holdPull} or {error}: how long a
     *        move's copy may go without a page or chunk, and whether this server, as a move's target, holds its pulls.
     */
    inline constexpr quint32 kPlexusTestHubMove = 0x001C00F4;
    inline constexpr quint32 kPlexusTestHubMoveResponse = 0x101C00F4;

    /** @brief The 0x1D frames. */
    class HubHandler : public FramesOf<HubHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief One frame of this handler's, answered with its row's response. */
        void handle(quint32 magic, quint32 response, const std::string& message, SocketType clientSocket, Client& client,
                    SecureLayer* secureLayer);

        /** @brief kPlexusTestHubTtl; the caller checked the test hooks are on. */
        void handleTestTtl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief kPlexusTestHubMove; the caller checked the test hooks are on. */
        void handleTestMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        void list(SocketType socket, uint64_t userId, SecureLayer* layer);
        void join(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void leave(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void history(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void members(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void op(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void unsend(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void avatar(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void pins(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void threads(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void roles(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);
        void search(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);

        /** @brief HUB_CALL_TICKET, HUB_CALL_JOINED, HUB_CALL_LEAVE, HUB_CALL_SET, HUB_CALL_MODERATE, HUB_CALL_LIST (protocol 67). */
        void call(quint32 magic, quint32 response, const QJsonObject& o, SocketType socket, Client& client, SecureLayer* layer);

        /** @return Whether @p userId runs this server (Administrator or owner): the host's operator for hubs hosted here. */
        bool isOperator(uint64_t userId);
        void admin(quint32 magic, quint32 response, const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer);

        /** @return A reply that answers on this connection later, if it is still there. */
        services::PlexusHubs::Reply replyOn(SocketType socket, quint32 magic);

    public:
        static constexpr FrameSpec kFrames[] = {
            { MAGIC_HUB_LIST,              MAGIC_HUB_LIST_RESPONSE,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_JOIN,              MAGIC_HUB_JOIN_RESPONSE,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_LEAVE,             MAGIC_HUB_LEAVE_RESPONSE,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_HISTORY,           MAGIC_HUB_HISTORY_RESPONSE,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_MEMBERS,           MAGIC_HUB_MEMBERS_RESPONSE,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_OP,                MAGIC_HUB_OP_RESPONSE,                kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_UNSEND,            MAGIC_HUB_UNSEND_RESPONSE,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_AVATAR,            MAGIC_HUB_AVATAR_RESPONSE,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_PINS,              MAGIC_HUB_PINS_RESPONSE,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_THREADS,           MAGIC_HUB_THREADS_RESPONSE,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ROLES,             MAGIC_HUB_ROLES_RESPONSE,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_SEARCH,            MAGIC_HUB_SEARCH_RESPONSE,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_TICKET,       MAGIC_HUB_CALL_TICKET_RESPONSE,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_JOINED,       MAGIC_HUB_CALL_JOINED_RESPONSE,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_LEAVE,        MAGIC_HUB_CALL_LEAVE_RESPONSE,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_SET,          MAGIC_HUB_CALL_SET_RESPONSE,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_MODERATE,     MAGIC_HUB_CALL_MODERATE_RESPONSE,     kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CALL_LIST,         MAGIC_HUB_CALL_LIST_RESPONSE,         kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ADMIN_ROLE,        MAGIC_HUB_ADMIN_ROLE_RESPONSE,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ADMIN_FETCH,       MAGIC_HUB_ADMIN_FETCH_RESPONSE,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_NEW,               MAGIC_HUB_NEW_RESPONSE,               kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_INVITE,            MAGIC_HUB_INVITE_RESPONSE,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ANSWER,            MAGIC_HUB_ANSWER_RESPONSE,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_WITHDRAW,          MAGIC_HUB_WITHDRAW_RESPONSE,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_REMOVE_SERVER,     MAGIC_HUB_REMOVE_SERVER_RESPONSE,     kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CLOSE,             MAGIC_HUB_CLOSE_RESPONSE,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_MAY_JOIN,          MAGIC_HUB_MAY_JOIN_RESPONSE,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_CHANNEL,           MAGIC_HUB_CHANNEL_RESPONSE,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ADMIN_MOVE,        MAGIC_HUB_ADMIN_MOVE_RESPONSE,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { MAGIC_HUB_ADMIN_MOVE_ANSWER, MAGIC_HUB_ADMIN_MOVE_ANSWER_RESPONSE, kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
        };
    };

    /** @brief The wiring of plexus/hubs/PlexusHubs.h: connections, HUB_CHANGED, HUB_ADMIN_CHANGED, the audit log. */
    services::PlexusHubs::Host plexusHubsHost(ServerContext& ctx);

}
