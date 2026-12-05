/**
 * @file HubHandler.h
 * @brief Plexus Hubs: every client frame of 0x1D, for members and for the operator.
 *
 * A hub is (hostFp, hub), hostFp empty for one hosted here; a member sees only hubs this server hosts or is in.
 * Acts, joins, leaves and call tickets go to the chat limiter, reads and the other call frames to the query budget;
 * a call ticket or join needs a linked device. Admin frames are an Administrator's or the owner's only, each change
 * audited; a move asks the target first.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/plexus/hubs/PlexusHubs.h"

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Test hooks only, magic kept out of the shared header: {ttlSeconds} -> {status, ttlSeconds} or {error}; 0 for the queue's own. */
    inline constexpr quint32 kPlexusTestHubTtl = 0x001C00F3;
    inline constexpr quint32 kPlexusTestHubTtlResponse = 0x101C00F3;

    /** @brief Test hooks only: {stallSeconds (0: 15 minutes), holdPull}: a move copy's stall limit, and whether a move's target holds its pulls. */
    inline constexpr quint32 kPlexusTestHubMove = 0x001C00F4;
    inline constexpr quint32 kPlexusTestHubMoveResponse = 0x101C00F4;

    /** @brief The 0x1D frames. */
    class HubHandler : public FramesOf<HubHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief One frame of this handler's, answered with its row's response. */
        void handle(ClientRequest& r);

        /** @brief kPlexusTestHubTtl; the caller checked the test hooks are on. */
        void handleTestTtl(ClientRequest& r);

        /** @brief kPlexusTestHubMove; the caller checked the test hooks are on. */
        void handleTestMove(ClientRequest& r);

    private:
        void list(ClientRequest& r);
        void join(ClientRequest& r);
        void leave(ClientRequest& r);
        void history(ClientRequest& r);
        void members(ClientRequest& r);
        void op(ClientRequest& r);
        void unsend(ClientRequest& r);
        void avatar(ClientRequest& r);
        void pins(ClientRequest& r);
        void threads(ClientRequest& r);
        void roles(ClientRequest& r);
        void search(ClientRequest& r);

        /** @brief The HUB_CALL_* frames. */
        void call(ClientRequest& r);

        /** @return Whether @p userId runs this server (Administrator or owner): the host's operator for hubs hosted here. */
        bool isOperator(uint64_t userId);
        void admin(ClientRequest& r);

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
