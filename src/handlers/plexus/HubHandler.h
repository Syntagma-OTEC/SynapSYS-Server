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
    inline constexpr Magic kPlexusTestHubTtl = static_cast<Magic>(0x001C00F3);
    inline constexpr Magic kPlexusTestHubTtlResponse = static_cast<Magic>(0x101C00F3);

    /** @brief Test hooks only: {stallSeconds (0: 15 minutes), holdPull}: a move copy's stall limit, and whether a move's target holds its pulls. */
    inline constexpr Magic kPlexusTestHubMove = static_cast<Magic>(0x001C00F4);
    inline constexpr Magic kPlexusTestHubMoveResponse = static_cast<Magic>(0x101C00F4);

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
        services::PlexusHubs::Reply replyOn(SocketType socket, Magic magic);

    public:
        static constexpr FrameSpec kFrames[] = {
            { Magic::HubList,              Magic::HubListResponse,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubJoin,              Magic::HubJoinResponse,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubLeave,             Magic::HubLeaveResponse,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubHistory,           Magic::HubHistoryResponse,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubMembers,           Magic::HubMembersResponse,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubOp,                Magic::HubOpResponse,                kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubUnsend,            Magic::HubUnsendResponse,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAvatar,            Magic::HubAvatarResponse,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubPins,              Magic::HubPinsResponse,              kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubThreads,           Magic::HubThreadsResponse,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubRoles,             Magic::HubRolesResponse,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubSearch,            Magic::HubSearchResponse,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallTicket,       Magic::HubCallTicketResponse,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallJoined,       Magic::HubCallJoinedResponse,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallLeave,        Magic::HubCallLeaveResponse,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallSet,          Magic::HubCallSetResponse,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallModerate,     Magic::HubCallModerateResponse,     kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubCallList,         Magic::HubCallListResponse,         kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAdminRole,        Magic::HubAdminRoleResponse,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAdminFetch,       Magic::HubAdminFetchResponse,       kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubNew,               Magic::HubNewResponse,               kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubInvite,            Magic::HubInviteResponse,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAnswer,            Magic::HubAnswerResponse,            kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubWithdraw,          Magic::HubWithdrawResponse,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubRemoveServer,     Magic::HubRemoveServerResponse,     kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubClose,             Magic::HubCloseResponse,             kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubMayJoin,          Magic::HubMayJoinResponse,          kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubChannel,           Magic::HubChannelResponse,           kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAdminMove,        Magic::HubAdminMoveResponse,        kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
            { Magic::HubAdminMoveAnswer, Magic::HubAdminMoveAnswerResponse, kAnyBody, Access::LoggedIn, on<&HubHandler::handle> },
        };
    };

    /** @brief The wiring of plexus/hubs/PlexusHubs.h: connections, HUB_CHANGED, HUB_ADMIN_CHANGED, the audit log. */
    services::PlexusHubs::Host plexusHubsHost(ServerContext& ctx);

}
