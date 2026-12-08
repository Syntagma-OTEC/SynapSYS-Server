/**
 * @file RoleHandler.h
 * @brief Creating, changing, ordering and deleting roles; minting invites.
 * @author SashexSRB
 *
 * A role manager touches only roles below their own top and grants only permissions they hold, never the owner role.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Answers Magic::RoleManage and Magic::InviteCreate. */
    class RoleHandler : public FramesOf<RoleHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Applies one role change (create, update, delete or reorder), then tells everyone what changed. */
        void handleManage(ClientRequest& r);

        /** @brief Mints a single-use invite code for whoever may create them. */
        void handleInviteCreate(ClientRequest& r);

        /** @brief Pauses or resumes invites for whoever may ban members; while paused no invite registers an account. */
        void handleInvitePause(ClientRequest& r);

        /** @brief Whether invites are paused, for whoever may create invites or ban members. */
        void handleInvitePauseGet(ClientRequest& r);

        /** @brief The codes still waiting, for whoever may create invites. */
        void handleInviteList(ClientRequest& r);

        /** @brief Withdraws an unused code (its maker's, one below the actor's, or any for owner and administrators); audited. */
        void handleInviteRevoke(ClientRequest& r);

        /** @brief Sends the server settings, with their ranges and defaults, to an administrator. */
        void handleSettingsRequest(ClientRequest& r);

        /** @brief Changes one server setting, for an administrator (reflex channel settings: the owner); logged. */
        void handleSettingsUpdate(ClientRequest& r);

        /** @brief Changes the server's name, line or picture, owner only, ten saves an hour; text bounded, pictures remade by the server. */
        void handleServerProfileUpdate(ClientRequest& r);

        /** @brief Sends the server's animated picture, by its hash, to someone logged in. */
        void handleServerPictureRequest(ClientRequest& r);

        /** @brief Adds an emoji or a sticker for those who may manage them; its picture remade by the server, held to size and slots. */
        void handleExpressionAdd(ClientRequest& r);

        /** @brief Renames an emoji or a sticker, for those who may manage them. */
        void handleExpressionRename(ClientRequest& r);

        /** @brief Removes an emoji or a sticker, and every reaction with it, for those who may manage them. */
        void handleExpressionDelete(ClientRequest& r);

        /** @brief Sends everyone the role list, their channel tree and the roster, after any change to roles or assignments. */
        static void announceRoleChange(ServerContext& ctx);

        static constexpr FrameSpec kFrames[] = {
            { Magic::RoleManage,            Magic::RoleManageResponse,           kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleManage> },
            { Magic::InviteCreate,          Magic::InviteCreateResponse,         kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleInviteCreate> },
            { Magic::SettingsRequest,       Magic::SettingsResponse,              kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleSettingsRequest> },
            { Magic::SettingsUpdate,        Magic::SettingsUpdateResponse,       kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleSettingsUpdate> },
            { Magic::ServerPictureRequest, Magic::ServerPictureResponse,        kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleServerPictureRequest> },
            { Magic::ExpressionRename,      Magic::ExpressionRenameResponse,     kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleExpressionRename> },
            { Magic::ExpressionDelete,      Magic::ExpressionDeleteResponse,     kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleExpressionDelete> },
            // A resume token; a channel id; a presence; an invite pause.
            { Magic::InvitePause,           Magic::InvitePauseResponse,          4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInvitePause> },
            { Magic::InvitePauseGet,       Magic::InvitePauseGetResponse,      4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInvitePauseGet> },
            { Magic::InviteList,            Magic::InviteListResponse,           4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInviteList> },
            { Magic::InviteRevoke,          Magic::InviteRevokeResponse,         4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInviteRevoke> },
            // The server's picture: a GIF of up to 1 MiB and its first frame, as base64, with a name and a line.
            { Magic::ServerProfileUpdate,  Magic::ServerProfileUpdateResponse, kLargestRequestBody, Access::LoggedIn, on<&RoleHandler::handleServerProfileUpdate> },
            // A sticker of up to 512 KiB, in base64, and its name.
            { Magic::ExpressionAdd,         Magic::ExpressionAddResponse,        1024 * KiB,          Access::LoggedIn, on<&RoleHandler::handleExpressionAdd> },
        };
    };

}
