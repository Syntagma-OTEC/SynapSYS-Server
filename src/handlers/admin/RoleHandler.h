/**
 * @file RoleHandler.h
 * @brief Creating, changing, ordering and deleting roles; minting invites.
 * @author SashexSRB
 *
 * The rules are Role.h's: a role manager touches only roles below their own
 * top, grants only permissions they hold, and never the owner role. What
 * changes here changes who sees which channel, so every success is followed
 * by a fresh role list, a fresh channel tree and a fresh roster for everyone.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Answers MAGIC_ROLE_MANAGE and MAGIC_INVITE_CREATE. */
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

        /**
         * @brief Sends everyone the role list, their channel tree and the roster.
         *
         * Called after any change to roles or assignments, from here, from
         * moderation and from the console.
         *
         * @param ctx The server's shared state and services.
         */
        static void announceRoleChange(ServerContext& ctx);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_ROLE_MANAGE,            MAGIC_ROLE_MANAGE_RESPONSE,           kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleManage> },
            { MAGIC_INVITE_CREATE,          MAGIC_INVITE_CREATE_RESPONSE,         kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleInviteCreate> },
            { MAGIC_SETTINGS_REQUEST,       MAGIC_SETTINGS_RESPONSE,              kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleSettingsRequest> },
            { MAGIC_SETTINGS_UPDATE,        MAGIC_SETTINGS_UPDATE_RESPONSE,       kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleSettingsUpdate> },
            { MAGIC_SERVER_PICTURE_REQUEST, MAGIC_SERVER_PICTURE_RESPONSE,        kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleServerPictureRequest> },
            { MAGIC_EXPRESSION_RENAME,      MAGIC_EXPRESSION_RENAME_RESPONSE,     kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleExpressionRename> },
            { MAGIC_EXPRESSION_DELETE,      MAGIC_EXPRESSION_DELETE_RESPONSE,     kAnyBody,            Access::LoggedIn, on<&RoleHandler::handleExpressionDelete> },
            // A resume token; a channel id; a presence; an invite pause.
            { MAGIC_INVITE_PAUSE,           MAGIC_INVITE_PAUSE_RESPONSE,          4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInvitePause> },
            { MAGIC_INVITE_PAUSE_GET,       MAGIC_INVITE_PAUSE_GET_RESPONSE,      4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInvitePauseGet> },
            { MAGIC_INVITE_LIST,            MAGIC_INVITE_LIST_RESPONSE,           4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInviteList> },
            { MAGIC_INVITE_REVOKE,          MAGIC_INVITE_REVOKE_RESPONSE,         4 * KiB,             Access::LoggedIn, on<&RoleHandler::handleInviteRevoke> },
            // The server's picture: a GIF of up to 1 MiB and its first frame, as base64, with a name and a line.
            { MAGIC_SERVER_PROFILE_UPDATE,  MAGIC_SERVER_PROFILE_UPDATE_RESPONSE, kLargestRequestBody, Access::LoggedIn, on<&RoleHandler::handleServerProfileUpdate> },
            // A sticker of up to 512 KiB, in base64, and its name.
            { MAGIC_EXPRESSION_ADD,         MAGIC_EXPRESSION_ADD_RESPONSE,        1024 * KiB,          Access::LoggedIn, on<&RoleHandler::handleExpressionAdd> },
        };
    };

}
