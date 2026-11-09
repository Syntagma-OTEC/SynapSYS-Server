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

#include "../../model/ServerContext.h"
#include "../../network/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class RoleHandler
     * @brief Answers MAGIC_ROLE_MANAGE and MAGIC_INVITE_CREATE.
     */
    class RoleHandler {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit RoleHandler(ServerContext& context);

        /**
         * @brief Applies one role change: create, update, delete or reorder.
         *
         * Answers on MAGIC_ROLE_MANAGE_RESPONSE, then tells everyone what
         * changed.
         */
        void handleManage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Mints a single-use invite code for whoever may create them.
         */
        void handleInviteCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Pauses or resumes invites, for whoever may ban members.
         *
         * While paused no invite registers an account; see InvitePause.
         * Answers on MAGIC_INVITE_PAUSE_RESPONSE and tells everyone who sees
         * the Invites page.
         */
        void handleInvitePause(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Whether invites are paused, for whoever may create invites or ban members. */
        void handleInvitePauseGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The codes still waiting, for whoever may create invites. */
        void handleInviteList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Withdraws a code nobody has used yet, for whoever may create invites.
         *
         * Any code, not only one's own: a code handed to the wrong person is
         * withdrawn by whoever notices first. Audited, and the list goes out again.
         */
        void handleInviteRevoke(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Sends the server settings, with their ranges and defaults, to an administrator. */
        void handleSettingsRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Changes one server setting, for an administrator.
         *
         * Answers on MAGIC_SETTINGS_UPDATE_RESPONSE with every setting as it
         * now is, tells everyone the new limits, and logs the change.
         */
        void handleSettingsUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Changes the server's name, message of the day or picture, for its owner alone.
         *
         * The name and the line are cleaned and bounded; a picture is replaced
         * by one the server makes (see UploadedPicture.h), a GIF only with its
         * still first frame, which is what is shown before anyone signs in.
         * Saved, logged, and sent to everyone online. Ten saves an hour.
         */
        void handleServerProfileUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Sends the server's animated picture, by its hash, to someone logged in. */
        void handleServerPictureRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Adds an emoji or a sticker, for those who may manage them.
         *
         * Its picture is replaced by one the server makes: a PNG re-encoded
         * from a strict decode, or a GIF rebuilt without decoding a frame.
         * Held to the kind's size and to the slots the settings allow.
         */
        void handleExpressionAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Renames an emoji or a sticker, for those who may manage them. */
        void handleExpressionRename(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Removes an emoji or a sticker, and every reaction with it, for those who may manage them. */
        void handleExpressionDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Sends everyone the role list, their channel tree and the roster.
         *
         * Called after any change to roles or assignments, from here, from
         * moderation and from the console.
         *
         * @param ctx The server's shared state and services.
         */
        static void announceRoleChange(ServerContext& ctx);

    private:
        ServerContext& ctx;
    };

}
