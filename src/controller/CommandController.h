/**
 * @file CommandController.h
 * @author SashexSRB
 */

#pragma once

#include "../model/ServerContext.h"

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {
    /**
     * @brief Alias for socket descriptor type.
     */
    using SocketType = int;

    /**
     * @class CommandController
     * @brief Processes incoming client commands and dispatches them to the appropriate server logic.
     */
    class CommandController {
    public:
        /**
         * @brief Constructs a CommandController instance.
         * @param context Shared server context (state, user DB, message handler, services).
         */
        explicit CommandController(ServerContext& context);

        void handleRegister(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);
        void handleLogin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleChannelUpdates(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);
        void handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);
        void handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);
        void handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles an account recovery challenge request.
         */
        void handleRecoveryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles recovery verification.
         */
        void handleRecoveryVerify(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles backup code recovery requests.
         */
        void handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles an administrator user-management action
         *        (promote, demote, kick, ban, unban, delete).
         */
        void handleUserManagementAction(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        void handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping);

        void handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleHandshakeInit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // Called once, right after a successful login: pushes the OPK count and
        // flushes anything that arrived for this user while they were offline.
        void sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer);


    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;

        QHash<QString, QString> pendingChallenges;

        /**
         * @brief Checks whether the client is authenticated.
         */
        bool loginCheck(SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Builds a JSON array describing the server's channel structure.
         */
        QJsonArray buildChannelsArray();
    };
}