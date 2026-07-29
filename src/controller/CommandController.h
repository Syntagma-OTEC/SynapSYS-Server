/**
 * @file CommandController.h
 * @author SashexSRB
 */

#pragma once

#include "MessageController.h"
#include "../services/UserDatabase.h"
#include "../services/InviteCodeService.h"
#include "ClientController.h"

using synapsys::controller::MessageController;
using synapsys::services::UserDatabase;
using synapsys::services::InviteCodeService;
using synapsys::model::Client;

namespace synapsys::controller {
    /**
     * @brief Alias for socket descriptor type.
     */
    using SocketType = int;

    /**
     * @class CommandController
     * @brief Processes incoming client commands and dispatches them to the appropriate server logic.
     *
     * This class handles protocol-level commands such as user registration,
     * authentication, chat messaging, channel updates, and history retrieval.
     * It interacts with the server state, user database, and message handler
     * to perform these operations.
     */
    class CommandController {
    public:
        /**
         * @brief Constructs a CommandController instance.
         *
         * @param ctx Reference to the global server state.
         * @param db Reference to the user database used for authentication and account storage.
         * @param handler Reference to the message handler responsible for message storage and delivery.
         */
        CommandController(ServerState& ctx, UserDatabase& db, MessageController& handler, const ServerServices& services);

        /**
         * @brief Handles a user registration request.
         *
         * Parses the incoming registration message, validates the input,
         * and creates a new user entry in the database if valid.
         *
         * @param message Raw command message received from the client.
         * @param clientSocket Socket of the requesting client.
         * @param peerIp IP Address of the client
         * @param secureLayer Optional secure communication layer used for encrypted responses.
         */
        void handleRegister(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);

        /**
         * @brief Handles a user login request.
         *
         * Verifies user credentials and updates the client state if authentication succeeds.
         *
         * @param message Raw login command message.
         * @param clientSocket Socket of the client attempting to log in.
         * @param client Reference to the client structure associated with the connection.
         * @param secureLayer Optional secure communication layer used for encrypted responses.
         */
        void handleLogin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Handles an incoming chat message from a client.
         *
         * Validates login status, processes the message, and distributes it
         * to other connected clients or stores it via the MessageHandler.
         *
         * @param message Raw chat message received from the client.
         * @param clientSocket Socket of the sending client.
         * @param secureLayer Optional secure communication layer used for encrypted communication.
         */
        void handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Handles client update requests.
         *
         * This may include username changes, profile updates, or other
         * client-side state modifications depending on protocol implementation.
         *
         * @param message Raw update command message.
         * @param clientSocket Socket of the client requesting the update.
         * @param client Reference to the client object being updated.
         * @param secureLayer Optional secure communication layer.
         */
        void handleUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Handles channel structure update requests.
         *
         * Sends the current channel/category structure to the client.
         *
         * @param message Raw request message.
         * @param clientSocket Socket of the requesting client.
         * @param secureLayer Optional secure communication layer.
         */
        void handleChannelUpdates(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles requests for message history.
         *
         * Retrieves stored messages for a channel and sends them to the client.
         *
         * @param message Raw history request message containing channel information.
         * @param clientSocket Socket of the requesting client.
         * @param secureLayer Optional secure communication layer.
         */
        void handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        void handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);
        void handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles an account recovery challenge request.
         *
         * Looks up the account, generates a random challenge, sends it to the client
         */
        void handleRecoveryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles recovery verification
         *
         * Verifies the signed challenge, resets the password if valid
         */
        void handleRecoveryVerify(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles backup code recovery requests.
         *        Verifies the code, consumes it, resets password if valid.
         */
        void handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Handles an administrator user-management action
         *        (promote, demote, kick, ban, unban, delete).
         */
        void handleUserManagementAction(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        void handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping);
    private:
        /** @brief Global server state (clients, sockets, runtime flags). */
        ServerState& context;
        /** @brief Database interface for user management. */
        UserDatabase& userDb;
        /** @brief Handles storage and distribution of chat messages. */
        MessageController& messageHandler;

        QHash<QString, QString> pendingChallenges;

        /**
         * @brief Checks whether the client is authenticated.
         *
         * If the client is not logged in, an error response may be sent.
         *
         * @param clientSocket Socket of the client to verify.
         * @param secureLayer Optional secure communication layer.
         * @retval true User authenticated.
         * @retval false User not authenticated.
         */
        bool loginCheck(SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Builds a JSON array describing the server's channel structure.
         *
         * The returned structure includes categories and their associated channels.
         *
         * @return QJsonArray containing the channel hierarchy.
         */
        QJsonArray buildChannelsArray();

        const ServerServices& services;
    };
}

