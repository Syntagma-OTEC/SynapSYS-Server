/**
 * @file AuthHandler.h
 * @brief Login, registration and profile/password updates.
 * @author SashexSRB
 *
 * Extracted from CommandController. Login and registration run before the
 * client is authenticated; handleUpdate does not, and guards with
 * requireLogin().
 *
 * buildChannelsArray() did not come along - it was a one-line wrapper around
 * ctx.messageController.returnChannelStructure() whose only caller was
 * handleLogin, so the call is now direct.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <QString>
#include <QStringList>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class AuthHandler
     * @brief Handles account entry and account self-service.
     */
    class AuthHandler {
    public:
        explicit AuthHandler(ServerContext& context);

        /**
         * @brief Authenticates a client and, on success, pushes the user
         *        record, channel structure and MOTD, and registers the
         *        connection in ServerState.
         */
        void handleLogin(const std::string& message, SocketType clientSocket,
                          Client& client, SecureLayer* secureLayer);

        /**
         * @brief Consumes an invite code and creates an account.
         *
         * @param peerIp Used to rate-limit invite guessing per source address.
         */
        void handleRegister(const std::string& message, SocketType clientSocket,
                             const QString& peerIp, SecureLayer* secureLayer);

        /**
         * @brief Updates the authenticated account's username, avatar or password.
         *
         * The account updated is always the one on this connection; the request
         * payload is not consulted for identity.
         */
        void handleUpdate(const std::string& message, SocketType clientSocket,
                           Client& client, SecureLayer* secureLayer);

        /**
         * @brief Issues a fresh set of backup codes for the authenticated account.
         *
         * Replaces every existing code, used or unused. The plaintext set is
         * returned to the caller once and never again - only Argon2 hashes are
         * stored, exactly as at registration.
         *
         * The account is always the one on this connection; the request payload
         * carries no identity.
         */
        void handleBackupCodeRegenerate(const std::string& message, SocketType clientSocket,
                                         Client& client, SecureLayer* secureLayer);
    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;

        /**
         * @brief Generates a fresh set of backup codes.
         *
         * @param plainOut  Receives the codes to show the user once.
         * @param hashedOut Receives the Argon2 hashes to store.
         * @return false if hashing failed, in which case neither list is usable.
         *
         * Shared by registration and regeneration so the two cannot drift - the
         * alphabet, length and count are security-relevant and were previously
         * inline in handleRegister.
         */
        static bool generateBackupCodes(QStringList& plainOut, QStringList& hashedOut);
    };

}