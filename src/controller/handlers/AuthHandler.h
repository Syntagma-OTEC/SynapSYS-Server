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
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit AuthHandler(ServerContext& context);

        /**
         * @brief Tells a client what to derive a login credential with.
         *
         * Answered before login, for any name: one nobody has gets a salt
         * too, so the answer does not say whether an account exists. See
         * UserDatabase::loginSaltFor() and LoginCredential.h.
         *
         * @param peerIp The budget is per address.
         */
        void handleLoginSalt(const std::string& message, SocketType clientSocket, const QString& peerIp,
                             SecureLayer* secureLayer);

        /**
         * @brief Authenticates a client and, on success, pushes the user
         *        record, channel structure and MOTD, and registers the
         *        connection in ServerState.
         */
        bool handleLogin(const std::string& message, SocketType clientSocket, const QString& peerIp,
                         Client& client, SecureLayer* secureLayer);

        /**
         * @brief Logs a device back in with a resume token instead of its password.
         *
         * Answered on MAGIC_LOGIN_RESPONSE as a login is, with the next token.
         * One that is refused costs the address as a wrong password does; an
         * old one used again ends its chain and every session it opened. See
         * UserDatabase::resume().
         */
        bool handleResume(const std::string& message, SocketType clientSocket, const QString& peerIp,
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
        bool handleUpdate(const std::string& message, SocketType clientSocket,
                           Client& client, SecureLayer* secureLayer);

        /**
         * @brief Deletes the authenticated account, at its holder's request.
         *
         * Takes the current password, like every other request that cannot
         * be undone, and refuses the owner: ownership moves only from the
         * console, and a server must not be left without one. The payload
         * chooses whether the account's messages and its metadata go too;
         * see AccountDeletion.
         */
        void handleAccountDelete(const std::string& message, SocketType clientSocket,
                                 Client& client, SecureLayer* secureLayer);

        /**
         * @brief Issues a fresh set of backup codes for the authenticated account.
         *
         * Replaces every existing code, used or unused. The codes are made
         * on the device and never sent: the request carries their verifiers,
         * exactly as at registration, and takes the current password.
         *
         * The account is always the one on this connection; the request payload
         * carries no identity.
         */
        void handleBackupCodeRegenerate(const std::string& message, SocketType clientSocket,
                                         Client& client, SecureLayer* secureLayer);

        /**
         * @brief Stores a new recovery key and salt, and issues fresh backup codes.
         *
         * The client derives the keypair from a seed phrase it generated and
         * sends only the public half, as at registration. The current
         * password has to come with it: whoever holds the recovery key can
         * take the account, so a stolen session alone must not be enough.
         * Every existing backup code is replaced by the codes behind the
         * verifiers sent, in the same transaction as the key. The account is
         * the one on this connection.
         */
        void handleRecoveryProvision(const std::string& message, SocketType clientSocket,
                                     Client& client, SecureLayer* secureLayer);

        /**
         * @brief Returns the avatar images behind a list of content hashes.
         *
         * The roster carries a hash per user rather than the image, so a client
         * that has never seen one asks for it here and keeps it on disk
         * afterwards. Nothing is disclosed that the caller was not already
         * sent: the hashes come from a roster it received, and every logged-in
         * client receives the same roster. So the only check is requireLogin().
         *
         * At most kMaxAvatarRequest hashes per request, so one call cannot ask
         * the server to assemble every picture on it.
         */
        void handleAvatarRequest(const std::string& message, SocketType clientSocket,
                                  SecureLayer* secureLayer);
    private:
        /** @brief How a connection that proved its account goes on resuming it. */
        struct Resuming {
            QString chain;           ///< Its chain of resume tokens, or empty for none.
            QString token;           ///< The token to hand it, or empty for none.
            bool    started = false; ///< Whether this login started the chain.
        };

        /**
         * @brief Answers a login that has proved its account and makes the connection that account.
         *
         * Registered only if nothing was revoked meanwhile, or if the account,
         * and the chain it resumed, still stand once read again.
         *
         * @param storedUser The account, as read when it was proved.
         * @param epoch The revocation epoch read before it was proved.
         * @param resuming Its chain of resume tokens.
         * @return true if the connection is now the account's.
         */
        bool completeLogin(User storedUser, uint64_t epoch, const Resuming& resuming,
                           SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief How many sessions an account has now.
         * @param userId The account.
         * @return Its live connections.
         */
        int sessionsOf(uint64_t userId) const;

        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;

        /** @brief Hashes accepted in one MAGIC_AVATAR_REQUEST. */
        static constexpr int kMaxAvatarRequest = 64;

    /**
     * @brief Checks the current password behind an account-changing request.
     *
     * Throttled under the account's login key, and answered on @p responseMagic
     * when it fails, so the caller can simply return.
     *
     * @param currentPwd The transport hash the client sent.
     * @param clientSocket The connection.
     * @param client The logged-in client.
     * @param secureLayer Its session crypto.
     * @param responseMagic Where a refusal goes.
     * @return true if the password is right and the request may go on.
     */
    bool verifyCurrentPassword(const QString& currentPwd, SocketType clientSocket, Client& client,
                               SecureLayer* secureLayer, quint32 responseMagic);
    };

}