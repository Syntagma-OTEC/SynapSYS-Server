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

#include "src/handlers/base/FrameHandler.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <functional>
#include <optional>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Handles account entry and account self-service. */
    class AuthHandler : public FramesOf<AuthHandler> {
    public:
        using FramesOf::FramesOf;

        /**
         * @brief Tells a client what to derive a login credential with.
         *
         * Answered before login, for any name: one nobody has gets a salt
         * too, so the answer does not say whether an account exists. See
         * UserDatabase::loginSaltFor() and LoginCredential.h.
         *
         * @param peerIp The budget is per address.
         * @param client The connection, which keeps any proof of work its next login is asked for.
         */
        void handleLoginSalt(const std::string& message, SocketType clientSocket, const QString& peerIp,
                             Client& client, SecureLayer* secureLayer);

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
         * @brief Sets the account's Apoptosis Code, replacing what the slot held.
         *
         * Takes the current password, as everything that changes how the
         * account is signed in to does, and the new code's credential, which
         * must not be the password's. A used code's extra sign-in goes with
         * it. Codes are set whether or not the server has them armed.
         */
        void handleApoptosisSet(const std::string& message, SocketType clientSocket,
                                Client& client, SecureLayer* secureLayer);

        /** @brief Removes the extra sign-in a used code left, with the current password. */
        void handleApoptosisRemove(const std::string& message, SocketType clientSocket,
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

        /** @brief How a login proved its account, beyond which account it was. */
        struct Proof {
            bool password = false; ///< With a password or code typed now, not a resume token.
            bool viaCode = false; ///< With the account's Apoptosis Code, a used one included.
            bool erased  = false; ///< And the code is erasing the account's data, as the answer says.

            /** @brief The account's code slot as the erase leaves it; the answer is made from it, as the erase is not done yet. */
            std::optional<UserDatabase::ApoptosisSlot> slotAfter;

            /**
             * @brief The erase itself, run once the answer has gone out and before the connection becomes the account.
             *
             * The answer to a login does not wait for it, so how long an
             * erase takes is not what the time to answer shows. false
             * withdraws the login, the code still armed.
             */
            std::function<bool()> erase;
        };

        /**
         * @brief Answers a login that has proved its account and makes the connection that account.
         *
         * Registered only if nothing was revoked meanwhile, or if the account,
         * and the chain it resumed, still stand once read again. A login that
         * erases the account (see Proof::erase) does it between the answer and
         * the registration, so nothing the connection sends is read as the
         * account's before it is done.
         *
         * @param storedUser The account, as read when it was proved.
         * @param epoch The revocation epoch read before it was proved.
         * @param resuming Its chain of resume tokens.
         * @param proof How it was proved.
         * @return true if the connection is now the account's.
         */
        bool completeLogin(User storedUser, uint64_t epoch, const Resuming& resuming, const Proof& proof,
                           SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Erases what this server holds of an account whose Apoptosis Code was just typed.
         *
         * Its channel messages and files, hard deleted whatever the server's
         * delete mode; then, in one transaction, its profile, DM keys,
         * mailboxes, conversations, blocks, resume chains and its name in
         * the audit log; the code itself becomes an extra sign-in last. The
         * username, password, recovery, roles and memberships stay. Safe to
         * run again after a failure part-way: the code stays armed until the
         * end. The channels that lost messages are told so a few seconds
         * apart, at random, so the moment of the erase is not one every
         * member's client shows at once. Its other sessions are ended by the
         * caller, before.
         *
         * @param userId The account.
         * @param profile What its profile becomes, and the resume chain to keep.
         * @return false if the account could not be erased; the login is then withdrawn.
         */
        bool eraseForApoptosis(uint64_t userId, const UserDatabase::ErasedProfile& profile);

        /**
         * @brief What a session is told of its account's Apoptosis Code.
         *
         * A session that came in with the code is told what it would have been
         * told before the code was used: whoever made someone type it learns
         * nothing from the settings either.
         */
        static QJsonObject apoptosisJson(const UserDatabase::ApoptosisSlot& slot, bool viaCode);

        /** @brief How many sessions an account has now. @return Its live connections. */
        int sessionsOf(uint64_t userId) const;

        /** @brief Shared server context: state, user DB, message handler, services. */

        /** @brief Hashes accepted in one MAGIC_AVATAR_REQUEST. */
        static constexpr int kMaxAvatarRequest = 64;

    /**
     * @brief Checks the current password behind an account-changing request.
     *
     * Throttled under the account's login key, and answered on @p responseMagic
     * when it fails, so the caller can simply return.
     *
     * @param request The request: its "current" credential, and "currentLegacy" beside it
     *        while the account may still hold a hash from before protocol 53.
     * @param clientSocket The connection.
     * @param client The logged-in client.
     * @param secureLayer Its session crypto.
     * @param responseMagic Where a refusal goes.
     * @return true if the password is right and the request may go on.
     */
    bool verifyCurrentPassword(const QJsonObject& request, SocketType clientSocket, Client& client,
                               SecureLayer* secureLayer, quint32 responseMagic);

    /**
     * @brief Spends one of the account's password-operation budget.
     *
     * Counts a correct password too, which the login limiter does not: a
     * member sending valid verifiers in a loop would otherwise keep the hash
     * slots busy. Answered on @p responseMagic when the budget is empty.
     *
     * @param client The logged-in client.
     * @param clientSocket The connection.
     * @param secureLayer Its session crypto.
     * @param responseMagic Where a refusal goes.
     * @return false if the budget is empty and the request must stop.
     */
    bool spendPasswordOp(const Client& client, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic);

    public:
        static constexpr FrameSpec kFrames[] = {
            // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
            { MAGIC_REGISTER,           MAGIC_REGISTER_RESPONSE,           16 * KiB, Access::PreLogin            , on<&AuthHandler::handleRegister> },
            { MAGIC_LOGIN_SALT,         MAGIC_LOGIN_SALT_RESPONSE,         16 * KiB, Access::PreLogin            , on<&AuthHandler::handleLoginSalt> },
            // Eight verifiers with their code and keyring wraps (48 KiB of base64), a recovery key, the password.
            { MAGIC_BACKUP_REGENERATE,  MAGIC_BACKUP_REGENERATE_RESPONSE,  96 * KiB, Access::DuringPasswordChange, on<&AuthHandler::handleBackupCodeRegenerate> },
            { MAGIC_RECOVERY_PROVISION, MAGIC_RECOVERY_PROVISION_RESPONSE, 96 * KiB, Access::LoggedIn            , on<&AuthHandler::handleRecoveryProvision> },
            // Two credentials and a flag.
            { MAGIC_APOPTOSIS_SET,      MAGIC_APOPTOSIS_SET_RESPONSE,      4 * KiB,  Access::LoggedIn            , on<&AuthHandler::handleApoptosisSet> },
            { MAGIC_APOPTOSIS_REMOVE,   MAGIC_APOPTOSIS_REMOVE_RESPONSE,   4 * KiB,  Access::LoggedIn            , on<&AuthHandler::handleApoptosisRemove> },
            { MAGIC_AVATAR_REQUEST,     0,                                 kAnyBody, Access::LoggedIn            , on<&AuthHandler::handleAvatarRequest> },
        };
    };

}