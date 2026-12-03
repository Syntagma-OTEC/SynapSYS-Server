/** @file AuthHandler.h @brief Signing in: the login salt, a login, a resumed login, and the Apoptosis Code. */
#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QJsonObject>
#include <QString>
#include <functional>
#include <optional>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Handles how an account is signed in to. */
    class AuthHandler : public FramesOf<AuthHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Tells a client what to derive its credential with: a salt for any name, so the answer never says whether an account exists. */
        void handleLoginSalt(ClientRequest& r);

        /** @brief Authenticates a connection and makes it the account. @return Whether it is now the account's. */
        bool handleLogin(ClientRequest& r);

        /** @brief Logs a device back in with a resume token; a token used again ends its chain and its sessions. @return As handleLogin(). */
        bool handleResume(ClientRequest& r);

        /** @brief Sets the account's Apoptosis Code with the current password; never the password itself. */
        void handleApoptosisSet(ClientRequest& r);

        /** @brief Removes the extra sign-in a used code left, with the current password. */
        void handleApoptosisRemove(ClientRequest& r);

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
            std::optional<UserDatabase::ApoptosisSlot> slotAfter; ///< The code slot as the erase leaves it; the answer is made from it.
            std::function<bool()> erase; ///< The erase, run after the answer and before registration; false withdraws the login.
        };

        /** @brief Answers a proved login and registers the connection, only if nothing was revoked meanwhile. @return Whether it is the account's. */
        bool completeLogin(User storedUser, uint64_t epoch, const Resuming& resuming, const Proof& proof, ClientRequest& r);

        /** @brief Erases what this server holds of an account whose code was typed, safe to run again. @return false withdraws the login. */
        bool eraseForApoptosis(uint64_t userId, const UserDatabase::ErasedProfile& profile);

        /** @brief What a session is told of its account's code: one that came in with it learns what it would have before. */
        static QJsonObject apoptosisJson(const UserDatabase::ApoptosisSlot& slot, bool viaCode);

        /** @return The account's live connections. */
        int sessionsOf(uint64_t userId) const;

    public:
        static constexpr FrameSpec kFrames[] = {
            { MAGIC_LOGIN_SALT,         MAGIC_LOGIN_SALT_RESPONSE,         16 * KiB, Access::PreLogin            , on<&AuthHandler::handleLoginSalt> },
            // Two credentials and a flag.
            { MAGIC_APOPTOSIS_SET,      MAGIC_APOPTOSIS_SET_RESPONSE,      4 * KiB,  Access::LoggedIn            , on<&AuthHandler::handleApoptosisSet> },
            { MAGIC_APOPTOSIS_REMOVE,   MAGIC_APOPTOSIS_REMOVE_RESPONSE,   4 * KiB,  Access::LoggedIn            , on<&AuthHandler::handleApoptosisRemove> },
        };
    };

}
