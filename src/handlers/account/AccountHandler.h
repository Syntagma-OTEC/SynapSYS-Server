/** @file AccountHandler.h @brief The account itself: made with an invite, changed, deleted, its backup codes and its recovery. */
#pragma once

#include "src/handlers/base/FrameHandler.h"

namespace synapsys::controller {

    /** @brief Handles an account's creation and self-service; the account is always the connection's, never one the payload names. */
    class AccountHandler : public FramesOf<AccountHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Consumes an invite code and creates an account; invite guesses are budgeted per address. */
        void handleRegister(ClientRequest& r);

        /** @brief Updates the account's name, pictures, card or password. @return Whether something changed. */
        bool handleUpdate(ClientRequest& r);

        /** @brief Deletes the account with the current password; never the owner's. The payload chooses what goes with it. */
        void handleAccountDelete(ClientRequest& r);

        /** @brief Replaces every backup code with the ones behind the verifiers sent, with the current password. */
        void handleBackupCodeRegenerate(ClientRequest& r);

        /** @brief Stores a new recovery key and fresh backup codes in one write, with the current password. */
        void handleRecoveryProvision(ClientRequest& r);

        /** @brief Sends the pictures behind hashes from a roster the client was sent, at most kMaxAvatarRequest. */
        void handleAvatarRequest(ClientRequest& r);

    private:
        /** @brief Hashes accepted in one MAGIC_AVATAR_REQUEST. */
        static constexpr int kMaxAvatarRequest = 64;

    public:
        static constexpr FrameSpec kFrames[] = {
            // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
            { MAGIC_REGISTER,           MAGIC_REGISTER_RESPONSE,           16 * KiB, Access::PreLogin            , on<&AccountHandler::handleRegister> },
            // Eight verifiers with their code and keyring wraps (48 KiB of base64), a recovery key, the password.
            { MAGIC_BACKUP_REGENERATE,  MAGIC_BACKUP_REGENERATE_RESPONSE,  96 * KiB, Access::DuringPasswordChange, on<&AccountHandler::handleBackupCodeRegenerate> },
            { MAGIC_RECOVERY_PROVISION, MAGIC_RECOVERY_PROVISION_RESPONSE, 96 * KiB, Access::LoggedIn            , on<&AccountHandler::handleRecoveryProvision> },
            { MAGIC_AVATAR_REQUEST,     0,                                 kAnyBody, Access::LoggedIn            , on<&AccountHandler::handleAvatarRequest> },
        };
    };

}
