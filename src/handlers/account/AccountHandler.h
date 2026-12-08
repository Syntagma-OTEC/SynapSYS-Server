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

        /** @brief Starts a copy of the account's own data, with the current password, once a day; answers the ready one if there is one. */
        void handleDataExport(ClientRequest& r);

        /** @brief Sends the pictures behind hashes from a roster the client was sent, at most kMaxAvatarRequest. */
        void handleAvatarRequest(ClientRequest& r);

    private:
        /** @brief Hashes accepted in one Magic::AvatarRequest. */
        static constexpr int kMaxAvatarRequest = 64;

    public:
        static constexpr FrameSpec kFrames[] = {
            // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
            { Magic::Register,           Magic::RegisterResponse,           16 * KiB, Access::PreLogin            , on<&AccountHandler::handleRegister> },
            // Eight verifiers with their code and keyring wraps (48 KiB of base64), a recovery key, the password.
            { Magic::BackupRegenerate,  Magic::BackupRegenerateResponse,  96 * KiB, Access::DuringPasswordChange, on<&AccountHandler::handleBackupCodeRegenerate> },
            { Magic::RecoveryProvision, Magic::RecoveryProvisionResponse, 96 * KiB, Access::LoggedIn            , on<&AccountHandler::handleRecoveryProvision> },
            { Magic::AvatarRequest,     Magic::None,                      kAnyBody, Access::LoggedIn            , on<&AccountHandler::handleAvatarRequest> },
            { Magic::DataExport,        Magic::DataExportResponse,        4 * KiB,  Access::LoggedIn            , on<&AccountHandler::handleDataExport> },
        };
    };

}
