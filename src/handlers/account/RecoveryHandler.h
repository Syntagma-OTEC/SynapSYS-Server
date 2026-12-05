/**
 * @file RecoveryHandler.h
 * @brief Account recovery: seed-phrase challenge/response and backup codes.
 * @author SashexSRB
 *
 * Every handler runs before authentication, as a user recovering an account cannot log in.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QHash>
#include <QString>
#include <string>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    /** @brief Handles the two account-recovery flows. */
    class RecoveryHandler : public FramesOf<RecoveryHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Issues a random challenge for an account ID holding a recovery key. */
        void handleRecoveryRequest(ClientRequest& r);

        /** @brief Verifies a signed challenge (auth::recoveryMessage(): its own domain, this server's key, the account, new credential and salt) and sets the password. */
        void handleRecoveryVerify(ClientRequest& r);

        /** @brief Consumes a single-use backup code, by its verifier, and sets a new password. */
        void handleBackupCodeRecovery(ClientRequest& r);

    private:
        /** @brief Outstanding challenges by account ID; memory only, so a restart voids any recovery in flight, the safe way to fail. */
        QHash<QString, QString> pendingChallenges;

    public:
        static constexpr FrameSpec kFrames[] = {
            // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
            { MAGIC_RECOVERY_REQUEST, MAGIC_RECOVERY_RESPONSE,        16 * KiB, Access::PreLogin, on<&RecoveryHandler::handleRecoveryRequest> },
            { MAGIC_RECOVERY_VERIFY,  MAGIC_RECOVERY_RESPONSE,        16 * KiB, Access::PreLogin, on<&RecoveryHandler::handleRecoveryVerify> },
            { MAGIC_BACKUP_RECOVERY,  MAGIC_BACKUP_RECOVERY_RESPONSE, 16 * KiB, Access::PreLogin, on<&RecoveryHandler::handleBackupCodeRecovery> },
        };
    };

}
