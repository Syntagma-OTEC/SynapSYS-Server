/**
* @file RecoveryHandler.h
 * @brief Account recovery: seed-phrase challenge/response and backup codes.
 * @author SashexSRB
 *
 * Extracted from CommandController, which had grown to 1325 lines across five
 * unrelated request clusters.
 *
 * Every handler here runs BEFORE authentication - by definition, a user
 * recovering an account cannot log in - so none of them calls loginCheck().
 * That also makes this the only cluster with private state of its own:
 * pendingChallenges lives and dies here.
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
        void handleRecoveryRequest(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);

        /**
         * @brief Verifies a signed challenge and, if valid, sets a new password.
         *
         * What is signed is synapsys::auth::recoveryMessage(): the challenge
         * under a domain of its own, with this server's identity key, the
         * account and the new credential and salt.
         */
        void handleRecoveryVerify(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);

        /** @brief Consumes a single-use backup code, by its verifier, and sets a new password. */
        void handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);

    private:
        /** @brief Shared server context: state, user DB, message handler, services. */

        /**
         * @brief Outstanding challenges, keyed by account ID.
         *
         * In memory only and never persisted, so a server restart invalidates
         * any recovery in flight - which is the safe direction to fail.
         */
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
