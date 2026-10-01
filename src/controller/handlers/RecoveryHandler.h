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

#include "../../model/ServerContext.h"

#include <QHash>
#include <QString>
#include <string>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class RecoveryHandler
     * @brief Handles the two account-recovery flows.
     */
    class RecoveryHandler {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit RecoveryHandler(ServerContext& context);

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

        /**
         * @brief Consumes a single-use backup code and sets a new password.
         *
         * By the code's verifier, or by one of the codes the server made
         * itself before there were verifiers.
         */
        void handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer);

    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;

        /**
         * @brief Outstanding challenges, keyed by account ID.
         *
         * In memory only and never persisted, so a server restart invalidates
         * any recovery in flight - which is the safe direction to fail.
         */
        QHash<QString, QString> pendingChallenges;
    };

}
