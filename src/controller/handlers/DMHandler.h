/**
 * @file DMHandler.h
 * @brief Direct-message key distribution, session lifecycle and relay.
 * @author SashexSRB
 *
 * Extracted from CommandController - the largest of the five clusters, and
 * the most cohesive: every handler here deals with material the server
 * forwards but cannot read.
 *
 * The server's role in DMs is deliberately narrow. It stores and serves public
 * key bundles, relays opaque ciphertext, and queues that ciphertext when the
 * recipient is offline. It never holds a session key and cannot decrypt
 * anything passing through here.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <QJsonObject>
#include <QString>
#include <QtGlobal>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class DMHandler
     * @brief Handles every DM-related request.
     */
    class DMHandler {
    public:
        explicit DMHandler(ServerContext& context);

        // --- Key distribution --------------------------------------------------

        /** @brief Stores the caller's long-term DM identity public keys. */
        void handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Stores the caller's signed prekey and a batch of one-time prekeys. */
        void handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Serves another user's identity keys, signed by the server. Rate limited. */
        void handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Serves another user's full prekey bundle, consuming one
         *        one-time prekey. Signed by the server and rate limited.
         */
        void handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Message relay -----------------------------------------------------

        /** @brief Relays ciphertext to the recipient, or queues it if they are offline. */
        void handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Sets whether this user accepts mailboxed messages while offline. */
        void handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Session lifecycle -------------------------------------------------

        void handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        void handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleDmMessageDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Called once after a successful login: pushes the remaining
         *        one-time-prekey count and drains both offline mailboxes.
         *
         * Invoked by ClientController rather than dispatched from a magic
         * value, so CommandController keeps a forwarder for it.
         */
        void sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /**
         * @brief Delivers a control message live, or queues it for the
         *        recipient's next login.
         *
         * Shared by the four session-lifecycle handlers and the two edit/delete
         * handlers. Private here; it was public on CommandController but had no
         * callers outside it.
         */
        void relayOrQueueDmControl(uint64_t toUserId, uint64_t fromUserId,
                                    const QString& kind, quint32 liveMagic,
                                    const QJsonObject& relayPayload);

        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;
    };

}
