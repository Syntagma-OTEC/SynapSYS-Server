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
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit DMHandler(ServerContext& context);

        // --- Key distribution --------------------------------------------------

        /**
         * @brief Stores the caller's long-term DM identity public keys.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Stores the caller's signed prekey and one-time prekeys.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Serves another user's identity keys, signed by the server.
         *
         * Rate limited per requester.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Serves another user's prekey bundle, consuming one one-time
         *        prekey.
         *
         * Signed by the server and rate limited per requester.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Message relay -----------------------------------------------------

        /**
         * @brief Relays ciphertext to the recipient, or mailboxes it.
         *
         * The ratchet header is carried through unchanged; the server cannot
         * read the message and the recipient cannot decrypt without it.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Sets whether messages are held while this user is offline.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Session lifecycle -------------------------------------------------

        /**
         * @brief Relays an opening DM request to the recipient.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Relays an acceptance back to whoever asked.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Relays a refusal back to whoever asked.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Tells the peer a conversation has been closed.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Relays an edited direct message, ratchet header included.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief MAGIC_BLOCK_SET: blocks or unblocks someone for this account.
         *
         * Answers the asking session, then tells every session of the
         * account, which hide that person or show them again.
         *
         * @param message      Decrypted request body: {userId, blocked}.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleBlockSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Called once after a successful login: pushes the remaining
         *        one-time-prekey count and drains both offline mailboxes.
         *
         * Invoked directly by ClientController once login succeeds, rather
         * than dispatched from a magic value of its own.
         *
         * @param clientSocket Socket to push to.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to send.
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
         *
         * @param toUserId      Recipient.
         * @param fromUserId    Sender.
         * @param kind          Mailbox kind, used to pick a magic on delivery.
         * @param liveMagic     Magic to use when the recipient is online.
         * @param relayPayload  Body to deliver.
         */
        void relayOrQueueDmControl(uint64_t toUserId, uint64_t fromUserId,
                                    const QString& kind, quint32 liveMagic,
                                    const QJsonObject& relayPayload);

        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;
    };

}
