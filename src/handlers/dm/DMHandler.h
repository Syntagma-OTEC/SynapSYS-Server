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

#include "src/handlers/base/FrameHandler.h"

#include <QJsonObject>
#include <memory>
#include <QString>
#include <QtGlobal>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief What a login's mailbox delivery has sent and had acknowledged; see DMHandler.cpp. */
    struct MailboxDrain;

    /** @brief Handles every DM-related request. */
    class DMHandler : public FramesOf<DMHandler> {
    public:
        using FramesOf::FramesOf;

        ~DMHandler();

        // --- Key distribution --------------------------------------------------

        /**
         * @brief Stores the caller's long-term DM identity public keys.
         *
         * Only while the account has no device list, or with reset: true
         * (Start over), which also deletes the list and everything of every
         * device, ends the account's other connections and answers with
         * MAGIC_DEVICE_HELLO_RESPONSE in state "first".
         *
         * @param message      Decrypted request body: {publicKey, signPublicKey, reset?}.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Stores the signed prekey and one-time prekeys of the caller's device.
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
         * @brief Serves an account's prekey bundle: one part per listed device
         *        with a signed prekey, each consuming one one-time prekey.
         *
         * Signed by the server and rate limited per requester. The caller's
         * own account comes without the caller's device.
         * @param message      Decrypted request body.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to reply.
         */
        void handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Message relay -----------------------------------------------------

        /**
         * @brief Relays a message to each of the recipient's devices and the
         *        sender's other devices, live or mailboxed per device.
         *
         * Its keys must name exactly the devices that can read it, at the
         * lists it was made for; otherwise DEVICES_CHANGED and nothing goes.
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
         *
         * No request left (canceled, or the requester gone): MAGIC_ERROR {error: NO_REQUEST, toUserId} (protocol 62).
         * A pair accepted already (by another device of the same person): no answer.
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
         * @brief Relays an edited direct message, shaped as a send, to the same devices.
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
         * @brief Called once the connection is a linked device: pushes the
         *        device's remaining one-time-prekey count and drains its two
         *        offline mailboxes.
         *
         * Invoked directly by ClientConnection after a linked
         * MAGIC_DEVICE_HELLO, or the first list, rather than dispatched from a
         * magic value of its own.
         *
         * @param clientSocket Socket to push to.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to send.
         */
        void sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Deletes the mailbox rows the client says it has handled.
         *
         * Only this device's rows up to the ids named, and the next page of a
         * login's delivery goes out once the one before has been acknowledged.
         * Nothing answers it.
         *
         * @param message      Decrypted request body: {messages, controls}, decimal ids as strings, either optional.
         * @param clientSocket Socket the request arrived on.
         * @param client       This connection's client record.
         * @param secureLayer  Session crypto, used to send the next page.
         */
        void handleDmMailboxAck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /**
         * @brief Delivers a control message to one device live, or queues it
         *        for that device's next login.
         *
         * Shared by the session-lifecycle handlers and edits.
         *
         * @param toUserId      Recipient.
         * @param toDeviceId    The recipient's device.
         * @param fromUserId    Sender.
         * @param fromDeviceId  The sender's device.
         * @param kind          Mailbox kind, used to pick a magic on delivery.
         * @param liveMagic     Magic to use when the device is online.
         * @param relayPayload  Body to deliver.
         * @param alwaysHold    Held whatever the recipient's mailbox switch says: for the sender's own devices.
         */
        void relayOrQueueDmControl(uint64_t toUserId, const QString& toDeviceId, uint64_t fromUserId,
                                   const QString& fromDeviceId, const QString& kind, quint32 liveMagic,
                                   const QJsonObject& relayPayload, bool alwaysHold = false);

        /**
         * @brief A send or an edit: validated, then to each device.
         * @param edit Whether it is an edit, which carries messageId and goes through the control mailbox.
         */
        void relayMessage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool edit);

        /**
         * @brief Sends the next page of the mailbox, if the last one is acknowledged.
         * @param clientSocket Socket to push to.
         * @param secureLayer  Session crypto, used to send.
         */
        void sendNextMailboxPage(SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Whether @p userId's DM identity key signed this prekey for this server and device.
         * @param userId     The uploader.
         * @param deviceId   The uploading device.
         * @param keyId      The signed prekey's id.
         * @param publicKey  The signed prekey, base64.
         * @param signature  The signature over signedPrekeyMessage(), base64.
         * @return False also when the account has no DM identity on file yet.
         */
        bool signedPrekeyIsValid(uint64_t userId, const QString& deviceId, qint64 keyId, const QString& publicKey,
                                 const QString& signature) const;

        /** @brief Shared server context: state, user DB, message handler, services. */

        /**
         * @brief This connection's login delivery, or null before one began.
         *
         * One worker serves a connection at a time, so only that worker
         * touches it.
         */
        std::shared_ptr<MailboxDrain> drain_;

        /** @brief The highest ids this connection has acknowledged: an id only ever goes up. */
        quint64 ackedMessages_ = 0;
        quint64 ackedControls_ = 0;

    public:
        static constexpr FrameSpec kFrames[] = {
            { MAGIC_DM_KEY_UPLOAD,          0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmIdentityUpload>, Remote::Refused },
            { MAGIC_PREKEY_UPLOAD,          0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handlePrekeyUpload>, Remote::Refused },
            { MAGIC_DM_IDENTITY_REQUEST,    MAGIC_DM_IDENTITY_RESPONSE,     kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmIdentityRequest>, Remote::Taken },
            { MAGIC_PREKEY_BUNDLE_REQUEST,  MAGIC_PREKEY_BUNDLE_RESPONSE,   kAnyBody,  Access::LoggedIn, on<&DMHandler::handlePrekeyBundleRequest>, Remote::Taken },
            { MAGIC_DM_MAILBOX_PREF_UPDATE, 0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmMailboxPrefUpdate>, Remote::Refused },
            { MAGIC_DM_REQUEST,             0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmRequest>, Remote::Taken },
            { MAGIC_DM_REQUEST_ACCEPT,      0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmRequestAccept>, Remote::Taken },
            { MAGIC_DM_REQUEST_REJECT,      0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmRequestReject>, Remote::Taken },
            { MAGIC_BLOCK_SET,              MAGIC_BLOCK_SET_RESPONSE,       kAnyBody,  Access::LoggedIn, on<&DMHandler::handleBlockSet>, Remote::Taken },
            { MAGIC_DM_SESSION_END,         0,                              kAnyBody,  Access::LoggedIn, on<&DMHandler::handleDmSessionEnd>, Remote::Taken },
            // A body of up to 96 KiB, in base64, and a sealed key for each of up to eleven devices.
            { MAGIC_DM_MESSAGE_SEND,        MAGIC_DM_MESSAGE_SEND_RESPONSE, 160 * KiB, Access::LoggedIn, on<&DMHandler::handleDmMessageSend>, Remote::Taken },
            { MAGIC_DM_MESSAGE_EDIT,        MAGIC_DM_MESSAGE_SEND_RESPONSE, 160 * KiB, Access::LoggedIn, on<&DMHandler::handleDmMessageEdit>, Remote::Taken },
            // A message id and an emoji; two row ids.
            { MAGIC_DM_MAILBOX_ACK,         0,                              4 * KiB,   Access::LoggedIn, on<&DMHandler::handleDmMailboxAck>, Remote::Refused },
        };
    };

}
