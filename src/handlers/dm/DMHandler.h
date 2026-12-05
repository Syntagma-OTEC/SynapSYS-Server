/**
 * @file DMHandler.h
 * @brief Direct-message key distribution, session lifecycle and relay.
 * @author SashexSRB
 *
 * The server stores and serves public key bundles, relays opaque ciphertext and queues it while the recipient
 * is offline. It never holds a session key and cannot decrypt anything passing through here.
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

        /** @brief Stores the DM identity keys while the account has no device list; reset: true wipes every device, ends other sessions, answers hello "first". */
        void handleDmIdentityUpload(ClientRequest& r);

        /** @brief Stores the signed prekey and one-time prekeys of the caller's device. */
        void handlePrekeyUpload(ClientRequest& r);

        /** @brief Serves another user's identity keys, signed by the server; rate limited per requester. */
        void handleDmIdentityRequest(ClientRequest& r);

        /** @brief Serves a signed, rate-limited prekey bundle, a part per listed device with a signed prekey and a one-time prekey spent; own: not this device. */
        void handlePrekeyBundleRequest(ClientRequest& r);

        /** @brief Relays a message to the recipient's and the sender's other devices; keys not for exactly the devices of its lists: DEVICES_CHANGED, nothing goes. */
        void handleDmMessageSend(ClientRequest& r);

        /** @brief Sets whether messages are held while this user is offline. */
        void handleDmMailboxPrefUpdate(ClientRequest& r);

        /** @brief Relays an opening DM request to the recipient. */
        void handleDmRequest(ClientRequest& r);

        /** @brief Relays an acceptance to whoever asked; no request left: MAGIC_ERROR NO_REQUEST; accepted already by another device of theirs: no answer. */
        void handleDmRequestAccept(ClientRequest& r);

        /** @brief Relays a refusal back to whoever asked. */
        void handleDmRequestReject(ClientRequest& r);

        /** @brief Tells the peer a conversation has been closed. */
        void handleDmSessionEnd(ClientRequest& r);

        /** @brief Relays an edited direct message, shaped as a send, to the same devices. */
        void handleDmMessageEdit(ClientRequest& r);

        /** @brief Blocks or unblocks someone for this account: answers the asker, then tells every session of the account. */
        void handleBlockSet(ClientRequest& r);

        /** @brief Once the connection is a linked device (called by ClientConnection): pushes the one-time-prekey count and drains both mailboxes. */
        void sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Deletes this device's mailbox rows up to the ids named ({messages, controls}); the next page goes once the last is acknowledged. No answer. */
        void handleDmMailboxAck(ClientRequest& r);

    private:
        /**
         * @brief Delivers a control message to one device live, or queues it for that device's next login.
         * @p kind: mailbox kind, picks the magic on delivery. @p alwaysHold: held whatever the mailbox switch says, for the sender's own devices.
         */
        void relayOrQueueDmControl(uint64_t toUserId, const QString& toDeviceId, uint64_t fromUserId,
                                   const QString& fromDeviceId, const QString& kind, quint32 liveMagic,
                                   const QJsonObject& relayPayload, bool alwaysHold = false);

        /** @brief A send or an edit (@p edit: carries messageId, goes through the control mailbox): validated, then to each device. */
        void relayMessage(ClientRequest& r, bool edit);

        /** @brief Sends the next page of the mailbox, if the last one is acknowledged. */
        void sendNextMailboxPage(SocketType clientSocket, SecureLayer* secureLayer);

        /** @brief Whether @p userId's DM identity key signed this prekey for this server and device; false with no identity on file yet. */
        bool signedPrekeyIsValid(uint64_t userId, const QString& deviceId, qint64 keyId, const QString& publicKey,
                                 const QString& signature) const;

        /** @brief This connection's login delivery, or null before one began; only the one worker serving the connection touches it. */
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
            // Two row ids.
            { MAGIC_DM_MAILBOX_ACK,         0,                              4 * KiB,   Access::LoggedIn, on<&DMHandler::handleDmMailboxAck>, Remote::Refused },
        };
    };

}
