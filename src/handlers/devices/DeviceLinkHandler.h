/**
 * @file DeviceLinkHandler.h
 * @brief Linking a new device: a live relay between it and one of the account's linked devices.
 * @author SashexSRB
 *
 * A device the account's list does not hold waits (MAGIC_LINK_WAIT); a
 * linked device of the same account joins it (MAGIC_LINK_JOIN), and from
 * then on the two exchange opaque payloads through the server
 * (MAGIC_LINK_MSG) until either ends it (MAGIC_LINK_END). What they say is
 * sealed under a key they agree on from six words the person types on the
 * linked device; the server sees only sizes.
 *
 * Nothing is stored: one pending link per account, in memory, gone after ten
 * minutes unpaired, two hours paired, or when either connection ends. The
 * link succeeds when the linked device publishes a list with the new device
 * in it, and the server then ends it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QStringList>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_LINK_WAIT, _JOIN, _MSG and _END. */
    class DeviceLinkHandler : public FramesOf<DeviceLinkHandler> {
    public:
        using FramesOf::FramesOf;

        /**
         * @brief Opens the account's pending link from a device its list does not hold; ends an older one.
         * @param message {sid: 32 hex digits, platform: linux|windows|macos|other}.
         */
        void handleWait(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Pairs a linked device with its account's pending link; both are sent MAGIC_LINK_PAIRED.
         *
         * Five a hour per account, whether they pair or not.
         *
         * @param message {}.
         */
        void handleJoin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Relays one payload to the paired device, or passes on an acknowledgement.
         *
         * At most eight payloads unacknowledged each way; 192 KiB each, 4 GiB in all.
         *
         * @param message {payload: base64} or {ack: n}.
         */
        void handleMessage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Ends this connection's link; the other side is told.
         * @param message {reason?}.
         */
        void handleEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A device id; an account id; nothing; a reason; a link's id and platform.
            { MAGIC_LINK_WAIT, MAGIC_LINK_WAIT_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleWait> },
            { MAGIC_LINK_JOIN, MAGIC_LINK_JOIN_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleJoin> },
            { MAGIC_LINK_END,  0,                        4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleEnd> },
            // One payload of a device link: 192 KiB, in base64.
            { MAGIC_LINK_MSG,  0,                        260 * KiB, Access::LoggedIn, on<&DeviceLinkHandler::handleMessage> },
        };
    };

    /** @brief Ends whatever link a connection that is ending was part of; the other side is told. */
    void linkConnectionClosed(SocketType socket);

    /**
     * @brief Ends an account's pending link once a list holds its new device, or at once when @p listed is null.
     * @param userId The account.
     * @param listed The account's new list, or null to end it whatever it holds.
     * @param reason What both sides are told.
     */
    void endAccountLink(uint64_t userId, const QStringList* listed, const QString& reason);

}
