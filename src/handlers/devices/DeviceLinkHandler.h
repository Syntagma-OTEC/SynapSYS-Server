/**
 * @file DeviceLinkHandler.h
 * @brief Linking a new device: a live relay between it and one of the account's linked devices.
 * @author SashexSRB
 *
 * Payloads are sealed under a key agreed from six words typed on the linked device; the server sees only sizes.
 * Nothing is stored: one link per account in memory, gone after ten minutes unpaired, two hours paired, when
 * either connection ends, or once a published list holds the new device.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QStringList>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_LINK_WAIT, _JOIN, _MSG and _END. */
    class DeviceLinkHandler : public FramesOf<DeviceLinkHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Opens the account's pending link {sid, platform} from a device its list does not hold; ends an older one. */
        void handleWait(ClientRequest& r);

        /** @brief Pairs a linked device with its account's pending link, five tries an hour; both are sent MAGIC_LINK_PAIRED. */
        void handleJoin(ClientRequest& r);

        /** @brief Relays one {payload} or {ack} to the paired device: eight unacknowledged each way, 192 KiB each, 4 GiB in all. */
        void handleMessage(ClientRequest& r);

        /** @brief Ends this connection's link {reason?}; the other side is told. */
        void handleEnd(ClientRequest& r);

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

    /** @brief Ends an account's pending link once @p listed holds its new device, or at once when it is null; both sides are told @p reason. */
    void endAccountLink(uint64_t userId, const QStringList* listed, const QString& reason);

}
