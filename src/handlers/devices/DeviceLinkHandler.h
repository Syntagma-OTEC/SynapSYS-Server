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

    /** @brief Magic::LinkWait, _JOIN, _MSG and _END. */
    class DeviceLinkHandler : public FramesOf<DeviceLinkHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Opens the account's pending link {sid, platform} from a device its list does not hold; ends an older one. */
        void handleWait(ClientRequest& r);

        /** @brief Pairs a linked device with its account's pending link, five tries an hour; both are sent Magic::LinkPaired. */
        void handleJoin(ClientRequest& r);

        /** @brief Relays one {payload} or {ack} to the paired device: eight unacknowledged each way, 192 KiB each, 4 GiB in all. */
        void handleMessage(ClientRequest& r);

        /** @brief Ends this connection's link {reason?}; the other side is told. */
        void handleEnd(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A device id; an account id; nothing; a reason; a link's id and platform.
            { Magic::LinkWait, Magic::LinkWaitResponse, 4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleWait> },
            { Magic::LinkJoin, Magic::LinkJoinResponse, 4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleJoin> },
            { Magic::LinkEnd,  Magic::None,             4 * KiB,   Access::LoggedIn, on<&DeviceLinkHandler::handleEnd> },
            // One payload of a device link: 192 KiB, in base64.
            { Magic::LinkMsg,  Magic::None,             260 * KiB, Access::LoggedIn, on<&DeviceLinkHandler::handleMessage> },
        };
    };

    /** @brief Ends whatever link a connection that is ending was part of; the other side is told. */
    void linkConnectionClosed(SocketType socket);

    /** @brief Ends an account's pending link once @p listed holds its new device, or at once when it is null; both sides are told @p reason. */
    void endAccountLink(uint64_t userId, const QStringList* listed, const QString& reason);

}
