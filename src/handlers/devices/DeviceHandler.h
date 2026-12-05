/**
 * @file DeviceHandler.h
 * @brief Linked devices: a connection naming its device, and the account's signed device list.
 * @author SashexSRB
 *
 * The identity key signs the list at a version that only goes up; the server checks it, countersigns it and
 * cannot add a device. DMs, prekeys and mailboxes are per device, so a connection names its device first.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QStringList>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_DEVICE_HELLO, MAGIC_DEVICE_LIST_PUBLISH and MAGIC_DEVICE_LIST_FETCH. */
    class DeviceHandler : public FramesOf<DeviceHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Binds the connection to the device whose key signs its nonce; every answer hands out the next. @return Whether it is now linked. */
        bool handleHello(ClientRequest& r);

        /** @brief Stores the next list the identity key signs; an unlisted device only with a backup code's admit token. @return Whether it linked the first device. */
        bool handlePublish(ClientRequest& r);

        /** @brief Serves an account's device list, signed by the server too. */
        void handleFetch(ClientRequest& r);

    private:
        /** @brief The hello once its nonce is spent: checks it and binds the connection. @return As handleHello(); throws what the database throws. */
        bool bindHello(ClientRequest& r, const QByteArray& nonce, const QString& nextNonce);

    public:
        static constexpr FrameSpec kFrames[] = {
            // A device id; an account id; nothing; a reason; a link's id and platform.
            { MAGIC_DEVICE_LIST_FETCH, MAGIC_DEVICE_LIST_FETCH_RESPONSE, 4 * KiB, Access::LoggedIn, on<&DeviceHandler::handleFetch>, Remote::Taken },
        };
    };

    /** @brief Tells the account's sessions and accepted conversations that its list changed; @p version: 0 once the list is gone. */
    void announceDeviceList(ServerContext& ctx, uint64_t userId, quint32 version);

}
