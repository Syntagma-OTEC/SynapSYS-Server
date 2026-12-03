/**
 * @file DeviceHandler.h
 * @brief Linked devices: a connection naming its device, and the account's signed device list.
 * @author SashexSRB
 *
 * An account runs on up to MAX_DEVICES devices that share its identity key.
 * Which devices those are is a list the identity key signs, at a version
 * that only goes up. The server keeps the list, checks its signature
 * against the account's key, and serves it signed by itself as well; it
 * cannot add a device to it. Direct-message frames, prekeys and mailboxes
 * are per device, so each connection names its device first
 * (MAGIC_DEVICE_HELLO) and is served according to whether the list holds it.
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

    /**
     * @brief Tells the account's sessions, and every account it has an accepted conversation with, that its list changed.
     *
     * Fire and forget: MAGIC_DEVICE_LIST_CHANGED {userId, version}, version 0
     * once the list is gone.
     *
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @param version The list's version now.
     */
    void announceDeviceList(ServerContext& ctx, uint64_t userId, quint32 version);

}
