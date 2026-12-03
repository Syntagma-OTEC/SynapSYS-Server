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
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_DEVICE_HELLO, MAGIC_DEVICE_LIST_PUBLISH and MAGIC_DEVICE_LIST_FETCH. */
    class DeviceHandler : public FramesOf<DeviceHandler> {
    public:
        using FramesOf::FramesOf;

        static constexpr FrameSpec kFrames[] = {
            // A device id; an account id; nothing; a reason; a link's id and platform.
            { MAGIC_DEVICE_HELLO,        MAGIC_DEVICE_HELLO_RESPONSE,        4 * KiB, Access::LoggedIn },
            { MAGIC_DEVICE_LIST_FETCH,   MAGIC_DEVICE_LIST_FETCH_RESPONSE,   4 * KiB, Access::LoggedIn },
            // A signed list of five devices and those that leave it.
            { MAGIC_DEVICE_LIST_PUBLISH, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE, 8 * KiB, Access::LoggedIn },
        };

        /**
         * @brief Binds the connection to the device it names: linked, first or unlinked.
         *
         * Once per connection, or again with the same id from a device not
         * linked yet (once its list holds it, or after starting over). The id
         * is the hash of the device's own key, which signs the connection's
         * device nonce (Client::deviceNonce); each hello spends that nonce and
         * its answer, refusal or not, carries the next as deviceNonce.
         *
         * @param message {deviceId, devicePub, signature}.
         * @return true when the connection is now a linked device, whose mailbox is to be delivered.
         */
        bool handleHello(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Stores the account's next device list, signed by its identity key.
         *
         * A removed device's prekeys, mailbox, resume chains and connections go.
         * A device the list does not hold publishes only with a backup code's
         * admit token: the list on file and itself, once, with exactly
         * one device removed to make room when the list is full; it says
         * hello again to be linked.
         *
         * @param message {version, devices, signature, removed?, admit?}.
         * @return true when this made the connection a linked device: the first list, published by the first device.
         */
        bool handlePublish(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Serves an account's device list, signed by the server too.
         * @param message {userId}.
         */
        void handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /**
         * @brief The hello itself, once its nonce is spent: checks it and binds the connection.
         * @param nonce The nonce the hello signs.
         * @param nextNonce The one every answer hands out, base64.
         * @return As handleHello(). Throws what the database throws; handleHello() answers that.
         */
        bool bindHello(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer,
                       const QByteArray& nonce, const QString& nextNonce);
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
