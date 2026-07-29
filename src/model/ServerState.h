/**
* @file ServerState.h
 * @brief Defines structures for managing connected clients and server state.
 * @author SashexSRB
 *
 * Contains Client and ServerState structs to store user connections, sockets, secure channels,
 * and concurrency primitives for multithreaded access.
 */

#pragma once
#include <vector>
#include <unordered_map>
#include <memory>
#include <mutex>
#include "../network/SecureLayer.h"
#include "../model/User.h"

using synapsys::model::User;
using synapsys::network::SecureLayer;

namespace synapsys::model {
    /**
     * @brief Alias for socket descriptor type.
     */
    using SocketType = int;

    /**
     * @struct Client
     * @brief Represents a connected client.
     *
     * Stores the client's socket descriptor, and associated user data.
     */
    struct Client {
        SocketType socket;  ///< Socket descriptor for communication.
        User user;          ///< User information for this client.

        /**
         * @brief Constructs a Client object.
         * @param s Socket descriptor.
         * @param u User object.
         */
        Client(SocketType s, const User& u) : socket(s), user(u) {}
    };

    /**
     * @struct ServerState
     * @brief Holds the global state of the server.
     *
     * Tracks connected clients, active sockets, secure layers, and manages concurrency for multithreaded operations.
     */
    struct ServerState {
        std::vector<Client> clients;                                                ///< List of currently connected clients.
        std::vector<SocketType> sockets;                                            ///< List of active socket descriptors.
        std::unordered_map<SocketType, std::shared_ptr<SecureLayer>> secureLayers;  ///< SecureLayer instances per socket for encrypted communication.
        std::mutex mutex;                                                           ///< Mutex to protect concurrent access to server state.
        std::atomic<bool> shuttingDown{false};                                    ///< Indicates if the serer is shutting down.

        bool hardDelete = false;                                                    ///< If true, messages are being hard-deleted.
    };
}



