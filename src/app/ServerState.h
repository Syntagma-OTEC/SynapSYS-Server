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
#include <unordered_set>
#include <memory>
#include <mutex>
#include <string>
#include <unistd.h>
#include <QSet>
#include "src/shared/SecureLayer.h"
#include "src/model/User.h"
#include "src/model/DeviceState.h"
#include "src/utils/SocketUtils.h"

using synapsys::model::User;
using synapsys::network::SecureLayer;

namespace synapsys::network { class OutboundQueue; }

namespace synapsys::model {
    /**
     * @brief Represents a connected client.
     *
     * Stores the client's socket descriptor, and associated user data.
     */
    struct Client {
        SocketType socket;  ///< Socket descriptor for communication.
        User user;          ///< User information for this client.
        bool away = false;  ///< Whether this session says its device has been left alone; see Presence.h.
        QString resumeChain; ///< The chain of resume tokens this session logged in on, or empty; see UserDatabase::resume().
        QString servedPictureHash; ///< The server's animated picture this connection was sent already; sent once.
        uint64_t viewing = 0; ///< The channel this session shows, as it last said (MAGIC_VIEWING); 0 for none. Typing there reaches it.
        bool viaCode = false; ///< Signed in with the account's Apoptosis Code, or resumed a chain that was; see AuthHandler::apoptosisJson().
        QByteArray powChallenge; ///< The proof of work the next password login on this connection must carry; empty for none.
        int powBits = 0;         ///< How many leading zero bits it asks for.
        QString deviceId;        ///< The device this connection named (MAGIC_DEVICE_HELLO), 32 hex digits; empty before.
        DeviceState deviceState = DeviceState::None; ///< Whether that device is in the account's list; see DeviceState.h.
        QByteArray deviceNonce;  ///< 32 random bytes the next MAGIC_DEVICE_HELLO signs; handed out with the login and each hello answer, spent by each hello.

        /** @brief Constructs a Client object. */
        Client(SocketType s, const User& u) : socket(s), user(u) {}
    };

    /** @brief Owns one descriptor and closes it when the last holder lets go. */
    struct SocketHandle {
        SocketType fd = -1; ///< The descriptor, or -1 once it has been released.

        /** @brief Takes ownership of a descriptor. */
        explicit SocketHandle(SocketType f) : fd(f) {}

        /** @brief Closes the descriptor. */
        ~SocketHandle() { if (fd >= 0) ::close(fd); }

        /** @brief Not copyable: exactly one handle owns a descriptor. */
        SocketHandle(const SocketHandle&) = delete;

        /** @brief Not copy-assignable, for the same reason. */
        SocketHandle& operator=(const SocketHandle&) = delete;
    };

    /**
     * @brief One connection's descriptor and session crypto, owned together.
     *
     * A broadcast snapshots this under the state mutex and sends after
     * releasing it. Holding the channel is what keeps the descriptor from
     * being closed and reused underneath that send, which would deliver one
     * client's frame into another client's stream.
     */
    struct ClientChannel {
        std::shared_ptr<SocketHandle> handle; ///< Keeps the descriptor open.
        std::shared_ptr<SecureLayer>  layer;  ///< Session crypto for this connection.

        /** @brief What waits to be written to it, so a connection being ended can be ended once its last frame has left. */
        std::shared_ptr<network::OutboundQueue> outbound;

        /** @brief The descriptor to write to. @return The descriptor, or -1 if this channel has no handle. */
        SocketType socket() const { return handle ? handle->fd : -1; }

        /** @brief Whether this channel can carry a frame. @return true if both the descriptor and the session crypto are present. */
        bool usable() const { return layer && socket() >= 0; }
    };

    /** @brief A signed-in session a fan-out reaches: its usable channel and its account. */
    struct Recipient {
        std::shared_ptr<ClientChannel> channel;
        uint64_t userId = 0;
    };

    /** @brief The audience of every signed-in session, for ServerState::signedInSessions(). */
    inline auto everyone() { return [](const Client&) { return true; }; }

    /** @brief The audience of the sessions of @p ids, for ServerState::signedInSessions(). */
    inline auto users(QSet<uint64_t> ids) {
        return [ids = std::move(ids)](const Client& c) { return ids.contains(static_cast<uint64_t>(c.user.userId())); };
    }

    /**
     * @brief Holds the global state of the server.
     *
     * Tracks connected clients, active sockets, secure layers, and manages concurrency for multithreaded operations.
     */
    struct ServerState {
        std::vector<Client> clients;                                                ///< List of currently connected clients.

        /**
         * @brief The account each logged-in socket belongs to: the answer to "is this connection signed in" without a scan of every session.
         *
         * Kept with @ref clients, under the same mutex, by addClient() and
         * eraseClientsIf(): nothing else adds or removes a client.
         */
        std::unordered_map<SocketType, uint64_t> userOnSocket;
        std::vector<SocketType> sockets;                                            ///< List of active socket descriptors.
        std::unordered_map<SocketType, std::shared_ptr<ClientChannel>> channels;    ///< Descriptor and session crypto per connected socket.
        std::unordered_map<std::string, int> connectionsPerAddress;                 ///< Open connections by peer address, for the per-address cap.
        std::mutex mutex;                                                           ///< Mutex to protect concurrent access to server state.
        std::atomic<bool> shuttingDown{false};                                    ///< Indicates if the serer is shutting down.

        /**
         * @brief Adds a signed-in client. Call with @ref mutex held.
         * @param c The client; its user's id is what the socket is signed in as.
         */
        void addClient(const Client& c) {
            clients.push_back(c);
            userOnSocket[c.socket] = static_cast<uint64_t>(c.user.userId());
        }

        /**
         * @brief Removes every client @p ends picks out. Call with @ref mutex held.
         * @param ends Takes a Client, returns true to remove it.
         * @return How many were removed.
         */
        template <typename Pred>
        size_t eraseClientsIf(Pred ends) {
            size_t removed = 0;
            for (auto it = clients.begin(); it != clients.end();) {
                if (!ends(*it)) {
                    ++it;
                    continue;
                }

                userOnSocket.erase(it->socket);
                it = clients.erase(it);
                ++removed;
            }
            return removed;
        }

        /** @brief Each signed-in session @p pick takes, once per socket, with a usable channel; takes @ref mutex itself. */
        template <typename Pick>
        std::vector<Recipient> signedInSessions(Pick pick) {
            std::vector<Recipient> out;
            std::lock_guard<std::mutex> lock(mutex);
            std::unordered_set<SocketType> seen;
            for (const Client& c : clients) {
                if (!pick(c) || !seen.insert(c.socket).second) continue;
                const auto it = channels.find(c.socket);
                if (it != channels.end() && it->second && it->second->usable())
                    out.push_back({ it->second, static_cast<uint64_t>(c.user.userId()) });
            }
            return out;
        }

        /** @brief Every usable connection, signed in or not: for the shutdown notice only; takes @ref mutex itself. */
        std::vector<std::shared_ptr<ClientChannel>> allConnections() {
            std::vector<std::shared_ptr<ClientChannel>> out;
            std::lock_guard<std::mutex> lock(mutex);
            for (const auto& [socket, channel] : channels)
                if (channel && channel->usable()) out.push_back(channel);
            return out;
        }

        bool hardDelete = false;                                                    ///< If true, messages are being hard-deleted.

        std::atomic<bool> pendingStorageErase{false};
        std::atomic<bool> pendingStorageEraseAnnounce{false};
    };
}