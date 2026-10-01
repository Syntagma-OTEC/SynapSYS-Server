/**
 * @file ClientController.h
 * @author SashexSRB
 *
 * @brief Owns one client connection: the handshake, the decrypt/dispatch
 *        loop, and disconnect cleanup.
 *
 * The connection is driven from outside rather than driving itself. Bytes
 * arrive through onBytes() whenever somebody has read some, and the object
 * keeps whatever it could not use yet. That is what lets the same class run
 * under a thread blocked in recv() and under a reactor that reads when epoll
 * says a socket is ready, without either knowing about the other.
 *
 * Still single-threaded per connection: nothing here is safe to call for one
 * socket from two threads at once, and whoever drives it has to guarantee that.
 *
 * The handlers below are the whole of the command surface. They were one
 * class, CommandController, until it reached 1328 lines; it survived the
 * decomposition for a while as a facade, but once every method on it was a
 * one-line forwarder it only meant each new handler had to be declared in
 * three places. It is gone, and dispatch() now names the owning handler
 * directly - which also makes the switch readable as a map of the protocol:
 * any magic tells you at a glance which cluster answers it.
 */

#pragma once

#include "../model/ServerContext.h"
#include "PresenceController.h"
#include "../model/User.h"
#include "../network/SecureLayer.h"
#include "handlers/AttachmentHandler.h"
#include "handlers/AuditHandler.h"
#include "handlers/AuthHandler.h"
#include "handlers/ChatHandler.h"
#include "handlers/DMHandler.h"
#include "handlers/GifHandler.h"
#include "handlers/ModerationHandler.h"
#include "handlers/RecoveryHandler.h"
#include "handlers/RoleHandler.h"

#include <QByteArray>
#include <QString>
#include <atomic>
#include <memory>
#include <string>

using synapsys::model::ServerContext;
using synapsys::controller::PresenceController;

namespace synapsys::controller {

class ClientController {
public:
    /**
     * @param clientSocket The accepted socket.
     * @param context Shared server state, databases and services.
     * @param manager Told when this client arrives and leaves.
     * @param peerAddress The peer's address as accept() saw it, which is
     *        also the key its connection is counted under.
     */
    ClientController(
        SocketType clientSocket,
        ServerContext& context,
        PresenceController* manager,
        const std::string& peerAddress
    );

    // Non-copyable: owns a live socket and per-connection crypto state.
    ClientController(const ClientController&) = delete;
    ClientController& operator=(const ClientController&) = delete;

    /**
     * @brief Prepares the connection. Call once, before any bytes.
     */
    void begin();

    /**
     * @brief Consumes freshly read bytes, handshaking or dispatching as needed.
     *
     * Partial frames are kept until the rest arrives, so the caller may pass
     * whatever one read returned without caring where frame boundaries fell.
     *
     * @param data   Bytes just read from the socket.
     * @param length How many.
     * @return false when this connection is finished and the caller should
     *         close the socket and call finish(). Never closes it itself.
     */
    bool onBytes(const char* data, int length);

    /**
     * @brief Removes this connection from the shared server state.
     *
     * Call once, after the socket is closed. Notifies the presence manager if
     * the client had got as far as logging in.
     */
    void finish();

    /**
     * @brief Whether a login has succeeded on this connection.
     *
     * Read by the reactor, from its own thread, to decide whether a silent
     * connection is one that never got round to logging in.
     */
    bool loggedIn() const { return loggedIn_.load(std::memory_order_relaxed); }

    /**
     * @brief Drives the connection from a thread of its own, blocking in recv().
     *
     * Reads until the client goes away, then closes and finishes. Equivalent
     * to a caller that loops on recv() and feeds onBytes().
     */
    void run();

private:
    /**
     * @brief Tries to complete the handshake from what is buffered.
     *
     * @return false if the handshake was malformed and the connection should
     *         be dropped. True otherwise, whether or not it completed - an
     *         incomplete handshake simply leaves secureLayer null and waits.
     */
    bool consumeHandshake();

    /**
     * @brief Decrypts and dispatches every whole frame in the buffer.
     * @return false if the connection should be dropped.
     */
    bool consumeFrames();

    /**
     * @brief The response a request expects, if it expects one.
     * @param requestMagic The request that was being handled.
     * @return The response magic, or 0 for a request nothing answers.
     */
    static quint32 responseMagicFor(quint32 requestMagic);

    /**
     * @brief Tells the client its request failed, rather than leaving it waiting.
     * @param requestMagic The request that failed.
     * @param code The error code to put in the payload.
     */
    void replyFailed(quint32 requestMagic, const char* code);

    /**
     * @brief Routes one already-decrypted request body to the handler that
     *        owns its magic.
     * @param magic      Protocol identifier of the request.
     * @param messageStr Decrypted request body.
     */
    void dispatch(quint32 magic, const std::string& messageStr);

    /**
     * @brief Logs the client in, then announces it and pushes DM state.
     * @param messageStr Decrypted request body.
     */
    void handleLoginCommand(const std::string& messageStr);

    /**
     * @brief Applies a profile update, then rebroadcasts the roster so
     *        everyone else's copy of this user catches up.
     * @param messageStr Decrypted request body.
     */
    void handleUpdateCommand(const std::string& messageStr);

    /**
     * @brief Deletes this connection's account on request, then rebroadcasts the roster.
     * @param messageStr Decrypted request body.
     */
    void handleAccountDeleteCommand(const std::string& messageStr);

    /**
     * @brief Applies a moderation action, then rebroadcasts the roster.
     * @param messageStr Decrypted request body.
     */
    void handleUserManagementCommand(const std::string& messageStr);

    /** @brief Largest amount of unparsed input held before giving up on a client. */
    static constexpr int kMaxBufferSize = 10 * 1024 * 1024;

    /** @brief This connection's socket. Not owned: the driver closes it. */
    SocketType socket;

    /**
     * @brief Owns this connection's descriptor.
     *
     * Shared with the channel published to ServerState, so the descriptor
     * outlives any broadcast still writing to it.
     */
    std::shared_ptr<model::SocketHandle> handle_;

    /** @brief Shared server state, databases, services and the message controller. */
    ServerContext& context;

    /** @brief Used to announce this client's arrival and departure. */
    PresenceController* presenceController;

    // The command surface, one member per request cluster. All are stateless
    // apart from the shared ServerContext, except RecoveryHandler, which holds
    // its own pending-challenge table, and AttachmentHandler, which holds the
    // uploads still arriving - so these are per connection, not shared, and a
    // challenge issued or an upload begun on one socket cannot be continued
    // on another.
    AttachmentHandler attachments_;
    AuditHandler audit_;
    AuthHandler auth_;
    ChatHandler chat_;
    DMHandler dm_;
    GifHandler gifs_;
    ModerationHandler moderation_;
    RecoveryHandler recovery_;
    RoleHandler roleHandler_;

    /** @brief The authenticated account, empty until login succeeds. */
    User user;

    /** @brief This connection's entry as the rest of the server sees it. */
    model::Client client;

    /** @brief Peer address, for rate limiting by source. */
    QString peerIp;

    /** @brief Bytes read but not yet parsed into a whole frame. */
    QByteArray dataBuffer;

    /** @brief Session crypto, null until the handshake completes. */
    std::shared_ptr<SecureLayer> secureLayer;

    /** @brief Guards finish() against being run twice for one connection. */
    bool finished_ = false;

    /** @brief Set once a login succeeds; see loggedIn(). */
    std::atomic<bool> loggedIn_{false};
};

} // namespace synapsys::controller
