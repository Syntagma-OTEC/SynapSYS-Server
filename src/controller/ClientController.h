/**
 * @file ClientController.h
 * @author SashexSRB
 *
 * @brief Owns the lifetime of a single client connection: handshake,
 *        the decrypt/dispatch loop, and disconnect cleanup.
 *
 * One instance is constructed per accepted socket (see ClientTask) and
 * is used exclusively by the worker thread that runs it - it is not
 * intended to be shared across threads.
 *
 * The five handlers below are the whole of the command surface. They were
 * one class, CommandController, until it reached 1328 lines; it survived the
 * decomposition for a while as a facade, but once every method on it was a
 * one-line forwarder it only meant each new handler had to be declared in
 * three places. It is gone, and dispatch() now names the owning handler
 * directly - which also makes the switch below readable as a map of the
 * protocol: any magic tells you at a glance which cluster answers it.
 */

#pragma once

#include "../model/ServerContext.h"
#include "PresenceController.h"
#include "../model/User.h"
#include "../network/SecureLayer.h"
#include "handlers/AuthHandler.h"
#include "handlers/ChatHandler.h"
#include "handlers/DMHandler.h"
#include "handlers/ModerationHandler.h"
#include "handlers/RecoveryHandler.h"

#include <QByteArray>
#include <QString>
#include <memory>
#include <string>

using synapsys::model::ServerContext;
using synapsys::controller::PresenceController;

namespace synapsys::controller {

class ClientController {
public:
    ClientController(
        SocketType clientSocket,
        ServerContext& context,
        PresenceController* manager
    );

    // Non-copyable: owns a live socket and per-connection crypto state.
    ClientController(const ClientController&) = delete;
    ClientController& operator=(const ClientController&) = delete;

    /// Runs the full connection lifecycle: handshake -> message loop -> cleanup.
    /// Blocks until the client disconnects or the server is shutting down.
    void run();

private:
    void resolvePeerAddress();

    /// Repeats the HANDSHAKE recv/parse/verify cycle until a SecureLayer is
    /// established. Returns false if the socket was closed before that
    /// happened (disconnect, malformed handshake, shutdown, buffer overflow).
    bool performHandshake();

    /// Main recv loop: decrypts framed requests and dispatches them by magic.
    /// Closes the socket itself once the loop ends.
    void processMessages();

    /// Decodes one already-decrypted request body and routes it to the
    /// handler that owns that magic.
    void dispatch(quint32 magic, const std::string& messageStr);

    void handleLoginCommand(const std::string& messageStr);

    /// Applies a profile update, then rebroadcasts the roster so everyone
    /// else's copy of this user's name and avatar catches up.
    void handleUpdateCommand(const std::string& messageStr);

    void handleUserManagementCommand(const std::string& messageStr);

    /// Removes this connection's state from the shared ServerState and
    /// notifies the presence manager if the client had logged in.
    void cleanupOnDisconnect();

    static constexpr int kMaxBufferSize = 10 * 1024 * 1024;

    SocketType socket;
    ServerContext& context;
    PresenceController* presenceController;

    // The command surface, one member per request cluster. All five are
    // stateless apart from the shared ServerContext, except RecoveryHandler,
    // which holds its own pending-challenge table - so these are per
    // connection, not shared, and a challenge issued on one socket cannot be
    // answered on another.
    AuthHandler auth_;
    ChatHandler chat_;
    DMHandler dm_;
    ModerationHandler moderation_;
    RecoveryHandler recovery_;

    User user;
    model::Client client;
    QString peerIp;

    QByteArray dataBuffer;
    std::shared_ptr<SecureLayer> secureLayer;
};

} // namespace synapsys::controller
