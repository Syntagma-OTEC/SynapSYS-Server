/**
 * @file ClientConnection.h
 * @author SashexSRB
 *
 * @brief Owns one client connection: the handshake, the decrypt/dispatch
 *        loop, and disconnect cleanup.
 *
 * The connection is driven from outside rather than driving itself. Bytes
 * arrive through onBytes() whenever somebody has read some, and the object
 * keeps whatever it could not use yet. That is what lets the reactor read
 * when epoll says a socket is ready and hand the bytes to whichever worker is
 * free, without this class knowing about either.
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

#include "src/app/ServerContext.h"
#include "src/services/PresenceController.h"
#include "src/model/User.h"
#include "src/network/OutboundQueue.h"
#include "src/shared/SecureLayer.h"
#include "src/handlers/chat/AttachmentHandler.h"
#include "src/handlers/admin/AuditHandler.h"
#include "src/handlers/account/AccountHandler.h"
#include "src/handlers/account/AuthHandler.h"
#include "src/handlers/chat/ChannelBatchHandler.h"
#include "src/handlers/chat/ChatHandler.h"
#include "src/handlers/dm/DMHandler.h"
#include "src/handlers/devices/DeviceHandler.h"
#include "src/handlers/account/KeyLogHandler.h"
#include "src/handlers/devices/DeviceLinkHandler.h"
#include "src/handlers/devices/SyncHandler.h"
#include "src/handlers/chat/GifHandler.h"
#include "src/handlers/admin/ModerationHandler.h"
#include "src/handlers/account/RecoveryHandler.h"
#include "src/handlers/account/CodesHandler.h"
#include "src/handlers/admin/RoleHandler.h"
#include "src/handlers/chat/ThreadHandler.h"
#include "src/handlers/channels/CardHandler.h"
#include "src/handlers/channels/DocsHandler.h"
#include "src/handlers/channels/PostAckHandler.h"
#include "src/handlers/channels/PostScheduleHandler.h"
#include "src/handlers/channels/ForumHandler.h"
#include "src/handlers/channels/ListsHandler.h"
#include "src/handlers/channels/MediaHandler.h"
#include "src/handlers/voice/CallHandler.h"
#include "src/handlers/channels/EventsHandler.h"
#include "src/handlers/channels/SchedulingHandler.h"
#include "src/handlers/admin/TemplateHandler.h"
#include "src/handlers/admin/ReflexHandler.h"
#include "src/handlers/channels/RulesHandler.h"
#include "src/handlers/channels/RoleMenuHandler.h"
#include "src/handlers/voice/WatchHandler.h"
#include "src/handlers/plexus/PlexusHandler.h"
#include "src/handlers/plexus/PlexusDmHandler.h"
#include "src/handlers/plexus/HubHandler.h"
#include "src/plexus/link/PlexusSession.h"

#include <QByteArray>
#include <QString>
#include <atomic>
#include <chrono>
#include <memory>
#include <string>

using synapsys::model::ServerContext;
using synapsys::controller::PresenceController;

namespace synapsys::controller {

class ClientConnection {
public:
    /**
     * @param clientSocket The accepted socket.
     * @param context Shared server state, databases and services.
     * @param manager Told when this client arrives and leaves.
     * @param peerAddress The peer's address as accept() saw it, which is
     *        also the key its connection is counted under.
     */
    ClientConnection(
        SocketType clientSocket,
        ServerContext& context,
        PresenceController* manager,
        const std::string& peerAddress
    );

    // Non-copyable: owns a live socket and per-connection crypto state.
    ClientConnection(const ClientConnection&) = delete;
    ClientConnection& operator=(const ClientConnection&) = delete;

    /**
     * @brief Prepares the connection. Call once, before any bytes.
     * @param wantWrite Told when this connection has output the socket did
     *        not take at once; see network::OutboundQueue.
     */
    void begin(network::OutboundQueue::WantWrite wantWrite);

    /**
     * @brief Prepares a connection this server dialed to a linked server, in link mode from the start. Call once, before any bytes.
     *
     * The handshake and the hello are done already, on a dial thread
     * (plexus/link/PlexusDialer.h): every frame is the link's from here on.
     *
     * @param wantWrite As for begin().
     * @param layer The session crypto, client role, its handshake done.
     * @param session The link's connection, which this makes able to send.
     */
    void beginOutbound(network::OutboundQueue::WantWrite wantWrite, std::shared_ptr<SecureLayer> layer,
                       std::shared_ptr<services::plexus::Session> session);

    /**
     * @brief Consumes freshly read bytes, handshaking or dispatching as needed.
     *
     * Partial frames are kept until the rest arrives, so the caller may pass
     * whatever one read returned without caring where frame boundaries fell.
     *
     * @param chunk Bytes just read from the socket. Taken over rather than
     *        copied when nothing was left over from the last read.
     * @return false when this connection is finished and the caller should
     *         close the socket and call finish(). Never closes it itself.
     */
    bool onBytes(QByteArray chunk);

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
     * @brief Whether this connection is a Plexus link that is up.
     *
     * Read by the reactor, from its own thread: a link is never held back
     * for its peer, and its frames are the link's, not a client's.
     */
    bool isLink() const { return link_.load(std::memory_order_relaxed); }

    /**
     * @brief Whether this connection is past the budgets of one that has not logged in: logged in, or a link that is up.
     *
     * Read by the reactor, from its own thread.
     */
    bool established() const { return loggedIn() || isLink(); }

    /**
     * @brief Whether the handshake has completed on this connection.
     *
     * Read by the reactor, from its own thread, for the handshake deadline,
     * which is much shorter than the one for logging in.
     */
    bool handshaken() const { return handshaken_.load(std::memory_order_relaxed); }

    /** @brief What is waiting to be written to this connection. @return The queue, or null before begin(). */
    const std::shared_ptr<network::OutboundQueue>& outbound() const { return outbound_; }

    /**
     * @brief Whether the last onBytes() stopped early because its replies ran ahead of the peer.
     *
     * Requests may still be buffered, or the rest of an answer waiting. The
     * driver calls onBytes() again, with nothing new, once the peer has
     * caught up. Only for the thread driving this connection.
     */
    bool heldBack() const { return heldBack_; }

    /** @brief The frames only links send, beside handlePlexusFrame(); a link's hello and confirm come before login. */
    static constexpr FrameSpec kLinkFrames[] = {
        // A link's hello, confirm, acknowledgement and liveness: keys, nonces, a signature, a number.
        { MAGIC_PLEXUS_LINK_HELLO,          0, 4 * KiB,             Access::PreLogin },
        { MAGIC_PLEXUS_LINK_CONFIRM,        0, 4 * KiB,             Access::PreLogin },
        { MAGIC_PLEXUS_LINK_ACK,            0, 4 * KiB,             Access::LoggedIn },
        { MAGIC_PLEXUS_LINK_PING,           0, 4 * KiB,             Access::LoggedIn },
        { MAGIC_PLEXUS_LINK_PONG,           0, 4 * KiB,             Access::LoggedIn },
        { MAGIC_PLEXUS_LINK_HELLO_RESPONSE, 0, kAnyBody,            Access::LoggedIn },
        // One queued item, its body as base64: up to the largest frame (rules/plexus/PlexusRules.h kMaxItemBodyBytes).
        { MAGIC_PLEXUS_LINK_FRAME,          0, kLargestRequestBody, Access::LoggedIn },
        // A live frame: a request head or 48 KiB of a signal connection, in base64, and the call's fields.
        { MAGIC_PLEXUS_LINK_LIVE,           0, 96 * KiB,            Access::LoggedIn },
    };

    /** @return Whether @p magic is one of the link frames, which only links send. */
    static bool isPlexusLinkMagic(quint32 magic);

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
     *
     * Stops early, leaving the rest buffered, while this connection's replies
     * are too far ahead of its peer; see heldBack().
     *
     * @return false if the connection should be dropped.
     */
    bool consumeFrames();

    /**
     * @brief Whether to stop handling requests for now because the peer has fallen behind.
     *
     * Once it has caught up, this first runs whatever rest of an answer was
     * handed over (network::OutboundQueue::finishLaterIfAhead()), in order.
     *
     * @return true while the replies are too far ahead.
     */
    bool aheadOfPeer();

    /**
     * @brief One frame of the Plexus link layer (0x1C, LINK_HELLO to LINK_PONG), or any frame once in link mode.
     *
     * A hello is taken only from a connection that has not logged in and is
     * not a link yet; anything the link layer refuses ends the connection with
     * no answer, as a malformed frame does.
     *
     * @return false if the connection should be dropped.
     */
    bool handlePlexusFrame(quint32 magic, const QByteArray& body);

    /** @brief The link came up on this connection: link mode, out of every client broadcast. */
    void becomeLink();

    /** @brief Answers MAGIC_SERVER_INFO_REQUEST: in full the first time, without the icon after. */
    void answerServerInfo();

    /**
     * @brief Checks a frame's declared length before its body is read.
     *
     * Before login nothing a connection may ask for is large; after it,
     * the largest request there is, padded.
     *
     * @param bodySize What the frame says its ciphertext is.
     * @return false if the connection should be dropped.
     */
    bool admitHeader(quint32 bodySize);

    /**
     * @brief Checks an opened frame against what its kind allows.
     * @param magic What the frame is.
     * @param bodySize Its body, unpadded.
     * @return false if the connection should be dropped.
     */
    bool admitFrame(quint32 magic, qsizetype bodySize);

    /**
     * @brief Whether another warning about this connection may be logged now.
     *
     * A peer can make the server warn about it once per frame, and frames
     * are cheap to send. Past a few a minute the rest are counted instead,
     * and the count is logged when the minute is up.
     *
     * @return true if the caller should log its warning.
     */
    bool mayWarn();

    /**
     * @brief Tells the client its request failed, rather than leaving it waiting.
     * @param requestMagic The request that failed.
     * @param code The error code to put in the payload.
     * @param body The request, for a refusal that names it (a DM send or edit names its conversation).
     */
    void replyFailed(quint32 requestMagic, const char* code, const QByteArray& body = {});

    /**
     * @brief Routes one already-decrypted request body to the handler that
     *        owns its magic.
     * @param magic      Protocol identifier of the request.
     * @param messageStr Decrypted request body.
     * @return false if the connection should be dropped, which only an
     *         unknown magic too many times over asks for.
     */
    bool dispatch(quint32 magic, const std::string& messageStr);

    /**
     * @brief Logs the client in, then announces it and pushes DM state.
     * @param messageStr Decrypted request body.
     * @param resume true for MAGIC_LOGIN_RESUME, false for MAGIC_LOGIN.
     */
    void handleLoginCommand(ClientRequest& r, bool resume);

    /** @brief Applies a profile update, then rebroadcasts the roster so everyone else's copy of this user catches up. */
    void handleUpdateCommand(ClientRequest& r);

    /**
     * @brief Takes the presence this account chose, or whether this session is away.
     *
     * A choice is kept for the account's next logins and told to each of its
     * sessions; either way the roster is sent again with what it now shows.
     *
     * @param messageStr Decrypted request body: {choice?, away?}.
     */
    void handlePresenceSet(const std::string& messageStr);

    /**
     * @brief Notes which channel this session shows, for the typing notices sent there.
     * @param messageStr Decrypted request body: {channelId}, "0" for none.
     */
    void handleViewing(const std::string& messageStr);

    /**
     * @brief Deletes this connection's account on request, then rebroadcasts the roster.
     * @param messageStr Decrypted request body.
     * @return false once the account is gone: the connection is then ended,
     *         after the answer has had a moment to leave.
     */
    bool handleAccountDeleteCommand(ClientRequest& r);

    /**
     * @brief Logs the session out: ends the chain of resume tokens it logged in on.
     *
     * A device that signs out holds nothing worth stealing afterwards: the
     * token it kept would otherwise let whoever copied it in for weeks.
     *
     * @return false: the connection ends with the session.
     */
    bool handleLogoutCommand();

    /** @brief A device names itself (hello) or publishes the account's list; its mailbox goes out once it is known. */
    void handleDeviceNamed(ClientRequest& r, bool publish);

    /** @brief The most any frame may declare once logged in: the largest request, padded. */
    static constexpr quint32 kLargestFrame = kLargestRequestBody + network::frame::kPadQuantum;

    /** @brief The most any frame may declare before login: the largest request allowed then, padded. */
    static constexpr quint32 kLargestPreLoginFrame = 32u * 1024u + 64u;

    /**
     * @brief Largest amount of unparsed input held before giving up on a client.
     *
     * One frame of the largest kind, and one read's worth of whatever follows
     * it: the reactor hands over at most one read at a time, and a frame
     * whose header asks for more than its kind allows is refused before its
     * body is buffered at all.
     */
    static constexpr int kMaxBufferSize = static_cast<int>(kLargestFrame) + 128 * 1024;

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
    AccountHandler account_;
    AuthHandler auth_;
    ChannelBatchHandler channelBatch_;
    ChatHandler chat_;
    DMHandler dm_;
    DeviceHandler devices_;
    KeyLogHandler keyLogs_;
    DeviceLinkHandler links_;
    SyncHandler sync_;
    GifHandler gifs_;
    ModerationHandler moderation_;
    RecoveryHandler recovery_;
    CodesHandler codes_;
    RoleHandler roleHandler_;
    ThreadHandler threads_;
    CardHandler cards_;
    RulesHandler rules_;
    RoleMenuHandler roleMenus_;
    WatchHandler watch_;
    ForumHandler forum_;
    DocsHandler docs_;
    PostScheduleHandler postSchedule_;
    PostAckHandler postAcks_;
    ListsHandler lists_;
    MediaHandler media_;
    CallHandler calls_;
    EventsHandler events_;
    SchedulingHandler scheduling_;
    TemplateHandler templates_;
    ReflexHandler reflexes_;
    PlexusHandler plexusAdmin_;
    PlexusDmHandler plexusDm_;
    HubHandler hubs_;

    /** @brief The frames this connection takes: its own, then each handler's. */
    FrameTable frames_;

    /** @return @p magic's row, a link frame's included; null for one nothing takes. */
    const FrameSpec* specFor(quint32 magic) const;

    /** @return The response a refusal of @p magic answers with; 0 for one nothing answers. */
    quint32 responseFor(quint32 magic) const;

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

    /**
     * @brief Frames waiting for the peer to take them.
     *
     * Every send to this connection, from any thread, goes through it once
     * the handshake has set it as the layer's sink.
     */
    std::shared_ptr<network::OutboundQueue> outbound_;

    /** @brief Frames received before login, for the cap on how many there may be. */
    int preLoginFrames_ = 0;

    /** @brief Requests with a magic nothing handles, for the cap on how many are tolerated. */
    int unknownMagics_ = 0;

    /** @brief When the current warning window began; see mayWarn(). */
    std::chrono::steady_clock::time_point warnWindowStart_{};

    /** @brief Warnings logged in the current window. */
    int warningsInWindow_ = 0;

    /** @brief Warnings held back in the current window. */
    int warningsSuppressed_ = 0;

    /** @brief Guards finish() against being run twice for one connection. */
    bool finished_ = false;

    /** @brief See heldBack(). */
    bool heldBack_ = false;

    /** @brief The request whose answer is being finished later, for a refusal if the rest fails. */
    quint32 laterMagic_ = 0;

    /** @brief Set once a login succeeds; see loggedIn(). */
    std::atomic<bool> loggedIn_{false};

    /** @brief Set once the handshake completes; see handshaken(). */
    std::atomic<bool> handshaken_{false};

    /** @brief Set once a Plexus link is up on this connection; see isLink(). */
    std::atomic<bool> link_{false};

    /** @brief The Plexus link connection this is, from its hello on (or from the start, dialed); null for a client. */
    std::shared_ptr<services::plexus::Session> plexus_;

    /**
     * @brief Who this server is, for MAGIC_SERVER_INFO: its identity key, its
     *        signature over this connection's handshake, its name and icon.
     */
    QJsonObject serverInfo_;

    /** @brief Whether the full answer (with the icon) has gone out on this connection. */
    bool serverInfoSent_ = false;

    /** @brief The server's profile as this connection signed it; its picture goes with the answer. */
    std::shared_ptr<const synapsys::services::ServerProfile::Snapshot> profile_;

public:
    /** @brief The frames a connection answers itself; each handler's come from its routes(). */
    static constexpr FrameSpec kOwnFrames[] = {
        // Nothing: the client asks who the server is.
        { MAGIC_SERVER_INFO_REQUEST, 0,                                  4 * KiB,             Access::PreLogin, on<&ClientConnection::answerServerInfo> },
        // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
        { MAGIC_LOGIN,               MAGIC_LOGIN_RESPONSE,               16 * KiB,            Access::PreLogin, on<&ClientConnection::handleLoginCommand, false> },
        // A resume token; a channel id; a presence; an invite pause.
        { MAGIC_LOGIN_RESUME,        MAGIC_LOGIN_RESPONSE,               4 * KiB,             Access::PreLogin, on<&ClientConnection::handleLoginCommand, true> },
        { MAGIC_PRESENCE_SET,        0,                                  4 * KiB,             Access::LoggedIn, on<&ClientConnection::handlePresenceSet> },
        { MAGIC_VIEWING,             0,                                  4 * KiB,             Access::LoggedIn, on<&ClientConnection::handleViewing> },
        // An animated avatar of up to 1 MiB or a banner of up to 2 MiB, as base64, one per update.
        { MAGIC_UPDATE,              MAGIC_UPDATE_RESPONSE,              kLargestRequestBody, Access::DuringPasswordChange, on<&ClientConnection::handleUpdateCommand> },
        { MAGIC_ACCOUNT_DELETE,      MAGIC_ACCOUNT_DELETE_RESPONSE,      kAnyBody,            Access::LoggedIn, ends<&ClientConnection::handleAccountDeleteCommand> },
        { MAGIC_LOGOUT,              0,                                  kAnyBody,            Access::DuringPasswordChange, ends<&ClientConnection::handleLogoutCommand> },
        { MAGIC_DEVICE_HELLO,        MAGIC_DEVICE_HELLO_RESPONSE,        4 * KiB,             Access::LoggedIn, on<&ClientConnection::handleDeviceNamed, false> },
        // A signed list of five devices and those that leave it.
        { MAGIC_DEVICE_LIST_PUBLISH, MAGIC_DEVICE_LIST_PUBLISH_RESPONSE, 8 * KiB,             Access::LoggedIn, on<&ClientConnection::handleDeviceNamed, true> },
    };
};

} // namespace synapsys::controller
