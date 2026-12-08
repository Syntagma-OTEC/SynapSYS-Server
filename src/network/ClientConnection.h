/**
 * @file ClientConnection.h
 * @brief Owns one client connection: the handshake, the decrypt/dispatch loop, and disconnect cleanup.
 * @author SashexSRB
 *
 * Driven from outside: the reactor reads when epoll says a socket is ready and hands the bytes to any free
 * worker through onBytes(), which keeps what it cannot use yet. Nothing here is safe to call for one socket
 * from two threads at once; whoever drives it has to guarantee that.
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
    /** @brief Wraps an accepted socket. @p peerAddress: as accept() saw it, and the key its connection is counted under. */
    ClientConnection(
        SocketType clientSocket,
        ServerContext& context,
        PresenceController* manager,
        const std::string& peerAddress
    );

    // Non-copyable: owns a live socket and per-connection crypto state.
    ClientConnection(const ClientConnection&) = delete;
    ClientConnection& operator=(const ClientConnection&) = delete;

    /** @brief Prepares the connection. Call once, before any bytes. @p wantWrite: told when output is left that the socket did not take at once. */
    void begin(network::OutboundQueue::WantWrite wantWrite);

    /**
     * @brief Prepares a connection this server dialed to a linked server, in link mode from the start. Call once, before any bytes.
     *
     * The handshake and the hello are done already, on a dial thread (plexus/link/PlexusDialer.h), and
     * @p layer is the client-role session crypto. Every frame is the link's from here on.
     */
    void beginOutbound(network::OutboundQueue::WantWrite wantWrite, std::shared_ptr<SecureLayer> layer,
                       std::shared_ptr<services::plexus::Session> session);

    /**
     * @brief Consumes freshly read bytes, handshaking or dispatching as needed.
     *
     * Partial frames are kept, so the caller may pass whatever one read returned. @p chunk is taken over,
     * not copied, when nothing was left over.
     * @return false when the caller should close the socket and call finish(). Never closes it itself.
     */
    bool onBytes(QByteArray chunk);

    /** @brief Removes this connection from the shared server state. Call once, after the socket is closed. */
    void finish();

    /** @brief Whether a login has succeeded. Read on the reactor's thread, to spot a silent connection that never logged in. */
    bool loggedIn() const { return loggedIn_.load(std::memory_order_relaxed); }

    /** @brief Whether this is a Plexus link that is up. Atomic: the reactor's thread reads it through established(); a link is never held back for its peer. */
    bool isLink() const { return link_.load(std::memory_order_relaxed); }

    /** @brief Whether this connection is past the pre-login budgets: logged in, or a link that is up. Read on the reactor's thread. */
    bool established() const { return loggedIn() || isLink(); }

    /** @brief Whether the handshake has completed. Read on the reactor's thread, for the handshake deadline (much shorter than the login one). */
    bool handshaken() const { return handshaken_.load(std::memory_order_relaxed); }

    /** @brief What is waiting to be written to this connection; null before begin(). */
    const std::shared_ptr<network::OutboundQueue>& outbound() const { return outbound_; }

    /**
     * @brief Whether the last onBytes() stopped early because its replies ran ahead of the peer.
     *
     * The driver calls onBytes() again, with nothing new, once the peer has caught up.
     * Only for the thread driving this connection.
     */
    bool heldBack() const { return heldBack_; }

    /** @brief The frames only links send, beside handlePlexusFrame(); a link's hello and confirm come before login. */
    static constexpr FrameSpec kLinkFrames[] = {
        // A link's hello, confirm, acknowledgement and liveness: keys, nonces, a signature, a number.
        { Magic::PlexusLinkHello,          Magic::None, 4 * KiB,             Access::PreLogin },
        { Magic::PlexusLinkConfirm,        Magic::None, 4 * KiB,             Access::PreLogin },
        { Magic::PlexusLinkAck,            Magic::None, 4 * KiB,             Access::LoggedIn },
        { Magic::PlexusLinkPing,           Magic::None, 4 * KiB,             Access::LoggedIn },
        { Magic::PlexusLinkPong,           Magic::None, 4 * KiB,             Access::LoggedIn },
        { Magic::PlexusLinkHelloResponse, Magic::None, kAnyBody,            Access::LoggedIn },
        // One queued item, its body as base64: up to the largest frame (rules/plexus/PlexusRules.h kMaxItemBodyBytes).
        { Magic::PlexusLinkFrame,          Magic::None, kLargestRequestBody, Access::LoggedIn },
        // A live frame: a request head or 48 KiB of a signal connection, in base64, and the call's fields.
        { Magic::PlexusLinkLive,           Magic::None, 96 * KiB,            Access::LoggedIn },
    };

    /** @return Whether @p magic is one of the link frames, which only links send. */
    static bool isPlexusLinkMagic(Magic magic);

private:
    /** @brief Tries to complete the handshake from what is buffered. @return false to drop (malformed, or the answer not taken); an incomplete one leaves secureLayer null. */
    bool consumeHandshake();

    /** @brief Decrypts and dispatches every whole frame, leaving the rest buffered while replies run ahead of the peer. @return false to drop. */
    bool consumeFrames();

    /**
     * @brief Whether to stop handling requests for now because the peer has fallen behind.
     *
     * Once caught up, it first runs any rest of an answer handed over (OutboundQueue::finishLaterIfAhead()), in order.
     */
    bool aheadOfPeer();

    /**
     * @brief One frame of the Plexus link layer (0x1C, LINK_HELLO to LINK_PONG), or any frame once in link mode.
     * Link frames are the kLinkFrames rows, LINK_LIVE included. Every frame comes here from the hello on, before the link is up.
     *
     * A hello is taken only from a connection not logged in and not yet a link. Anything the link layer
     * refuses ends the connection with no answer. @return false to drop.
     */
    bool handlePlexusFrame(Magic magic, const QByteArray& body);

    /** @brief The link came up on this connection: link mode, out of every client broadcast. */
    void becomeLink();

    /** @brief Answers Magic::ServerInfoRequest: in full the first time, without the icon after. */
    void answerServerInfo();

    /** @brief Checks a frame's declared ciphertext length before its body is read: small before login, the largest request after. @return false to drop. */
    bool admitHeader(quint32 bodySize);

    /** @brief Checks an opened frame against what its kind allows. @p bodySize: unpadded. @return false to drop. */
    bool admitFrame(Magic magic, qsizetype bodySize);

    /**
     * @brief Whether another warning about this connection may be logged now.
     *
     * A peer can make the server warn once per frame, and frames are cheap. Past a few a minute
     * the rest are only counted, and the count is logged when the minute is up.
     */
    bool mayWarn();

    /** @brief Tells the client its request failed, rather than leaving it waiting. @p body: the request, for a refusal that names it (a DM send or edit). */
    void replyFailed(Magic requestMagic, const char* code, const QByteArray& body = {});

    /** @brief Routes one decrypted request body to the handler that owns its magic. @return false to drop: too many unknown magics, a logout, or a deleted account. */
    bool dispatch(Magic magic, const std::string& messageStr);

    /** @brief Logs the client in, then announces it. @p resume: true for Magic::LoginResume. */
    void handleLoginCommand(ClientRequest& r, bool resume);

    /** @brief Applies a profile update, then rebroadcasts the roster so everyone else's copy of this user catches up. */
    void handleUpdateCommand(ClientRequest& r);

    /**
     * @brief Takes the presence this account chose, or whether this session is away.
     *
     * Body {choice?, away?}. A choice is kept for the account's next logins and told to each of its sessions;
     * either way the roster goes out again.
     */
    void handlePresenceSet(const std::string& messageStr);

    /** @brief Notes which channel this session shows, for the typing notices sent there. Body {channelId}, "0" for none. */
    void handleViewing(const std::string& messageStr);

    /**
     * @brief Deletes this connection's account on request, then rebroadcasts the roster.
     * @return false once the account is gone: the connection ends after the answer has had a moment to leave.
     */
    bool handleAccountDeleteCommand(ClientRequest& r);

    /**
     * @brief Logs the session out: ends the chain of resume tokens it logged in on.
     *
     * Otherwise the token a signed-out device kept would let whoever copied it in for weeks.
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
     * One frame of the largest kind and one read: the reactor hands over one read at a time, and a frame
     * whose header asks for more than its kind allows is refused before its body is buffered.
     */
    static constexpr int kMaxBufferSize = static_cast<int>(kLargestFrame) + 128 * 1024;

    /** @brief This connection's socket. Not owned: the driver closes it. */
    SocketType socket;

    /** @brief Owns the descriptor; shared with the channel in ServerState, so it outlives any broadcast still writing to it. */
    std::shared_ptr<model::SocketHandle> handle_;

    /** @brief Shared server state, databases, services and the message controller. */
    ServerContext& context;

    /** @brief Used to announce this client's arrival and departure. */
    PresenceController* presenceController;

    // One handler per request cluster, per connection: RecoveryHandler holds its pending challenges and
    // AttachmentHandler the uploads still arriving, so neither can be continued on another socket.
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
    const FrameSpec* specFor(Magic magic) const;

    /** @return The response a refusal of @p magic answers with; 0 for one nothing answers. */
    Magic responseFor(Magic magic) const;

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

    /** @brief Frames waiting for the peer; every send from any thread goes through it once the handshake sets it as the layer's sink. */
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
    Magic laterMagic_{};

    /** @brief Set once a login succeeds; see loggedIn(). */
    std::atomic<bool> loggedIn_{false};

    /** @brief Set once the handshake completes; see handshaken(). */
    std::atomic<bool> handshaken_{false};

    /** @brief Set once a Plexus link is up on this connection; see isLink(). */
    std::atomic<bool> link_{false};

    /** @brief The Plexus link connection this is, from its hello on (or from the start, dialed); null for a client. */
    std::shared_ptr<services::plexus::Session> plexus_;

    /** @brief Who this server is, for Magic::ServerInfo: identity key, signature over this handshake, name and icon. */
    QJsonObject serverInfo_;

    /** @brief Whether the full answer (with the icon) has gone out on this connection. */
    bool serverInfoSent_ = false;

    /** @brief The server's profile as this connection signed it; its picture goes with the answer. */
    std::shared_ptr<const synapsys::services::ServerProfile::Snapshot> profile_;

public:
    /** @brief The frames a connection answers itself; each handler's come from its routes(). */
    static constexpr FrameSpec kOwnFrames[] = {
        // Nothing: the client asks who the server is.
        { Magic::ServerInfoRequest, Magic::None,                       4 * KiB,             Access::PreLogin, on<&ClientConnection::answerServerInfo> },
        // A name, a password hash, an invite code, a signature, a set of backup-code verifiers.
        { Magic::Login,               Magic::LoginResponse,               16 * KiB,            Access::PreLogin, on<&ClientConnection::handleLoginCommand, false> },
        // A resume token; a channel id; a presence; an invite pause.
        { Magic::LoginResume,        Magic::LoginResponse,               4 * KiB,             Access::PreLogin, on<&ClientConnection::handleLoginCommand, true> },
        { Magic::PresenceSet,        Magic::None,                       4 * KiB,             Access::LoggedIn, on<&ClientConnection::handlePresenceSet> },
        { Magic::Viewing,             Magic::None,                       4 * KiB,             Access::LoggedIn, on<&ClientConnection::handleViewing> },
        // An animated avatar of up to 1 MiB or a banner of up to 2 MiB, as base64, one per update.
        { Magic::Update,              Magic::UpdateResponse,              kLargestRequestBody, Access::DuringPasswordChange, on<&ClientConnection::handleUpdateCommand> },
        { Magic::AccountDelete,      Magic::AccountDeleteResponse,      kAnyBody,            Access::LoggedIn, ends<&ClientConnection::handleAccountDeleteCommand> },
        { Magic::Logout,              Magic::None,                       kAnyBody,            Access::DuringPasswordChange, ends<&ClientConnection::handleLogoutCommand> },
        { Magic::DeviceHello,        Magic::DeviceHelloResponse,        4 * KiB,             Access::LoggedIn, on<&ClientConnection::handleDeviceNamed, false> },
        // A signed list of five devices and those that leave it.
        { Magic::DeviceListPublish, Magic::DeviceListPublishResponse, 8 * KiB,             Access::LoggedIn, on<&ClientConnection::handleDeviceNamed, true> },
    };
};

} // namespace synapsys::controller
