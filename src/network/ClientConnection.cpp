#include "src/network/ClientConnection.h"
#include "src/channels/MessageController.h"
#include "src/voice/CallService.h"
#include "src/shared/SecureProtocol.h"

#include "src/utils/AuthUtils.h"
#include "src/utils/SocketUtils.h"
#include "src/rules/DeviceRules.h"
#include "src/console/ConsoleController.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/plexus/link/PlexusLinks.h"

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QDebug>
#include <QThreadPool>
#include <iostream>
#include <cstring>
#include <string>
#include <memory>
#include <optional>
#include <algorithm>
#include <sys/socket.h>
#include <unistd.h>
#include <sodium.h>
#include <arpa/inet.h>
#include <netinet/in.h>

namespace synapsys::controller {

namespace {
    // The handshake is one small JSON object. Anything larger is not one, and growing
    // toward the frame buffer's limit would be memory an unauthenticated peer controls.
    constexpr int kMaxHandshakeBytes = 4096;

    // Before login a peer sends a login, a registration or a recovery step, a few KiB each,
    // and the reactor hands over one read at a time. So it may make this side hold one such frame and one read.
    constexpr int kMaxPreLoginBytes = 128 * 1024;

    // A login, a registration and a recovery are a handful of frames. Each frame
    // before login costs a worker and possibly an Argon2.
    constexpr int kMaxPreLoginFrames = 16;

    // A newer client may know a request an older server does not; a stream of them is not a client.
    constexpr int kMaxUnknownMagics = 8;

    // Warnings about one connection logged per window; the rest are only counted.
    constexpr int kWarningsPerWindow = 5;
    constexpr auto kWarningWindow = std::chrono::seconds(60);

    // A buffer keeps a large frame's capacity after it is consumed; past this, mostly empty, it is given back.
    constexpr int kSqueezeAbove = 256 * 1024;

    // An account id as a request names it, or empty when it does not parse.
    QString accountNamed(const QJsonObject& request, const char* key) {
        const QString text = request.value(QLatin1String(key)).toString().trimmed();
        bool ok = false;
        const quint64 id = text.size() <= 20 ? text.toULongLong(&ok) : 0;
        return ok && id != 0 ? QString::number(id) : QString();
    }

    // A refused DM send or edit names its conversation (an edit its message): the sender matches answers
    // to sends in order and fails only the one refused, or its oldest when the id came back empty.
    // A refused device list fetch names the account asked about.
    void nameDmSend(Magic magic, const QByteArray& body, QJsonObject& refusal) {
        // A remote one names its server too, as it named it: only then, so a local refusal keeps its shape.
        const auto nameServer = [&refusal](const QJsonObject& request, const char* key) {
            const QJsonValue v = request.value(QLatin1String(key));
            if (v.isString() && v.toString().size() <= 64) refusal[QLatin1String(key)] = v.toString();
        };

        if (magic == Magic::DeviceListFetch) {
            const QJsonObject request = QJsonDocument::fromJson(body).object();
            refusal["userId"] = accountNamed(request, "userId");
            nameServer(request, "server");
            return;
        }
        if (magic != Magic::DmMessageSend && magic != Magic::DmMessageEdit) return;

        const QJsonObject request = QJsonDocument::fromJson(body).object();
        refusal["toUserId"] = accountNamed(request, "toUserId");
        nameServer(request, "toServer");
        if (request.contains(QLatin1String("toServer"))) nameServer(request, "sendId");

        if (magic == Magic::DmMessageEdit) {
            const QString messageId = request.value(QLatin1String("messageId")).toString().trimmed();
            refusal["messageId"] = messageId.size() <= 32 ? messageId : QString();
        }
    }
}

ClientConnection::ClientConnection(
    SocketType clientSocket,
    ServerContext& context,
    PresenceController* presenceController,
    const std::string& peerAddress
) : socket(clientSocket),
    context(context),
    presenceController(presenceController),
    attachments_(context),
    audit_(context),
    account_(context),
    auth_(context),
    channelBatch_(context),
    chat_(context),
    dm_(context),
    devices_(context),
    keyLogs_(context),
    links_(context),
    sync_(context),
    gifs_(context),
    moderation_(context),
    recovery_(context),
    codes_(context),
    roleHandler_(context),
    threads_(context),
    cards_(context),
    rules_(context),
    roleMenus_(context),
    watch_(context),
    forum_(context),
    docs_(context),
    postSchedule_(context),
    postAcks_(context),
    lists_(context),
    media_(context),
    calls_(context),
    events_(context),
    scheduling_(context),
    templates_(context),
    reflexes_(context),
    plexusAdmin_(context),
    plexusDm_(context),
    hubs_(context),
    user(),
    client(clientSocket, user),
    peerIp(QString::fromStdString(peerAddress))
{
    frames_.add(kOwnFrames, this);
    for (FrameHandler* handler : std::initializer_list<FrameHandler*>{
             &account_, &attachments_, &audit_, &auth_, &channelBatch_, &chat_, &dm_, &devices_, &keyLogs_, &links_, &sync_, &gifs_, &moderation_,
             &recovery_, &codes_, &roleHandler_, &threads_, &cards_, &rules_, &roleMenus_, &watch_, &forum_, &docs_,
             &postSchedule_, &postAcks_, &lists_, &media_, &calls_, &events_, &scheduling_, &templates_, &reflexes_,
             &plexusAdmin_, &plexusDm_, &hubs_ })
        handler->routes(frames_);
}

void ClientConnection::begin(network::OutboundQueue::WantWrite wantWrite) {
    handle_ = std::make_shared<model::SocketHandle>(socket);
    outbound_ = std::make_shared<network::OutboundQueue>(handle_, std::move(wantWrite));
}

void ClientConnection::beginOutbound(network::OutboundQueue::WantWrite wantWrite, std::shared_ptr<SecureLayer> layer,
                                     std::shared_ptr<services::plexus::Session> session) {
    begin(std::move(wantWrite));

    // A link from the first byte: its own budgets, never a client's.
    outbound_->setLoggedIn(true);
    layer->setSink(outbound_);
    secureLayer = std::move(layer);
    handshaken_.store(true, std::memory_order_relaxed);
    link_.store(true, std::memory_order_relaxed);

    plexus_ = std::move(session);
    plexus_->attach(socket, secureLayer, outbound_);
}

bool ClientConnection::onBytes(QByteArray chunk) {
    heldBack_ = false;
    if (context.state.shuttingDown) return false;

    // Usually nothing is left over, and the read itself becomes the buffer.
    if (dataBuffer.isEmpty()) dataBuffer = std::move(chunk);
    else dataBuffer.append(chunk);

    if (dataBuffer.size() > kMaxBufferSize) {
        qWarning() << "Client" << socket << "exceeded the buffer limit, disconnecting";
        return false;
    }
    if (!secureLayer && dataBuffer.size() > kMaxHandshakeBytes) {
        qWarning() << "Client" << socket << "sent" << dataBuffer.size() << "bytes without a handshake, disconnecting";
        return false;
    }
    if (!established() && dataBuffer.size() > kMaxPreLoginBytes) {
        qWarning() << "Client" << socket << "sent" << dataBuffer.size() << "bytes before logging in, disconnecting";
        return false;
    }

    if (!secureLayer) {
        if (!consumeHandshake()) return false;
        if (!secureLayer) return true;
    }

    return consumeFrames();
}

bool ClientConnection::consumeHandshake() {
    QJsonDocument doc = QJsonDocument::fromJson(dataBuffer);
    if (!doc.isObject()) return true;   // incomplete or not JSON yet

    QJsonObject obj = doc.object();
    if (obj.value("type").toString() != "HANDSHAKE" || !obj.contains("pubkey") || !obj.contains("nonce"))
        return true;

    QByteArray clientPub   = QByteArray::fromBase64(obj.value("pubkey").toString().toLatin1());
    QByteArray clientNonce = QByteArray::fromBase64(obj.value("nonce").toString().toLatin1());

    if (clientPub.size() != crypto_box_PUBLICKEYBYTES) {
        qWarning() << "Invalid client public key size in handshake from socket" << socket;
        return false;
    }
    if (clientNonce.size() != 32) {
        qWarning() << "Missing or invalid client nonce in handshake from socket" << socket;
        return false;
    }

    auto serverLayer = std::make_shared<SecureLayer>(SecureLayer::Role::Server);
    QByteArray serverPub = serverLayer->getPublicKey();

    try {
        serverLayer->deriveSessionKey(clientPub);
    } catch (const std::exception& e) {
        qWarning() << "Server DH failed on socket" << socket << ":" << e.what();
        return false;
    }

    // Every frame from here on goes through the queue, whoever sends it.
    serverLayer->setSink(outbound_);
    secureLayer = serverLayer;

    // Discards anything pipelined behind the handshake, whose end is unknowable in one JSON parse.
    // Safe because clients wait for HANDSHAKE_OK.
    dataBuffer.clear();

    // One snapshot of the profile: the name and picture signed are the ones sent, whatever the owner saves meanwhile.
    profile_ = context.services.profile.current();
    QByteArray nameBytes = profile_->name.toUtf8();
    QByteArray iconHash  = profile_->iconHash;
    // Both ephemeral keys are signed, so a relay cannot swap the client's half unnoticed.
    QByteArray toSign    = synapsys::network::handshakeTranscript(clientNonce, clientPub, serverPub, nameBytes, iconHash);
    QByteArray signature = context.services.identity.sign(toSign);

    // Sent inside the session, on request: an onlooker sees a client connect, not to which server.
    // The session key is unauthenticated until the client checks this signature; it sends nothing else until then.
    serverInfo_ = QJsonObject{
        {"identityKey", QString::fromLatin1(context.services.identity.publicKeyBytes().toBase64())},
        {"signature",   QString::fromLatin1(signature.toBase64())},
        {"serverName",  profile_->name},
        // Filled in when sent: the icon is up to a third of a megabyte, and most connections never ask.
        {"icon",        QString()},
        // Shown before anyone registers, so members know what the owner can do.
        {"apoptosis",   QJsonObject{ {"armed", synapsys::services::apoptosis::armed()} }},
    };

    QJsonObject ack;
    ack["type"]   = "HANDSHAKE_OK";
    ack["proto"]  = static_cast<int>(synapsys::network::kProtocolVersion);
    ack["protoMin"] = static_cast<int>(synapsys::network::kProtocolMin);
    ack["pubkey"] = QString::fromLatin1(serverPub.toBase64());

    // Queued, so a peer that handshakes and then does not read costs no worker; it is
    // dropped once it has taken nothing for the pre-login stall budget.
    if (!outbound_->enqueueRaw(QJsonDocument(ack).toJson(QJsonDocument::Compact))) {
        qWarning() << "Client" << socket << "did not take the handshake answer, disconnecting";
        return false;
    }
    handshaken_.store(true, std::memory_order_relaxed);

    {
        auto channel = std::make_shared<model::ClientChannel>();
        channel->handle   = handle_;
        channel->layer    = secureLayer;
        channel->outbound = outbound_;

        std::lock_guard<std::mutex> lock(context.state.mutex);
        context.state.channels[socket] = std::move(channel);
    }

    return true;
}

const FrameSpec* ClientConnection::specFor(Magic magic) const {
    if (const FrameTable::Route* route = frames_.find(magic)) return route->spec;
    for (const FrameSpec& link : kLinkFrames)
        if (link.magic == magic) return &link;
    return nullptr;
}

Magic ClientConnection::responseFor(Magic magic) const {
    const FrameSpec* row = specFor(magic);
    return row ? row->response : Magic::None;
}

void ClientConnection::replyFailed(Magic requestMagic, const char* code, const QByteArray& body) {
    // Only where the client waits for an answer. Magic::Error is no substitute for a
    // fire-and-forget request: the client reads it as being disconnected.
    const Magic responseMagic = responseFor(requestMagic);
    if (responseMagic == Magic::None || !secureLayer) return;

    QJsonObject refusal{{"error", QString::fromLatin1(code)}};
    nameDmSend(requestMagic, body, refusal);
    secureLayer->sendSecure(socket, responseMagic, 1, refusal);
}

bool ClientConnection::admitHeader(quint32 bodySize) {
    // Refusing by declared length saves anything only before the body is buffered.
    // What the frame is, is checked once it is open, in admitFrame().
    const quint32 cap = established() ? kLargestFrame : kLargestPreLoginFrame;
    if (bodySize > cap) {
        if (mayWarn())
            qWarning().nospace() << "Dropping socket " << socket << " - a frame declares " << bodySize
                                 << " bytes, more than " << cap << " this connection can need";
        return false;
    }
    return true;
}

bool ClientConnection::admitFrame(Magic magic, qsizetype bodySize) {
    // A link carries the link's frames and nothing else.
    if (isLink() && !isPlexusLinkMagic(magic)) {
        if (mayWarn())
            qWarning().nospace() << "Dropping link socket " << socket << " - magic 0x" << Qt::hex << magic
                                 << Qt::dec << " is not a link frame";
        return false;
    }

    // Before login only the requests that lead to one. Anything else ends the connection unanswered:
    // an answer is a frame to write to a peer that may not be reading.
    const FrameSpec* row = specFor(magic);
    if (!established() && !(row && row->access == Access::PreLogin)) {
        if (mayWarn())
            qWarning().nospace() << "Dropping socket " << socket << " - magic 0x" << Qt::hex << magic
                                 << Qt::dec << " before logging in";
        return false;
    }

    // In the terms a row's cap is written in: body, sequence number and tag, unpadded.
    const qint64 asSealed = static_cast<qint64>(bodySize) + 8 + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    const quint32 cap = row ? row->maxBody : kAnyBody;
    if (asSealed > cap) {
        if (mayWarn())
            qWarning().nospace() << "Dropping socket " << socket << " - a frame with magic 0x" << Qt::hex
                                 << magic << Qt::dec << " holds " << bodySize << " bytes, more than "
                                 << cap << " that request can need";
        return false;
    }
    return true;
}

bool ClientConnection::mayWarn() {
    const auto now = std::chrono::steady_clock::now();
    if (now - warnWindowStart_ >= kWarningWindow) {
        if (warningsSuppressed_ > 0)
            qWarning() << "Socket" << socket << ":" << warningsSuppressed_ << "further warnings were not logged";
        warnWindowStart_ = now;
        warningsInWindow_ = 0;
        warningsSuppressed_ = 0;
    }

    if (warningsInWindow_ < kWarningsPerWindow) {
        ++warningsInWindow_;
        return true;
    }
    ++warningsSuppressed_;
    return false;
}

bool ClientConnection::consumeFrames() {
    // Ended from elsewhere (a ban, a kick, a password change), waiting for its last notice to leave:
    // nothing it sends is handled.
    if (outbound_ && outbound_->ending()) {
        dataBuffer.clear();
        return true;
    }

    SecureRequest req;

    int offset = 0;
    int consumed = 0;
    for (;;) {
        // The peer is not taking what it was sent: its next request waits, and the reactor reads nothing more until it catches up.
        if (aheadOfPeer()) {
            heldBack_ = true;
            break;
        }

        // The header is checked before its body is waited for: refusing by declared size
        // is only worth anything if the bytes are never buffered.
        const qsizetype available = dataBuffer.size() - offset;
        if (available >= SecureRequest::kHeaderSize) {
            const uchar* header = reinterpret_cast<const uchar*>(dataBuffer.constData()) + offset;
            if (!admitHeader(qFromBigEndian<quint32>(header)))
                return false;
        }

        if (!SecureRequest::deserializeAt(dataBuffer, offset, req, consumed)) break;
        offset += consumed;

        if (!established() && ++preLoginFrames_ > kMaxPreLoginFrames) {
            if (mayWarn())
                qWarning() << "Dropping socket" << socket << "-" << kMaxPreLoginFrames
                           << "frames and still not logged in";
            return false;
        }

        // A frame that does not open is tampering, replay or a broken client, never a glitch:
        // the peer holds the key and the sequence. The connection is over.
        QByteArray decrypted;
        try {
            decrypted = secureLayer->openFrame(req);
        } catch (const std::exception& e) {
            qWarning() << "Dropping socket" << socket << "- frame rejected:" << e.what();
            return false;
        }
        if (!admitFrame(req.header.magic, decrypted.size())) return false;

        // The link layer's, whether this is a link or a connection that claims to be one.
        if (plexus_ || isPlexusLinkMagic(req.header.magic)) {
            if (!handlePlexusFrame(req.header.magic, decrypted)) return false;
            continue;
        }

        bool keep = true;
        try {
            keep = dispatch(req.header.magic, decrypted.toStdString());
        } catch (const services::PoolTimeout& e) {
            // Transient: the pool is saturated, not the request's fault.
            if (mayWarn())
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " gave up: " << e.what();
            replyFailed(req.header.magic, "SERVER_BUSY", decrypted);
        } catch (const synapsys::auth_detail::HashGateBusy& e) {
            // Every password hashing slot stayed taken: as transient as the pool.
            if (mayWarn())
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " gave up: " << e.what();
            replyFailed(req.header.magic, "SERVER_BUSY", decrypted);
        } catch (const std::exception& e) {
            // Nothing above catches: an escaped exception would std::terminate, taking every client with it.
            if (mayWarn())
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " threw: " << e.what();
            replyFailed(req.header.magic, "SERVER_ERROR", decrypted);
        } catch (...) {
            if (mayWarn())
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " threw a non-standard exception";
            replyFailed(req.header.magic, "SERVER_ERROR", decrypted);
        }
        if (!keep) return false;

        // Any rest of an answer handed over now is this request's, refused under its name if it fails.
        laterMagic_ = req.header.magic;
    }

    if (consumed < 0) {
        qWarning() << "Dropping socket" << socket << "- frame header declares an impossible body size";
        return false;
    }

    // What this batch took on a link is acknowledged at once, for all of it.
    if (plexus_ && isLink() && context.plexus) context.plexus->afterFrames(plexus_);

    if (offset > 0) {
        dataBuffer.remove(0, offset);
        // Removing from the front keeps the allocation.
        if (dataBuffer.capacity() > kSqueezeAbove && dataBuffer.size() < dataBuffer.capacity() / 4)
            dataBuffer.squeeze();
    }
    return true;
}

bool ClientConnection::isPlexusLinkMagic(Magic magic) {
    for (const FrameSpec& link : kLinkFrames)
        if (link.magic == magic) return true;
    return false;
}

bool ClientConnection::handlePlexusFrame(Magic magic, const QByteArray& body) {
    if (!context.plexus) return false;

    // Only a connection that has not logged in may become a link, and only by its hello.
    if (!plexus_) {
        if (loggedIn() || magic != Magic::PlexusLinkHello) {
            if (mayWarn())
                qWarning().nospace() << "Dropping socket " << socket << " - a link frame (0x" << Qt::hex << magic
                                     << Qt::dec << ") from a connection that is not a link";
            return false;
        }
        plexus_ = context.plexus->answerHello(body, socket, secureLayer, outbound_);
        return plexus_ != nullptr;
    }

    const auto result = context.plexus->onFrame(plexus_, magic, body, body.size());
    if (result == services::PlexusLinks::FrameResult::Close) return false;
    if (result == services::PlexusLinks::FrameResult::Up) becomeLink();
    return true;
}

void ClientConnection::becomeLink() {
    link_.store(true, std::memory_order_relaxed);
    outbound_->setLoggedIn(true);

    // No client broadcast reaches a link: it is out of the channels they are sent on.
    std::lock_guard<std::mutex> lock(context.state.mutex);
    context.state.channels.erase(socket);
}

void ClientConnection::answerServerInfo() {
    // The icon (up to a third of a megabyte in base64) goes only with the first answer, so asking
    // again, which a client never needs, cannot turn a few bytes into megabytes.
    if (!serverInfoSent_) {
        serverInfoSent_ = true;
        QJsonObject full = serverInfo_;
        full["icon"] = profile_->iconBase64;
        secureLayer->sendSecure(socket, Magic::ServerInfo, 0, full);
        return;
    }

    secureLayer->sendSecure(socket, Magic::ServerInfo, 0, serverInfo_);
}

bool ClientConnection::aheadOfPeer() {
    // A link's output is bounded by its window (rules/plexus/PlexusRules.h); both ends holding back would stall it.
    if (!outbound_ || isLink()) return false;

    for (;;) {
        if (outbound_->ahead()) return true;

        // Caught up: the rest of an earlier answer goes before any later request.
        network::OutboundQueue::Later rest = outbound_->takeLater();
        if (!rest) return false;

        try {
            rest();
        } catch (const services::PoolTimeout& e) {
            if (mayWarn()) qWarning() << "The rest of an answer on socket" << socket << "gave up:" << e.what();
            replyFailed(laterMagic_, "SERVER_BUSY");
        } catch (const std::exception& e) {
            if (mayWarn()) qWarning() << "The rest of an answer on socket" << socket << "threw:" << e.what();
            replyFailed(laterMagic_, "SERVER_ERROR");
        } catch (...) {
            if (mayWarn()) qWarning() << "The rest of an answer on socket" << socket << "threw a non-standard exception";
            replyFailed(laterMagic_, "SERVER_ERROR");
        }
    }
}

bool ClientConnection::dispatch(Magic magic, const std::string& messageStr) {
    // What a refusal names the request by, for as long as its handler runs.
    const RequestScope naming(messageStr);

    // A bootstrapped account works only until it has chosen its own password.
    // Changing it, logging out and minting backup codes are the whole surface.
    if (const FrameSpec* row = specFor(magic); client.user.mustChangePassword() && !(row && row->access == Access::DuringPasswordChange)) {
        const Magic responseMagic = responseFor(magic);
        QJsonObject refusal{{"error", "PASSWORD_CHANGE_REQUIRED"}};
        nameDmSend(magic, QByteArray::fromStdString(messageStr), refusal);
        secureLayer->sendSecure(socket, responseMagic != Magic::None ? responseMagic : Magic::Error, 1, refusal);
        return true;
    }

    // DMs are per device: a connection names its device first; one not on the account's list only links or starts over.
    if (const char* refusal = devices::gateRefusal(magic, client.deviceState); refusal && loggedIn()) {
        const Magic responseMagic = responseFor(magic);
        QJsonObject answer{{"error", QString::fromLatin1(refusal)}, {"refused", QString::number(static_cast<quint32>(magic), 16)}};
        nameDmSend(magic, QByteArray::fromStdString(messageStr), answer);
        secureLayer->sendSecure(socket, responseMagic != Magic::None ? responseMagic : Magic::Error, 1, answer);
        return true;
    }

    // Test hooks (PLEXUS_TEST_HOOKS=1) only; without them these magics are nothing, like any unhandled one.
    const bool testHook = magic == kPlexusTestEnqueue || magic == kPlexusTestObserved || magic == kPlexusTestDmTtl
                          || magic == kPlexusTestHubTtl || magic == kPlexusTestHubMove || magic == kTestConsoleLine;
    if (testHook && context.plexus && context.plexus->testHooks()) {
        // Each hook names the magic it answers on itself.
        ClientRequest hook(Request{ context, magic, Magic::None, messageStr, socket, client, secureLayer.get(), peerIp });
        if (magic == kPlexusTestDmTtl) plexusDm_.handleTestTtl(hook);
        else if (magic == kPlexusTestHubTtl) hubs_.handleTestTtl(hook);
        else if (magic == kPlexusTestHubMove) hubs_.handleTestMove(hook);
        else if (magic == kTestConsoleLine) ConsoleController::handleTestLine(hook);
        else plexusAdmin_.handleTest(hook);
        return true;
    }

    // A DM frame that names another server is the Plexus DM handler's alone, so a remote id is never read as a
    // local one; DMHandler's other frames refuse one that does. Read whole only when the body may hold such a key.
    const FrameTable::Route* route = frames_.find(magic);
    if (route && route->spec->remote != Remote::None && PlexusDmHandler::mayNameServer(messageStr)) {
        ClientRequest remote(Request{ context, magic, route->spec->response, messageStr, socket, client, secureLayer.get(), peerIp });
        if (services::plexusdm::namesServer(remote.body)) {
            if (route->spec->remote == Remote::Taken) plexusDm_.handleRemote(remote);
            else plexusDm_.refuseRemote(remote);
            return true;
        }
    }

    if (route)
        return route->spec->run(route->owner, Request{ context, magic, route->spec->response, messageStr, socket, client, secureLayer.get(), peerIp });

    if (++unknownMagics_ > kMaxUnknownMagics) {
        if (mayWarn())
            qWarning() << "Dropping socket" << socket << "-" << unknownMagics_ << "requests nothing handles";
        return false;
    }
    if (mayWarn())
        qWarning() << "Unknown command magic: " << Qt::hex << magic << "from socket: " << socket;
    return true;
}

void ClientConnection::handleLoginCommand(ClientRequest& r, bool resume) {
    // A successful login's answer (account, channel tree and more) exceeds the pre-login cap, so the
    // attempt runs under the logged-in one. It is put back however the attempt ends, a throw included,
    // or a failed login would keep a logged-in connection's room to fill.
    struct PutBack {
        ClientConnection& controller;
        ~PutBack() { controller.outbound_->setLoggedIn(controller.loggedIn_.load(std::memory_order_relaxed)); }
    } putBack{ *this };

    outbound_->setLoggedIn(true);
    const bool loggedIn = resume ? auth_.handleResume(r) : auth_.handleLogin(r);

    if (loggedIn) loggedIn_.store(true, std::memory_order_relaxed);

    // The mailbox and the prekey count wait for Magic::DeviceHello: both are the device's, not the account's.
    if (loggedIn && presenceController) presenceController->userConnected(socket);
}

void ClientConnection::handleUpdateCommand(ClientRequest& r) {
    const bool changed = account_.handleUpdate(r);

    // Only on a change: a rebuild reads every account, and a refused request must not trigger one.
    if (changed && presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientConnection::handlePresenceSet(const std::string& messageStr) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (userId == 0) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(messageStr));
    if (!doc.isObject()) return;
    const QJsonObject obj = doc.object();

    // Read whole before anything changes: a request with one bad part does nothing.
    std::optional<model::Presence> choice;
    if (obj.contains("choice")) {
        choice = model::presenceFromName(obj.value("choice").toString());
        if (!choice) return;
    }

    std::optional<bool> away;
    if (obj.contains("away")) {
        if (!obj.value("away").isBool()) return;
        away = obj.value("away").toBool();
    }

    if (!choice && !away) return;

    // Each is a roster to everyone: dropped past the budget, like typing, which nobody waits on either.
    const QString limiterKey = QStringLiteral("presence:") + QString::number(userId);
    if (!context.services.limiters[app::Limit::Typing].take(limiterKey)) return;

    if (choice && !context.userDatabase.setPresence(userId, *choice)) return;

    // Every session of the account carries the choice; only this one its own away.
    std::vector<std::shared_ptr<model::ClientChannel>> sessions;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (auto& c : context.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) != userId) continue;
            if (away && c.socket == socket) c.away = *away;
            if (!choice) continue;
            c.user.setPresence(*choice);
            auto ch = context.state.channels.find(c.socket);
            if (ch != context.state.channels.end() && ch->second && ch->second->usable()) sessions.push_back(ch->second);
        }
    }

    if (choice) {
        client.user.setPresence(*choice);
        const QJsonObject told{{"choice", model::presenceName(*choice)}};
        for (const auto& ch : sessions)
            context.messageController.sendSecure(ch->socket(), ch->layer.get(), Magic::PresenceChoice, 0, told);
    }

    if (presenceController) presenceController->refreshUserList();
}

void ClientConnection::handleViewing(const std::string& messageStr) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (userId == 0) return;

    // Each is a write under the lock every connection shares: bounded like typing, in a budget of
    // its own. One dropped costs only typing notices until the next.
    const QString limiterKey = QStringLiteral("viewing:") + QString::number(userId);
    if (!context.services.limiters[app::Limit::Typing].take(limiterKey)) return;

    // Anything that is not a channel id is none. Access is checked when something is sent there, not here.
    const QString channel = QJsonDocument::fromJson(QByteArray::fromStdString(messageStr)).object().value("channelId").toString();
    bool ok = false;
    const uint64_t viewing = channel.size() <= 20 ? channel.toULongLong(&ok) : 0;

    std::lock_guard<std::mutex> lock(context.state.mutex);
    for (auto& c : context.state.clients)
        if (c.socket == socket) c.viewing = ok ? viewing : 0;
}

bool ClientConnection::handleAccountDeleteCommand(ClientRequest& r) {
    const bool hadAccount = client.user.userId() != 0;
    account_.handleAccountDelete(r);
    const bool deleted = hadAccount && client.user.userId() == 0;

    if (presenceController) {
        presenceController->refreshUserList();
    }

    if (!deleted) return true;

    // The connection ends with it: every limit on it was the gone account's. The answer goes first.
    loggedIn_.store(false, std::memory_order_relaxed);
    if (outbound_) outbound_->drain(std::chrono::milliseconds(network::OutboundQueue::kFinalFlushMs));
    return false;
}

bool ClientConnection::handleLogoutCommand() {
    if (client.user.userId() == 0) return false;

    // Only this connection's thread writes it, so it reads without the lock.
    if (!client.resumeChain.isEmpty()) context.userDatabase.endResumeChain(client.resumeChain);

    loggedIn_.store(false, std::memory_order_relaxed);
    return false;
}

void ClientConnection::handleDeviceNamed(ClientRequest& r, bool publish) {
    const bool named = publish ? devices_.handlePublish(r) : devices_.handleHello(r);
    if (named) dm_.sendDmPostLoginData(socket, client, secureLayer.get());
}

void ClientConnection::finish() {
    if (finished_) return;
    finished_ = true;

    // A link connection's end, told to the links; it only notes it (this is the reactor's thread).
    if (plexus_ && context.plexus) context.plexus->sessionClosed(plexus_);

    // Drops what was waiting; anyone still holding the layer is refused rather than queueing for nobody.
    if (outbound_) outbound_->close();

    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        context.state.channels.erase(socket);

        context.state.eraseClientsIf([this](const Client& c) { return c.socket == socket; });

        auto sockIt = std::remove(context.state.sockets.begin(), context.state.sockets.end(), socket);
        context.state.sockets.erase(sockIt, context.state.sockets.end());

        // Counted in by the accept loop under this same key.
        auto perAddress = context.state.connectionsPerAddress.find(peerIp.toStdString());
        if (perAddress != context.state.connectionsPerAddress.end() && --perAddress->second <= 0)
            context.state.connectionsPerAddress.erase(perAddress);
    }

    // The pages it was editing are free again, before its socket number can come back as
    // another connection's; who sees them is told from a worker, like the rest.
    const auto unlocked = context.messageController.releaseDocLocks(socket);
    if (!unlocked.empty()) {
        ServerContext& ctx = context;
        QThreadPool::globalInstance()->start([&ctx, unlocked] { ctx.messageController.announceDocUnlocks(unlocked); });
    }

    // A device link it was part of ends with it, and so does every catch-up; the other sides are told.
    linkConnectionClosed(socket);
    syncConnectionClosed(socket);

    // Their call ends with the connection they joined it from, on a worker: it talks to the media server.
    if (context.calls && client.user.userId() > 0)
        context.calls->connectionClosed(static_cast<uint64_t>(client.user.userId()), socket);

    // The roster is built on its own thread; this only asks for one, which the reactor's thread may do.
    if (!client.user.username().isEmpty() && presenceController)
        presenceController->userDisconnected();
}

} // namespace synapsys::controller