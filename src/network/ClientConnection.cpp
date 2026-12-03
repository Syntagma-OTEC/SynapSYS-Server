#include "src/network/ClientConnection.h"
#include "src/voice/CallService.h"
#include "src/shared/SecureProtocol.h"

#include "src/utils/AuthUtils.h"
#include "src/utils/SocketUtils.h"
#include "src/rules/DeviceRules.h"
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
    // The handshake is one small JSON object. Anything larger arriving before
    // it is not a handshake, and letting it grow toward the frame buffer's
    // limit before login is memory an unauthenticated peer controls.
    constexpr int kMaxHandshakeBytes = 4096;

    // Until it has logged in, a peer sends a login, a registration or a
    // recovery step, none of them more than a few kilobytes, and the reactor
    // hands over one read at a time. What it may make this side hold before
    // then is one such frame and one read.
    constexpr int kMaxPreLoginBytes = 128 * 1024;

    // A login, a registration and the steps of a recovery are a handful of
    // frames. A peer that sends more before logging in is not doing any of
    // those, and each one it sends costs a worker and possibly an Argon2.
    constexpr int kMaxPreLoginFrames = 16;

    // A newer client may know a request an older server does not, and one is
    // tolerated. A stream of them is not a client.
    constexpr int kMaxUnknownMagics = 8;

    // Warnings about one connection that are logged per window, after which
    // they are only counted.
    constexpr int kWarningsPerWindow = 5;
    constexpr auto kWarningWindow = std::chrono::seconds(60);

    // A buffer that held a large frame keeps its capacity after the frame is
    // consumed. Past this, and mostly empty, it is given back.
    constexpr int kSqueezeAbove = 256 * 1024;

    // An account id as a request names it, or empty when it does not parse.
    QString accountNamed(const QJsonObject& request, const char* key) {
        const QString text = request.value(QLatin1String(key)).toString().trimmed();
        bool ok = false;
        const quint64 id = text.size() <= 20 ? text.toULongLong(&ok) : 0;
        return ok && id != 0 ? QString::number(id) : QString();
    }

    // A refused DM send or edit names its conversation, and an edit its
    // message, wherever it is refused: the sender matches the answers to its
    // sends in order and fails only the one refused. An id that does not parse
    // goes back empty; the sender then takes the oldest send it waits on. A
    // refused device list fetch names the account asked about.
    void nameDmSend(quint32 magic, const QByteArray& body, QJsonObject& refusal) {
        // A remote one names its server too, as it named it: only then, so a local refusal keeps its shape.
        const auto nameServer = [&refusal](const QJsonObject& request, const char* key) {
            const QJsonValue v = request.value(QLatin1String(key));
            if (v.isString() && v.toString().size() <= 64) refusal[QLatin1String(key)] = v.toString();
        };

        if (magic == MAGIC_DEVICE_LIST_FETCH) {
            const QJsonObject request = QJsonDocument::fromJson(body).object();
            refusal["userId"] = accountNamed(request, "userId");
            nameServer(request, "server");
            return;
        }
        if (magic != MAGIC_DM_MESSAGE_SEND && magic != MAGIC_DM_MESSAGE_EDIT) return;

        const QJsonObject request = QJsonDocument::fromJson(body).object();
        refusal["toUserId"] = accountNamed(request, "toUserId");
        nameServer(request, "toServer");
        if (request.contains(QLatin1String("toServer"))) nameServer(request, "sendId");

        if (magic == MAGIC_DM_MESSAGE_EDIT) {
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
    auth_(context),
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
    frames_.add(kOwnFrames);
    for (const FrameHandler* handler : std::initializer_list<const FrameHandler*>{
             &attachments_, &audit_, &auth_, &chat_, &dm_, &devices_, &keyLogs_, &links_, &sync_, &gifs_, &moderation_,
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

    // Usually nothing is left over from the last read, and then the read
    // itself becomes the buffer instead of being copied into it.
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
        // Still waiting for the rest of it. Nothing to dispatch yet.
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

    // Discards anything pipelined behind the handshake. The whole buffer is
    // parsed as one JSON object, so where it ended is unknowable; clients wait
    // for HANDSHAKE_OK, which is what makes that safe.
    dataBuffer.clear();

    // One snapshot of the profile: the name and picture signed are the ones sent, whatever the owner saves meanwhile.
    profile_ = context.services.profile.current();
    QByteArray nameBytes = profile_->name.toUtf8();
    QByteArray iconHash  = profile_->iconHash;
    // Both ephemeral keys are under the signature, so a relay cannot swap
    // the client's half without the client noticing.
    QByteArray toSign    = synapsys::network::handshakeTranscript(clientNonce, clientPub, serverPub, nameBytes, iconHash);
    QByteArray signature = context.services.identity.sign(toSign);

    // Who this server is goes inside the session, when the client asks for
    // it: someone watching the line sees that a client connected, not to
    // which server. The session key is unauthenticated until the client has
    // checked this signature, and it sends nothing else until then.
    serverInfo_ = QJsonObject{
        {"identityKey", QString::fromLatin1(context.services.identity.publicKeyBytes().toBase64())},
        {"signature",   QString::fromLatin1(signature.toBase64())},
        {"serverName",  profile_->name},
        // Filled in when the answer is sent: the icon is up to a third of a
        // megabyte, and most connections never ask for it.
        {"icon",        QString()},
        // Shown before anyone registers, so members know what the owner can do.
        {"apoptosis",   QJsonObject{ {"armed", synapsys::services::apoptosis::armed()} }},
    };

    QJsonObject ack;
    ack["type"]   = "HANDSHAKE_OK";
    ack["proto"]  = static_cast<int>(synapsys::network::kProtocolVersion);
    ack["pubkey"] = QString::fromLatin1(serverPub.toBase64());

    // Queued like everything else, so a peer that handshakes and then does
    // not read costs no worker; it is dropped once it has taken nothing for
    // the pre-login stall budget.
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

const FrameSpec* ClientConnection::specFor(quint32 magic) const {
    if (const FrameSpec* row = frames_.find(magic)) return row;
    for (const FrameSpec& link : kLinkFrames)
        if (link.magic == magic) return &link;
    return nullptr;
}

quint32 ClientConnection::responseFor(quint32 magic) const {
    const FrameSpec* row = specFor(magic);
    return row ? row->response : 0;
}

void ClientConnection::replyFailed(quint32 requestMagic, const char* code, const QByteArray& body) {
    // Only where the client is actually waiting for an answer. A fire-and-forget
    // request such as typing has nothing to answer, and MAGIC_ERROR is not a
    // substitute: the client reads that as being disconnected.
    const quint32 responseMagic = responseFor(requestMagic);
    if (responseMagic == 0 || !secureLayer) return;

    QJsonObject refusal{{"error", QString::fromLatin1(code)}};
    nameDmSend(requestMagic, body, refusal);
    secureLayer->sendSecure(socket, responseMagic, 1, refusal);
}

bool ClientConnection::admitHeader(quint32 bodySize) {
    // Refused by its declared length before the body is buffered, which is
    // the only point at which refusing it saves anything. What it is, is
    // inside it: checked once it is open, in admitFrame().
    const quint32 cap = established() ? kLargestFrame : kLargestPreLoginFrame;
    if (bodySize > cap) {
        if (mayWarn())
            qWarning().nospace() << "Dropping socket " << socket << " - a frame declares " << bodySize
                                 << " bytes, more than " << cap << " this connection can need";
        return false;
    }
    return true;
}

bool ClientConnection::admitFrame(quint32 magic, qsizetype bodySize) {
    // A link carries the link's frames and nothing else.
    if (isLink() && !isPlexusLinkMagic(magic)) {
        if (mayWarn())
            qWarning().nospace() << "Dropping link socket " << socket << " - magic 0x" << Qt::hex << magic
                                 << Qt::dec << " is not a link frame";
        return false;
    }

    // Before login only the requests that lead to one. Anything else is not
    // refused with an answer, because every answer is a frame to write to a
    // peer that may not be reading it; the connection simply ends.
    const FrameSpec* row = specFor(magic);
    if (!established() && !(row && row->access == Access::PreLogin)) {
        if (mayWarn())
            qWarning().nospace() << "Dropping socket " << socket << " - magic 0x" << Qt::hex << magic
                                 << Qt::dec << " before logging in";
        return false;
    }

    // In the terms a row's cap is written in: the body, its sequence
    // number and the tag, as the ciphertext was before frames were padded.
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
    // Ended from elsewhere (a ban, a kick, a password changed) and only
    // waiting for its last notice to leave: nothing it sends is handled now.
    if (outbound_ && outbound_->ending()) {
        dataBuffer.clear();
        return true;
    }

    SecureRequest req;

    int offset = 0;
    int consumed = 0;
    for (;;) {
        // The peer is not taking what it was sent: its next request waits in
        // the buffer, and the reactor reads nothing more, until it has.
        if (aheadOfPeer()) {
            heldBack_ = true;
            break;
        }

        // The header is checked as soon as it is here, before the body it
        // announces is waited for: refusing a frame by its declared size is
        // only worth anything if the bytes are never buffered.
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

        // A frame that does not open is not a glitch: the peer holds the key
        // and the sequence, so this is tampering, replay or a broken client.
        // Either way the connection is over.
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
            // Nothing above this catches, so an escaped exception would leave
            // the worker and call std::terminate, taking every client with it.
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

        // Whatever rest of an answer is handed over now is this request's,
        // and refused under its name if it fails: none other runs before it.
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
        // Removing from the front keeps the allocation, so a buffer that once
        // held a large frame would otherwise hold its size for good.
        if (dataBuffer.capacity() > kSqueezeAbove && dataBuffer.size() < dataBuffer.capacity() / 4)
            dataBuffer.squeeze();
    }
    return true;
}

bool ClientConnection::isPlexusLinkMagic(quint32 magic) {
    for (const FrameSpec& link : kLinkFrames)
        if (link.magic == magic) return true;
    return false;
}

bool ClientConnection::handlePlexusFrame(quint32 magic, const QByteArray& body) {
    if (!context.plexus) return false;

    // Only a connection that has not logged in may become a link, and only by its hello.
    if (!plexus_) {
        if (loggedIn() || magic != MAGIC_PLEXUS_LINK_HELLO) {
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
    // The icon is up to a quarter megabyte, base64: sent once, to a client that
    // asks for the first time. Asking again, which a client never needs,
    // answers with the rest, so a few bytes cannot be turned into megabytes.
    if (!serverInfoSent_) {
        serverInfoSent_ = true;
        QJsonObject full = serverInfo_;
        full["icon"] = profile_->iconBase64;
        secureLayer->sendSecure(socket, MAGIC_SERVER_INFO, 0, full);
        return;
    }

    secureLayer->sendSecure(socket, MAGIC_SERVER_INFO, 0, serverInfo_);
}

bool ClientConnection::aheadOfPeer() {
    // A link's output is bounded by its window (rules/plexus/PlexusRules.h), and
    // both ends holding back for each other would stall it for good.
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

bool ClientConnection::dispatch(quint32 magic, const std::string& messageStr) {
    // What a refusal names the request by, for as long as its handler runs.
    const RequestScope naming(messageStr);

    // A bootstrapped account works only until it has chosen its own password.
    // Changing it, logging out and minting backup codes are the whole surface.
    if (const FrameSpec* row = specFor(magic); client.user.mustChangePassword() && !(row && row->access == Access::DuringPasswordChange)) {
        const quint32 responseMagic = responseFor(magic);
        QJsonObject refusal{{"error", "PASSWORD_CHANGE_REQUIRED"}};
        nameDmSend(magic, QByteArray::fromStdString(messageStr), refusal);
        secureLayer->sendSecure(socket, responseMagic != 0 ? responseMagic : MAGIC_ERROR, 1, refusal);
        return true;
    }

    // Direct messages are per device: a connection names its device first,
    // and one the account's list does not hold only links or starts over.
    if (const char* refusal = devices::gateRefusal(magic, client.deviceState); refusal && loggedIn()) {
        const quint32 responseMagic = responseFor(magic);
        QJsonObject answer{{"error", QString::fromLatin1(refusal)}, {"refused", QString::number(magic, 16)}};
        nameDmSend(magic, QByteArray::fromStdString(messageStr), answer);
        secureLayer->sendSecure(socket, responseMagic != 0 ? responseMagic : MAGIC_ERROR, 1, answer);
        return true;
    }

    // Test hooks (PLEXUS_TEST_HOOKS=1) only; without them these magics are nothing, like any unhandled one.
    if ((magic == kPlexusTestEnqueue || magic == kPlexusTestObserved) && context.plexus && context.plexus->testHooks()) {
        plexusAdmin_.handleTest(magic, messageStr, socket, client, secureLayer.get());
        return true;
    }
    if (magic == kPlexusTestDmTtl && context.plexus && context.plexus->testHooks()) {
        plexusDm_.handleTestTtl(messageStr, socket, client, secureLayer.get());
        return true;
    }
    if (magic == kPlexusTestHubTtl && context.plexus && context.plexus->testHooks()) {
        hubs_.handleTestTtl(messageStr, socket, client, secureLayer.get());
        return true;
    }
    if (magic == kPlexusTestHubMove && context.plexus && context.plexus->testHooks()) {
        hubs_.handleTestMove(messageStr, socket, client, secureLayer.get());
        return true;
    }

    // Plexus Hubs: every 0x1D frame is the hub handler's.
    if (HubHandler::handles(magic)) {
        hubs_.handle(magic, messageStr, socket, client, secureLayer.get());
        return true;
    }

    // A DM frame that names another server is the Plexus DM handler's alone, so a remote id is never read as a
    // local one; DMHandler's other frames refuse one that does. Read whole only when the body may hold such a key.
    if ((PlexusDmHandler::takesRemote(magic) || PlexusDmHandler::localOnly(magic)) && PlexusDmHandler::mayNameServer(messageStr)) {
        const QJsonObject request = QJsonDocument::fromJson(QByteArray::fromStdString(messageStr)).object();
        if (services::plexusdm::namesServer(request)) {
            if (PlexusDmHandler::takesRemote(magic)) plexusDm_.handleRemote(magic, request, socket, client, secureLayer.get());
            else plexusDm_.refuseRemote(magic, socket, client, secureLayer.get());
            return true;
        }
    }

    switch (magic) {
        case MAGIC_REGISTER:               auth_.handleRegister(messageStr, socket, peerIp, secureLayer.get());                  break;
        case MAGIC_LOGIN:                  handleLoginCommand(messageStr, false);                                                break;
        case MAGIC_LOGIN_RESUME:           handleLoginCommand(messageStr, true);                                                 break;
        case MAGIC_LOGIN_SALT:             auth_.handleLoginSalt(messageStr, socket, peerIp, client, secureLayer.get());                 break;
        case MAGIC_SERVER_INFO_REQUEST:    answerServerInfo();                                                                   break;
        case MAGIC_UPDATE:                 handleUpdateCommand(messageStr);                                                      break;
        case MAGIC_ACCOUNT_DELETE:         if (!handleAccountDeleteCommand(messageStr)) return false;                           break;
        case MAGIC_LOGOUT:                 return handleLogoutCommand();
        case MAGIC_CHAT_SEND:              chat_.handleChat(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_CHANNEL_UPDATE:         chat_.handleChannelUpdates(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_CHANNEL_HISTORY:        chat_.handleMessageHistoryRequest(messageStr, socket, secureLayer.get());             break;
        case MAGIC_CHANNEL_UNREAD_QUERY:   chat_.handleChannelUnreadQuery(messageStr, socket, secureLayer.get());                break;
        case MAGIC_CHANNEL_VIEWERS:        chat_.handleChannelViewers(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_MSG_LOOKUP:             chat_.handleMessageLookup(messageStr, socket, secureLayer.get());                     break;
        case MAGIC_MSG_EDIT:               chat_.handleMessageEdit(messageStr, socket, secureLayer.get());                       break;
        case MAGIC_MSG_DELETE:             chat_.handleMessageDelete(messageStr, socket, secureLayer.get());                     break;
        case MAGIC_MSG_BULK_DELETE:        chat_.handleMessageBulkDelete(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_MSG_BULK_MOVE:          chat_.handleMessageBulkMove(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_TYPING_START:           chat_.handleTypingStatus(messageStr, socket, client, secureLayer.get(), true);        break;
        case MAGIC_TYPING_STOP:            chat_.handleTypingStatus(messageStr, socket, client, secureLayer.get(), false);       break;

        case MAGIC_DM_KEY_UPLOAD:          dm_.handleDmIdentityUpload(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_PREKEY_UPLOAD:          dm_.handlePrekeyUpload(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_DM_IDENTITY_REQUEST:    dm_.handleDmIdentityRequest(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_PREKEY_BUNDLE_REQUEST:  dm_.handlePrekeyBundleRequest(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_DM_MESSAGE_SEND:        dm_.handleDmMessageSend(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_DM_MAILBOX_PREF_UPDATE: dm_.handleDmMailboxPrefUpdate(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_DM_MAILBOX_ACK:         dm_.handleDmMailboxAck(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_PRESENCE_SET:           handlePresenceSet(messageStr);                                                       break;
        case MAGIC_VIEWING:                handleViewing(messageStr);                                                           break;
        case MAGIC_DM_REQUEST:             dm_.handleDmRequest(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_DM_REQUEST_ACCEPT:      dm_.handleDmRequestAccept(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_DM_REQUEST_REJECT:      dm_.handleDmRequestReject(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_BLOCK_SET:              dm_.handleBlockSet(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_DM_SESSION_END:         dm_.handleDmSessionEnd(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_DM_MESSAGE_EDIT:        dm_.handleDmMessageEdit(messageStr, socket, client, secureLayer.get());               break;

        case MAGIC_DEVICE_HELLO:
            // A linked device's mailbox goes out once it is known which device it is.
            if (devices_.handleHello(messageStr, socket, client, secureLayer.get()))
                dm_.sendDmPostLoginData(socket, client, secureLayer.get());
            break;
        case MAGIC_DEVICE_LIST_PUBLISH:
            if (devices_.handlePublish(messageStr, socket, client, secureLayer.get()))
                dm_.sendDmPostLoginData(socket, client, secureLayer.get());
            break;
        case MAGIC_DEVICE_LIST_FETCH:      devices_.handleFetch(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_KEYLOG_HEAD:            keyLogs_.handleHead(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_KEYLOG_CONSISTENCY:     keyLogs_.handleConsistency(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_LINK_WAIT:              links_.handleWait(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LINK_JOIN:              links_.handleJoin(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LINK_MSG:               links_.handleMessage(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_LINK_END:               links_.handleEnd(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_SYNC_APPEND:            sync_.handleAppend(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_SYNC_READ:              sync_.handleRead(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_SYNC_COMPACT_BEGIN:     sync_.handleCompactBegin(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_SYNC_COMPACT_COMMIT:    sync_.handleCompactCommit(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_SYNC_SET_ENABLED:       sync_.handleSetEnabled(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_SYNC_PEER_OFFER:        sync_.handlePeerOffer(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_SYNC_PEER_MSG:          sync_.handlePeerMessage(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_SYNC_PEER_END:          sync_.handlePeerEnd(messageStr, socket, client, secureLayer.get());                   break;

        case MAGIC_USER_MGMT_ACTION:       handleUserManagementCommand(messageStr);                                              break;

        case MAGIC_RECOVERY_REQUEST:       recovery_.handleRecoveryRequest(messageStr, socket, peerIp, secureLayer.get());       break;
        case MAGIC_RECOVERY_VERIFY:        recovery_.handleRecoveryVerify(messageStr, socket, peerIp, secureLayer.get());        break;
        case MAGIC_BACKUP_RECOVERY:        recovery_.handleBackupCodeRecovery(messageStr, socket, peerIp, secureLayer.get());    break;
        case MAGIC_BACKUP_REGENERATE:      auth_.handleBackupCodeRegenerate(messageStr, socket, client, secureLayer.get());  break;
        case MAGIC_RECOVERY_PROVISION:     auth_.handleRecoveryProvision(messageStr, socket, client, secureLayer.get());      break;
        case MAGIC_BACKUP_CODE_OPEN:       codes_.handleOpen(messageStr, socket, client, peerIp, secureLayer.get());          break;
        case MAGIC_CODE_WRAPS_SET:         codes_.handleWrapsSet(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_KEYRING_SET:            codes_.handleKeyringSet(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_APOPTOSIS_SET:          auth_.handleApoptosisSet(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_APOPTOSIS_REMOVE:       auth_.handleApoptosisRemove(messageStr, socket, client, secureLayer.get());        break;

        case MAGIC_AVATAR_REQUEST:         auth_.handleAvatarRequest(messageStr, socket, secureLayer.get());                    break;

        case MAGIC_ATTACH_BEGIN:           attachments_.handleBegin(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_CHUNK:           attachments_.handleChunk(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_FETCH:           attachments_.handleFetch(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_RELEASE:         attachments_.handleRelease(messageStr, socket, client, secureLayer.get());            break;

        case MAGIC_GIF_SEARCH:             gifs_.handleSearch(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_ROLE_MANAGE:            roleHandler_.handleManage(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_INVITE_CREATE:          roleHandler_.handleInviteCreate(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_INVITE_PAUSE:           roleHandler_.handleInvitePause(messageStr, socket, client, secureLayer.get());        break;
        case MAGIC_INVITE_PAUSE_GET:       roleHandler_.handleInvitePauseGet(messageStr, socket, client, secureLayer.get());     break;
        case MAGIC_INVITE_LIST:            roleHandler_.handleInviteList(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_INVITE_REVOKE:          roleHandler_.handleInviteRevoke(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_SETTINGS_REQUEST:       roleHandler_.handleSettingsRequest(messageStr, socket, client, secureLayer.get());    break;
        case MAGIC_SETTINGS_UPDATE:        roleHandler_.handleSettingsUpdate(messageStr, socket, client, secureLayer.get());     break;
        case MAGIC_SERVER_PROFILE_UPDATE:  roleHandler_.handleServerProfileUpdate(messageStr, socket, client, secureLayer.get()); break;
        case MAGIC_SERVER_PICTURE_REQUEST: roleHandler_.handleServerPictureRequest(messageStr, socket, client, secureLayer.get()); break;
        case MAGIC_PIN_SET:                chat_.handlePinSet(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_PIN_LIST:               chat_.handlePinList(messageStr, socket, secureLayer.get());                           break;
        case MAGIC_SEARCH:                 chat_.handleSearch(messageStr, socket, secureLayer.get());                            break;
        case MAGIC_INBOX:                  chat_.handleInbox(messageStr, socket, secureLayer.get());                             break;
        case MAGIC_REACTION_SET:           chat_.handleReactionSet(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_THREAD_CREATE:          threads_.handleCreate(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_THREAD_LIST:            threads_.handleList(messageStr, socket, secureLayer.get());                           break;
        case MAGIC_THREAD_RENAME:          threads_.handleRename(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_THREAD_DELETE:          threads_.handleDelete(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_THREAD_FOLLOW:          threads_.handleFollow(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_THREAD_LOCK:            threads_.handleMark(messageStr, socket, client, secureLayer.get(), false);           break;
        case MAGIC_THREAD_ARCHIVE:         threads_.handleMark(messageStr, socket, client, secureLayer.get(), true);            break;
        case MAGIC_THREAD_TO_FORUM:        threads_.handleToForum(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_THREAD_AUDIENCE:        threads_.handleAudience(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_CARD_CREATE:            cards_.handleCreate(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_CARD_VOTE:              cards_.handleVote(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CARD_CLOSE:             cards_.handleClose(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_CARD_SUBMIT:            cards_.handleSubmit(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_CARD_MINE:              cards_.handleMine(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CARD_ANSWERS:           cards_.handleAnswers(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_RULES_GET:              rules_.handleGet(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_RULES_SAVE:             rules_.handleSave(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_RULES_AGREE:            rules_.handleAgree(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_POST_ARCHIVE:           rules_.handleArchive(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_FORUM_LIST:             forum_.handleList(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_MEDIA_LIST:             media_.handleList(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_MEDIA_ALBUMS:           media_.handleAlbums(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_MEDIA_ALBUM:            media_.handleAlbum(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_MEDIA_ALBUM_EDIT:       media_.handleAlbumEdit(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_CALL_TICKET:            calls_.handleTicket(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_CALL_JOINED:            calls_.handleJoined(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_CALL_LEAVE:             calls_.handleLeave(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_CALL_SELF:              calls_.handleSelf(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CALL_MODERATE:          calls_.handleModerate(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_CALL_LIST:              calls_.handleList(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CALL_ROOMS:             calls_.handleRooms(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_CALL_ROOM_SAVE:         calls_.handleRoomSave(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_CALL_ROOM_DELETE:       calls_.handleRoomDelete(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_CALL_MOVE:              calls_.handleMove(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CALL_TALK:              calls_.handleTalk(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CALL_VOICE_SETTINGS:    calls_.handleVoiceSettings(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_CALL_VOICE:             calls_.handleVoice(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_CALL_STREAM:            calls_.handleStream(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_CALL_DM_TICKET:         calls_.handleDmTicket(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_PLEXUS_CALL_TUNNEL:     calls_.handleCallTunnel(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_CALL_HAND:              calls_.handleHand(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_CALL_WATCH:             calls_.handleWatch(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_EVENT_LIST:             events_.handleList(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_EVENT_GET:              events_.handleGet(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_EVENT_CREATE:           events_.handleCreate(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_EVENT_EDIT:             events_.handleEdit(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_EVENT_DELETE:           events_.handleDelete(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_EVENT_RSVP:             events_.handleRsvp(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_EVENT_ANSWERS:          events_.handleAnswers(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_EVENT_THREAD:           events_.handleThread(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_SCHED_GET:              scheduling_.handleGet(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_SCHED_CREATE:           scheduling_.handleCreate(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_SCHED_ANSWER:           scheduling_.handleAnswer(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_SCHED_CLOSE:            scheduling_.handleClose(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_SCHED_REMIND:           scheduling_.handleRemind(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_TEMPLATE_STATE:         templates_.handleState(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_TEMPLATE_IMPORT:        templates_.handleImport(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_REFLEX_LIST:            reflexes_.handleList(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_REFLEX_GET:             reflexes_.handleGet(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_REFLEX_SAVE:            reflexes_.handleSave(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_REFLEX_DELETE:          reflexes_.handleDelete(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_REFLEX_ENABLE:          reflexes_.handleEnable(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_REFLEX_PAUSE_ALL:       reflexes_.handlePauseAll(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_REFLEX_COMMANDS:        reflexes_.handleCommands(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_REFLEX_COMMAND:         reflexes_.handleCommand(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_REFLEX_ACTIONS:         reflexes_.handleActions(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_REFLEX_ACTION:          reflexes_.handleAction(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_REFLEX_TEST:                 reflexes_.handleTest(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_REFLEX_HISTORY:              reflexes_.handleHistory(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_REFLEX_STOP_RUN:             reflexes_.handleStopRun(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_REFLEX_RUN_AGAIN:            reflexes_.handleRunAgain(messageStr, socket, client, secureLayer.get());        break;
        case MAGIC_REFLEX_RUN_NOW:              reflexes_.handleRunNow(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_REFLEX_VERSIONS:             reflexes_.handleVersions(messageStr, socket, client, secureLayer.get());        break;
        case MAGIC_REFLEX_VERSION:              reflexes_.handleVersion(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_REFLEX_RESTORE:              reflexes_.handleRestore(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_REFLEX_VALUES:               reflexes_.handleValues(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_REFLEX_EVENTS:               reflexes_.handleEvents(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_REFLEX_VALUE_ENTRIES:        reflexes_.handleValueEntries(messageStr, socket, client, secureLayer.get());    break;
        case MAGIC_REFLEX_VALUE_SAVE:           reflexes_.handleValueSave(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_REFLEX_VALUE_DELETE:         reflexes_.handleValueDelete(messageStr, socket, client, secureLayer.get());     break;
        case MAGIC_REFLEX_VALUE_SET:            reflexes_.handleValueSet(messageStr, socket, client, secureLayer.get());        break;
        case MAGIC_REFLEX_BUTTON:               reflexes_.handleButton(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_REFLEX_PICK:                 reflexes_.handlePick(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_REFLEX_CHANNEL_TAKEOVER:     reflexes_.handleTakeOver(messageStr, socket, client, secureLayer.get());        break;
        case MAGIC_ROLEMENU_GET:                roleMenus_.handleGet(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_ROLEMENU_SAVE:               roleMenus_.handleSave(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_ROLEMENU_PICK:               roleMenus_.handlePick(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_WATCH_START:                 watch_.handleStart(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_WATCH_CONTROL:               watch_.handleControl(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_WATCH_SETTINGS:              watch_.handleSettings(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_WATCH_STATUS:                watch_.handleStatus(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_WATCH_STOP:                  watch_.handleStop(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_WATCH_GET:                   watch_.handleGet(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_REFLEX_FORM_ANSWER:          reflexes_.handleForm(messageStr, socket, client, secureLayer.get(), true);      break;
        case MAGIC_REFLEX_FORM_CANCEL:          reflexes_.handleForm(messageStr, socket, client, secureLayer.get(), false);     break;
        case MAGIC_FORUM_POST:             forum_.handlePost(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_FORUM_SOLVE:            forum_.handleSolve(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_FORUM_TAGS:             forum_.handleTags(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_FORUM_SETTINGS_GET:     forum_.handleSettingsGet(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_FORUM_SETTINGS_SAVE:    forum_.handleSettingsSave(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_FORUM_VOTE:             forum_.handleVote(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_FORUM_LOCK:             forum_.handleLock(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_FORUM_DUPLICATE:        forum_.handleDuplicate(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_FORUM_MERGE:            forum_.handleMerge(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_FORUM_SIMILAR:          forum_.handleSimilar(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_POST_SCHEDULE:          postSchedule_.handleSchedule(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_POST_SCHEDULED:         postSchedule_.handleScheduled(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_POST_SCHEDULE_CANCEL:   postSchedule_.handleCancel(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_POST_ACK:               postAcks_.handleAck(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_POST_ACKS:              postAcks_.handleAcks(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_POST_REMIND:            postAcks_.handleRemind(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_DOCS_LIST:              docs_.handleList(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_DOCS_PAGE:              docs_.handlePage(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_DOCS_CREATE:            docs_.handleCreate(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_DOCS_SAVE:              docs_.handleSave(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_DOCS_LOCK:              docs_.handleLock(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_DOCS_MOVE:              docs_.handleMove(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_DOCS_HISTORY:           docs_.handleHistory(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_DOCS_VERSION:           docs_.handleVersion(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_DOCS_RESTORE:           docs_.handleRestore(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_DOCS_DELETE:            docs_.handleDelete(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_DOCS_ACCESS:            docs_.handleAccess(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_DOCS_TEMPLATES:         docs_.handleTemplates(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_DOCS_TEMPLATE_SAVE:     docs_.handleTemplateSave(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_DOCS_TEMPLATE_DELETE:   docs_.handleTemplateDelete(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_DOCS_COMMENTS:          docs_.handleComments(messageStr, socket, client, secureLayer.get());                  break;
        case MAGIC_DOCS_COMMENT_ADD:       docs_.handleCommentAdd(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_DOCS_COMMENT_RESOLVE:   docs_.handleCommentResolve(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_DOCS_COMMENT_DELETE:    docs_.handleCommentDelete(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_DOCS_SUGGESTION_SETTLE: docs_.handleSuggestionSettle(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_LIST_GET:               lists_.handleGet(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_LIST_ITEM:              lists_.handleItem(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LIST_CREATE:            lists_.handleCreate(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_LIST_EDIT:              lists_.handleEdit(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LIST_MOVE:              lists_.handleMove(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LIST_CHECK:             lists_.handleCheck(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_LIST_VOTE:              lists_.handleVote(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_LIST_DELETE:            lists_.handleDelete(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_LIST_THREAD:            lists_.handleThread(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_LIST_SETTINGS_SAVE:     lists_.handleSettingsSave(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_LIST_TEMPLATES:         lists_.handleTemplates(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_LIST_TEMPLATE_SAVE:     lists_.handleTemplateSave(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_LIST_TEMPLATE_DELETE:   lists_.handleTemplateDelete(messageStr, socket, client, secureLayer.get());           break;
        case MAGIC_LIST_TEMPLATE_APPLY:    lists_.handleTemplateApply(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_EXPRESSION_ADD:         roleHandler_.handleExpressionAdd(messageStr, socket, client, secureLayer.get());      break;
        case MAGIC_EXPRESSION_RENAME:      roleHandler_.handleExpressionRename(messageStr, socket, client, secureLayer.get());   break;
        case MAGIC_EXPRESSION_DELETE:      roleHandler_.handleExpressionDelete(messageStr, socket, client, secureLayer.get());   break;
        case MAGIC_AUDIT_LOG_REQUEST:      audit_.handleRequest(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_GIF_MEDIA:              gifs_.handleMedia(messageStr, socket, client, secureLayer.get());                     break;
        case MAGIC_PLEXUS_LINKS_FETCH:     plexusAdmin_.handleFetch(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_PLEXUS_LINK_ADD:        plexusAdmin_.handleAdd(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_PLEXUS_LINK_REMOVE:     plexusAdmin_.handleRemove(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_PLEXUS_LINK_PAUSE:      plexusAdmin_.handlePause(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_PLEXUS_LINK_APPROVE:    plexusAdmin_.handleApprove(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_PLEXUS_SERVER_BLOCK:    plexusAdmin_.handleBlock(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_PLEXUS_USER_BLOCK:      plexusAdmin_.handleUserBlock(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_PLEXUS_PROFILES_FETCH:  plexusDm_.handleProfilesFetch(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_PLEXUS_PEERS_FETCH:     plexusDm_.handlePeersFetch(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_PLEXUS_DM_LOOKUP:       plexusDm_.handleLookup(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_PLEXUS_REQUESTS_SET:    plexusDm_.handleRequestsSet(messageStr, socket, client, secureLayer.get());           break;

        default: {
            if (++unknownMagics_ > kMaxUnknownMagics) {
                if (mayWarn())
                    qWarning() << "Dropping socket" << socket << "-" << unknownMagics_ << "requests nothing handles";
                return false;
            }

            if (mayWarn())
                qWarning() << "Unknown command magic: " << Qt::hex << magic << "from socket: " << socket;
            break;
        }
    }
    return true;
}

void ClientConnection::handleLoginCommand(const std::string& messageStr, bool resume) {
    // The answer to a login that succeeds carries the account, the channel
    // tree and what follows it from the same handler, which is more than the
    // pre-login cap allows. So the attempt runs under the logged-in one, and
    // is put back if it fails, when all that was sent is a short refusal.
    // Put back however the attempt ends, a throw included: otherwise a login
    // that failed by exception would leave the connection with a logged-in
    // connection's room to fill.
    struct PutBack {
        ClientConnection& controller;
        ~PutBack() { controller.outbound_->setLoggedIn(controller.loggedIn_.load(std::memory_order_relaxed)); }
    } putBack{ *this };

    outbound_->setLoggedIn(true);
    const bool loggedIn = resume ? auth_.handleResume(messageStr, socket, peerIp, client, secureLayer.get())
                                 : auth_.handleLogin(messageStr, socket, peerIp, client, secureLayer.get());

    if (loggedIn) loggedIn_.store(true, std::memory_order_relaxed);

    // The mailbox and the prekey count wait for MAGIC_DEVICE_HELLO: both are the device's, not the account's.
    if (loggedIn && presenceController) presenceController->userConnected(client.user, socket);
}

void ClientConnection::handleUpdateCommand(const std::string& messageStr) {
    const bool changed = auth_.handleUpdate(messageStr, socket, client, secureLayer.get());

    // Only when something changed: a rebuild reads every account, and a
    // refused request must not be a way to ask for one.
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

    // Each is a roster to everyone: dropped past the budget, like typing
    // notices, which nobody waits for an answer to either.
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
            context.messageController.sendSecure(ch->socket(), ch->layer.get(), MAGIC_PRESENCE_CHOICE, 0, told);
    }

    if (presenceController) presenceController->refreshUserList();
}

void ClientConnection::handleViewing(const std::string& messageStr) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (userId == 0) return;

    // Each one is a write under the lock every connection shares: bounded
    // like typing, in a budget of its own. One dropped costs only typing
    // notices, until the next.
    const QString limiterKey = QStringLiteral("viewing:") + QString::number(userId);
    if (!context.services.limiters[app::Limit::Typing].take(limiterKey)) return;

    // Anything that is not a channel id is no channel. Whether it may see the
    // channel is asked whenever something is sent there, not here.
    const QString channel = QJsonDocument::fromJson(QByteArray::fromStdString(messageStr)).object().value("channelId").toString();
    bool ok = false;
    const uint64_t viewing = channel.size() <= 20 ? channel.toULongLong(&ok) : 0;

    std::lock_guard<std::mutex> lock(context.state.mutex);
    for (auto& c : context.state.clients)
        if (c.socket == socket) c.viewing = ok ? viewing : 0;
}

bool ClientConnection::handleAccountDeleteCommand(const std::string& messageStr) {
    const bool hadAccount = client.user.userId() != 0;
    auth_.handleAccountDelete(messageStr, socket, client, secureLayer.get());
    const bool deleted = hadAccount && client.user.userId() == 0;

    // The account leaves everyone's member list.
    if (presenceController) {
        presenceController->refreshUserList();
    }

    if (!deleted) return true;

    // And this connection ends with it: it was opened for an account that is
    // gone, and every limit on it was that account's. The answer goes first.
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

void ClientConnection::handleUserManagementCommand(const std::string& messageStr) {
    const bool changed = moderation_.handleUserManagementAction(messageStr, socket, client, secureLayer.get());

    if (changed && presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientConnection::finish() {
    if (finished_) return;
    finished_ = true;

    // A link connection's end, told to the links; it only notes it (this is the reactor's thread).
    if (plexus_ && context.plexus) context.plexus->sessionClosed(plexus_);

    // Whatever was still waiting is for a connection that has ended. Anyone
    // still holding the layer is refused from here on rather than queueing
    // more for nobody.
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

    // Their call ends with the connection they joined it from, on a worker: it talks to LiveKit.
    if (context.calls && client.user.userId() > 0)
        context.calls->connectionClosed(static_cast<uint64_t>(client.user.userId()), socket);

    // Everyone else learns of it from the roster, built on its own thread:
    // this only asks for one, which finish(), on the reactor's thread, may do.
    if (!client.user.username().isEmpty() && presenceController)
        presenceController->userDisconnected(client.user.username());
}

} // namespace synapsys::controller