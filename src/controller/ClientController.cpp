#include "ClientController.h"
#include "../network/SecureProtocol.h"

#include "../utils/AuthUtils.h"
#include "../utils/SocketUtils.h"

#include <QByteArray>
#include <QDebug>
#include <QThreadPool>
#include <iostream>
#include <cstring>
#include <string>
#include <memory>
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
    // ten megabytes before login is memory an unauthenticated peer controls.
    constexpr int kMaxHandshakeBytes = 4096;

    // Until it has logged in, a peer sends a login, a registration or a
    // recovery step, none of them more than a few kilobytes. What it may make
    // this side hold before then is bounded well under the frame buffer.
    constexpr int kMaxPreLoginBytes = 1024 * 1024;

    // Longest the handshake answer may take to write. It is one small frame,
    // and a peer that will not take it in this long is not going to.
    constexpr int kHandshakeSendMs = 10 * 1000;

    /**
     * @brief Writes bytes to a socket, giving up rather than waiting forever.
     *
     * A blocking send() on a peer that never reads parks the worker for good;
     * this polls and writes what the socket takes, and stops at a deadline.
     */
    bool sendBounded(SocketType sock, const QByteArray& data) {
        using namespace synapsys::network;
        using namespace std::chrono;
        prepareSend(sock);
        const auto deadline = steady_clock::now() + milliseconds(kHandshakeSendMs);
        size_t sent = 0;
        while (sent < static_cast<size_t>(data.size())) {
            const auto left = duration_cast<milliseconds>(deadline - steady_clock::now()).count();
            if (left <= 0) return false;
            if (!waitWritable(sock, static_cast<int>(left))) continue;
            const long n = platformSend(sock, data.constData() + sent, data.size() - sent);
            if (n > 0) { sent += static_cast<size_t>(n); continue; }
            if (n < 0 && (sendInterrupted() || sendTimedOut())) continue;
            return false;
        }
        return true;
    }
}

ClientController::ClientController(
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
    gifs_(context),
    moderation_(context),
    recovery_(context),
    roleHandler_(context),
    user(),
    client(clientSocket, user),
    peerIp(QString::fromStdString(peerAddress))
{}

void ClientController::run() {
    begin();

    char buffer[65536];
    while (!context.state.shuttingDown) {
        const int bytesRecv = recv(socket, buffer, sizeof(buffer), 0);
        if (bytesRecv <= 0) {
            if (bytesRecv < 0) qDebug() << "recv error on socket" << socket;
            break;
        }
        if (!onBytes(buffer, bytesRecv)) break;
    }

    // finish() drops this connection's reference to the descriptor; it closes
    // once no broadcast is still holding it.
    finish();
}

void ClientController::begin() {
    handle_ = std::make_shared<model::SocketHandle>(socket);
}

bool ClientController::onBytes(const char* data, int length) {
    if (context.state.shuttingDown) return false;

    dataBuffer.append(data, length);

    if (dataBuffer.size() > kMaxBufferSize) {
        qWarning() << "Client" << socket << "exceeded the buffer limit, disconnecting";
        return false;
    }
    if (!secureLayer && dataBuffer.size() > kMaxHandshakeBytes) {
        qWarning() << "Client" << socket << "sent" << dataBuffer.size() << "bytes without a handshake, disconnecting";
        return false;
    }
    if (!loggedIn_.load(std::memory_order_relaxed) && dataBuffer.size() > kMaxPreLoginBytes) {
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

bool ClientController::consumeHandshake() {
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

    secureLayer = serverLayer;

    // Discards anything pipelined behind the handshake. The whole buffer is
    // parsed as one JSON object, so where it ended is unknowable; clients wait
    // for HANDSHAKE_OK, which is what makes that safe.
    dataBuffer.clear();

    QByteArray nameBytes = context.services.identity.serverName().toUtf8();
    QByteArray iconHash  = context.services.icon.iconHash();
    // Both ephemeral keys are under the signature, so a relay cannot swap
    // the client's half without the client noticing.
    QByteArray toSign    = synapsys::network::handshakeTranscript(clientNonce, clientPub, serverPub, nameBytes, iconHash);
    QByteArray signature = context.services.identity.sign(toSign);

    QJsonObject ack;
    ack["type"]        = "HANDSHAKE_OK";
    ack["proto"]       = static_cast<int>(synapsys::network::kProtocolVersion);
    ack["pubkey"]      = QString::fromLatin1(serverPub.toBase64());
    ack["identityKey"] = QString::fromLatin1(context.services.identity.publicKeyBytes().toBase64());
    ack["serverName"]  = context.services.identity.serverName();
    ack["icon"]        = context.services.icon.hasIcon() ? context.services.icon.iconBase64() : QString();
    ack["signature"]   = QString::fromLatin1(signature.toBase64());

    QByteArray ackData = QJsonDocument(ack).toJson(QJsonDocument::Compact);
    if (!sendBounded(socket, ackData)) {
        qWarning() << "Client" << socket << "did not take the handshake answer, disconnecting";
        return false;
    }

    {
        auto channel = std::make_shared<model::ClientChannel>();
        channel->handle = handle_;
        channel->layer  = secureLayer;

        std::lock_guard<std::mutex> lock(context.state.mutex);
        context.state.channels[socket] = std::move(channel);
    }

    return true;
}

quint32 ClientController::responseMagicFor(quint32 requestMagic) {
    switch (requestMagic) {
        case MAGIC_LOGIN:                   return MAGIC_LOGIN_RESPONSE;
        case MAGIC_REGISTER:                return MAGIC_REGISTER_RESPONSE;
        case MAGIC_UPDATE:
        case MAGIC_UPDATE_BIN:              return MAGIC_UPDATE_RESPONSE;
        case MAGIC_CHANNEL_UPDATE:          return MAGIC_CHANNEL_RESPONSE;
        case MAGIC_CHANNEL_UNREAD_QUERY:    return MAGIC_CHANNEL_UNREAD_RESPONSE;
        case MAGIC_MSG_LOOKUP:              return MAGIC_MSG_LOOKUP_RESPONSE;
        case MAGIC_RECOVERY_REQUEST:
        case MAGIC_RECOVERY_VERIFY:         return MAGIC_RECOVERY_RESPONSE;
        case MAGIC_BACKUP_RECOVERY:         return MAGIC_BACKUP_RECOVERY_RESPONSE;
        case MAGIC_BACKUP_REGENERATE:       return MAGIC_BACKUP_REGENERATE_RESPONSE;
        case MAGIC_ACCOUNT_DELETE:          return MAGIC_ACCOUNT_DELETE_RESPONSE;
        case MAGIC_RECOVERY_PROVISION:      return MAGIC_RECOVERY_PROVISION_RESPONSE;
        case MAGIC_USER_MGMT_ACTION:        return MAGIC_USER_MGMT_ACTION_RESPONSE;
        case MAGIC_PREKEY_BUNDLE_REQUEST:   return MAGIC_PREKEY_BUNDLE_RESPONSE;
        case MAGIC_DM_KEY_REQUEST:          return MAGIC_DM_KEY_RESPONSE;
        case MAGIC_DM_IDENTITY_REQUEST:     return MAGIC_DM_IDENTITY_RESPONSE;
        case MAGIC_DM_MESSAGE_SEND:         return MAGIC_DM_MESSAGE_SEND_RESPONSE;
        case MAGIC_ATTACH_BEGIN:            return MAGIC_ATTACH_BEGIN_RESPONSE;
        case MAGIC_ATTACH_CHUNK:            return MAGIC_ATTACH_CHUNK_RESPONSE;
        case MAGIC_ATTACH_FETCH:            return MAGIC_ATTACH_FETCH_RESPONSE;
        case MAGIC_GIF_SEARCH:              return MAGIC_GIF_SEARCH_RESPONSE;
        case MAGIC_ROLE_MANAGE:             return MAGIC_ROLE_MANAGE_RESPONSE;
        case MAGIC_INVITE_CREATE:           return MAGIC_INVITE_CREATE_RESPONSE;
        case MAGIC_AUDIT_LOG_REQUEST:       return MAGIC_AUDIT_LOG_RESPONSE;
        default:                            return 0;
    }
}

void ClientController::replyFailed(quint32 requestMagic, const char* code) {
    // Only where the client is actually waiting for an answer. A fire-and-forget
    // request such as typing has nothing to answer, and MAGIC_ERROR is not a
    // substitute: the client reads that as being disconnected.
    const quint32 responseMagic = responseMagicFor(requestMagic);
    if (responseMagic == 0 || !secureLayer) return;

    secureLayer->sendSecure(socket, responseMagic, 1,
                            QJsonObject{{"error", QString::fromLatin1(code)}});
}

bool ClientController::consumeFrames() {
    SecureRequest req;

    int offset = 0;
    int consumed = 0;
    while (SecureRequest::deserializeAt(dataBuffer, offset, req, consumed)) {
        offset += consumed;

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

        try {
            dispatch(req.header.magic, decrypted.toStdString());
        } catch (const services::PoolTimeout& e) {
            // Transient: the pool is saturated, not the request's fault.
            qWarning().nospace()
                << "Handler for magic 0x" << Qt::hex << req.header.magic
                << Qt::dec << " on socket " << socket << " gave up: " << e.what();
            replyFailed(req.header.magic, "SERVER_BUSY");
        } catch (const synapsys::auth_detail::HashGateBusy& e) {
            // Every password hashing slot stayed taken: as transient as the pool.
            qWarning().nospace()
                << "Handler for magic 0x" << Qt::hex << req.header.magic
                << Qt::dec << " on socket " << socket << " gave up: " << e.what();
            replyFailed(req.header.magic, "SERVER_BUSY");
        } catch (const std::exception& e) {
            // Nothing above this catches, so an escaped exception would leave
            // the worker and call std::terminate, taking every client with it.
            qWarning().nospace()
                << "Handler for magic 0x" << Qt::hex << req.header.magic
                << Qt::dec << " on socket " << socket << " threw: " << e.what();
            replyFailed(req.header.magic, "SERVER_ERROR");
        } catch (...) {
            qWarning().nospace()
                << "Handler for magic 0x" << Qt::hex << req.header.magic
                << Qt::dec << " on socket " << socket << " threw a non-standard exception";
            replyFailed(req.header.magic, "SERVER_ERROR");
        }
    }

    if (consumed < 0) {
        qWarning() << "Dropping socket" << socket << "- frame header declares an impossible body size";
        return false;
    }

    if (offset > 0) dataBuffer.remove(0, offset);
    return true;
}

void ClientController::dispatch(quint32 magic, const std::string& messageStr) {
    // A bootstrapped account works only until it has chosen its own password.
    // Changing it, logging out and minting backup codes are the whole surface.
    if (client.user.mustChangePassword()
        && magic != MAGIC_UPDATE && magic != MAGIC_LOGOUT && magic != MAGIC_BACKUP_REGENERATE) {
        const quint32 responseMagic = responseMagicFor(magic);
        secureLayer->sendSecure(socket, responseMagic != 0 ? responseMagic : MAGIC_ERROR, 1,
                                {{"error", "PASSWORD_CHANGE_REQUIRED"}});
        return;
    }

    switch (magic) {
        case MAGIC_REGISTER:               auth_.handleRegister(messageStr, socket, peerIp, secureLayer.get());                  break;
        case MAGIC_LOGIN:                  handleLoginCommand(messageStr);                                                       break;
        case MAGIC_UPDATE:                 handleUpdateCommand(messageStr);                                                      break;
        case MAGIC_ACCOUNT_DELETE:         handleAccountDeleteCommand(messageStr);                                               break;
        case MAGIC_CHAT_SEND:              chat_.handleChat(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_CHANNEL_UPDATE:         chat_.handleChannelUpdates(messageStr, socket, client, secureLayer.get());            break;
        case MAGIC_CHANNEL_HISTORY:        chat_.handleMessageHistoryRequest(messageStr, socket, secureLayer.get());             break;
        case MAGIC_CHANNEL_UNREAD_QUERY:   chat_.handleChannelUnreadQuery(messageStr, socket, secureLayer.get());                break;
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
        case MAGIC_DM_REQUEST:             dm_.handleDmRequest(messageStr, socket, client, secureLayer.get());                   break;
        case MAGIC_DM_REQUEST_ACCEPT:      dm_.handleDmRequestAccept(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_DM_REQUEST_REJECT:      dm_.handleDmRequestReject(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_DM_SESSION_END:         dm_.handleDmSessionEnd(messageStr, socket, client, secureLayer.get());                break;
        case MAGIC_DM_MESSAGE_EDIT:        dm_.handleDmMessageEdit(messageStr, socket, client, secureLayer.get());               break;
        case MAGIC_DM_MESSAGE_DELETE:      dm_.handleDmMessageDelete(messageStr, socket, client, secureLayer.get());             break;

        case MAGIC_USER_MGMT_ACTION:       handleUserManagementCommand(messageStr);                                              break;

        case MAGIC_RECOVERY_REQUEST:       recovery_.handleRecoveryRequest(messageStr, socket, peerIp, secureLayer.get());       break;
        case MAGIC_RECOVERY_VERIFY:        recovery_.handleRecoveryVerify(messageStr, socket, peerIp, secureLayer.get());        break;
        case MAGIC_BACKUP_RECOVERY:        recovery_.handleBackupCodeRecovery(messageStr, socket, peerIp, secureLayer.get());    break;
        case MAGIC_BACKUP_REGENERATE:      auth_.handleBackupCodeRegenerate(messageStr, socket, client, secureLayer.get());  break;
        case MAGIC_RECOVERY_PROVISION:     auth_.handleRecoveryProvision(messageStr, socket, client, secureLayer.get());      break;

        case MAGIC_AVATAR_REQUEST:         auth_.handleAvatarRequest(messageStr, socket, secureLayer.get());                    break;

        case MAGIC_ATTACH_BEGIN:           attachments_.handleBegin(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_CHUNK:           attachments_.handleChunk(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_FETCH:           attachments_.handleFetch(messageStr, socket, client, secureLayer.get());              break;
        case MAGIC_ATTACH_RELEASE:         attachments_.handleRelease(messageStr, socket, client, secureLayer.get());            break;

        case MAGIC_GIF_SEARCH:             gifs_.handleSearch(messageStr, socket, client, secureLayer.get());                    break;
        case MAGIC_ROLE_MANAGE:            roleHandler_.handleManage(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_INVITE_CREATE:          roleHandler_.handleInviteCreate(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_AUDIT_LOG_REQUEST:      audit_.handleRequest(messageStr, socket, client, secureLayer.get());                 break;
        case MAGIC_GIF_MEDIA:              gifs_.handleMedia(messageStr, socket, client, secureLayer.get());                     break;

        default: {
            qWarning() << "Unknown command magic: " << Qt::hex << magic << "from socket: " << socket;
            break;
        }
    }
}

void ClientController::handleLoginCommand(const std::string& messageStr) {
    const bool loggedIn = auth_.handleLogin(messageStr, socket, peerIp, client, secureLayer.get());

    if (loggedIn) loggedIn_.store(true, std::memory_order_relaxed);

    if (loggedIn && presenceController) {
        presenceController->userConnected(client.user);
        dm_.sendDmPostLoginData(socket, client, secureLayer.get());
    }
}

void ClientController::handleUpdateCommand(const std::string& messageStr) {
    const bool changed = auth_.handleUpdate(messageStr, socket, client, secureLayer.get());

    // Only when something changed: a rebuild reads every account, and a
    // refused request must not be a way to ask for one.
    if (changed && presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientController::handleAccountDeleteCommand(const std::string& messageStr) {
    auth_.handleAccountDelete(messageStr, socket, client, secureLayer.get());

    // The account leaves everyone's member list, and this connection is no
    // longer anybody's: a later request on it is refused as not logged in.
    if (presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientController::handleUserManagementCommand(const std::string& messageStr) {
    const bool changed = moderation_.handleUserManagementAction(messageStr, socket, client, secureLayer.get());

    if (changed && presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientController::finish() {
    if (finished_) return;
    finished_ = true;

    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        context.state.channels.erase(socket);

        auto it = std::remove_if(context.state.clients.begin(), context.state.clients.end(),
            [this](const Client& c) { return c.socket == socket; });
        context.state.clients.erase(it, context.state.clients.end());

        auto sockIt = std::remove(context.state.sockets.begin(), context.state.sockets.end(), socket);
        context.state.sockets.erase(sockIt, context.state.sockets.end());

        // Counted in by the accept loop under this same key.
        auto perAddress = context.state.connectionsPerAddress.find(peerIp.toStdString());
        if (perAddress != context.state.connectionsPerAddress.end() && --perAddress->second <= 0)
            context.state.connectionsPerAddress.erase(perAddress);
    }

    if (!client.user.username().isEmpty()) {
        // Told from a worker, never from here: finish() runs on the reactor's
        // own thread when a connection ends, and the announcement is a write
        // to every other connection, any one of which may be slow to take it.
        const QString name = client.user.username();
        ServerContext& ctx = context;
        PresenceController* presence = presenceController;
        QThreadPool::globalInstance()->start([name, &ctx, presence] {
            ctx.messageController.handleClientLoginMessage(name.toStdString() + " has logged out.");
            if (presence) presence->userDisconnected(name);
        });
    }
}

} // namespace synapsys::controller