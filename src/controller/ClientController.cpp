#include "ClientController.h"
#include "../network/SecureProtocol.h"

#include <QByteArray>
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

ClientController::ClientController(
    SocketType clientSocket,
    ServerContext& context,
    PresenceController* presenceController
) : socket(clientSocket),
    context(context),
    presenceController(presenceController),
    auth_(context),
    chat_(context),
    dm_(context),
    moderation_(context),
    recovery_(context),
    user(),
    client(clientSocket, user),
    peerIp("unknown")
{}

void ClientController::run() {
    resolvePeerAddress();

    if (performHandshake()) {
        processMessages();
    }

    cleanupOnDisconnect();
}

void ClientController::resolvePeerAddress() {
    sockaddr_in peerAddr{};
    socklen_t peerLen = sizeof(peerAddr);

    if (getpeername(socket, reinterpret_cast<sockaddr*>(&peerAddr), &peerLen) == 0) {
        char ipBuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peerAddr.sin_addr, ipBuf, sizeof(ipBuf));
        peerIp = QString::fromLatin1(ipBuf);
    }
}

bool ClientController::performHandshake() {
    char buffer[65536];

    while (!secureLayer) {
        if (context.state.shuttingDown) {
            close(socket);
            return false;
        }

        memset(buffer, 0, sizeof(buffer));
        int bytesRecv = recv(socket, buffer, sizeof(buffer), 0);
        if (bytesRecv <= 0) {
            std::cerr << "Client disconnected or error during handshake\n";
            close(socket);
            return false;
        }
        dataBuffer.append(buffer, bytesRecv);

        if (dataBuffer.size() > kMaxBufferSize) {
            std::cerr << "Client " << socket << " exceeded buffer limit, disconnecting.";
            close(socket);
            return false;
        }

        QJsonDocument doc = QJsonDocument::fromJson(dataBuffer);
        if (!doc.isObject()) continue;

        QJsonObject obj = doc.object();
        if (obj.value("type").toString() != "HANDSHAKE" || !obj.contains("pubkey") || !obj.contains("nonce"))
            continue;

        QByteArray clientPub = QByteArray::fromBase64(obj.value("pubkey").toString().toLatin1());
        QByteArray clientNonce = QByteArray::fromBase64(obj.value("nonce").toString().toLatin1());

        if (clientPub.size() != crypto_box_PUBLICKEYBYTES) {
            std::cerr << "Invalid client public key size in handshake\n";
            close(socket);
            return false;
        }
        if (clientNonce.size() != 32) {
            std::cerr << "Missing or invalid client nonce in handshake\n";
            close(socket);
            return false;
        }

        auto serverLayer = std::make_shared<SecureLayer>();
        QByteArray serverPub = serverLayer->getPublicKey();

        try {
            serverLayer->deriveSessionKey(clientPub);
        } catch (const std::exception& e) {
            std::cerr << "Server DH failed: " << e.what() << "\n";
            close(socket);
            return false;
        }

        secureLayer = serverLayer;
        dataBuffer.clear();

        QByteArray nameBytes = context.services.identity.serverName().toUtf8();
        QByteArray iconHash = context.services.icon.iconHash();
        QByteArray toSign = clientNonce + serverPub + nameBytes + iconHash;
        QByteArray signature = context.services.identity.sign(toSign);

        QJsonObject ack;
        ack["type"]        = "HANDSHAKE_OK";
        ack["pubkey"]      = QString::fromLatin1(serverPub.toBase64());
        ack["identityKey"] = QString::fromLatin1(context.services.identity.publicKeyBytes().toBase64());
        ack["serverName"]  = context.services.identity.serverName();
        ack["icon"]        = context.services.icon.hasIcon() ? context.services.icon.iconBase64() : QString();
        ack["signature"]   = QString::fromLatin1(signature.toBase64());

        QByteArray ackData = QJsonDocument(ack).toJson(QJsonDocument::Compact);
        send(socket, ackData.constData(), ackData.size(), 0);

        {
            std::lock_guard<std::mutex> lock(context.state.mutex);
            context.state.secureLayers[socket] = secureLayer;
        }
    }

    return true;
}

void ClientController::processMessages() {
    char buffer[65536];

    while (!context.state.shuttingDown) {
        memset(buffer, 0, sizeof(buffer));
        int bytesRecv = recv(socket, buffer, sizeof(buffer), 0);

        if (bytesRecv <= 0) {
            if (bytesRecv == -1) {
                std::cerr << "Client recv error!\n";
            } else {
                std::cout << "Client disconnected!\n";
            }
            close(socket);
            break;
        }

        dataBuffer.append(buffer, bytesRecv);

        if (dataBuffer.size() > kMaxBufferSize) {
            std::cerr << "Client " << socket << " exceeded buffer limit, disconnecting.\n";
            close(socket);
            break;
        }

        SecureRequest req;

        int offset = 0;
        int consumed = 0;
        while (SecureRequest::deserializeAt(dataBuffer, offset, req, consumed)) {
            offset += consumed;

            QByteArray encryptedData = req.body;
            QByteArray nonce = QByteArray::fromRawData(
                reinterpret_cast<const char*>(req.header.nonce),
                AEAD_NONCE_SIZE
            );

            QByteArray decrypted;
            try {
                decrypted = secureLayer->decrypt(encryptedData, nonce).toUtf8();
            } catch (const std::exception& e) {
                qDebug() << "Decryption failed:" << e.what();
                continue;
            }

            try {
                dispatch(req.header.magic, decrypted.toStdString());
            } catch (const std::exception& e) {
                // Handlers throw for real reasons - Argon2 running out of
                // memory, a database connection that never came free - and
                // nothing above this catches. An escaped exception leaves
                // QRunnable::run() and calls std::terminate, so one unlucky
                // client used to take every other client down with it.
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " threw: " << e.what();
            } catch (...) {
                qWarning().nospace()
                    << "Handler for magic 0x" << Qt::hex << req.header.magic
                    << Qt::dec << " on socket " << socket << " threw a non-standard exception";
            }
        }

        if (offset > 0) dataBuffer.remove(0, offset);
    }
}

void ClientController::dispatch(quint32 magic, const std::string& messageStr) {
    switch (magic) {
        case MAGIC_REGISTER:               auth_.handleRegister(messageStr, socket, peerIp, secureLayer.get());                  break;
        case MAGIC_LOGIN:                  handleLoginCommand(messageStr);                                                       break;
        case MAGIC_UPDATE:                 handleUpdateCommand(messageStr);                                                      break;
        case MAGIC_CHAT_SEND:              chat_.handleChat(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_CHANNEL_UPDATE:         chat_.handleChannelUpdates(messageStr, socket, secureLayer.get());                    break;
        case MAGIC_CHANNEL_HISTORY:        chat_.handleMessageHistoryRequest(messageStr, socket, secureLayer.get());             break;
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

        case MAGIC_RECOVERY_REQUEST:       recovery_.handleRecoveryRequest(messageStr, socket, secureLayer.get());               break;
        case MAGIC_RECOVERY_VERIFY:        recovery_.handleRecoveryVerify(messageStr, socket, secureLayer.get());                break;
        case MAGIC_BACKUP_RECOVERY:        recovery_.handleBackupCodeRecovery(messageStr, socket, secureLayer.get());            break;
        case MAGIC_BACKUP_REGENERATE:      auth_.handleBackupCodeRegenerate(messageStr, socket, client, secureLayer.get());  break;

        case MAGIC_AVATAR_REQUEST:         auth_.handleAvatarRequest(messageStr, socket, secureLayer.get());                    break;

        default: {
            qWarning() << "Unknown command magic: " << Qt::hex << magic << "from socket: " << socket;
            break;
        }
    }
}

void ClientController::handleLoginCommand(const std::string& messageStr) {
    auth_.handleLogin(messageStr, socket, client, secureLayer.get());

    if (presenceController && !client.user.username().isEmpty()) {
        presenceController->userConnected(client.user);
        dm_.sendDmPostLoginData(socket, client, secureLayer.get());
    }
}

void ClientController::handleUpdateCommand(const std::string& messageStr) {
    auth_.handleUpdate(messageStr, socket, client, secureLayer.get());

    // Unconditional, like the user-management path: broadcastActiveUsers
    // compares against the last payload it sent and returns early when nothing
    // changed, so a rejected update or a password-only one costs nothing.
    if (presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientController::handleUserManagementCommand(const std::string& messageStr) {
    moderation_.handleUserManagementAction(messageStr, socket, client, secureLayer.get());

    if (presenceController) {
        presenceController->refreshUserList();
    }
}

void ClientController::cleanupOnDisconnect() {
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        context.state.secureLayers.erase(socket);

        auto it = std::remove_if(context.state.clients.begin(), context.state.clients.end(),
            [this](const Client& c) { return c.socket == socket; });
        context.state.clients.erase(it, context.state.clients.end());

        auto sockIt = std::remove(context.state.sockets.begin(), context.state.sockets.end(), socket);
        context.state.sockets.erase(sockIt, context.state.sockets.end());
    }

    if (!client.user.username().isEmpty()) {
        std::string logoutMessage = client.user.username().toStdString() + " has logged out.";
        context.messageController.handleClientLoginMessage(logoutMessage);
        if (presenceController) presenceController->userDisconnected(client.user.username());
    }
}

} // namespace synapsys::controller