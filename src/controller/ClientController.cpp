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
    commandController(context),
    user(),
    client(clientSocket, user),
    peerIp("unknown")
{}

void ClientController::run() {
    resolvePeerAddress();

    if (!performHandshake()) {
        return; // socket already closed inside performHandshake()
    }

    processMessages(); // closes the socket itself when the loop ends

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

        constexpr size_t MAX_BUFFER_SIZE = 10 * 1024 * 1024;
        if (static_cast<size_t>(dataBuffer.size()) > MAX_BUFFER_SIZE) {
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

            dispatch(req.header.magic, decrypted.toStdString());
        }

        if (offset > 0) dataBuffer.remove(0, offset);
    }
}

void ClientController::dispatch(quint32 magic, const std::string& messageStr) {
    switch (magic) {
        case MAGIC_REGISTER:         commandController.handleRegister(messageStr, socket, peerIp, secureLayer.get());                       break;
        case MAGIC_LOGIN:            handleLoginCommand(messageStr);                                                                        break;
        case MAGIC_UPDATE:           commandController.handleUpdate(messageStr, socket, client, secureLayer.get());                      break;
        case MAGIC_CHAT_SEND:        commandController.handleChat(messageStr, socket, client, secureLayer.get());                        break;
        case MAGIC_CHANNEL_UPDATE:   commandController.handleChannelUpdates(messageStr, socket, secureLayer.get());                         break;
        case MAGIC_CHANNEL_HISTORY:  commandController.handleMessageHistoryRequest(messageStr, socket, secureLayer.get());                  break;
        case MAGIC_RECOVERY_REQUEST: commandController.handleRecoveryRequest(messageStr, socket, secureLayer.get());                        break;
        case MAGIC_RECOVERY_VERIFY:  commandController.handleRecoveryVerify(messageStr, socket, secureLayer.get());                         break;
        case MAGIC_BACKUP_RECOVERY:  commandController.handleBackupCodeRecovery(messageStr, socket, secureLayer.get());                     break;
        case MAGIC_MSG_EDIT:         commandController.handleMessageEdit(messageStr, socket, secureLayer.get());                            break;
        case MAGIC_MSG_DELETE:       commandController.handleMessageDelete(messageStr, socket, secureLayer.get());                          break;
        case MAGIC_TYPING_START:     commandController.handleTypingStatus(messageStr, socket, client, secureLayer.get(), true);  break;
        case MAGIC_TYPING_STOP:      commandController.handleTypingStatus(messageStr, socket, client, secureLayer.get(), false); break;
        case MAGIC_DM_KEY_UPLOAD:          commandController.handleDmIdentityUpload(messageStr, socket, client, secureLayer.get());      break;
        case MAGIC_PREKEY_UPLOAD:          commandController.handlePrekeyUpload(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_DM_IDENTITY_REQUEST:    commandController.handleDmIdentityRequest(messageStr, socket, client, secureLayer.get());     break;
        case MAGIC_PREKEY_BUNDLE_REQUEST:  commandController.handlePrekeyBundleRequest(messageStr, socket, client, secureLayer.get());   break;
        case MAGIC_DM_MESSAGE_SEND:        commandController.handleDmMessageSend(messageStr, socket, client, secureLayer.get());         break;
        case MAGIC_DM_MAILBOX_PREF_UPDATE: commandController.handleDmMailboxPrefUpdate(messageStr, socket, client, secureLayer.get());   break;
        case MAGIC_DM_REQUEST:             commandController.handleDmRequest(messageStr, socket, client, secureLayer.get());             break;
        case MAGIC_DM_REQUEST_ACCEPT:      commandController.handleDmRequestAccept(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_DM_REQUEST_REJECT:      commandController.handleDmRequestReject(messageStr, socket, client, secureLayer.get());       break;
        case MAGIC_DM_SESSION_END:         commandController.handleDmSessionEnd(messageStr, socket, client, secureLayer.get());          break;
        case MAGIC_USER_MGMT_ACTION:  handleUserManagementCommand(messageStr);                                                               break;
        case MAGIC_DM_MESSAGE_EDIT:   commandController.handleDmMessageEdit(messageStr, socket, client, secureLayer.get());   break;
        case MAGIC_DM_MESSAGE_DELETE: commandController.handleDmMessageDelete(messageStr, socket, client, secureLayer.get()); break;
        case MAGIC_MSG_BULK_DELETE:   commandController.handleMessageBulkDelete(messageStr, socket, client, secureLayer.get()); break;
        case MAGIC_MSG_BULK_MOVE:     commandController.handleMessageBulkMove(messageStr, socket, client, secureLayer.get());   break;
        default: {
            std::string error = "SERVER ERROR: Unknown command\n";
            send(socket, error.c_str(), error.size(), 0);
            break;
        }
    }
}

void ClientController::handleLoginCommand(const std::string& messageStr) {
    commandController.handleLogin(messageStr, socket, client, secureLayer.get());

    if (presenceController && !client.user.username().isEmpty()) {
        presenceController->userConnected(client.user);
        commandController.sendDmPostLoginData(socket, client, secureLayer.get());
    }
}

void ClientController::handleUserManagementCommand(const std::string& messageStr) {
    commandController.handleUserManagementAction(messageStr, socket, client, secureLayer.get());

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