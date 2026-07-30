#include "ClientController.h"
#include "../services/UserDatabase.h"
#include "CommandController.h"
#include "../network/SecureProtocol.h"
#include "../network/SecureLayer.h"

#include <QByteArray>
#include <iostream>
#include <cstring>
#include <string>
#include <memory>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <sodium.h>
#include <arpa/inet.h>
#include <netinet/in.h>

using synapsys::controller::CommandController;
using Client = Client;

namespace synapsys::controller {
    void handleClient(
        SocketType clientSocket,
        ServerState& context,
        MessageController& messageHandler,
        UserDatabase& userDb,
        PresenceController* manager,
        const ServerServices& services
    ) {
        char buffer[65536];
        QByteArray dataBuffer;
        User user;
        Client client(clientSocket, user);
        CommandController cmdHandler(context, userDb, messageHandler, services);

        std::shared_ptr<SecureLayer> secureLayer;

        sockaddr_in peerAddr{};
        socklen_t peerLen = sizeof(peerAddr);
        QString peerIp = "unknown";

        if (getpeername(clientSocket, reinterpret_cast<sockaddr*>(&peerAddr), &peerLen) == 0) {
            char ipBuf[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &peerAddr.sin_addr, ipBuf, sizeof(ipBuf));
            peerIp = QString::fromLatin1(ipBuf);
        }

        while (!secureLayer) {
            if (context.shuttingDown) {
                close(clientSocket);
                return;
            }

            memset(buffer, 0, sizeof(buffer));
            int bytesRecv = recv(clientSocket, buffer, sizeof(buffer), 0);
            if (bytesRecv <= 0) {
                std::cerr << "Client disconnected or error during handshake\n";
                close(clientSocket);
                return;
            }
            dataBuffer.append(buffer, bytesRecv);

            constexpr size_t MAX_BUFFER_SIZE = 10 * 1024 * 1024;
            if (static_cast<size_t>(dataBuffer.size()) > MAX_BUFFER_SIZE) {
                std::cerr << "Client " << clientSocket << " exceeded buffer limit, disconnecting.";
                close(clientSocket);
                return;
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
                close(clientSocket);
                return;
            }
            if (clientNonce.size() != 32) {
                std::cerr << "Missing or invalid client nonce in handshake\n";
                close(clientSocket);
                return;
            }

            auto serverLayer = std::make_shared<SecureLayer>();
            QByteArray serverPub = serverLayer->getPublicKey();

            try {
                serverLayer->deriveSessionKey(clientPub);
            } catch (const std::exception& e) {
                std::cerr << "Server DH failed: " << e.what() << "\n";
                close(clientSocket);
                return;
            }

            secureLayer = serverLayer;
            dataBuffer.clear();

            QByteArray nameBytes = services.identity.serverName().toUtf8();
            QByteArray iconHash = services.icon.iconHash();
            QByteArray toSign = clientNonce + serverPub + nameBytes + iconHash;
            QByteArray signature = services.identity.sign(toSign);

            QJsonObject ack;
            ack["type"]        = "HANDSHAKE_OK";
            ack["pubkey"]      = QString::fromLatin1(serverPub.toBase64());
            ack["identityKey"] = QString::fromLatin1(services.identity.publicKeyBytes().toBase64());
            ack["serverName"]  = services.identity.serverName();
            ack["icon"]        = services.icon.hasIcon() ? services.icon.iconBase64() : QString();
            ack["signature"]   = QString::fromLatin1(signature.toBase64());

            QByteArray ackData = QJsonDocument(ack).toJson(QJsonDocument::Compact);
            send(clientSocket, ackData.constData(), ackData.size(), 0);

            {
                std::lock_guard<std::mutex> lock(context.mutex);
                context.secureLayers[clientSocket] = secureLayer;
            }
        }

        while (!context.shuttingDown) {
            memset(buffer, 0, sizeof(buffer));
            int bytesRecv = recv(clientSocket, buffer, sizeof(buffer), 0);

            if (bytesRecv <= 0) {
                if (bytesRecv == -1) {
                    std::cerr << "Client recv error!\n";
                } else {
                    std::cout << "Client disconnected!\n";
                }
                close(clientSocket);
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
                } catch (const std::exception &e) {
                    qDebug() << "Decryption failed:" << e.what();
                    continue;
                }

                std::string messageStr = decrypted.toStdString();
                quint32 magic = req.header.magic;

                switch (magic) {
                    case MAGIC_REGISTER: cmdHandler.handleRegister(messageStr, clientSocket, peerIp, secureLayer.get()); break;
                    case MAGIC_LOGIN: {
                        cmdHandler.handleLogin(messageStr, clientSocket, client, secureLayer.get());
                        if (!client.user.username().isEmpty()) {
                            if (manager) manager->userConnected(client.user);
                        }
                        break;
                    }
                    case MAGIC_UPDATE: cmdHandler.handleUpdate(messageStr, clientSocket, client, secureLayer.get()); break;
                    case MAGIC_CHAT_SEND: cmdHandler.handleChat(messageStr, clientSocket, client, secureLayer.get()); break;
                    case MAGIC_CHANNEL_UPDATE: cmdHandler.handleChannelUpdates(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_CHANNEL_HISTORY: cmdHandler.handleMessageHistoryRequest(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_RECOVERY_REQUEST: cmdHandler.handleRecoveryRequest(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_RECOVERY_VERIFY:  cmdHandler.handleRecoveryVerify(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_BACKUP_RECOVERY: cmdHandler.handleBackupCodeRecovery(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_MSG_EDIT:   cmdHandler.handleMessageEdit(messageStr, clientSocket, secureLayer.get());   break;
                    case MAGIC_MSG_DELETE: cmdHandler.handleMessageDelete(messageStr, clientSocket, secureLayer.get()); break;
                    case MAGIC_TYPING_START: cmdHandler.handleTypingStatus(messageStr, clientSocket, client, secureLayer.get(), true);  break;
                    case MAGIC_TYPING_STOP:  cmdHandler.handleTypingStatus(messageStr, clientSocket, client, secureLayer.get(), false); break;
                    case MAGIC_USER_MGMT_ACTION:
                        cmdHandler.handleUserManagementAction(messageStr, clientSocket, client, secureLayer.get());
                        if (manager) manager->refreshUserList();
                        break;
                    default:
                        std::string error = "SERVER ERROR: Unknown command\n";
                        send(clientSocket, error.c_str(), error.size(), 0);
                        break;
                }
            }
            if (offset > 0) dataBuffer.remove(0, offset);
        }

        close(clientSocket);

        if (!client.user.username().isEmpty()) {
            std::string logoutMessage = client.user.username().toStdString() + " has logged out.";
            messageHandler.handleClientLoginMessage(logoutMessage);
            if (manager) manager->userDisconnected(client.user.username());
        }

        {
            std::lock_guard<std::mutex> lock(context.mutex);
            context.secureLayers.erase(clientSocket);

            auto it = std::remove_if(context.clients.begin(), context.clients.end(),
                [clientSocket](const Client& c) { return c.socket == clientSocket; });
            context.clients.erase(it, context.clients.end());

            auto sockIt = std::remove(context.sockets.begin(), context.sockets.end(), clientSocket);
            context.sockets.erase(sockIt, context.sockets.end());
        }

        std::cout << "Client socket closed and removed from client list.\n";
    }
}