#include "ClientController.h"
#include "../services/UserDatabase.h"
#include "CommandController.h"
#include "../network/SecureProtocol.h"
#include "../network/SecureLayer.h"

#include <QByteArray>
#include <iostream>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <sodium.h>

using nerv::controller::CommandController;
using Client = nerv::model::Client;

namespace nerv::controller {
    void handleClient(SocketType clientSocket, ServerState& context, MessageController& messageHandler, UserDatabase& userDb, PresenceController* manager) {
        char buffer[65536];
        QByteArray dataBuffer;
        User user; // Default-constructed User until login
        Client client(clientSocket, user);
        CommandController cmdHandler(context, userDb, messageHandler);

        SecureLayer* secureLayer = nullptr;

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

            constexpr size_t MAX_BUFFER_SIZE = 10 * 1024 * 1024; // 10 MB
            if (static_cast<size_t>(dataBuffer.size()) > MAX_BUFFER_SIZE) {
                std::cerr << "Client " << clientSocket << " exceeded buffer limit, disconnecting.";
                close(clientSocket);
                break;
            }

            QJsonDocument doc = QJsonDocument::fromJson(dataBuffer);
            if (!doc.isObject()) continue; // wait for more data

            QJsonObject obj = doc.object();
            if (obj.value("type").toString() != "HANDSHAKE" || !obj.contains("pubkey"))
                continue;

            // Extract client's public key
            QByteArray clientPub = QByteArray::fromBase64(
                obj.value("pubkey").toString().toLatin1()
            );
            if (clientPub.size() != crypto_box_PUBLICKEYBYTES) {
                std::cerr << "Invalid client public key size in handshake\n";
                close(clientSocket);
                return;
            }

            // Generate server keypair, perform DH, derive session key
            SecureLayer* serverLayer = new SecureLayer(); // generates server keypair
            QByteArray serverPub = serverLayer->getPublicKey();

            try {
                serverLayer->deriveSessionKey(clientPub); // private key wiped inside
            } catch (const std::exception& e) {
                std::cerr << "Server DH failed: " << e.what() << "\n";
                delete serverLayer;
                close(clientSocket);
                return;
            }

            secureLayer = serverLayer;
            dataBuffer.clear();

            // Reply with server's public key
            QJsonObject ack;
            ack["type"]   = "HANDSHAKE_OK";
            ack["pubkey"] = QString::fromLatin1(serverPub.toBase64());
            QByteArray ackData = QJsonDocument(ack).toJson(QJsonDocument::Compact);
            send(clientSocket, ackData.constData(), ackData.size(), 0);

            {
                std::lock_guard<std::mutex> lock(context.mutex);
                context.secureLayers[clientSocket] = std::make_shared<SecureLayer>(*secureLayer);
            }
        }

        while (!context.shuttingDown) {
            memset(buffer, 0, sizeof(buffer));
            int bytesRecv = recv(clientSocket, buffer, sizeof(buffer), 0);

            if (bytesRecv <= 0) {
                if (bytesRecv == -1) {
                    std::cerr << "Client recv error!\n";
                    close(clientSocket);
                } else {
                    std::cout << "Client disconnected!\n";
                    close(clientSocket);
                }
                break;
            }

            dataBuffer.append(buffer, bytesRecv);

            SecureRequest req;
            while (SecureRequest::deserialize(dataBuffer, req)) {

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
                    case MAGIC_REGISTER: cmdHandler.handleRegister(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_LOGIN: {
                        cmdHandler.handleLogin(messageStr, clientSocket, client, secureLayer);
                        if (!client.user.username().isEmpty()) {
                            if (manager) {
                                manager->userConnected(client.user);
                            }
                        }
                        break;
                    }
                    case MAGIC_UPDATE: cmdHandler.handleUpdate(messageStr, clientSocket, client, secureLayer); break;
                    case MAGIC_CHAT_SEND: cmdHandler.handleChat(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_CHANNEL_UPDATE: cmdHandler.handleChannelUpdates(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_CHANNEL_HISTORY: cmdHandler.handleMessageHistoryRequest(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_RECOVERY_REQUEST: cmdHandler.handleRecoveryRequest(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_RECOVERY_VERIFY:  cmdHandler.handleRecoveryVerify(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_BACKUP_RECOVERY: cmdHandler.handleBackupCodeRecovery(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_MSG_EDIT:   cmdHandler.handleMessageEdit(messageStr, clientSocket, secureLayer);   break;
                    case MAGIC_MSG_DELETE: cmdHandler.handleMessageDelete(messageStr, clientSocket, secureLayer); break;
                    case MAGIC_USER_MGMT_ACTION:
                        cmdHandler.handleUserManagementAction(messageStr, clientSocket, client, secureLayer);
                        if (manager) manager->refreshUserList();
                        break;
                    default:
                        std::string error = "SERVER ERROR: Unknown command\n";
                        send(clientSocket, error.c_str(), error.size(), 0);
                        break;
                }
            }
        }

        close(clientSocket);

        if (!client.user.username().isEmpty()) {
            std::string logoutMessage = client.user.username().toStdString() + " has logged out.";
            messageHandler.handleClientLoginMessage(logoutMessage);

            if (manager) {
                manager->userDisconnected(client.user.username());
            }
        }

        {
            std::lock_guard<std::mutex> lock(context.mutex);
            context.secureLayers.erase(clientSocket);

            auto it = std::remove_if(context.clients.begin(), context.clients.end(), [clientSocket](const Client& c) {return c.socket == clientSocket;});
            context.clients.erase(it, context.clients.end());

            auto sockIt = std::remove(context.sockets.begin(), context.sockets.end(), clientSocket);
            context.sockets.erase(sockIt, context.sockets.end());
        }

        std::cout << "Client socket closed and removed from client list.\n";
    }
}

