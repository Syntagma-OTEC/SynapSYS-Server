#include "CommandController.h"
#include "handlers/HandlerSupport.h"
#include "handlers/AuthHandler.h"
#include "handlers/DMHandler.h"
#include "handlers/ChatHandler.h"
#include "handlers/RecoveryHandler.h"
#include "handlers/ModerationHandler.h"

#include "../network/SecureProtocol.h"
#include "../utils/AuthUtils.h"
#include "../model/User.h"
#include "../model/Role.h"
#include "../utils/CoreUtils.h"
#include "../utils/ImageUtils.h"
#include <sys/socket.h>
#include <cstring>
#include <iostream>
#include <mutex>
#include <QUuid>
#include <unistd.h>
#include <QJsonArray>
#include <QDateTime>
#include <QSet>
#include <QHash>

using synapsys::controller::CommandController;
using synapsys::services::InviteResult;

CommandController::CommandController(ServerContext& context)
    : ctx(context), recovery_(context), moderation_(context), auth_(context), dm_(context), chat_(context) {}

void CommandController::handleLogin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    auth_.handleLogin(message, clientSocket, client, secureLayer);
}

void CommandController::handleRegister(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer) {
    auth_.handleRegister(message, clientSocket, peerIp, secureLayer);
}

void CommandController::handleUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    auth_.handleUpdate(message, clientSocket, client, secureLayer);
}

void CommandController::handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    chat_.handleChat(message, clientSocket, client, secureLayer);
}

void CommandController::handleChannelUpdates(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    chat_.handleChannelUpdates(message, clientSocket, secureLayer);
}

void CommandController::handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    chat_.handleMessageHistoryRequest(message, clientSocket, secureLayer);
}

void CommandController::handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    chat_.handleMessageEdit(message, clientSocket, secureLayer);
}

void CommandController::handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    chat_.handleMessageDelete(message, clientSocket, secureLayer);
}

// HELPERS
bool CommandController::loginCheck(SocketType clientSocket, SecureLayer* secureLayer) {
    return requireLogin(ctx, clientSocket, secureLayer);
}


void CommandController::handleRecoveryRequest(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    recovery_.handleRecoveryRequest(message, clientSocket, secureLayer);
}

void CommandController::handleRecoveryVerify(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    recovery_.handleRecoveryVerify(message, clientSocket, secureLayer);
}

void CommandController::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    recovery_.handleBackupCodeRecovery(message, clientSocket, secureLayer);
}

void CommandController::handleUserManagementAction(
    const std::string& message,
    SocketType clientSocket,
    Client& client,
    SecureLayer* secureLayer)
{
    moderation_.handleUserManagementAction(message, clientSocket, client, secureLayer);
}

void CommandController::handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping) {
    chat_.handleTypingStatus(message, clientSocket, client, secureLayer, isTyping);
}

void CommandController::handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmIdentityUpload(message, clientSocket, client, secureLayer);
}

void CommandController::handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handlePrekeyUpload(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmIdentityRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handlePrekeyBundleRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageSend(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMailboxPrefUpdate(message, clientSocket, client, secureLayer);
}

void CommandController::sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.sendDmPostLoginData(clientSocket, client, secureLayer);
}


// Shared by all four DM control handlers below.

void CommandController::handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequestAccept(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequestReject(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmSessionEnd(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageEdit(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageDelete(message, clientSocket, client, secureLayer);
}

void CommandController::handleMessageBulkDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    chat_.handleMessageBulkDelete(message, clientSocket, client, secureLayer);
}

void CommandController::handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    chat_.handleMessageBulkMove(message, clientSocket, client, secureLayer);
}