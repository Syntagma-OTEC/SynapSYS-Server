#include "ModerationHandler.h"

#include "HandlerSupport.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <sys/socket.h>
#include <mutex>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

ModerationHandler::ModerationHandler(ServerContext& context)
    : ctx(context) {}

void ModerationHandler::handleUserManagementAction(
    const std::string& message,
    SocketType clientSocket,
    Client& client,
    SecureLayer* secureLayer) {
    using namespace synapsys::model;

    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString actionStr = obj["action"].toString();
    QString targetUserIdStr = obj["userId"].toString();

    UserAction action = userActionFromString(actionStr);
    if (action == UserAction::Unknown) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "UNKNOWN_ACTION"}});
        return;
    }

    // Read live, not from client.user: a moderator demoted five seconds ago
    // still carries the old role on their connection.
    Role requesterRole = currentRole(ctx, static_cast<uint64_t>(client.user.userId()));
    if (!roleCanPerform(requesterRole, action)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    bool ok = false;
    uint64_t targetUserId = targetUserIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    if (targetUserId == static_cast<uint64_t>(client.user.userId()) && isSelfLockoutAction(action)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "CANNOT_TARGET_SELF"}});
        return;
    }

    // Every action targets someone, so resolve them once up front, so we
    // can rank-check before doing anything (also covers kick, which
    // previously never looked the target up at all).
    User target = ctx.userDatabase.getUserAnyStatus(targetUserId);
    if (target.userId() == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "USER_NOT_FOUND"}});
        return;
    }

    Role targetRole = roleFromString(target.role());
    if (!roleCanTarget(requesterRole, targetRole)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INSUFFICIENT_RANK"}});
        return;
    }

    bool success = false;
    bool shouldDisconnectTarget = false;
    QString reasonCode;

    switch (action) {
        case UserAction::Promote:
            success = ctx.userDatabase.setUserRole(targetUserId, roleToString(Role::Moderator));
            if (success) syncRoleToLiveClients(ctx, targetUserId, roleToString(Role::Moderator));
            break;

        case UserAction::Demote:
            success = ctx.userDatabase.setUserRole(targetUserId, roleToString(Role::Member));
            if (success) syncRoleToLiveClients(ctx, targetUserId, roleToString(Role::Member));
            break;

        case UserAction::Kick:
            success = true;
            shouldDisconnectTarget = true;
            reasonCode = "KICKED_BY_ADMIN";
            break;

        case UserAction::Ban:
            success = ctx.userDatabase.deactivateUser(target.userId());
            shouldDisconnectTarget = success;
            reasonCode = "BANNED_BY_ADMIN";
            break;

        case UserAction::Unban:
            success = ctx.userDatabase.reactivateUser(target.userId());
            break;

        case UserAction::Delete:
            success = ctx.userDatabase.deleteUser(target.userId());
            shouldDisconnectTarget = success;
            reasonCode = "ACCOUNT_DELETED";
            break;

        case UserAction::Unknown:
            break; // unreachable, filtered above
    }

    if (!success) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "ACTION_FAILED"}});
        return;
    }

    if (shouldDisconnectTarget) {
        // Looked up under the lock, told and disconnected outside it. A banned
        // client that has stopped reading would otherwise block sendSecure
        // while holding the mutex the accept thread needs.
        SocketType targetSocket = -1;
        std::shared_ptr<SecureLayer> targetLayer;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& c : ctx.state.clients) {
                if (static_cast<uint64_t>(c.user.userId()) == targetUserId) {
                    targetSocket = c.socket;
                    targetLayer  = ctx.state.secureLayers.count(c.socket)
                                       ? ctx.state.secureLayers.at(c.socket)
                                       : nullptr;
                    break;
                }
            }
        }

        if (targetSocket != -1) {
            if (targetLayer)
                targetLayer->sendSecure(targetSocket, MAGIC_ERROR, 1, {{"error", reasonCode}});
            shutdown(targetSocket, SHUT_RDWR);
        }
    }

    QJsonObject res;
    res["status"] = "success";
    res["action"] = actionStr;
    res["userId"] = targetUserIdStr;
    secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 0, res);
}

} // namespace synapsys::controller
