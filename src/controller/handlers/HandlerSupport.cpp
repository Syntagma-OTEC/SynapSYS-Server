#include "HandlerSupport.h"

#include "../../network/SecureProtocol.h"

#include <QDebug>

#include <sys/socket.h>
#include <algorithm>
#include <mutex>
#include <vector>

namespace synapsys::controller {

    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic) {
        bool isClientLoggedIn = false;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& c : ctx.state.clients) {
                if (c.socket == clientSocket && c.user.isActive()) {
                    isClientLoggedIn = true;
                    break;
                }
            }
        }

        if (!isClientLoggedIn) {
            // On the request's own response channel where it has one, so
            // whatever is waiting for that response hears about it. MAGIC_ERROR
            // otherwise: a refusal the client never sees is worse than one it
            // has to interpret, and a dropped message would simply vanish.
            secureLayer->sendSecure(clientSocket,
                                    responseMagic != 0 ? responseMagic : MAGIC_ERROR,
                                    1, {{"error", "NOT_CONNECTED"}});
            return false;
        }

        return true;
    }

    uint64_t userIdOn(ServerContext& ctx, SocketType clientSocket) {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients)
            if (c.socket == clientSocket) return static_cast<uint64_t>(c.user.userId());
        return 0;
    }

    quint64 serverPermissions(ServerContext& ctx, uint64_t userId) {
        return ctx.roles.serverPermissions(userId);
    }

    bool hasServerPermission(ServerContext& ctx, uint64_t userId, model::Permission wanted) {
        return model::hasPermission(ctx.roles.serverPermissions(userId), wanted);
    }

    quint64 channelPermissions(ServerContext& ctx, uint64_t userId, const QString& channelId) {
        bool ok = false;
        const uint64_t id = channelId.toULongLong(&ok);
        if (!ok || id == 0 || !ctx.messageController.channelExists(id)) return 0;
        return ctx.roles.channelPermissions(userId, id, ctx.messageController.categoryOf(id));
    }

    bool hasChannelPermission(ServerContext& ctx, uint64_t userId, const QString& channelId, model::Permission wanted) {
        return model::hasPermission(channelPermissions(ctx, userId, channelId), wanted);
    }

    void decorateWithRoles(ServerContext& ctx, model::User& user) {
        const uint64_t id = static_cast<uint64_t>(user.userId());
        user.setRoles(ctx.roles.rolesOf(id));
        user.setRole(ctx.roles.topRole(id).name);
    }

    int syncRolesToLiveClients(ServerContext& ctx, uint64_t userId) {
        int updated = 0;
        const QVector<quint64> held = ctx.roles.rolesOf(userId);
        const QString top = ctx.roles.topRole(userId).name;

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == userId) {
                c.user.setRoles(held);
                c.user.setRole(top);
                ++updated;
            }
        }
        return updated;
    }

    int syncUserToLiveClients(ServerContext& ctx, uint64_t userId, const model::User& user) {
        int updated = 0;

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == userId) {
                c.user = user;
                ++updated;
            }
        }
        return updated;
    }

    int disconnectUserSessions(ServerContext& ctx, uint64_t userId, const QString& reasonCode, SocketType exceptSocket) {
        // Collected under the lock, told and shut outside it: sendSecure blocks
        // on a blocking socket, and the accept thread needs this mutex.
        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (auto it = ctx.state.clients.begin(); it != ctx.state.clients.end();) {
                if (static_cast<uint64_t>(it->user.userId()) != userId || it->socket == exceptSocket) {
                    ++it;
                    continue;
                }
                auto ch = ctx.state.channels.find(it->socket);
                if (ch != ctx.state.channels.end()) targets.push_back(ch->second);
                it = ctx.state.clients.erase(it);
            }
        }

        for (const auto& target : targets) {
            if (!target || target->socket() < 0) continue;
            if (target->layer)
                target->layer->sendSecure(target->socket(), MAGIC_ERROR, 1, {{"error", reasonCode}});
            ::shutdown(target->socket(), SHUT_RDWR);
        }
        return static_cast<int>(targets.size());
    }

    bool deleteAccount(ServerContext& ctx, const model::User& user, const AccountDeletion& options,
                       SocketType requesterSocket) {
        const uint64_t userId = static_cast<uint64_t>(user.userId());
        if (userId == 0) return false;

        QSet<QString> changedChannels;
        try {
            changedChannels = ctx.messageController.purgeAuthor(userId, options.removeMessages,
                                                                options.removeMetadata, ctx.state.hardDelete);
        } catch (const std::exception& e) {
            qWarning() << "Deleting an account: its messages could not be dealt with:" << e.what();
            return false;
        }

        // ON DELETE CASCADE takes keys, roles, conversation pairs and mailboxes.
        if (!ctx.userDatabase.deleteUser(static_cast<qint64>(userId))) return false;
        ctx.roles.forgetUser(userId);
        ctx.services.invites.forgetUser(QString::number(userId), user.username());

        disconnectUserSessions(ctx, userId, QStringLiteral("ACCOUNT_DELETED"), requesterSocket);
        if (requesterSocket >= 0) {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            auto& clients = ctx.state.clients;
            clients.erase(std::remove_if(clients.begin(), clients.end(),
                [requesterSocket](const model::Client& c) { return c.socket == requesterSocket; }), clients.end());
        }

        for (const QString& channelId : changedChannels) {
            if (channelId.isEmpty()) continue;
            ctx.messageController.broadcastBulkDelete({{"channelId", channelId}, {"hard", true}});
        }
        return true;
    }

    bool isAcceptableChatContent(const QString& content) {
        if (content.isEmpty() || content.size() > kMaxChatContentLength) return false;
        // Code points, not UTF-16 units: one astral character is two units but
        // still one code point to the transform.
        return content.toUcs4().size() >= 2;
    }

} // namespace synapsys::controller
