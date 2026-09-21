#include "HandlerSupport.h"

#include "../../network/SecureProtocol.h"

#include <mutex>

namespace synapsys::controller {

    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer) {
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
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "NOT_CONNECTED"}});
            return false;
        }

        return true;
    }

    model::Role currentRole(ServerContext& ctx, uint64_t userId) {
        const QString role = ctx.userDatabase.getUserRole(userId);
        if (role.isEmpty()) return model::Role::Member;
        return model::roleFromString(role);
    }

    int syncRoleToLiveClients(ServerContext& ctx, uint64_t userId, const QString& newRole) {
        int updated = 0;

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == userId) {
                c.user.setRole(newRole);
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

} // namespace synapsys::controller
