#include "HandlerSupport.h"

#include "../../network/SecureProtocol.h"

#include <mutex>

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
