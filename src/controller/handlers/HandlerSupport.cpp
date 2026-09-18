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

} // namespace synapsys::controller
