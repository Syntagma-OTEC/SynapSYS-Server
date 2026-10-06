/**
 * @file RulesHandler.h
 * @brief The server's rules, read, saved and agreed to; and the archive of an announcements channel.
 * @author SashexSRB
 *
 * Whoever can see the rules channel reads the rules and agrees to them;
 * whoever manages its channels saves a new version, asking everyone to
 * agree again or not. Until a member agrees to the version that last asked,
 * MessageController::gatedByRules() keeps them from writing.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class RulesHandler
     * @brief The rules requests, and the post archive: MAGIC_RULES_*, MAGIC_POST_ARCHIVE.
     */
    class RulesHandler {
    public:
        explicit RulesHandler(ServerContext& context);

        /** @brief The rules, and where the asker stands with them. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Saves a new version of the rules. */
        void handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Agrees to the current version. */
        void handleAgree(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief An announcements channel's posts per month. */
        void handleArchive(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
