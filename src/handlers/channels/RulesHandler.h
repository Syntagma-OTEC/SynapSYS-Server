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

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The rules requests, and the post archive: MAGIC_RULES_*, MAGIC_POST_ARCHIVE. */
    class RulesHandler : public FramesOf<RulesHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The rules, and where the asker stands with them. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Saves a new version of the rules. */
        void handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Agrees to the current version. */
        void handleAgree(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief An announcements channel's posts per month. */
        void handleArchive(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // Nothing, a version, or a channel id.
            { MAGIC_RULES_GET,    MAGIC_RULES_GET_RESPONSE,    4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleGet> },
            { MAGIC_RULES_AGREE,  MAGIC_RULES_AGREE_RESPONSE,  4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleAgree> },
            { MAGIC_POST_ARCHIVE, MAGIC_POST_ARCHIVE_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleArchive> },
            // The rules' sealed words, every rule at its longest.
            { MAGIC_RULES_SAVE,   MAGIC_RULES_SAVE_RESPONSE,   512 * KiB, Access::LoggedIn, on<&RulesHandler::handleSave> },
        };
    };
}
