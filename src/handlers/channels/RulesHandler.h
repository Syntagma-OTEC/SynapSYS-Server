/**
 * @file RulesHandler.h
 * @brief The server's rules, read, saved and agreed to; and the archive of an announcements channel.
 * @author SashexSRB
 *
 * Until a member agrees to the version that last asked, ChannelDirectory::gatedByRules() keeps them from writing.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The rules requests, and the post archive: Magic::Rules*, Magic::PostArchive. */
    class RulesHandler : public FramesOf<RulesHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The rules, and where the asker stands with them. */
        void handleGet(ClientRequest& r);

        /** @brief Saves a new version of the rules. */
        void handleSave(ClientRequest& r);

        /** @brief Agrees to the current version. */
        void handleAgree(ClientRequest& r);

        /** @brief An announcements channel's posts per month. */
        void handleArchive(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // Nothing, a version, or a channel id.
            { Magic::RulesGet,    Magic::RulesGetResponse,    4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleGet> },
            { Magic::RulesAgree,  Magic::RulesAgreeResponse,  4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleAgree> },
            { Magic::PostArchive, Magic::PostArchiveResponse, 4 * KiB,   Access::LoggedIn, on<&RulesHandler::handleArchive> },
            // The rules' sealed words, every rule at its longest.
            { Magic::RulesSave,   Magic::RulesSaveResponse,   512 * KiB, Access::LoggedIn, on<&RulesHandler::handleSave> },
        };
    };
}
