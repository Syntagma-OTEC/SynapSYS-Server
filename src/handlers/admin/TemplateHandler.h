/**
 * @file TemplateHandler.h
 * @brief Importing a server template: roles, categories, channels and their permissions, in one go.
 * @author SashexSRB
 *
 * Only the owner imports a model::tmpl::Plan the client made. New roles go above every existing one; when replacing,
 * what was there goes. What fails half-way is undone, and one audit entry records the import.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_TEMPLATE_*: whether the server may be replaced, and the import itself. */
    class TemplateHandler : public FramesOf<TemplateHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Whether Replace is on offer: only while no channel holds anything. */
        void handleState(ClientRequest& r);

        /** @brief Checks a plan and applies it. */
        void handleImport(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_TEMPLATE_STATE,  MAGIC_TEMPLATE_STATE_RESPONSE,  kAnyBody,   Access::LoggedIn, on<&TemplateHandler::handleState> },
            // A template's roles, categories and channels with their overwrites, as large as a plan may be.
            { MAGIC_TEMPLATE_IMPORT, MAGIC_TEMPLATE_IMPORT_RESPONSE, 1024 * KiB, Access::LoggedIn, on<&TemplateHandler::handleImport> },
        };
    };
}
