/**
 * @file TemplateHandler.h
 * @brief Importing a server template: roles, categories, channels and their permissions, in one go.
 * @author SashexSRB
 *
 * Only the owner imports. The client has already turned the other app's
 * template into a model::tmpl::Plan; this checks it against the server as it
 * stands, then makes the roles, places them above every existing one, makes
 * the categories and channels with their overwrites, and, when replacing,
 * removes what was there before. What fails half-way is undone. One audit
 * entry records the import.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class TemplateHandler
     * @brief MAGIC_TEMPLATE_*: whether the server may be replaced, and the import itself.
     */
    class TemplateHandler {
    public:
        explicit TemplateHandler(ServerContext& context);

        /** @brief Whether Replace is on offer: only while no channel holds anything. */
        void handleState(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Checks a plan and applies it. */
        void handleImport(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
