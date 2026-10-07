/**
 * @file DocsHandler.h
 * @brief Docs channels: their pages, versions, and who is editing what.
 * @author SashexSRB
 *
 * Whoever sees a docs channel reads its pages and their history. Whoever may
 * create posts there writes, moves and restores pages, one writer at a time
 * per page; new files take Attach Files as well. A page is deleted, with the
 * pages inside it, by its creator or by whoever manages messages there.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class DocsHandler
     * @brief A docs channel's tree and pages: MAGIC_DOCS_*.
     */
    class DocsHandler {
    public:
        explicit DocsHandler(ServerContext& context);

        /** @brief A channel's pages, without their words, and the roles that write there. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One page with its words and its newest versions. */
        void handlePage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A new page. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A page's new version, from whoever holds it. */
        void handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Takes, renews or lets go of the hold on a page. */
        void handleLock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Moves a page in the tree. */
        void handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A page of a page's versions, newest first. */
        void handleHistory(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One version's title and words. */
        void handleVersion(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Brings an old version back as the newest. */
        void handleRestore(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Deletes a page and what is inside it. */
        void handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
