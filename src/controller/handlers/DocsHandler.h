/**
 * @file DocsHandler.h
 * @brief Docs channels: their pages, versions, and who is editing what.
 * @author SashexSRB
 *
 * Whoever sees a docs channel reads its pages and their history. Whoever may
 * create posts there writes, moves and restores pages, one writer at a time
 * per page; new files take Attach Files as well. A page is deleted, with the
 * pages inside it, by its creator or by whoever manages messages there.
 * Readers who may send messages comment on a page and suggest changes to it;
 * its editors settle the suggestions.
 */

#pragma once

#include "../../model/ServerContext.h"

#include "../../model/Docs.h"

#include <string>
#include <vector>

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

        /** @brief MAGIC_DOCS_ACCESS: sets a page's own access rows, with Manage Channels. */
        void handleAccess(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_TEMPLATES: a channel's templates, for whoever may write pages. */
        void handleTemplates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_TEMPLATE_SAVE: keeps a template, with Manage Channels. */
        void handleTemplateSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_TEMPLATE_DELETE: removes a template, with Manage Channels. */
        void handleTemplateDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_COMMENTS: a page's comments and suggestions, for whoever reads it. */
        void handleComments(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_COMMENT_ADD: a new thread, suggestion or reply, from a reader with Send Messages. */
        void handleCommentAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_COMMENT_RESOLVE: resolves a thread or opens it again, by its author or the page's editors. */
        void handleCommentResolve(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_COMMENT_DELETE: removes a comment, by its author or whoever manages pages and outranks them. */
        void handleCommentDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_DOCS_SUGGESTION_SETTLE: accepts or rejects a suggestion, by the page's editors. */
        void handleSuggestionSettle(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /**
         * @return What @p userId may do with @p pageId of @p channel: none of it for a page not there.
         * @param pagesOut Set to the channel's pages, for whoever needs them again.
         */
        model::docs::Rights rightsOn(uint64_t channel, uint64_t userId, uint64_t pageId,
                                     std::vector<model::docs::PageInfo>* pagesOut = nullptr);

        ServerContext& ctx;
    };
}
