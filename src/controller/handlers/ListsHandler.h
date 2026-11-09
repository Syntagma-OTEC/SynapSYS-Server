/**
 * @file ListsHandler.h
 * @brief List channels: their items, columns and labels, votes and comments.
 * @author SashexSRB
 *
 * Whoever sees a list reads its items. Whoever may create posts there adds
 * them; an item is changed, moved, checked off and deleted by whoever made
 * it, whoever it is assigned to, or whoever manages messages there. Voting
 * and commenting are sending. The columns and labels are set by whoever
 * manages the list's channels.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class ListsHandler
     * @brief A list's items and settings: MAGIC_LIST_*.
     */
    class ListsHandler {
    public:
        explicit ListsHandler(ServerContext& context);

        /** @brief A list's settings and all its items, without their words. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One item with its words and activity. */
        void handleItem(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A new item. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Changes to an item: its words, label, assignee or due date. */
        void handleEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief An item moved to another place on the board. */
        void handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One of an item's checklist entries done or not. */
        void handleCheck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A vote for an item, given or taken back. */
        void handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief An item deleted, with its comments. */
        void handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The thread an item's comments go in, made with the first. */
        void handleThread(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A list's columns and labels. */
        void handleSettingsSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_LIST_TEMPLATES: the server's list templates, for whoever manages a list. */
        void handleTemplates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_LIST_TEMPLATE_SAVE: keeps a template for the whole server. */
        void handleTemplateSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_LIST_TEMPLATE_DELETE: removes one, by its maker or whoever manages channels server-wide. */
        void handleTemplateDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_LIST_TEMPLATE_APPLY: a template's columns, labels and sample items, sealed, into a list. */
        void handleTemplateApply(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
