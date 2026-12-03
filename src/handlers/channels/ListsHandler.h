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

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A list's items and settings: MAGIC_LIST_*. */
    class ListsHandler : public FramesOf<ListsHandler> {
    public:
        using FramesOf::FramesOf;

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

        static constexpr FrameSpec kFrames[] = {
            // Ids, a column, an index, a flag, a thread's name.
            { MAGIC_LIST_GET,             MAGIC_LIST_GET_RESPONSE,             4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleGet> },
            { MAGIC_LIST_ITEM,            MAGIC_LIST_ITEM_RESPONSE,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleItem> },
            { MAGIC_LIST_MOVE,            MAGIC_LIST_MOVE_RESPONSE,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleMove> },
            { MAGIC_LIST_CHECK,           MAGIC_LIST_CHECK_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleCheck> },
            { MAGIC_LIST_VOTE,            MAGIC_LIST_VOTE_RESPONSE,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleVote> },
            { MAGIC_LIST_DELETE,          MAGIC_LIST_DELETE_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleDelete> },
            { MAGIC_LIST_THREAD,          MAGIC_LIST_THREAD_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleThread> },
            { MAGIC_LIST_TEMPLATES,       MAGIC_LIST_TEMPLATES_RESPONSE,       4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleTemplates> },
            { MAGIC_LIST_TEMPLATE_DELETE, MAGIC_LIST_TEMPLATE_DELETE_RESPONSE, 4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleTemplateDelete> },
            // An item's sealed title and words at their longest, four bytes a character at worst, and its fields.
            { MAGIC_LIST_CREATE,          MAGIC_LIST_CREATE_RESPONSE,          320 * KiB,  Access::LoggedIn, on<&ListsHandler::handleCreate> },
            { MAGIC_LIST_EDIT,            MAGIC_LIST_EDIT_RESPONSE,            320 * KiB,  Access::LoggedIn, on<&ListsHandler::handleEdit> },
            // A list's sealed columns and labels, and their ids.
            { MAGIC_LIST_SETTINGS_SAVE,   MAGIC_LIST_SETTINGS_SAVE_RESPONSE,   96 * KiB,   Access::LoggedIn, on<&ListsHandler::handleSettingsSave> },
            // A template, model::lists::kMaxTemplateChars of it at four bytes a character at worst.
            { MAGIC_LIST_TEMPLATE_SAVE,   MAGIC_LIST_TEMPLATE_SAVE_RESPONSE,   80 * KiB,   Access::LoggedIn, on<&ListsHandler::handleTemplateSave> },
            // A list's sealed settings and the sample items of a template, each sealed.
            { MAGIC_LIST_TEMPLATE_APPLY,  MAGIC_LIST_TEMPLATE_APPLY_RESPONSE,  1024 * KiB, Access::LoggedIn, on<&ListsHandler::handleTemplateApply> },
        };
    };
}
