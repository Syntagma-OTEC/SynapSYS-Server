/**
 * @file ListsHandler.h
 * @brief List channels: their items, columns and labels, votes and comments.
 * @author SashexSRB
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A list's items and settings: Magic::List*. */
    class ListsHandler : public FramesOf<ListsHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A list's settings and all its items, without their words. */
        void handleGet(ClientRequest& r);

        /** @brief One item with its words and activity. */
        void handleItem(ClientRequest& r);

        /** @brief A new item. */
        void handleCreate(ClientRequest& r);

        /** @brief Changes to an item: its words, label, assignee or due date. */
        void handleEdit(ClientRequest& r);

        /** @brief An item moved to another place on the board. */
        void handleMove(ClientRequest& r);

        /** @brief One of an item's checklist entries done or not. */
        void handleCheck(ClientRequest& r);

        /** @brief A vote for an item, given or taken back. */
        void handleVote(ClientRequest& r);

        /** @brief An item deleted, with its comments. */
        void handleDelete(ClientRequest& r);

        /** @brief The thread an item's comments go in, made with the first. */
        void handleThread(ClientRequest& r);

        /** @brief A list's columns and labels. */
        void handleSettingsSave(ClientRequest& r);

        /** @brief Magic::ListTemplates: the server's list templates, for whoever manages a list. */
        void handleTemplates(ClientRequest& r);

        /** @brief Magic::ListTemplateSave: keeps a template for the whole server. */
        void handleTemplateSave(ClientRequest& r);

        /** @brief Magic::ListTemplateDelete: removes one, by its maker or whoever manages channels server-wide. */
        void handleTemplateDelete(ClientRequest& r);

        /** @brief Magic::ListTemplateApply: a template's columns, labels and sample items, sealed, into a list. */
        void handleTemplateApply(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // Ids, a column, an index, a flag, a thread's name.
            { Magic::ListGet,             Magic::ListGetResponse,             4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleGet> },
            { Magic::ListItem,            Magic::ListItemResponse,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleItem> },
            { Magic::ListMove,            Magic::ListMoveResponse,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleMove> },
            { Magic::ListCheck,           Magic::ListCheckResponse,           4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleCheck> },
            { Magic::ListVote,            Magic::ListVoteResponse,            4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleVote> },
            { Magic::ListDelete,          Magic::ListDeleteResponse,          4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleDelete> },
            { Magic::ListThread,          Magic::ListThreadResponse,          4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleThread> },
            { Magic::ListTemplates,       Magic::ListTemplatesResponse,       4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleTemplates> },
            { Magic::ListTemplateDelete, Magic::ListTemplateDeleteResponse, 4 * KiB,    Access::LoggedIn, on<&ListsHandler::handleTemplateDelete> },
            // An item's sealed title and words at their longest, four bytes a character at worst, and its fields.
            { Magic::ListCreate,          Magic::ListCreateResponse,          320 * KiB,  Access::LoggedIn, on<&ListsHandler::handleCreate> },
            { Magic::ListEdit,            Magic::ListEditResponse,            320 * KiB,  Access::LoggedIn, on<&ListsHandler::handleEdit> },
            // A list's sealed columns and labels, and their ids.
            { Magic::ListSettingsSave,   Magic::ListSettingsSaveResponse,   96 * KiB,   Access::LoggedIn, on<&ListsHandler::handleSettingsSave> },
            // A template, model::lists::kMaxTemplateChars of it at four bytes a character at worst.
            { Magic::ListTemplateSave,   Magic::ListTemplateSaveResponse,   80 * KiB,   Access::LoggedIn, on<&ListsHandler::handleTemplateSave> },
            // A list's sealed settings and the sample items of a template, each sealed.
            { Magic::ListTemplateApply,  Magic::ListTemplateApplyResponse,  1024 * KiB, Access::LoggedIn, on<&ListsHandler::handleTemplateApply> },
        };
    };
}
