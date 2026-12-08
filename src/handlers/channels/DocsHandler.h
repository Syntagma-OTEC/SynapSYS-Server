/**
 * @file DocsHandler.h
 * @brief Docs channels: their pages, versions, and who is editing what.
 * @author SashexSRB
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include "src/model/Docs.h"

#include <string>
#include <vector>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A docs channel's tree and pages: Magic::Docs*. */
    class DocsHandler : public FramesOf<DocsHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A channel's pages, without their words, and the roles that write there. */
        void handleList(ClientRequest& r);

        /** @brief One page with its words and its newest versions. */
        void handlePage(ClientRequest& r);

        /** @brief A new page. */
        void handleCreate(ClientRequest& r);

        /** @brief A page's new version, from whoever holds it. */
        void handleSave(ClientRequest& r);

        /** @brief Takes, renews or lets go of the hold on a page. */
        void handleLock(ClientRequest& r);

        /** @brief Moves a page in the tree. */
        void handleMove(ClientRequest& r);

        /** @brief A page of a page's versions, newest first. */
        void handleHistory(ClientRequest& r);

        /** @brief One version's title and words. */
        void handleVersion(ClientRequest& r);

        /** @brief Brings an old version back as the newest. */
        void handleRestore(ClientRequest& r);

        /** @brief Deletes a page and what is inside it. */
        void handleDelete(ClientRequest& r);

        /** @brief Magic::DocsAccess: sets a page's own access rows, with Manage Channels. */
        void handleAccess(ClientRequest& r);

        /** @brief Magic::DocsTemplates: a channel's templates, for whoever may write pages. */
        void handleTemplates(ClientRequest& r);

        /** @brief Magic::DocsTemplateSave: keeps a template, with Manage Channels. */
        void handleTemplateSave(ClientRequest& r);

        /** @brief Magic::DocsTemplateDelete: removes a template, with Manage Channels. */
        void handleTemplateDelete(ClientRequest& r);

        /** @brief Magic::DocsComments: a page's comments and suggestions, for whoever reads it. */
        void handleComments(ClientRequest& r);

        /** @brief Magic::DocsCommentAdd: a new thread, suggestion or reply, from a reader with Send Messages. */
        void handleCommentAdd(ClientRequest& r);

        /** @brief Magic::DocsCommentResolve: resolves a thread or opens it again, by its author or the page's editors. */
        void handleCommentResolve(ClientRequest& r);

        /** @brief Magic::DocsCommentDelete: removes a comment, by its author or whoever manages pages and outranks them. */
        void handleCommentDelete(ClientRequest& r);

        /** @brief Magic::DocsSuggestionSettle: accepts or rejects a suggestion, by the page's editors. */
        void handleSuggestionSettle(ClientRequest& r);

    private:
        /** @return What @p userId may do with @p pageId of @p channel, nothing for a missing page; @p pagesOut gets the channel's pages. */
        model::docs::Rights rightsOn(uint64_t channel, uint64_t userId, uint64_t pageId,
                                     std::vector<model::docs::PageInfo>* pagesOut = nullptr);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Ids, a version, an index, a flag.
            { Magic::DocsList,              Magic::DocsListResponse,              4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleList> },
            { Magic::DocsPage,              Magic::DocsPageResponse,              4 * KiB,    Access::LoggedIn, on<&DocsHandler::handlePage> },
            { Magic::DocsLock,              Magic::DocsLockResponse,              4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleLock> },
            { Magic::DocsMove,              Magic::DocsMoveResponse,              4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleMove> },
            { Magic::DocsHistory,           Magic::DocsHistoryResponse,           4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleHistory> },
            { Magic::DocsVersion,           Magic::DocsVersionResponse,           4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleVersion> },
            { Magic::DocsRestore,           Magic::DocsRestoreResponse,           4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleRestore> },
            { Magic::DocsDelete,            Magic::DocsDeleteResponse,            4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleDelete> },
            { Magic::DocsTemplates,         Magic::DocsTemplatesResponse,         4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleTemplates> },
            { Magic::DocsTemplateDelete,   Magic::DocsTemplateDeleteResponse,   4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleTemplateDelete> },
            { Magic::DocsComments,          Magic::DocsCommentsResponse,          4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleComments> },
            { Magic::DocsCommentResolve,   Magic::DocsCommentResolveResponse,   4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleCommentResolve> },
            { Magic::DocsCommentDelete,    Magic::DocsCommentDeleteResponse,    4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleCommentDelete> },
            { Magic::DocsSuggestionSettle, Magic::DocsSuggestionSettleResponse, 4 * KiB,    Access::LoggedIn, on<&DocsHandler::handleSuggestionSettle> },
            // A page's sealed title and words at their longest, four bytes a character, and its new files' ids.
            { Magic::DocsCreate,            Magic::DocsCreateResponse,            1536 * KiB, Access::LoggedIn, on<&DocsHandler::handleCreate> },
            { Magic::DocsSave,              Magic::DocsSaveResponse,              1536 * KiB, Access::LoggedIn, on<&DocsHandler::handleSave> },
            { Magic::DocsTemplateSave,     Magic::DocsTemplateSaveResponse,     1536 * KiB, Access::LoggedIn, on<&DocsHandler::handleTemplateSave> },
            // A page's rows: twenty-five roles, each an id and two numbers.
            { Magic::DocsAccess,            Magic::DocsAccessResponse,            8 * KiB,    Access::LoggedIn, on<&DocsHandler::handleAccess> },
            // A comment: its sealed words, quote and new text, and its place.
            { Magic::DocsCommentAdd,       Magic::DocsCommentAddResponse,       32 * KiB,   Access::LoggedIn, on<&DocsHandler::handleCommentAdd> },
        };
    };
}
