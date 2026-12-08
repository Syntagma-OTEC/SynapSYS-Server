/**
 * @file ReflexHandler.h
 * @brief The server's reflexes, listed, read, saved, deleted, switched and paused.
 * @author SashexSRB
 *
 * Managing them needs Manage Reflexes; the engine checks a reflex against what its saver may do.
 * Commands and actions are checked on every use.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The reflex requests: Magic::Reflex*. */
    class ReflexHandler : public FramesOf<ReflexHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Every reflex, without its message texts. */
        void handleList(ClientRequest& r);

        /** @brief One reflex, all of it, for the editor. */
        void handleGet(ClientRequest& r);

        /** @brief Makes or changes one. */
        void handleSave(ClientRequest& r);

        /** @brief Deletes one. */
        void handleDelete(ClientRequest& r);

        /** @brief Switches one on or off. */
        void handleEnable(ClientRequest& r);

        /** @brief Pauses every reflex at once, or lets them run again. */
        void handlePauseAll(ClientRequest& r);

        /** @brief The commands the asker may use in a channel. */
        void handleCommands(ClientRequest& r);

        /** @brief Uses a command. */
        void handleCommand(ClientRequest& r);

        /** @brief The actions the asker may use on messages and members. */
        void handleActions(ClientRequest& r);

        /** @brief Uses an action on a message or a member. */
        void handleAction(ClientRequest& r);

        // Test runs, history, schedules, versions and saved values: Manage Reflexes.

        void handleTest(ClientRequest& r);
        void handleHistory(ClientRequest& r);
        void handleStopRun(ClientRequest& r);
        void handleRunAgain(ClientRequest& r);
        void handleRunNow(ClientRequest& r);
        void handleVersions(ClientRequest& r);
        void handleVersion(ClientRequest& r);
        void handleRestore(ClientRequest& r);
        void handleValues(ClientRequest& r);
        void handleValueEntries(ClientRequest& r);
        void handleValueSave(ClientRequest& r);
        void handleValueDelete(ClientRequest& r);
        void handleValueSet(ClientRequest& r);

        /** @brief Magic::ReflexEvents: a calendar's events to pick from, or the names of those already picked. */
        void handleEvents(ClientRequest& r);

        /** @brief Magic::ReflexButton: a press of a button under a reflex's post, by anyone it allows. */
        void handleButton(ClientRequest& r);

        /** @brief Magic::ReflexPick: a pick from a dropdown of roles under a reflex's post, by anyone it allows. */
        void handlePick(ClientRequest& r);

        /** @brief Magic::ReflexChannelTakeover: a channel a reflex made, handed to the administrators for good. */
        void handleTakeOver(ClientRequest& r);

        /** @brief Magic::ReflexFormAnswer and Magic::ReflexFormCancel: from whom a reflex asked. */
        void handleForm(ClientRequest& r, bool answered);

    private:
        /** @return Whether the asker may manage reflexes; says no to them when not. */
        bool allowed(ClientRequest& r, bool write);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Nothing, an id, a flag.
            { Magic::ReflexList,             Magic::ReflexListResponse,             4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleList> },
            { Magic::ReflexGet,              Magic::ReflexGetResponse,              4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleGet> },
            { Magic::ReflexDelete,           Magic::ReflexDeleteResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleDelete> },
            { Magic::ReflexEnable,           Magic::ReflexEnableResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleEnable> },
            { Magic::ReflexPauseAll,        Magic::ReflexPauseAllResponse,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handlePauseAll> },
            { Magic::ReflexCommands,         Magic::ReflexCommandsResponse,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleCommands> },
            { Magic::ReflexActions,          Magic::ReflexActionsResponse,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleActions> },
            { Magic::ReflexAction,           Magic::ReflexActionResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleAction> },
            // A reflex: forty steps, each text at its longest escaped, and a picture beside them.
            { Magic::ReflexSave,             Magic::ReflexSaveResponse,             1024 * KiB, Access::LoggedIn, on<&ReflexHandler::handleSave> },
            // A command and its options: ten at most, a text at its longest escaped.
            { Magic::ReflexCommand,          Magic::ReflexCommandResponse,          64 * KiB,   Access::LoggedIn, on<&ReflexHandler::handleCommand> },
            // A reflex to test, as large as one to save but without a picture; a saved value's range.
            { Magic::ReflexTest,             Magic::ReflexTestResponse,             512 * KiB,  Access::LoggedIn, on<&ReflexHandler::handleTest> },
            { Magic::ReflexHistory,          Magic::ReflexHistoryResponse,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleHistory> },
            { Magic::ReflexStopRun,         Magic::ReflexStopRunResponse,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleStopRun> },
            { Magic::ReflexRunAgain,        Magic::ReflexRunAgainResponse,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRunAgain> },
            { Magic::ReflexRunNow,          Magic::ReflexRunNowResponse,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRunNow> },
            { Magic::ReflexVersions,         Magic::ReflexVersionsResponse,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleVersions> },
            { Magic::ReflexVersion,          Magic::ReflexVersionResponse,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleVersion> },
            { Magic::ReflexRestore,          Magic::ReflexRestoreResponse,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRestore> },
            { Magic::ReflexValues,           Magic::ReflexValuesResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValues> },
            { Magic::ReflexEvents,           Magic::ReflexEventsResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleEvents> },
            { Magic::ReflexValueEntries,    Magic::ReflexValueEntriesResponse,    4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueEntries> },
            { Magic::ReflexValueSave,       Magic::ReflexValueSaveResponse,       4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueSave> },
            { Magic::ReflexValueDelete,     Magic::ReflexValueDeleteResponse,     4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueDelete> },
            { Magic::ReflexValueSet,        Magic::ReflexValueSetResponse,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueSet> },
            { Magic::ReflexButton,           Magic::ReflexButtonResponse,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleButton> },
            { Magic::ReflexPick,             Magic::ReflexPickResponse,             4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handlePick> },
            { Magic::ReflexChannelTakeover, Magic::ReflexChannelTakeoverResponse, 4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleTakeOver> },
            { Magic::ReflexFormCancel,      Magic::ReflexFormCancelResponse,      4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleForm, false> },
            // A form's answers: twenty paragraphs at their longest, escaped.
            { Magic::ReflexFormAnswer,      Magic::ReflexFormAnswerResponse,      kAnyBody,   Access::LoggedIn, on<&ReflexHandler::handleForm, true> },
        };
    };
}
