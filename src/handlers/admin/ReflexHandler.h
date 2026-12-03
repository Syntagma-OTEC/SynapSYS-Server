/**
 * @file ReflexHandler.h
 * @brief The server's reflexes, listed, read, saved, deleted, switched and paused.
 * @author SashexSRB
 *
 * Managing them needs Manage Reflexes. What a reflex does is checked by the
 * engine against what the one saving it may do; see ReflexEngine. Commands
 * and actions are for anyone a reflex lets use them, checked on every use.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The reflex requests: MAGIC_REFLEX_*. */
    class ReflexHandler : public FramesOf<ReflexHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Every reflex, without its message texts. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One reflex, all of it, for the editor. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Makes or changes one. */
        void handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Deletes one. */
        void handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Switches one on or off. */
        void handleEnable(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Pauses every reflex at once, or lets them run again. */
        void handlePauseAll(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The commands the asker may use in a channel. */
        void handleCommands(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Uses a command. */
        void handleCommand(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The actions the asker may use on messages and members. */
        void handleActions(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Uses an action on a message or a member. */
        void handleAction(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Test runs, history, schedules, versions and saved values: Manage Reflexes ---

        void handleTest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleHistory(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStopRun(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRunAgain(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRunNow(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleVersions(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleVersion(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRestore(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleValues(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleValueEntries(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleValueSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleValueDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleValueSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_REFLEX_EVENTS: a calendar's events to pick from, or the names of those already picked. */
        void handleEvents(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_REFLEX_BUTTON: a press of a button under a reflex's post, by anyone it allows. */
        void handleButton(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_REFLEX_PICK: a pick from a dropdown of roles under a reflex's post, by anyone it allows. */
        void handlePick(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_REFLEX_CHANNEL_TAKEOVER: a channel a reflex made, handed to the administrators for good. */
        void handleTakeOver(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief MAGIC_REFLEX_FORM_ANSWER and MAGIC_REFLEX_FORM_CANCEL: from whom a reflex asked. */
        void handleForm(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool answered);

    private:
        /** @return Whether the asker may manage reflexes; says no to them when not. */
        bool allowed(SocketType clientSocket, Client& client, SecureLayer* secureLayer, quint32 responseMagic, bool write);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Nothing, an id, a flag.
            { MAGIC_REFLEX_LIST,             MAGIC_REFLEX_LIST_RESPONSE,             4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleList> },
            { MAGIC_REFLEX_GET,              MAGIC_REFLEX_GET_RESPONSE,              4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleGet> },
            { MAGIC_REFLEX_DELETE,           MAGIC_REFLEX_DELETE_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleDelete> },
            { MAGIC_REFLEX_ENABLE,           MAGIC_REFLEX_ENABLE_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleEnable> },
            { MAGIC_REFLEX_PAUSE_ALL,        MAGIC_REFLEX_PAUSE_ALL_RESPONSE,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handlePauseAll> },
            { MAGIC_REFLEX_COMMANDS,         MAGIC_REFLEX_COMMANDS_RESPONSE,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleCommands> },
            { MAGIC_REFLEX_ACTIONS,          MAGIC_REFLEX_ACTIONS_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleActions> },
            { MAGIC_REFLEX_ACTION,           MAGIC_REFLEX_ACTION_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleAction> },
            // A reflex: forty steps, each text at its longest escaped, and a picture beside them.
            { MAGIC_REFLEX_SAVE,             MAGIC_REFLEX_SAVE_RESPONSE,             1024 * KiB, Access::LoggedIn, on<&ReflexHandler::handleSave> },
            // A command and its options: ten at most, a text at its longest escaped.
            { MAGIC_REFLEX_COMMAND,          MAGIC_REFLEX_COMMAND_RESPONSE,          64 * KiB,   Access::LoggedIn, on<&ReflexHandler::handleCommand> },
            // A reflex to test, as large as one to save but without a picture; a saved value's range.
            { MAGIC_REFLEX_TEST,             MAGIC_REFLEX_TEST_RESPONSE,             512 * KiB,  Access::LoggedIn, on<&ReflexHandler::handleTest> },
            { MAGIC_REFLEX_HISTORY,          MAGIC_REFLEX_HISTORY_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleHistory> },
            { MAGIC_REFLEX_STOP_RUN,         MAGIC_REFLEX_STOP_RUN_RESPONSE,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleStopRun> },
            { MAGIC_REFLEX_RUN_AGAIN,        MAGIC_REFLEX_RUN_AGAIN_RESPONSE,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRunAgain> },
            { MAGIC_REFLEX_RUN_NOW,          MAGIC_REFLEX_RUN_NOW_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRunNow> },
            { MAGIC_REFLEX_VERSIONS,         MAGIC_REFLEX_VERSIONS_RESPONSE,         4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleVersions> },
            { MAGIC_REFLEX_VERSION,          MAGIC_REFLEX_VERSION_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleVersion> },
            { MAGIC_REFLEX_RESTORE,          MAGIC_REFLEX_RESTORE_RESPONSE,          4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleRestore> },
            { MAGIC_REFLEX_VALUES,           MAGIC_REFLEX_VALUES_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValues> },
            { MAGIC_REFLEX_EVENTS,           MAGIC_REFLEX_EVENTS_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleEvents> },
            { MAGIC_REFLEX_VALUE_ENTRIES,    MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE,    4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueEntries> },
            { MAGIC_REFLEX_VALUE_SAVE,       MAGIC_REFLEX_VALUE_SAVE_RESPONSE,       4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueSave> },
            { MAGIC_REFLEX_VALUE_DELETE,     MAGIC_REFLEX_VALUE_DELETE_RESPONSE,     4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueDelete> },
            { MAGIC_REFLEX_VALUE_SET,        MAGIC_REFLEX_VALUE_SET_RESPONSE,        4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleValueSet> },
            { MAGIC_REFLEX_BUTTON,           MAGIC_REFLEX_BUTTON_RESPONSE,           4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleButton> },
            { MAGIC_REFLEX_PICK,             MAGIC_REFLEX_PICK_RESPONSE,             4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handlePick> },
            { MAGIC_REFLEX_CHANNEL_TAKEOVER, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE, 4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleTakeOver> },
            { MAGIC_REFLEX_FORM_CANCEL,      MAGIC_REFLEX_FORM_CANCEL_RESPONSE,      4 * KiB,    Access::LoggedIn, on<&ReflexHandler::handleForm, false> },
            // A form's answers: twenty paragraphs at their longest, escaped.
            { MAGIC_REFLEX_FORM_ANSWER,      MAGIC_REFLEX_FORM_ANSWER_RESPONSE,      kAnyBody,   Access::LoggedIn, on<&ReflexHandler::handleForm, true> },
        };
    };
}
