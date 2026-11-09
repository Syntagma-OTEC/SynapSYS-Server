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

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class ReflexHandler
     * @brief The reflex requests: MAGIC_REFLEX_*.
     */
    class ReflexHandler {
    public:
        explicit ReflexHandler(ServerContext& context);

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

        ServerContext& ctx;
    };
}
