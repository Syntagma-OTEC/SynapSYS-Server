/**
 * @file ReflexHandler.h
 * @brief The server's reflexes, listed, read, saved, deleted, switched and paused.
 * @author SashexSRB
 *
 * Every request needs Manage Reflexes. What a reflex does is checked by the
 * engine against what the one saving it may do; see ReflexEngine.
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

    private:
        /** @return Whether the asker may manage reflexes; says no to them when not. */
        bool allowed(SocketType clientSocket, Client& client, SecureLayer* secureLayer, quint32 responseMagic, bool write);

        ServerContext& ctx;
    };
}
