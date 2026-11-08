/**
 * @file ThreadHandler.h
 * @brief Starts, lists, renames, deletes and follows threads.
 * @author SashexSRB
 *
 * A thread is a conversation branching off a text channel. Whoever may
 * write in the channel may start one, from one of its messages or from
 * nothing; whoever may see the channel sees its threads and may follow
 * them. Its starter or someone who manages the channel's messages renames
 * it; only the latter deletes it, with everything said in it.
 *
 * Its messages go through the channel requests like any channel's, under
 * the thread's id: MessageController knows a thread by its channel and
 * gives it the channel's permissions and key.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class ThreadHandler
     * @brief The thread requests: MAGIC_THREAD_*.
     */
    class ThreadHandler {
    public:
        explicit ThreadHandler(ServerContext& context);

        /** @brief Starts a thread in a channel, from one of its messages or from nothing. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A page of a channel's threads, the most recently active first. */
        void handleList(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /** @brief Renames a thread: its starter, or someone who manages the channel's messages. */
        void handleRename(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Deletes a thread and everything said in it: someone who manages the channel's messages. */
        void handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Follows a thread, or stops. */
        void handleFollow(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Locks or unlocks (@p archive false), archives or brings back (true) a thread: its starter's own, or a manager's. */
        void handleMark(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool archive);

        /** @brief Copies a thread into a new forum post, which it then points to, locked. */
        void handleToForum(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
