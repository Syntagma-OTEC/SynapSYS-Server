/**
 * @file SchedulingHandler.h
 * @brief Scheduling channels: their availability poll, who is free when, and who has not said.
 * @author SashexSRB
 *
 * A scheduling channel has one poll at a time. Whoever may add events starts
 * one, which replaces the one before; whoever sees the channel says when they
 * are free with Send Messages. Its asker and Manage Events close it, and remind
 * those who have not answered, no more than once every twelve hours.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class SchedulingHandler
     * @brief A scheduling channel's poll and its answers: MAGIC_SCHED_*.
     */
    class SchedulingHandler {
    public:
        explicit SchedulingHandler(ServerContext& context);

        /** @brief The channel's poll: its slots, how many are free in each, who answered and who has not, and earlier polls. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Starts a poll, replacing the one before. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Says when this account is free. */
        void handleAnswer(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Closes a poll to answers. */
        void handleClose(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Tells those who have not answered that the poll waits for them. */
        void handleRemind(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
