/**
 * @file CardHandler.h
 * @brief Polls and forms: making them, voting, answering, closing, reading the answers.
 * @author SashexSRB
 *
 * A card is a message (model/Card.h), made where its author may write;
 * voting and answering count as writing there. Its author, or whoever
 * manages the channel's messages, closes it and reads a form's answers.
 * Every shape, vote and answer is checked against the card's spec before
 * anything is kept.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class CardHandler
     * @brief The card requests: MAGIC_CARD_*.
     */
    class CardHandler {
    public:
        explicit CardHandler(ServerContext& context);

        /** @brief Makes a poll or a form in a channel or a thread. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Votes on a poll, changes the vote, or takes it back. */
        void handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Closes a card: its author, or Manage Messages. */
        void handleClose(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Answers a form, or changes the answers. */
        void handleSubmit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief What the asker answered on a form, to change it. */
        void handleMine(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A page of a form's responses: its author, or Manage Messages. */
        void handleAnswers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
