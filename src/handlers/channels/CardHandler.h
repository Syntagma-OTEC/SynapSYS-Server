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

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The card requests: MAGIC_CARD_*. */
    class CardHandler : public FramesOf<CardHandler> {
    public:
        using FramesOf::FramesOf;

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

        static constexpr FrameSpec kFrames[] = {
            // A card: its sealed words, a message's worth at most, beside its shape.
            { MAGIC_CARD_CREATE,  MAGIC_CARD_CREATE_RESPONSE,  128 * KiB, Access::LoggedIn, on<&CardHandler::handleCreate> },
            // A message id and up to ten option places, or an offset.
            { MAGIC_CARD_VOTE,    MAGIC_CARD_VOTE_RESPONSE,    4 * KiB,   Access::LoggedIn, on<&CardHandler::handleVote> },
            { MAGIC_CARD_CLOSE,   MAGIC_CARD_CLOSE_RESPONSE,   4 * KiB,   Access::LoggedIn, on<&CardHandler::handleClose> },
            { MAGIC_CARD_MINE,    MAGIC_CARD_MINE_RESPONSE,    4 * KiB,   Access::LoggedIn, on<&CardHandler::handleMine> },
            { MAGIC_CARD_ANSWERS, MAGIC_CARD_ANSWERS_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&CardHandler::handleAnswers> },
            // Answers to twenty questions, written ones sealed, a paragraph each at six bytes a character.
            { MAGIC_CARD_SUBMIT,  MAGIC_CARD_SUBMIT_RESPONSE,  384 * KiB, Access::LoggedIn, on<&CardHandler::handleSubmit> },
        };
    };
}
