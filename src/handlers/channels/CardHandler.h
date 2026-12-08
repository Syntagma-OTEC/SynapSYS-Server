/**
 * @file CardHandler.h
 * @brief Polls and forms: making them, voting, answering, closing, reading the answers.
 * @author SashexSRB
 *
 * Voting and answering count as writing. Every shape, vote and answer is checked against the card's spec before
 * anything is kept.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The card requests: Magic::Card*. */
    class CardHandler : public FramesOf<CardHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Makes a poll or a form in a channel or a thread. */
        void handleCreate(ClientRequest& r);

        /** @brief Votes on a poll, changes the vote, or takes it back. */
        void handleVote(ClientRequest& r);

        /** @brief Closes a card: its author, or Manage Messages. */
        void handleClose(ClientRequest& r);

        /** @brief Answers a form, or changes the answers. */
        void handleSubmit(ClientRequest& r);

        /** @brief What the asker answered on a form, to change it. */
        void handleMine(ClientRequest& r);

        /** @brief A page of a form's responses: its author, or Manage Messages. */
        void handleAnswers(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A card: its sealed words, a message's worth at most, beside its shape.
            { Magic::CardCreate,  Magic::CardCreateResponse,  128 * KiB, Access::LoggedIn, on<&CardHandler::handleCreate> },
            // A message id and up to ten option places, or an offset.
            { Magic::CardVote,    Magic::CardVoteResponse,    4 * KiB,   Access::LoggedIn, on<&CardHandler::handleVote> },
            { Magic::CardClose,   Magic::CardCloseResponse,   4 * KiB,   Access::LoggedIn, on<&CardHandler::handleClose> },
            { Magic::CardMine,    Magic::CardMineResponse,    4 * KiB,   Access::LoggedIn, on<&CardHandler::handleMine> },
            { Magic::CardAnswers, Magic::CardAnswersResponse, 4 * KiB,   Access::LoggedIn, on<&CardHandler::handleAnswers> },
            // Answers to twenty questions, written ones sealed, a paragraph each at six bytes a character.
            { Magic::CardSubmit,  Magic::CardSubmitResponse,  384 * KiB, Access::LoggedIn, on<&CardHandler::handleSubmit> },
        };
    };
}
