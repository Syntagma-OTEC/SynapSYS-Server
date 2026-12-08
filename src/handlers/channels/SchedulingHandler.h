/**
 * @file SchedulingHandler.h
 * @brief Scheduling channels: their availability poll, who is free when, and who has not said.
 * @author SashexSRB
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A scheduling channel's poll and its answers: Magic::Sched*. */
    class SchedulingHandler : public FramesOf<SchedulingHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The channel's poll: its slots, how many are free in each, who answered and who has not, and earlier polls. */
        void handleGet(ClientRequest& r);

        /** @brief Starts a poll, replacing the one before. */
        void handleCreate(ClientRequest& r);

        /** @brief Says when this account is free. */
        void handleAnswer(ClientRequest& r);

        /** @brief Closes a poll to answers. */
        void handleClose(ClientRequest& r);

        /** @brief Tells those who have not answered that the poll waits for them. */
        void handleRemind(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A channel or a poll; a poll's sealed title and its days; an answer's bitmap.
            { Magic::SchedGet,    Magic::SchedGetResponse,    4 * KiB, Access::LoggedIn, on<&SchedulingHandler::handleGet> },
            { Magic::SchedAnswer, Magic::SchedAnswerResponse, 4 * KiB, Access::LoggedIn, on<&SchedulingHandler::handleAnswer> },
            { Magic::SchedClose,  Magic::SchedCloseResponse,  4 * KiB, Access::LoggedIn, on<&SchedulingHandler::handleClose> },
            { Magic::SchedRemind, Magic::SchedRemindResponse, 4 * KiB, Access::LoggedIn, on<&SchedulingHandler::handleRemind> },
            { Magic::SchedCreate, Magic::SchedCreateResponse, 8 * KiB, Access::LoggedIn, on<&SchedulingHandler::handleCreate> },
        };
    };
}
