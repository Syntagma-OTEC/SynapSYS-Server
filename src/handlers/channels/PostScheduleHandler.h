/**
 * @file PostScheduleHandler.h
 * @brief Announcement posts set to go out later, and to several channels at once.
 * @author SashexSRB
 *
 * Each copy is sealed by the author's client under its channel's key and sent as the author only while they may
 * still post there. Waiting posts outlive a restart; one whose time passed goes at once.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Magic::PostSchedule, Magic::PostScheduled and Magic::PostScheduleCancel. */
    class PostScheduleHandler : public FramesOf<PostScheduleHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A post set for later, in one channel or several; or one waiting, changed. */
        void handleSchedule(ClientRequest& r);

        /** @brief The posts waiting in a channel that this account may see. */
        void handleScheduled(ClientRequest& r);

        /** @brief A waiting post cancelled, every copy of it. */
        void handleCancel(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A post's copies, each sealed as a message at its longest, with their covers and roles.
            { Magic::PostSchedule,        Magic::PostScheduleResponse,        320 * KiB, Access::LoggedIn, on<&PostScheduleHandler::handleSchedule> },
            // Ids, a version, an index, a flag.
            { Magic::PostScheduled,       Magic::PostScheduledResponse,       4 * KiB,   Access::LoggedIn, on<&PostScheduleHandler::handleScheduled> },
            { Magic::PostScheduleCancel, Magic::PostScheduleCancelResponse, 4 * KiB,   Access::LoggedIn, on<&PostScheduleHandler::handleCancel> },
        };
    };

    /** @brief Sets up every waiting post to go out at its time. Call once the server is ready. */
    void scheduleWaitingPosts(ServerContext& ctx);
}
