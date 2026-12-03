/**
 * @file PostScheduleHandler.h
 * @brief Announcement posts set to go out later, and to several channels at once.
 * @author SashexSRB
 *
 * A post waiting is sealed by its author's client as it will be sent, one
 * copy per channel, each under that channel's key; the server keeps it, its
 * cover held for it, and sends it at its time as the author, as long as they
 * may still post there. Waiting posts outlive a restart: every one is set up
 * again when the server starts, and one whose time passed meanwhile goes at
 * once.
 *
 * Its author sees, changes and cancels it; whoever manages posts in a
 * channel sees every post waiting there and may cancel it, on the record.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_POST_SCHEDULE, MAGIC_POST_SCHEDULED and MAGIC_POST_SCHEDULE_CANCEL. */
    class PostScheduleHandler : public FramesOf<PostScheduleHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A post set for later, in one channel or several; or one waiting, changed. */
        void handleSchedule(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The posts waiting in a channel that this account may see. */
        void handleScheduled(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A waiting post cancelled, every copy of it. */
        void handleCancel(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A post's copies, each sealed as a message at its longest, with their covers and roles.
            { MAGIC_POST_SCHEDULE,        MAGIC_POST_SCHEDULE_RESPONSE,        320 * KiB, Access::LoggedIn, on<&PostScheduleHandler::handleSchedule> },
            // Ids, a version, an index, a flag.
            { MAGIC_POST_SCHEDULED,       MAGIC_POST_SCHEDULED_RESPONSE,       4 * KiB,   Access::LoggedIn, on<&PostScheduleHandler::handleScheduled> },
            { MAGIC_POST_SCHEDULE_CANCEL, MAGIC_POST_SCHEDULE_CANCEL_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&PostScheduleHandler::handleCancel> },
        };
    };

    /** @brief Sets up every waiting post to go out at its time. Call once the server is ready. */
    void scheduleWaitingPosts(ServerContext& ctx);
}
