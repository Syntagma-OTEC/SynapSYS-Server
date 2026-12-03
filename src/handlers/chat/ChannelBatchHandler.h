/** @file ChannelBatchHandler.h @brief A batch of changes to the channel tree, its overwrites, slow modes and locks. */
#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <QJsonArray>

namespace synapsys::controller {

    /** @brief Checks a whole batch against what the actor may do, operation by operation, before it is applied. */
    class ChannelBatchHandler : public FramesOf<ChannelBatchHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Applies category and channel creates, moves, renames, deletes and overwrites; a batch is not a transaction. */
        void handleChannelUpdates(ClientRequest& r);

    private:
        /** @brief Applies a batch of set_slowmode and set_lock only, in channels the actor manages; all checked before any applies. */
        void applyModerationOps(const QJsonArray& ops, ClientRequest& r);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Up to 200 operations: a layout of thousands of channels with every role's overwrites.
            { MAGIC_CHANNEL_UPDATE,       MAGIC_CHANNEL_RESPONSE,         kLargestRequestBody, Access::LoggedIn, on<&ChannelBatchHandler::handleChannelUpdates> },
        };
    };

}
