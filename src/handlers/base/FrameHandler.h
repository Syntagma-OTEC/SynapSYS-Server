/** @file FrameHandler.h @brief A request handler: it lists the frames it takes in the connection's FrameTable. */
#pragma once

#include "src/app/ServerContext.h"
#include "src/handlers/base/FrameTable.h"

namespace synapsys::controller {

    /** @brief A handler of a family of requests: it lists the frames it takes. */
    class FrameHandler {
    public:
        explicit FrameHandler(model::ServerContext& context) : ctx(context) {}
        virtual ~FrameHandler() = default;

        virtual void routes(FrameTable& table) = 0;

    protected:
        model::ServerContext& ctx;
    };

    /** @brief A handler whose frames are its static kFrames rows. */
    template <class Handler>
    class FramesOf : public FrameHandler {
    public:
        using FrameHandler::FrameHandler;

        void routes(FrameTable& table) override { table.add(Handler::kFrames, static_cast<Handler*>(this)); }
    };

}
