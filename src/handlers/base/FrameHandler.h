/** @file FrameHandler.h @brief A request handler: it lists the frames it takes in the connection's FrameTable. */
#pragma once

#include "src/app/ServerContext.h"
#include "src/handlers/base/ClientRequest.h"
#include "src/handlers/base/FrameTable.h"

#include <type_traits>

namespace synapsys::controller {

    namespace frames {
        template <class> struct OwnerOf;
        template <class R, class H, class... A> struct OwnerOf<R (H::*)(A...)> { using type = H; };

        template <auto Method, class... A>
        inline constexpr bool takes = std::is_invocable_v<decltype(Method), typename OwnerOf<decltype(Method)>::type&, A...>;

        /** @brief Calls Method with a ClientRequest, or the body alone or nothing (the connection's own frames), and every bound flag. */
        template <auto Method, auto... Bound>
        auto call(void* owner, const Request& r) {
            using H = typename OwnerOf<decltype(Method)>::type;
            H& h = *static_cast<H*>(owner);
            if constexpr (takes<Method, ClientRequest&, decltype(Bound)...>) {
                ClientRequest request(r);
                return (h.*Method)(request, Bound...);
            } else if constexpr (takes<Method, const std::string&, decltype(Bound)...>)
                return (h.*Method)(r.body, Bound...);
            else
                return (h.*Method)(Bound...);
        }
    }

    /** @brief A row's run: Method takes the request, the connection goes on. */
    template <auto Method, auto... Bound>
    bool on(void* owner, const Request& request) {
        frames::call<Method, Bound...>(owner, request);
        return true;
    }

    /** @brief A row's run for a method that says whether the connection goes on. */
    template <auto Method>
    bool ends(void* owner, const Request& request) { return frames::call<Method>(owner, request); }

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
