/** @file FrameTable.h @brief The frames a connection takes: each one's response, largest body, who may send it and its handler. */
#pragma once

#include "src/app/ServerState.h"
#include "src/shared/SecureProtocol.h"

#include <QString>
#include <QtGlobal>

#include <cstddef>
#include <string>
#include <type_traits>
#include <vector>

namespace synapsys::controller {

    inline constexpr quint32 KiB = 1024;

    /** @brief The body cap of a frame of ids, keys and short text; the DM ciphertexts and control messages fit it. */
    inline constexpr quint32 kAnyBody = 256 * KiB;

    /** @brief The largest body any request may have: a picture, a profile, a channel layout, a sync log append. */
    inline constexpr quint32 kLargestRequestBody = 4 * 1024 * KiB;

    /** @brief Who may send a frame: anyone, a signed-in account, or one that must change its password first too. */
    enum class Access { PreLogin, LoggedIn, DuringPasswordChange };

    /** @brief One request, as the connection hands it to the frame's handler. */
    struct Request {
        quint32 magic;
        quint32 response;  ///< The row's.
        const std::string& body;
        SocketType socket;
        model::Client& client;
        SecureLayer* layer;
        const QString& peerIp;
    };

    /** @brief Runs a frame on its owner. @return false when the connection is to end. */
    using Run = bool (*)(void* owner, const Request& request);

    /** @brief Whether a DM frame may name another server: taken by the Plexus DM handler, or refused. */
    enum class Remote { None, Taken, Refused };

    struct FrameSpec {
        quint32 magic;
        quint32 response;  ///< What a refusal answers with; 0 for a frame nothing answers.
        quint32 maxBody;   ///< Its body with the sequence number and tag, in bytes.
        Access access;
        Run run;
        Remote remote = Remote::None;
    };

    namespace frames {
        template <class> struct OwnerOf;
        template <class R, class H, class... A> struct OwnerOf<R (H::*)(A...)> { using type = H; };

        /** @brief Whether Method takes these arguments. */
        template <auto Method, class... A>
        inline constexpr bool takes = std::is_invocable_v<decltype(Method), typename OwnerOf<decltype(Method)>::type&, A...>;

        /** @brief Calls Method with the arguments it takes, in the shapes the requests come in, and every bound flag. */
        template <auto Method, auto... Bound>
        auto call(void* owner, const Request& r) {
            using H = typename OwnerOf<decltype(Method)>::type;
            H& h = *static_cast<H*>(owner);
            if constexpr (takes<Method, const std::string&, SocketType, model::Client&, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.body, r.socket, r.client, r.layer, Bound...);
            else if constexpr (takes<Method, const std::string&, SocketType, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.body, r.socket, r.layer, Bound...);
            else if constexpr (takes<Method, const std::string&, SocketType, const QString&, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.body, r.socket, r.peerIp, r.layer, Bound...);
            else if constexpr (takes<Method, const std::string&, SocketType, const QString&, model::Client&, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.body, r.socket, r.peerIp, r.client, r.layer, Bound...);
            else if constexpr (takes<Method, const std::string&, SocketType, model::Client&, const QString&, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.body, r.socket, r.client, r.peerIp, r.layer, Bound...);
            else if constexpr (takes<Method, quint32, quint32, const std::string&, SocketType, model::Client&, SecureLayer*, decltype(Bound)...>)
                return (h.*Method)(r.magic, r.response, r.body, r.socket, r.client, r.layer, Bound...);
            else if constexpr (takes<Method, const std::string&, decltype(Bound)...>)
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

    /** @brief A connection's frames, by magic, each with the object that runs it. */
    class FrameTable {
    public:
        struct Route {
            const FrameSpec* spec;
            void* owner;
        };

        template <std::size_t N>
        void add(const FrameSpec (&rows)[N], void* owner) { add(rows, N, owner); }
        void add(const FrameSpec* rows, std::size_t count, void* owner);

        /** @return The frame's route; null for one nothing here takes. */
        const Route* find(quint32 magic) const;

        std::size_t size() const { return rows_.size(); }

    private:
        std::vector<Route> rows_;  ///< By magic.
    };

}
