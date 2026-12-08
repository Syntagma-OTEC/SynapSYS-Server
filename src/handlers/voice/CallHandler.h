#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <optional>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @brief Calls in voice and streaming channels: tickets, joining, moderating, rooms and talk modes; stateless,
     *        shared state is CallService's. A request to the media server blocks its worker up to LiveKit::kTimeoutMs.
     */
    class CallHandler : public FramesOf<CallHandler> {
    public:
        using FramesOf::FramesOf;

        void handleTicket(ClientRequest& r);
        void handleJoined(ClientRequest& r);
        void handleLeave(ClientRequest& r);
        void handleSelf(ClientRequest& r);
        void handleModerate(ClientRequest& r);
        void handleList(ClientRequest& r);
        void handleRooms(ClientRequest& r);
        void handleRoomSave(ClientRequest& r);
        void handleRoomDelete(ClientRequest& r);
        void handleMove(ClientRequest& r);
        void handleTalk(ClientRequest& r);
        void handleVoiceSettings(ClientRequest& r);
        void handleVoice(ClientRequest& r);
        void handleStream(ClientRequest& r);

        /** @brief A DM call's ticket for the two only, accepted and unblocked; nothing of the call is kept, its key never reaches the server. */
        void handleDmTicket(ClientRequest& r);

        /** @brief One signal connection of a DM call hosted on a linked server, from the member's device; never answered (plexus/calls/PlexusCalls.h). */
        void handleCallTunnel(ClientRequest& r);

        /** @brief Raises or lowers one's hand in a stage room, or leaves its stage. */
        void handleHand(ClientRequest& r);
        void handleWatch(ClientRequest& r);

        /** @brief The longest stream title, in characters. */
        static constexpr int kMaxStreamTitle = 64;

    private:
        /** @brief CALL_DM_TICKET for a person on a linked server: {peerId, toServer, callId, host: here|there}. */
        void handleRemoteDmTicket(ClientRequest& r);

        /** @brief Brings someone onto a stage, sends them down, or lowers their hand; the caller checked who may. @return Nothing, Unchanged, or why not. */
        std::optional<ErrorCode> moderateStage(uint64_t channel, uint64_t target, const QString& action);

    public:
        static constexpr FrameSpec kFrames[] = {
            // A channel, an account, an action and two flags at most.
            { Magic::CallTicket,         Magic::CallTicketResponse,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleTicket> },
            { Magic::CallJoined,         Magic::CallJoinedResponse,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleJoined> },
            { Magic::CallLeave,          Magic::CallLeaveResponse,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleLeave> },
            { Magic::CallSelf,           Magic::CallSelfResponse,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleSelf> },
            { Magic::CallModerate,       Magic::CallModerateResponse,       1 * KiB,  Access::LoggedIn, on<&CallHandler::handleModerate> },
            { Magic::CallList,           Magic::CallListResponse,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleList> },
            { Magic::CallRooms,          Magic::CallRoomsResponse,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleRooms> },
            { Magic::CallRoomDelete,    Magic::CallRoomDeleteResponse,    1 * KiB,  Access::LoggedIn, on<&CallHandler::handleRoomDelete> },
            { Magic::CallMove,           Magic::CallMoveResponse,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleMove> },
            { Magic::CallVoiceSettings, Magic::CallVoiceSettingsResponse, 1 * KiB,  Access::LoggedIn, on<&CallHandler::handleVoiceSettings> },
            { Magic::CallVoice,          Magic::CallVoiceResponse,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleVoice> },
            { Magic::CallStream,         Magic::CallStreamResponse,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleStream> },
            { Magic::CallDmTicket,      Magic::CallDmTicketResponse,      1 * KiB,  Access::LoggedIn, on<&CallHandler::handleDmTicket> },
            // A room's name and roles; whisper targets, five of each kind.
            { Magic::CallRoomSave,      Magic::CallRoomSaveResponse,      4 * KiB,  Access::LoggedIn, on<&CallHandler::handleRoomSave> },
            { Magic::CallTalk,           Magic::CallTalkResponse,           4 * KiB,  Access::LoggedIn, on<&CallHandler::handleTalk> },
            // The same from a member's device, for a call hosted on a linked server.
            { Magic::PlexusCallTunnel,  Magic::None,                       96 * KiB, Access::LoggedIn, on<&CallHandler::handleCallTunnel> },
            // A channel id, or that and a role; one word for a hand.
            { Magic::CallHand,           Magic::CallHandResponse,           4 * KiB,  Access::LoggedIn, on<&CallHandler::handleHand> },
            { Magic::CallWatch,          Magic::CallWatchResponse,          4 * KiB,  Access::LoggedIn, on<&CallHandler::handleWatch> },
        };
    };

}
