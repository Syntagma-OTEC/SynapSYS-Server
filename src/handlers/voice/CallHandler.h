#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <optional>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @brief Calls in voice and streaming channels: tickets, joining, leaving, muting, moderating, listing,
     *        and voice channels' rooms and talk modes.
     *
     * Per connection and stateless; what calls share is CallService's. Each
     * request that reaches LiveKit blocks its worker for up to
     * LiveKit::kTimeoutMs, as a database request may. See "Calls (0x19)" in
     * docs/PROTOCOL.md for the requests and answers.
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

        /** @brief A DM call's ticket, the two of them only: a conversation both accepted, no block either way; nothing of the call is kept, its key never reaches the server. */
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

        /** @brief Brings someone onto a stage, sends them down, or lowers their hand; the caller checked who may. @return Nothing when done, Unchanged when it already was so, or why not. */
        std::optional<ErrorCode> moderateStage(uint64_t channel, uint64_t target, const QString& action);

    public:
        static constexpr FrameSpec kFrames[] = {
            // A channel, an account, an action and two flags at most.
            { MAGIC_CALL_TICKET,         MAGIC_CALL_TICKET_RESPONSE,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleTicket> },
            { MAGIC_CALL_JOINED,         MAGIC_CALL_JOINED_RESPONSE,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleJoined> },
            { MAGIC_CALL_LEAVE,          MAGIC_CALL_LEAVE_RESPONSE,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleLeave> },
            { MAGIC_CALL_SELF,           MAGIC_CALL_SELF_RESPONSE,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleSelf> },
            { MAGIC_CALL_MODERATE,       MAGIC_CALL_MODERATE_RESPONSE,       1 * KiB,  Access::LoggedIn, on<&CallHandler::handleModerate> },
            { MAGIC_CALL_LIST,           MAGIC_CALL_LIST_RESPONSE,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleList> },
            { MAGIC_CALL_ROOMS,          MAGIC_CALL_ROOMS_RESPONSE,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleRooms> },
            { MAGIC_CALL_ROOM_DELETE,    MAGIC_CALL_ROOM_DELETE_RESPONSE,    1 * KiB,  Access::LoggedIn, on<&CallHandler::handleRoomDelete> },
            { MAGIC_CALL_MOVE,           MAGIC_CALL_MOVE_RESPONSE,           1 * KiB,  Access::LoggedIn, on<&CallHandler::handleMove> },
            { MAGIC_CALL_VOICE_SETTINGS, MAGIC_CALL_VOICE_SETTINGS_RESPONSE, 1 * KiB,  Access::LoggedIn, on<&CallHandler::handleVoiceSettings> },
            { MAGIC_CALL_VOICE,          MAGIC_CALL_VOICE_RESPONSE,          1 * KiB,  Access::LoggedIn, on<&CallHandler::handleVoice> },
            { MAGIC_CALL_STREAM,         MAGIC_CALL_STREAM_RESPONSE,         1 * KiB,  Access::LoggedIn, on<&CallHandler::handleStream> },
            { MAGIC_CALL_DM_TICKET,      MAGIC_CALL_DM_TICKET_RESPONSE,      1 * KiB,  Access::LoggedIn, on<&CallHandler::handleDmTicket> },
            // A room's name and roles; whisper targets, five of each kind.
            { MAGIC_CALL_ROOM_SAVE,      MAGIC_CALL_ROOM_SAVE_RESPONSE,      4 * KiB,  Access::LoggedIn, on<&CallHandler::handleRoomSave> },
            { MAGIC_CALL_TALK,           MAGIC_CALL_TALK_RESPONSE,           4 * KiB,  Access::LoggedIn, on<&CallHandler::handleTalk> },
            // The same from a member's device, for a call hosted on a linked server.
            { MAGIC_PLEXUS_CALL_TUNNEL,  0,                                  96 * KiB, Access::LoggedIn, on<&CallHandler::handleCallTunnel> },
            // A channel id, or that and a role; one word for a hand.
            { MAGIC_CALL_HAND,           MAGIC_CALL_HAND_RESPONSE,           4 * KiB,  Access::LoggedIn, on<&CallHandler::handleHand> },
            { MAGIC_CALL_WATCH,          MAGIC_CALL_WATCH_RESPONSE,          4 * KiB,  Access::LoggedIn, on<&CallHandler::handleWatch> },
        };
    };

}
