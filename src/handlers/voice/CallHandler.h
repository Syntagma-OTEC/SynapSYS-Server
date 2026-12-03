#pragma once

#include "src/handlers/base/FrameHandler.h"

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

        void handleTicket(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleJoined(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleLeave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleSelf(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleModerate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRooms(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRoomSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleRoomDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleTalk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleVoiceSettings(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleVoice(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleStream(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief A ticket for a DM conversation's call: the two of them only, microphone, camera and screen.
         *
         * Only for a conversation both accepted, with no block either way. Nothing of the call is kept: the
         * ring, the answer and the key travel sealed in the conversation, and the server never has the key.
         */
        void handleDmTicket(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief One signal connection of a DM call hosted on a linked server, from the member's device.
         *
         * Nothing is answered: what goes wrong closes the tunnel connection on the device (plexus/calls/PlexusCalls.h).
         */
        void handleCallTunnel(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Raises or lowers one's hand in a stage room, or leaves its stage. */
        void handleHand(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleWatch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The longest stream title, in characters. */
        static constexpr int kMaxStreamTitle = 64;

    private:
        /** @brief CALL_DM_TICKET for a person on a linked server: {peerId, toServer, callId, host: here|there}. */
        void handleRemoteDmTicket(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Brings someone onto a stage, sends them down, or lowers their hand; the caller checked who may.
         * @return Empty when done, UNCHANGED when it already was so, or why not.
         */
        QString moderateStage(uint64_t channel, uint64_t target, const QString& action);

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
