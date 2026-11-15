#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class CallHandler
     * @brief Calls in voice and streaming channels: tickets, joining, leaving, muting, moderating, listing,
     *        and voice channels' rooms and talk modes.
     *
     * Per connection and stateless; what calls share is CallService's. Each
     * request that reaches LiveKit blocks its worker for up to
     * LiveKit::kTimeoutMs, as a database request may. See "Calls (0x19)" in
     * SecureProtocol.h for the requests and answers.
     */
    class CallHandler {
    public:
        explicit CallHandler(ServerContext& context);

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
         * @brief One signal connection of a DM call hosted on a linked server, from the member's device (17g-4a).
         *
         * Nothing is answered: what goes wrong closes the tunnel connection on the device (services/PlexusCalls.h).
         */
        void handleCallTunnel(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Raises or lowers one's hand in a stage room, or leaves its stage. */
        void handleHand(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
        void handleWatch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The longest stream title, in characters. */
        static constexpr int kMaxStreamTitle = 64;

    private:
        /** @brief CALL_DM_TICKET for a person on a linked server: {peerId, toServer, callId, host: here|there} (17g-4a). */
        void handleRemoteDmTicket(const QJsonObject& request, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Brings someone onto a stage, sends them down, or lowers their hand; the caller checked who may.
         * @return Empty when done, UNCHANGED when it already was so, or why not.
         */
        QString moderateStage(uint64_t channel, uint64_t target, const QString& action);

        ServerContext& ctx;
    };

}
