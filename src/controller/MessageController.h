/**
 * @file MessageController.h
 * @author SashexSRB
 */

#pragma once

#include <string>
#include <QJsonObject>
#include "../network/SecureLayer.h"
#include "../model/ServerState.h"
#include "../model/Message.h"
#include "../services/MessageDatabase.h"

using synapsys::model::Message;
using synapsys::network::SecureLayer;

using ServerState = synapsys::model::ServerState;
using SocketType = synapsys::model::SocketType;

namespace synapsys::controller {
    /**
     * @enum ChannelOpType
     * @brief Defines supported channel management operations.
     */
    enum class ChannelOpType : uint8_t {
        CreateCategory,
        CreateChannel,
        UpdateItem,
        DeleteItem,
        SetDefaultChannel,
        Unknown
    };

    /**
     * @class MessageController
     * @brief Central component responsible for processing and broadcasting messages.
     *
     * Handles:
     * -Client login and system messages
     * -Chat message broadcasting
     * -Channel/category management operations
     * -Secure message sending
     * -Chat history retrieval
     */
    class MessageController {
    public:
        /**
         * @brief Constructs the MessageController
         * @param ctx Reference to the global server state.
         */
        MessageController(ServerState& ctx);

        /**
         * @brief Handles a generic client message.
         * @param rawMessage Raw message string received from the client.
         */
        void handleClientMessage(const Message& msg);

        /**
         * @brief Handles a client login message.
         * @param message Login message payload.
         */
        void handleClientLoginMessage(const std::string &message);

        /**
         * @brief Handles system-related client messages.
         * @param message System message payload.
         */
        void handleClientSystemMessage(const std::string &message);

        /**
         * @brief Broadcasts a plain message to all connected clients.
         * @param message Message to broadcast.
         */
        void broadcastMessage(const std::string& message);

        /**
         * @brief Wrapper function for SecureLayer::sendSecure.
         */
        bool sendSecure(SocketType clientSocket, SecureLayer* secureLayer,
                        quint32 magic, quint8 status = 0,
                        const QJsonObject& payload = QJsonObject());

        /**
         * @brief Applies a batch of channel operations.
         *
         * Used when clients submit multiple channel structure changes at once.
         *
         * @param ops JSON array containing operations.
         * @param outTempToReal Mapping from temporary ID's to actual database IDs.
         * @param outError Error message if the operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError);

        /**
         * @return Default channel ID.
         */
        uint64_t getDefaultChannelId();

        /**
         * @brief Returns the channel and category structure.
         * @return JSON array representing the channel hierarchy.
         */
        QJsonArray returnChannelStructure();

        /**
         * @brief Retrieves message history for a specific channel.
         * @param channelIdStr Channel identifier.
         * @param before
         * @param limit
         * @return Vector of Message objects for the channel.
         */
        std::vector<Message> returnChannelHistory(const QString& channelIdStr, const QString& before = {}, int limit = 50);

        bool editMessage(const QString& messageId,
                 const QString& newContent,
                 uint64_t authorUserId);

        bool deleteMessage(const QString& messageId,
                           uint64_t authorUserId,
                           bool hardDelete);

        void broadcastMessageEdit(const QJsonObject& payload);
        void broadcastMessageDelete(const QJsonObject& payload);
        void broadcastTypingStatus(const QJsonObject& payload);

        uint64_t getMessageAuthorUserId(const QString& messageId);

        void broadcastBulkDelete(const QJsonObject& payload);
        void broadcastBulkMove(const QJsonObject& payload);
        QString getChannelIdForMessage(const QString& messageId);
        std::vector<QString> bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId);

    private:
        /** @brief Reference to the global server state. */
        ServerState& context;

        /** @brief Owns the Mongo connection pool. Was a file-scope global, which ran a throwing constructor before main(). */
        services::MessageDatabase msgDb;

        /**
         * @brief Converts a string operation type into a ChannelOpType enum.
         * @param typeStr String representation of the operation.
         * @return Corresponding ChannelOpType value.
         */
        static ChannelOpType toChannelOpType(const QString& typeStr) {
            static const QHash<QString, ChannelOpType> mapping = {
                { "create_category",        ChannelOpType::CreateCategory   },
                { "create_channel",         ChannelOpType::CreateChannel    },
                { "update_category",        ChannelOpType::UpdateItem       },
                { "update_channel",         ChannelOpType::UpdateItem       },
                { "delete_category",        ChannelOpType::DeleteItem       },
                { "delete_channel",         ChannelOpType::DeleteItem       },
                { "set_default_channel",    ChannelOpType::SetDefaultChannel},
            };

            return mapping.value(typeStr, ChannelOpType::Unknown);
        }

        /**
         * @brief Stores a message in the message database.
         * @param message Message string to store.
         */
        void saveMessage(const std::string &message);

        /**
         * @brief Broadcasts a JSON payload to all connected clients.
         * @param payload JSON payload to broadcast.
         * @param magic Protocol message identifier.
         */
        void broadcastPayload(const QJsonObject& payload, quint32 magic);

        /**
         * @brief Handles creation of a category.
         * @param op Operation JSON object.
         * @param mappings Temporary-toreal ID mapping.
         * @param error Output error message if operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyCreateCategory(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error);

        /**
         * @brief Handles creation of a channel.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyCreateChannel(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error);

        /**
         * @brief Handles updating a channel or category.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyUpdateItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error);

        /**
         * @brief Handles deletion of a channel or category.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyDeleteItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error);

        /**
         * @brief Sets the default channel.
         * @param op Operation JSON object.
         * @param error Output error message if operation fails.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applySetDefaultChannel(const QJsonObject& op, QString& error);
    };
}
