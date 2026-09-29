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
#include "../services/AttachmentDatabase.h"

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
         * @brief Stores and broadcasts a chat message.
         * @param msg The message, author already set.
         * @param attachmentIds The uploads it names, already checked to be the author's
         *        own unsent ones. They are kept for as long as the message is.
         */
        void handleClientMessage(const Message& msg, const QVector<QString>& attachmentIds = {});

        /** @return The attachment store. */
        services::AttachmentDatabase& attachments() { return attachmentDb; }

        /**
         * @brief Handles a client login message.
         * @param message Login message payload.
         */
        void handleClientLoginMessage(const std::string &message);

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
         * @param before Message id to page backwards from, empty for the newest.
         * @param limit Largest number of messages to return.
         * @return The messages, newest last.
         */
        std::vector<Message> returnChannelHistory(const QString& channelIdStr, const QString& before = {}, int limit = 50);

        /**
         * @brief The messages in a channel after a given one.
         * @param channelIdStr Channel identifier.
         * @param after Message id to read forward from.
         * @param limit Largest number of messages to return.
         * @param more Set to whether there were more than @p limit.
         * @return The messages, oldest first.
         */
        std::vector<Message> returnMessagesAfter(const QString& channelIdStr, const QString& after, int limit, bool& more);

        /**
         * @brief The newest message id in a channel.
         * @param channelIdStr Channel identifier.
         * @return The id, empty if the channel is empty.
         */
        QString returnNewestMessageId(const QString& channelIdStr);

        /**
         * @brief Messages by id, from any channel.
         * @param ids The ids wanted.
         * @return The ones that exist.
         */
        std::vector<Message> returnMessagesByIds(const QVector<int64_t>& ids);

        /**
         * @brief Replaces a message's text and marks it edited.
         * @param messageId The message to change.
         * @param newContent The replacement text.
         * @param authorUserId Who is making the change, for the audit trail.
         * @return false if the message does not exist or the write failed.
         */
        bool editMessage(const QString& messageId,
                 const QString& newContent,
                 uint64_t authorUserId);

        /**
         * @brief Deletes a message, or marks it deleted, and with it the files it named.
         * @param messageId The message to remove.
         * @param authorUserId Who is removing it, for the audit trail.
         * @param hardDelete true to remove the record, false to only flag it.
         * @return false if the message does not exist or the write failed.
         */
        bool deleteMessage(const QString& messageId,
                           uint64_t authorUserId,
                           bool hardDelete);

        /**
         * @brief Tells every client a message was edited.
         * @param payload Body to send, naming the message and its new text.
         */
        void broadcastMessageEdit(const QJsonObject& payload);

        /**
         * @brief Tells every client a message was deleted.
         * @param payload Body to send, naming the message.
         */
        void broadcastMessageDelete(const QJsonObject& payload);

        /**
         * @brief Relays a typing indicator to everyone else in the channel.
         * @param payload Body to send, naming the channel and the typist.
         */
        void broadcastTypingStatus(const QJsonObject& payload);

        /**
         * @brief Looks up who wrote a message, for authorisation checks.
         * @param messageId The message to look up.
         * @return The author's user id, or 0 if there is no such message.
         */
        uint64_t getMessageAuthorUserId(const QString& messageId);

        /**
         * @brief Tells every client a batch of messages was deleted.
         * @param payload Body to send, naming the channel.
         */
        void broadcastBulkDelete(const QJsonObject& payload);

        /**
         * @brief Tells every client a batch of messages moved channel.
         * @param payload Body to send, naming the target channel.
         */
        void broadcastBulkMove(const QJsonObject& payload);

        /**
         * @brief Sends the channel tree, keys included, to every logged-in client.
         *
         * Called after a channel batch succeeds. Without it the admin who
         * made a channel had no key for it until they logged in again, and
         * everyone else did not see it at all.
         */
        void broadcastChannelStructure();

        /**
         * @brief Finds which channel a message belongs to.
         * @param messageId The message to look up.
         * @return The channel id, empty if there is no such message.
         */
        QString getChannelIdForMessage(const QString& messageId);

    /**
     * @brief Whether a channel with this id exists.
     * @param channelId The id.
     * @return true if there is such a channel.
     */
    bool channelExists(uint64_t channelId);

        /**
         * @brief Moves several messages into one channel.
         * @param items Message id and current channel id, per message.
         * @param targetChannelId Where they should end up.
         * @return The ids that were actually moved.
         */
        std::vector<QString> bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId);

    private:
        /** @brief Reference to the global server state. */
        ServerState& context;

        /** @brief Owns the Mongo connection pool. Was a file-scope global, which ran a throwing constructor before main(). */
        services::MessageDatabase msgDb;

        /** @brief Attachment blobs. After msgDb, which owns the driver instance it relies on. */
        services::AttachmentDatabase attachmentDb;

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
         * @brief Sends a JSON payload to every logged-in client.
         *
         * Logged in, not merely connected: a connection is registered at the
         * handshake, and a peer that never authenticates must not receive
         * channel traffic or keys.
         *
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
