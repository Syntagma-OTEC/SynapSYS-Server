/**
 * @file MessageDatabase.h
 * @author SashexSRB
 */

#pragma once

#include <mongocxx/pool.hpp>
#include <mongocxx/instance.hpp>
#include <mongocxx/uri.hpp>
#include <QHash>
#include <QSet>
#include <vector>
#include <string>
#include <memory>
#include <atomic>
#include <thread>
#include "../model/Message.h"
#include "SearchIndex.h"

using synapsys::model::Message;

namespace synapsys::services {
    /**
     * @class MessageDatabase
     * @brief Manages chat messages, channels, and categories in MongoDB.
     *
     * Supports insertion and retrieval of messages, creating/updating/deleting channels
     * and categories, and returning structured JSON representations of channels.
     */
    class MessageDatabase {
    public:
        /** @brief Constructs a MsgDatabase object and initializes the MongoDB client. */
        MessageDatabase();

        /** @brief Stops indexing, if it is still going, and releases MongoDB resources. */
        ~MessageDatabase();

        /**
         * @brief Builds the search index from every stored channel message, on a thread of its own.
         *
         * Searches are answered once it is done; changes made meanwhile are
         * kept and applied then. Called once, after the channels are tidied.
         */
        void startIndexing();

        /** @brief The search index, kept in step with every change made here. */
        SearchIndex& searchIndex() { return *search_; }

        /**
         * @brief Initializes default database structure, collections, and indexes.
         */
        void initializeDefaultStructure();

        /**
         * @brief Inserts a new message into the database.
         * @param message Message object to store.
         */
        void insertMessage(const Message &message);

        /**
         * @brief Stores a message under an id the caller has already chosen.
         * @param message The message to store.
         * @param msgId The id to store it under.
         */
        void insertMessageWithId(const Message& message, uint64_t msgId);

        /**
         * @brief Edits a message's content.
         * @param messageId  Snowflake ID of the message.
         * @param newContent New content (already NCCrypt-encrypted by the client).
         * @param authorUserId ID of the message author
         * @return true if updated, false if not found or ownership check failed.
         */
        bool editMessage(
            const QString& messageId,
            const QString& newContent,
            uint64_t authorUserId
        );

        /**
         * @brief Deletes a message, hard or soft depending on mode.
         * @param messageId Snowflake ID of the message.
         * @param authorUserId ID of the message author.
         * @param hardDelete If true, removes document. If false, sets deleted=true, wipes content.
         * @return true on success.
         */
        bool deleteMessage(
            const QString& messageId,
            uint64_t authorUserId,
            bool hardDelete
        );

        /**
         * @struct AuthorPurge
         * @brief What purgeAuthor() changed, so the channels involved can be told.
         */
        struct AuthorPurge {
            std::vector<uint64_t> removedIds; ///< Messages taken off the channels, with or without a trace.
            QSet<QString> channels;           ///< Channels those were in.
        };

        /**
         * @brief Deals with everything a deleted account wrote.
         *
         * With @p removeMessages, its messages go: as tombstones in soft
         * mode, entirely in hard mode or with @p removeMetadata. With only
         * @p removeMetadata they stay but lose their author, reassigned to
         * @p anonymousId, and tombstones it left earlier go entirely. With
         * neither, nothing changes.
         *
         * @param userId The deleted account.
         * @param removeMessages Whether its messages go.
         * @param removeMetadata Whether nothing may be left that names it.
         * @param hardDelete The server's delete mode.
         * @param anonymousId The author id kept messages are given.
         * @return What was removed.
         */
        AuthorPurge purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata,
                                bool hardDelete, uint64_t anonymousId);

        /** @brief What came of asking to pin or unpin a message. */
        enum class PinResult {
            Done,      ///< Pinned, or unpinned.
            Unchanged, ///< It already was.
            NotFound,  ///< No such message, a withdrawn one, or a notice.
            Full,      ///< Its channel has as many pins as it may.
        };

        /**
         * @brief Pins or unpins a message.
         * @param messageId The message.
         * @param pin true to pin, false to unpin.
         * @param by Who pins it.
         * @param maxPerChannel How many pins its channel may hold.
         * @param channelId Set to the channel it is in, when it exists.
         * @return What happened.
         */
        PinResult setPinned(const QString& messageId, bool pin, uint64_t by, int maxPerChannel, QString* channelId);

        /**
         * @brief The pinned messages of a channel.
         * @param channelIdStr The channel.
         * @param limit The most to return.
         * @return Newest pin first.
         */
        std::vector<Message> pinnedMessages(const QString& channelIdStr, int limit);

        /** @brief What adding or taking back a reaction came to. */
        enum class ReactionResult { Done, Unchanged, NotFound, Full };

        /**
         * @brief Adds or takes back one person's reaction to a channel message.
         * @param key What they react with, already checked.
         * @param maxKinds How many different reactions a message may have.
         * @param channelId Receives the message's channel when it is found.
         * @return Full when it would be one kind too many.
         */
        ReactionResult setReaction(const QString& messageId, const QString& key, uint64_t userId, bool on,
                                   int maxKinds, QString* channelId);

        /** @brief Takes every reaction with @p key off every message: its emoji is gone. */
        void removeReactionKey(const QString& key);

        /** @brief Takes back everything @p userId reacted with. */
        void removeReactionsBy(uint64_t userId);

        /**
         * @brief Removes the notices about a message, such as that it was pinned.
         * @param messageId The message they are about.
         * @return The ids of the notices removed.
         */
        std::vector<QString> removeNoticesAbout(const QString& messageId);

        /**
         * @brief Moves several messages into one channel.
         * @param items Message id and current channel id, per message.
         * @param targetChannelId Where they should end up.
         * @return The ids that were actually moved.
         */
        std::vector<QString> bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId);

        /**
         * @brief Fetches messages for a channel with pagination.
         * @param channelIdStr Channel to fetch from.
         * @param before       Snowflake ID cursor: fetch messages older than this. Empty = latest.
         * @param limit        Max messages to return (capped at 100 server-side).
         * @return Vector of Message objects in ascending timestamp order.
         */
        std::vector<Message> fetchMessagesByChannel(
            const QString& channelIdStr,
            const QString& before = {},
            int limit = 50
        );

        /**
         * @brief Fetches the messages in a channel that came after a given one.
         * @param channelIdStr Channel to fetch from.
         * @param after Snowflake id cursor: only messages newer than this.
         * @param limit Most messages to return.
         * @param more Set to whether there were more than @p limit.
         * @return The messages, oldest first.
         */
        std::vector<Message> fetchMessagesAfter(
            const QString& channelIdStr,
            const QString& after,
            int limit,
            bool& more
        );

        /**
         * @brief The id of the newest message in a channel.
         * @param channelIdStr The channel.
         * @return The id, empty if the channel has no messages.
         */
        QString newestMessageId(const QString& channelIdStr);

        /**
         * @brief Fetches messages by id, whatever channel they are in.
         * @param ids The ids wanted.
         * @return The ones that exist, in no particular order.
         */
        std::vector<Message> fetchMessagesByIds(const QVector<int64_t>& ids);

        /**
         * @brief Creates a new category.
         * @param name Name of the category.
         * @return ID of the newly created category.
         */
        uint64_t createCategory(const std::string& name);

        /**
         * @brief Creates a new channel under a given category.
         * @param categoryId Parent category ID.
         * @param name Name of the new channel.
         * @return ID of the newly created channel.
         */
        uint64_t createChannel(uint64_t categoryId, const std::string& name);

        /**
         * Retruns the channel key generated by the createChannel function.
         * @param channelId
         * @return channel key
         */
        uint32_t getChannelKey(uint64_t channelId);

        /**
         * @brief Updates the name of a channel or category.
         * @param id ID of the item to update.
         * @param newName New name for the item.
         * @param isCategory True if updating a category, false if updating a channel.
         * @retval true Success.
         * @retval false Failure.
         */
        bool updateItemName(uint64_t id, const std::string& newName, bool isCategory);

        /**
         * @brief Deletes a channel, or a category with every channel in it.
         *
         * Refused for the default channel, and for a category that holds it:
         * a server always has a channel to open on.
         *
         * @param id ID of the item to delete.
         * @param isCategory True if deleting a category, false if deleting a channel.
         * @param removedChannels Set to the channels that went, for their messages to follow.
         * @retval true Success;
         * @retval false Failure;
         */
        bool deleteItem(uint64_t id, bool isCategory, std::vector<uint64_t>* removedChannels = nullptr);

        /**
         * @brief Whether a channel is the default one, or a category holds it.
         * @param id The channel or category.
         * @param isCategory Which of the two @p id is.
         */
        bool holdsDefaultChannel(uint64_t id, bool isCategory);

        /**
         * @brief Deletes every message in these channels, tombstones included.
         *
         * For channels that no longer exist: nobody can read them, and a
         * message kept where no one can reach it is only data held for nothing.
         *
         * @param channelIds The channels.
         * @return The ids of the messages that went, for their files to follow.
         */
        std::vector<uint64_t> deleteMessagesInChannels(const std::vector<uint64_t>& channelIds);

        /**
         * @brief Channels that messages name but that no longer exist.
         *
         * What servers from before deleteMessagesInChannels() left behind
         * whenever a channel or category was deleted.
         *
         * @param existing Every channel there is.
         * @return The missing channels messages still point at.
         */
        std::vector<uint64_t> orphanedChannels(const QSet<uint64_t>& existing);

        /**
         * @brief Sets a default channel for the server.
         * @param id Channel ID to set as default.
         * @retval true Success.
         * @retval false Failure.
         */
        bool setDefaultChannel(uint64_t id);

        /**
         * @brief The categories with their channels, both in the order they are shown.
         *
         * In the order their positions give, and by age where positions tie or
         * are missing, as on a database from before there were any.
         *
         * @return QJsonArray representing channels and categories.
         */
        QJsonArray getChannelStructure();

        /**
         * @struct LayoutCategory
         * @brief One category of a new layout, with its channels in order.
         */
        struct LayoutCategory {
            uint64_t id = 0;                ///< The category.
            std::vector<uint64_t> channels; ///< Its channels, top first.
        };

        /**
         * @struct LayoutMove
         * @brief A channel a layout put into another category.
         */
        struct LayoutMove {
            uint64_t channel = 0; ///< The channel.
            uint64_t from = 0;    ///< The category it was in.
            uint64_t to = 0;      ///< The one it is in now.
        };

        /**
         * @brief Puts the categories and channels in a new order, moving channels between categories.
         *
         * What the layout names comes first, in its order. A category it
         * leaves out follows the ones it names, and a channel it leaves out
         * stays in its category, after the ones named there, both in the order
         * they had: those are the ones the sender could not see, or ones made
         * since it last looked.
         *
         * @param layout The categories in order, each with its channels.
         * @param error Set to a short reason when refused.
         * @param moves Filled with the channels that changed category, if given.
         * @param reordered Set to whether anything else changed place, if given.
         * @return false, with nothing written, if an id is unknown or named twice.
         */
        bool applyLayout(const std::vector<LayoutCategory>& layout, QString& error,
                         std::vector<LayoutMove>* moves = nullptr, bool* reordered = nullptr);

        /**
         * @brief The name of a channel or category.
         * @param id The item.
         * @param isCategory True for a category.
         * @return Its name, empty if there is no such item.
         */
        QString itemName(uint64_t id, bool isCategory);

        /**
         * @return Default channel ID.
         */
        uint64_t getDefaultChannelId();

        /**
         * @brief Looks up who wrote a message, for authorisation checks.
         * @param messageId The message to look up.
         * @return The author's user id, or 0 if there is no such message.
         */
        uint64_t getMessageAuthorUserId(const QString& messageId);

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
         * @brief Every channel with the category it is in.
         * @return Channel id to category id.
         */
        QHash<uint64_t, uint64_t> channelCategories();

    private:
        /** @brief Creates the indexes the queries here rely on, if they are not there yet. */
        void ensureIndexes();

        /**
         * @brief Returns the configured database name.
         */
        std::string dbName() const;

        /**
         * @brief Returns the configured messages collection name.
         */
        std::string collName() const;

        /** @brief Feeds every stored channel message to the index. Runs on indexer_. */
        void buildIndex();

        std::unique_ptr<mongocxx::pool> pool_;
        std::string dbName_;
        std::string collName_;

        /** @brief After pool_, which it reads through; stopped before it goes. */
        std::unique_ptr<SearchIndex> search_;
        std::thread indexer_;
        std::atomic<bool> stopping_{false};
    };
}
