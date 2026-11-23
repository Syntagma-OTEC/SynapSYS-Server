/**
 * @file MessageDatabase.h
 * @author SashexSRB
 */

#pragma once

#include <stdexcept>

#include <mongocxx/pool.hpp>
#include <mongocxx/instance.hpp>
#include <mongocxx/uri.hpp>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <map>
#include <vector>
#include <string>
#include <memory>
#include <atomic>
#include <thread>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include "../model/ChannelType.h"
#include "../model/Docs.h"
#include "../model/Post.h"
#include "../model/Events.h"
#include "../model/Lists.h"
#include "../model/Forum.h"
#include "../model/Message.h"
#include "../model/Scheduling.h"
#include "../model/Thread.h"
#include <optional>
#include "SearchIndex.h"

using synapsys::model::Message;

namespace synapsys::services {

    /**
     * @brief Thrown at start when what MongoDB holds is sealed under a key this server does not have.
     *
     * The key file is not the one the data was sealed with: lost, destroyed
     * by Second Apoptosis, or swapped for another.
     */
    class SealedUnderAnotherKey : public std::runtime_error {
    public:
        SealedUnderAnotherKey() : std::runtime_error("the stored text is sealed under another server key") {}
    };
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
         * @brief Makes the first category and channel, on the server's first run only.
         */
        /** @brief Seals every document at the first start, and checks the seals belong to this database; throws if not. */
        void startDocumentSeals();

        /** @brief Gives the integrity anchor its way to read the collections back. */
        void registerWithAnchor();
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
         * @param inThread Whether the channel is a thread, whose count goes up; false saves a write for any other channel.
         */
        bool insertMessageWithId(const Message& message, uint64_t msgId, bool inThread = true);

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
         * @param inThread Whether the channel is a thread, whose count goes down; false saves a write for any other channel.
         * @return true on success.
         */
        bool deleteMessage(
            const QString& messageId,
            uint64_t authorUserId,
            bool hardDelete,
            bool inThread = true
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
         * @param keep Messages that stay whatever the mode, given to @p anonymousId: forum posts and
         *             media items others replied under, whose replies would otherwise go with them.
         * @return What was removed.
         */
        AuthorPurge purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata,
                                bool hardDelete, uint64_t anonymousId, const std::vector<uint64_t>& keep = {});

        /** @brief What came of asking to pin or unpin a message. */
        enum class PinResult {
            Done,      ///< Pinned, or unpinned.
            Unchanged, ///< It already was.
            NotFound,  ///< No such message, a withdrawn one, or a notice.
        };

        /**
         * @brief Pins or unpins a message.
         * @param messageId The message.
         * @param pin true to pin, false to unpin.
         * @param by Who pins it.
         * @param channelId Set to the channel it is in, when it exists.
         * @return What happened.
         */
        PinResult setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId);

        /**
         * @brief A page of the pinned messages of a channel, newest pin first.
         * @param channelIdStr The channel.
         * @param limit The most to return.
         * @param beforeAt With @p beforeId, the last one of the page before; invalid for the first page.
         * @param beforeId See @p beforeAt.
         * @param more Set to whether there are more after this page.
         */
        std::vector<Message> pinnedMessages(const QString& channelIdStr, int limit, const QDateTime& beforeAt = {},
                                            const QString& beforeId = {}, bool* more = nullptr);

        /** @return How many messages of a channel are pinned. */
        int pinnedCount(const QString& channelIdStr);

        /** @brief What adding or taking back a reaction came to. */
        enum class ReactionResult { Done, Unchanged, NotFound, Full, OwnFull };

        /**
         * @brief Adds or takes back one person's reaction to a channel message.
         * @param key What they react with, already checked.
         * @param maxKinds How many different reactions a message may have.
         * @param maxOwn How many different ones one person may put on it.
         * @param channelId Receives the message's channel when it is found.
         * @return Full when it would be one kind too many; OwnFull when they
         *         already have @p maxOwn other ones on it.
         */
        ReactionResult setReaction(const QString& messageId, const QString& key, uint64_t userId, bool on,
                                   int maxKinds, int maxOwn, QString* channelId);

        /**
         * @brief Takes one reaction off a channel message, whoever put it there.
         * @param channelId Receives the message's channel when it is found.
         * @return Done, Unchanged when nobody had it on, NotFound.
         */
        ReactionResult clearReaction(const QString& messageId, const QString& key, QString* channelId);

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
         *
         * From memory once the channel has been asked about: kept up as
         * messages are written, and read again after any leave it.
         *
         * @param channelIdStr The channel.
         * @return The id, empty if the channel has no messages.
         */
        QString newestMessageId(const QString& channelIdStr);

        /**
         * @brief Who a read of threads is for: a private thread they are not let into is left out by the read itself,
         *        before any cap counts, so nobody can crowd the rest out of a list with threads only they see.
         */
        struct ThreadViewers {
            std::vector<uint64_t> users;      ///< The accounts; none for a read that leaves nothing out.
            std::vector<uint64_t> roles;      ///< Roles any of them holds.
            std::vector<uint64_t> managedIn;  ///< Channels where any of them manages private threads: all of those are theirs.
        };

        /**
         * @brief Threads the channel list shows any of some accounts, the most recently active first.
         *
         * The ones active lately and the ones any of them follows, in one
         * read; Thread::shownTo() then picks each account's own. What one
         * account is shown is the same as threadsShownTo() gives it.
         *
         * @param userIds The accounts.
         * @param apartFrom Channels whose threads are kept in their own place, not in the tree.
         * @param onlyIn The channels any of them sees: threads anywhere else are not read, so
         *        channels hidden from all of them cannot crowd out the rest.
         * @param viewers Whom the private ones are for; see ThreadViewers.
         */
        std::vector<model::Thread> threadsShownToAny(const std::vector<uint64_t>& userIds,
                                                     const std::vector<uint64_t>& apartFrom,
                                                     const std::vector<uint64_t>& onlyIn,
                                                     const ThreadViewers& viewers = {});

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
         * @param type Its kind, kept for good.
         * @return ID of the newly created channel.
         */
        uint64_t createChannel(uint64_t categoryId, const std::string& name,
                               model::ChannelType type = model::ChannelType::Text);

        /**
         * Retruns the channel key generated by the createChannel function.
         * @param channelId
         * @return channel key
         */
        uint32_t getChannelKey(uint64_t channelId);

        /** @brief Forgets the keys kept for channels or threads that were deleted, so asking for one fails again. */
        void forgetChannelKeys(const std::vector<uint64_t>& ids);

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
         * @param id ID of the item to delete.
         * @param isCategory True if deleting a category, false if deleting a channel.
         * @param removedChannels Set to the channels that went, for their messages to follow.
         * @retval true Success;
         * @retval false Failure;
         */
        bool deleteItem(uint64_t id, bool isCategory, std::vector<uint64_t>* removedChannels = nullptr);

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
         * @brief Whether anyone but @p author has a message standing in any of these channels or threads.
         *
         * A reflex's posts and pin notices do not count: they are nobody's
         * writing. Deleted ones (tombstones) do not either.
         * @param channelIds The channels or threads.
         * @param author The account whose own do not count.
         * @return true if someone else wrote there.
         */
        bool othersWroteIn(const std::vector<uint64_t>& channelIds, uint64_t author);

        /**
         * @brief An account's forum posts and media items, standing ones only.
         * @param userId The author.
         * @return Each one's id and channel.
         */
        std::vector<std::pair<uint64_t, uint64_t>> containersBy(uint64_t userId);

        /**
         * @brief Everyone with a message standing in a channel or thread.
         * @param channelId The channel or thread.
         * @return Their account ids, each once.
         */
        std::vector<uint64_t> authorsIn(uint64_t channelId);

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
         * @brief The categories with their channels, both in the order they are shown.
         *
         * In the order their positions give, and by age where positions tie or
         * are missing, as on a database from before there were any.
         *
         * @return QJsonArray representing channels and categories.
         */
        QJsonArray getChannelStructure();

        /**
         * @brief Whether anything was ever written in any channel.
         *
         * Messages and notices, threads, docs pages, list items, events,
         * availability polls, rules and cards. A server for which this is
         * false loses nothing when its channels go.
         */
        bool holdsChannelContent();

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
         * @brief Looks up who wrote a message, for authorisation checks.
         * @param messageId The message to look up.
         * @return The author's user id, or 0 if there is no such message.
         */
        uint64_t getMessageAuthorUserId(const QString& messageId);

        /** @return One message as kept, its sealed words too; nothing for one gone or deleted. */
        std::optional<Message> messageById(uint64_t id);

        /** @return What a message is: empty for one written, or its kind ("post", "forum", "media", a card's, a notice's). */
        QString getMessageKind(const QString& messageId);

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
         * @brief Whether a channel or thread document with this id is there at all, sealed or not.
         *
         * For deciding that something is gone, which deletes what was in it:
         * one whose seal fails is not served, but it is not gone either.
         */
        bool holdsChannelDocument(uint64_t channelId);

        /** @brief Who is in a private thread, besides whoever manages private threads where it is. */
        struct ThreadAudience {
            uint64_t         starter = 0;
            QVector<quint64> roles;
            QVector<quint64> members;
        };

        /** @brief Where a channel is and what kind it is, for checks that must not read Mongo. */
        struct ChannelPlace {
            uint64_t          category = 0;
            model::ChannelType type = model::ChannelType::Text;
            uint64_t          parent = 0; ///< For a thread, its channel; 0 for a channel.
            std::shared_ptr<const ThreadAudience> audience; ///< For a private thread, who is in it; null for any other.
        };

        /**
         * @brief Every channel with the category it is in and its kind.
         * @return Channel id to its place.
         */
        QHash<uint64_t, ChannelPlace> channelPlaces();

        // --- Threads ---

        /** @brief How starting a thread went. */
        enum class ThreadStart {
            Done,      ///< Started.
            NoStarter, ///< The message to start from is not one of the channel's, or was withdrawn.
            Taken,     ///< A thread already started from that message.
            Full,      ///< The channel has as many threads as it may.
        };

        /**
         * @brief Starts a thread in a channel, from one of its messages or from nothing.
         * @param channelId The channel.
         * @param name Its name, already checked.
         * @param starterMessageId The message it starts from; 0 for none.
         * @param by Who starts it, its first follower.
         * @param made Set to the thread, when it was started.
         * @param audience For a private thread, its roles and people, already checked; null for one anyone there sees.
         */
        ThreadStart createThread(uint64_t channelId, const QString& name, uint64_t starterMessageId, uint64_t by,
                                 model::Thread* made, const ThreadAudience* audience = nullptr);

        /** @return The thread with @p id, its messages counted. */
        std::optional<model::Thread> thread(uint64_t id);

        /** @return The threads started from these messages, their messages not counted. */
        std::vector<model::Thread> threadsStartedFrom(const std::vector<uint64_t>& messageIds);

        /**
         * @brief A page of a channel's threads, the most recently active first.
         * @param more Set to whether there are more after this page.
         * @param viewers Whom the private ones are for; see ThreadViewers.
         */
        std::vector<model::Thread> threadsOf(uint64_t channelId, int offset, int limit, bool* more, const ThreadViewers& viewers = {});

        /** @return How many private threads @p userId started in @p channelId that are not archived. */
        int64_t activePrivateThreadsOf(uint64_t channelId, uint64_t userId);

        /** @return Those of @p ids that are threads of @p channelId; at most model::kThreadPageSize are looked for. */
        std::vector<model::Thread> threadsByIds(uint64_t channelId, const std::vector<uint64_t>& ids);

        /**
         * @return The threads the channel list shows to @p userId: active lately, or followed by them;
         *         the model::kMaxShownThreads most recently active. Those of the channels in @p apartFrom,
         *         forums whose posts are their threads, are found there instead. Only threads of the
         *         channels in @p onlyIn, the ones the account sees, are read: the cap counts those alone.
         *         Private threads they are not let into are not read either; see ThreadViewers.
         */
        std::vector<model::Thread> threadsShownTo(uint64_t userId, const std::vector<uint64_t>& apartFrom,
                                                  const std::vector<uint64_t>& onlyIn, const ThreadViewers& viewers = {});

        /** @return Whether a thread with @p id was there to rename. */
        bool renameThread(uint64_t id, const QString& name);

        /** @brief Locks a thread, or lets it be written in again; @p byManager says whose lock it is. @return false if it is gone. */
        bool setThreadLock(uint64_t id, bool on, bool byManager);

        /** @brief Archives a thread, or brings it back; @p byManager says whose archive it is. @return false if it is gone. */
        bool setThreadArchive(uint64_t id, bool on, bool byManager);

        /** @brief Notes the forum post a thread became, and locks it as a manager's. @return false if it is gone. */
        bool setThreadMoved(uint64_t id, uint64_t forumId, uint64_t postId);

        /**
         * @brief Puts these roles and people in a private thread, in place of those it had.
         * @param unfollow Who no longer follows it: those taken out by name.
         * @return The thread after, if it is there and private.
         */
        std::optional<model::Thread> setThreadAudience(uint64_t id, const QVector<quint64>& roles, const QVector<quint64>& members,
                                                       const QVector<quint64>& unfollow);

        /**
         * @brief Deletes a thread, freeing the message it started from; its messages are the caller's to delete.
         * @return The thread as it was, if there was one.
         */
        std::optional<model::Thread> deleteThread(uint64_t id);

        /** @return The thread after @p userId follows it, or stops. */
        std::optional<model::Thread> setFollowing(uint64_t id, uint64_t userId, bool on);

        /** @return The thread after a message by @p authorId, who follows it from then on. */
        std::optional<model::Thread> noteThreadMessage(uint64_t id, uint64_t authorId);

        // --- Cards: polls and forms (model/Card.h) ---

        /** @brief A card as kept: its shape, and what has been answered on it in all. */
        struct CardRecord {
            uint64_t    id = 0;          ///< Its message.
            QString     kind;            ///< "poll" or "form".
            uint64_t    channelId = 0;   ///< Where its message is.
            QJsonObject spec;            ///< Its shape, as checked when it was made.
            QDateTime   closesAt;        ///< When it stops taking answers; invalid for never.
            QDateTime   closedAt;        ///< When it was closed by hand; invalid while open.
            QVector<int> counts;         ///< A poll's votes per option.
            int         voters = 0;      ///< A poll's voters.
            int         responses = 0;   ///< A form's responses.

            /** @return Whether it takes no more votes or answers at @p now. */
            bool closed(const QDateTime& now) const {
                return closedAt.isValid() || (closesAt.isValid() && now >= closesAt);
            }
        };

        /**
         * @brief Makes a card: keeps its shape, then stores its message.
         * @param message The message, of the card's kind, its id set to @p id.
         * @param spec Its shape, already checked.
         * @param closesAt When it closes; invalid for never.
         */
        void createCard(const Message& message, uint64_t id, const QJsonObject& spec, const QDateTime& closesAt);

        /** @return The card of message @p id. */
        std::optional<CardRecord> card(uint64_t id);

        /**
         * @brief The state each card is sent with; see docs/PROTOCOL.md.
         * @param ids Card messages; others are left out.
         * @param viewer Whose own vote or answer goes with it; 0 for nobody's, as in a broadcast.
         */
        QHash<uint64_t, QJsonObject> cardStates(const std::vector<uint64_t>& ids, uint64_t viewer);

        /** @brief How a vote or an answer went. */
        enum class CardAnswer { Done, NotFound, Closed };

        /**
         * @brief Sets someone's vote on a poll, keeping the counts with it.
         * @param picks The options picked, already checked; empty takes the vote back.
         */
        CardAnswer vote(uint64_t id, uint64_t userId, const QVector<int>& picks);

        /** @brief Sets someone's answers to a form, replacing any they gave before; already checked. */
        CardAnswer submit(uint64_t id, uint64_t userId, const QJsonArray& answers);

        /** @return Whether the card was there, and open, to close. */
        bool closeCard(uint64_t id);

        /** @return What @p userId answered on form @p id; nothing when they have not. */
        std::optional<QJsonArray> answersBy(uint64_t id, uint64_t userId);

        /**
         * @brief A page of a form's responses, the earliest first.
         * @return [{userId, at, answers}]; @p more set to whether a page follows.
         */
        QJsonArray responsesTo(uint64_t id, int offset, int limit, bool* more);

        /** @brief Removes the cards of messages that are gone, with every vote and answer on them. */
        void removeCards(const std::vector<uint64_t>& messageIds);

        /** @brief Takes back every vote and answer @p userId gave, the counts with them. */
        void removeCardAnswersBy(uint64_t userId);

        // --- Rules (model/Rules.h) ---

        /** @brief The rules as kept: their channel, version, sealed words and history. */
        struct RulesRecord {
            uint64_t    channelId = 0;
            int         version = 0;          ///< 0 while nothing has been saved.
            int         requiredVersion = 0;  ///< The version members must have agreed to; 0 for none.
            QString     content;              ///< Sealed under the channel's key.
            uint64_t    updatedBy = 0;
            QDateTime   updatedAt;
            QJsonArray  history;              ///< [{version, by, at, reagree}], the newest last.
        };

        /** @return The rules; nothing until they are first saved. */
        std::optional<RulesRecord> rules();

        /**
         * @brief Saves a new version of the rules.
         * @param reagree Whether everyone must agree to it.
         * @return The rules as they now stand.
         */
        RulesRecord saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree);

        /** @brief Forgets the rules and every agreement: their channel is gone. */
        void removeRules();

        /** @brief Notes that @p userId agreed to @p version. */
        void agreeToRules(uint64_t userId, int version);

        /** @return The version each member last agreed to. */
        QHash<uint64_t, int> ruleAgreements();

        /** @brief Forgets an account's agreement. */
        void removeRuleAgreement(uint64_t userId);

        /** @return The rules channel, or 0 when there is none. */
        uint64_t rulesChannel();

        // --- Reflexes (model/Reflex.h) ---

        /** @brief A reflex as kept: its sealed definition, and the state the engine keeps beside it. */
        struct ReflexRecord {
            uint64_t  id = 0;
            QString   sealed;              ///< The definition's JSON, sealed (UserDatabase::sealField, column "reflex").
            bool      enabled = false;
            bool      deleted = false;     ///< Kept, so its old posts still have a name.
            QString   persona;             ///< Its posts' name, sealed like the definition (column "reflex_persona").
            QString   picture;             ///< PNG as base64; empty for the standard one.
            uint64_t  saver = 0;
            qint64    createdMs = 0;
            qint64    updatedMs = 0;
            qint64    pausedUntil = -1;    ///< -1 runs normally; 0 paused until saved again; else until then.
            QString   pauseReason;
            QJsonObject pauseArgs;
            qint64    lastRunMs = 0;
            QJsonArray runs;               ///< [[day, count]]: runs per day (days since the epoch, UTC), the last seven.
        };

        /** @return Every reflex, deleted ones too. */
        std::vector<ReflexRecord> reflexes();

        /** @brief Keeps a reflex, all of it, in place of what was kept. */
        void saveReflex(const ReflexRecord& reflex);

        /** @brief A role a reflex gave for a while, to be taken back when the time is up. */
        struct ReflexWait {
            uint64_t id = 0;
            uint64_t reflex = 0;
            uint64_t userId = 0;
            uint64_t roleId = 0;
            qint64   dueMs = 0;
        };

        /** @return Every role still to be taken back. */
        std::vector<ReflexWait> reflexWaits();

        /** @brief Keeps a role to take back, replacing one for the same member and role. */
        void addReflexWait(const ReflexWait& wait);

        /** @brief Forgets one: it was taken back, or is no longer to be. */
        void removeReflexWait(uint64_t id);

        /** @brief Forgets every one of a member's, for an account erased; @return them, to stop their timers. */
        std::vector<ReflexWait> removeReflexWaitsOf(uint64_t userId);

        /**
         * @brief One row of what reflexes keep beside themselves: a run in their history, a version, a run
         *        waiting, a saved value or one of its entries. What it holds is JSON, sealed where it has words.
         */
        struct ReflexRow {
            ReflexRow() = default;
            ReflexRow(uint64_t id, uint64_t owner, qint64 at, QString data) : id(id), owner(owner), at(at), data(std::move(data)) {}

            uint64_t id = 0;
            uint64_t owner = 0;     ///< The reflex, or the saved value an entry belongs to; 0 for none.
            qint64   at = 0;        ///< When, in ms: the newest come first.
            QString  data;
            QStringList people;     ///< Keyed tags of the accounts it names (runs, waits, posts), so they are found without opening it.
            int      v = 0;         ///< Its shape: 0 as first kept, 2 sealed whole (runs) or with its definition apart (posts).
            uint64_t def = 0;       ///< A post: the definition it was posted with, a ReflexRows::PostDefs row.
            QString  decided;       ///< A post: who decided it and how, sealed; empty while undecided. Never written by saveReflexRow.
        };

        /**
         * @brief The collections such rows live in. PostDefs holds each definition posts were made with, once. Made holds
         *        the channels reflexes made: its id is the channel's, its owner the reflex, its at when it was made.
         */
        enum class ReflexRows { Runs, Versions, Waiting, Values, ValueEntries, Posts, Undo, PostDefs, Made };

        /**
         * @return Rows of a collection, the newest first.
         * @param owner Only an owner's; 0 for all.
         * @param limit At most so many; 0 for all.
         */
        std::vector<ReflexRow> reflexRows(ReflexRows where, uint64_t owner = 0, int limit = 0);

        /** @return One row; nullopt when it is not there. */
        std::optional<ReflexRow> reflexRow(ReflexRows where, uint64_t id);

        /** @return The rows of these ids that there are, in one query: a page of history's posts. */
        std::vector<ReflexRow> reflexRowsById(ReflexRows where, const std::vector<uint64_t>& ids);

        /** @brief Keeps a row, in place of one with its id. */
        void saveReflexRow(ReflexRows where, const ReflexRow& row);

        /** @brief Forgets a row. */
        void removeReflexRow(ReflexRows where, uint64_t id);

        /** @brief Forgets an owner's rows past the newest @p keep; 0 forgets them all. */
        void trimReflexRows(ReflexRows where, uint64_t owner, int keep);

        /** @brief Removes the post rows whose message is gone or withdrawn, and the definitions no post uses. @return How many posts. */
        int removeReflexPostsWithoutMessage();

        /** @return The rows that name an account, by its keyed tag (ReflexRow::people). */
        std::vector<ReflexRow> reflexRowsNaming(ReflexRows where, const QString& tag);

        /** @return The rows of a collection still in the first shape (ReflexRow::v 0), at most @p limit. */
        std::vector<ReflexRow> reflexRowsOfOldShape(ReflexRows where, int limit);

        /**
         * @return Posts by id, as a page of history needs them: only who decided each, in one query. A post
         *         still in the first shape (v 0) comes whole, as its decision is inside its data.
         */
        std::vector<ReflexRow> reflexPostDecisions(const std::vector<uint64_t>& ids);

        /** @brief Sets who decided a post, sealed; empty takes the decision off. */
        void setReflexPostDecided(uint64_t id, const QString& decided);

        /** @brief Keeps the parts of a reflex that change as it runs: not its definition, persona or picture. */
        void saveReflexState(const ReflexRecord& reflex);

        // --- Announcements (model/Post.h) ---

        /**
         * @brief How many posts a channel has per month, and the first of each.
         * @return [{month: "yyyy-MM", count, firstId}], the newest month first.
         */
        QJsonArray postArchive(uint64_t channelId);

        // --- Calendars (model/Events.h) ---

        /** @brief An event as kept: what the server reads of it, and its sealed words. */
        struct EventRecord {
            model::events::EventInfo info;
            QString content;   ///< Sealed EventText.
        };

        /** @return A calendar's events that may happen between two instants: their first before the end, and not over before the start. */
        std::vector<model::events::EventInfo> eventsBetween(uint64_t channelId, qint64 fromMs, qint64 toMs, int limit);

        /**
         * @return As eventsBetween(), but only when each happens: no title or form is opened, and events a reflex made
         *         are left out. For what looks ahead on a calendar without showing it.
         */
        std::vector<model::events::EventInfo> eventTimesBetween(uint64_t channelId, qint64 fromMs, qint64 toMs, int limit);

        /** @return One event, its words too; nothing for none. */
        std::optional<EventRecord> event(uint64_t id);

        /** @return How many events a calendar holds. */
        int eventCount(uint64_t channelId);

        /** @brief Keeps a new event. */
        void createEvent(const EventRecord& event);

        /** @brief Changes an event: its words, times and the rest; who made it and when stay. @return false if it is gone. */
        bool editEvent(const EventRecord& event);

        /** @brief Deletes an event, and what was said about going to it. @return false if it was gone. */
        bool removeEvent(uint64_t id);

        /** @brief Gives an event its discussion's thread, unless it has one. @return The thread it has after; 0 if it is gone. */
        uint64_t setEventThread(uint64_t id, uint64_t threadId);

        /** @brief Lets go of thread @p threadId as an event's discussion. @return The event it was; 0 for none. */
        uint64_t clearEventThread(uint64_t threadId);

        /** @brief Deletes these calendars' events, and their answers. */
        void removeEvents(const std::vector<uint64_t>& channelIds);

        /** @brief How many said what, about one occurrence of an event. */
        struct RsvpCount {
            uint64_t eventId = 0;
            qint64   occurrence = 0;
            int      going = 0;
            int      maybe = 0;
            int      cant = 0;
        };

        /** @return The counts for these events' occurrences between two instants. */
        std::vector<RsvpCount> rsvpCounts(const std::vector<uint64_t>& eventIds, qint64 fromMs, qint64 toMs);

        /** @brief What one account said about one occurrence. */
        struct RsvpRecord {
            uint64_t   eventId = 0;
            qint64     occurrence = 0;
            uint64_t   userId = 0;
            QString    status;     ///< "going", "maybe" or "cant".
            QJsonArray answers;    ///< Its answers to the event's questions; written ones sealed.
            qint64     atMs = 0;
        };

        /** @return What @p userId said about these events' occurrences between two instants. */
        std::vector<RsvpRecord> rsvpsBy(uint64_t userId, const std::vector<uint64_t>& eventIds, qint64 fromMs, qint64 toMs);

        /** @return Who said what about one occurrence, oldest first; answers only if @p withAnswers. */
        std::vector<RsvpRecord> rsvpsOf(uint64_t eventId, qint64 occurrence, int offset, int limit, bool withAnswers, int* total);

        /** @brief Says, or takes back, one account's answer about one occurrence. An empty @p status takes it back. */
        void setRsvp(uint64_t eventId, uint64_t channelId, qint64 occurrence, uint64_t userId, const QString& status,
                     const QJsonArray& answers);

        /** @brief An account gone: its answers go; with its metadata, nothing it organised names it. */
        void anonymizeEvents(uint64_t userId, uint64_t anonymousId, bool removeMetadata);

        // --- Scheduling (model/Scheduling.h) ---

        /** @return A channel's current poll, open or closed; nothing for none. */
        std::optional<model::scheduling::PollInfo> currentPoll(uint64_t channelId);

        /** @return One poll, current or earlier; nothing for none. */
        std::optional<model::scheduling::PollInfo> poll(uint64_t id);

        /**
         * @brief Makes @p poll its channel's current one.
         *
         * The one it replaces, if any, is kept as an earlier poll with how many
         * answered and its best times, and its answers go. Earlier polls past
         * the few kept go entirely.
         */
        void startPoll(const model::scheduling::PollInfo& poll, uint64_t replacedId, const QVector<model::scheduling::Best>& replacedBest,
                       int replacedAnswered);

        /** @brief Closes a poll. @return false if it is gone. */
        bool closePoll(uint64_t id);

        /** @brief Marks a poll reminded at @p nowMs, unless it was within @p everyMs of it. @return Whether it was marked. */
        bool markPollReminded(uint64_t id, qint64 nowMs, qint64 everyMs);

        /** @return A channel's earlier polls, newest first. */
        std::vector<model::scheduling::PastPoll> pastPolls(uint64_t channelId);

        /** @brief One account's answer to a poll: when it is free. */
        struct PollAnswer {
            uint64_t   userId = 0;
            QByteArray free;      ///< The bitmap, decoded.
            qint64     atMs = 0;
        };

        /** @return A poll's answers, first answered first. */
        std::vector<PollAnswer> pollAnswers(uint64_t pollId);

        /** @brief Keeps one account's answer to a poll, replacing any it gave. */
        void setPollAnswer(uint64_t pollId, uint64_t channelId, uint64_t userId, const QByteArray& free);

        /** @brief Deletes these channels' polls and their answers. */
        void removeScheduling(const std::vector<uint64_t>& channelIds);

        /** @brief An account gone: its answers go; with its metadata, nothing it asked names it. */
        void anonymizeScheduling(uint64_t userId, uint64_t anonymousId, bool removeMetadata);

        // --- Media (model/Media.h) ---

        /**
         * @brief A page of a media channel's gallery, newest first.
         * @param channelId The channel.
         * @param kind Only items of this kind ("picture", "video" or "link"); empty for all.
         * @param before Only items older than this one; 0 for the newest.
         * @param limit Most to return.
         * @param more Set to whether there are older ones.
         * @return The items, newest first.
         */
        std::vector<Message> mediaItems(uint64_t channelId, const QString& kind, uint64_t before, int limit, bool& more);

        // --- Forums (model/Forum.h) ---

        /** @brief A forum post as kept beside its message. */
        struct ForumPostRecord {
            uint64_t id = 0;          ///< Its message.
            uint64_t channelId = 0;   ///< Its forum.
            uint64_t authorId = 0;
            model::forum::PostState state;
        };

        /** @brief Notes a post just made, its thread started from it. */
        void createForumPost(uint64_t id, uint64_t channelId, uint64_t threadId, uint64_t authorId, const QStringList& tags);

        /** @return The post with @p id; nothing for a message that is not one. */
        std::optional<ForumPostRecord> forumPost(uint64_t id);

        /** @return The post whose replies are in thread @p threadId; nothing for a thread that is no post's. */
        std::optional<ForumPostRecord> forumPostByThread(uint64_t threadId);

        /** @return Each of @p ids that is a forum post, with its state as clients get it. */
        QHash<uint64_t, QJsonObject> forumStates(const std::vector<uint64_t>& ids);

        /**
         * @brief A page of a forum's posts, pinned ones first, then in @p sort's order.
         * @param tag Only posts with this tag; empty for all.
         * @param among Only these posts, as a search found them; nothing for any.
         * @param more Set to whether there are more after this page.
         * @return Their ids, in order.
         */
        std::vector<uint64_t> forumList(uint64_t channelId, model::forum::Sort sort, const QString& tag,
                                        const std::optional<std::vector<uint64_t>>& among, int offset, int limit, bool* more);

        /** @return How many posts a forum has, and how many of them are solved. */
        std::pair<int64_t, int64_t> forumCounts(uint64_t channelId);

        /** @brief Marks @p solutionId, by @p solvedBy, as what solved a post; 0 reopens it. */
        bool setForumSolution(uint64_t postId, uint64_t solutionId, uint64_t solvedBy);

        /** @brief Gives a post these tags. */
        bool setForumTags(uint64_t postId, const QStringList& tags);

        /** @brief Notes a post pinned or unpinned; nothing for a message that is not one. */
        void setForumPinned(uint64_t postId, bool pinned);

        /**
         * @brief Locks a post or unlocks it, and closes it as a duplicate or reopens it.
         * @param duplicateOf Unset leaves what it is a duplicate of; 0 clears it; a post's id sets it.
         */
        bool setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf);

        /**
         * @brief Gives a reply of a question and answer post @p voter's vote, or takes it back.
         *        A vote given twice counts once.
         * @return How many votes the reply has after; nothing if it could not be kept.
         */
        std::optional<int> setForumVote(uint64_t replyId, uint64_t postId, uint64_t forumId, uint64_t voter, bool on);

        /** @brief A reply's votes, and whether the one asking gave one. */
        struct AnswerVotes {
            int votes = 0;
            bool mine = false;
        };

        /** @return The votes of each of @p replyIds that has any, as @p viewer sees them. */
        QHash<uint64_t, AnswerVotes> forumVotes(const std::vector<uint64_t>& replyIds, uint64_t viewer);

        /** @brief Forgets the votes of these replies, deleted. */
        void removeForumVotes(const std::vector<uint64_t>& replyIds);

        /** @brief The votes of a post's replies go with them into @p toPost, merged into it. */
        void moveForumVotes(uint64_t fromPost, uint64_t toPost);

        /** @brief Adds followers to a thread: those of a post merged into its post. */
        void addThreadFollowers(uint64_t threadId, const QVector<quint64>& followers);

        /**
         * @brief Notes how many replies the post of thread @p threadId has now.
         * @param replied Whether one was just written, which makes it active now.
         * @param gone A reply just deleted: no longer what solved it, if it was.
         * @return The post, after.
         */
        std::optional<ForumPostRecord> noteForumReplies(uint64_t threadId, int replies, bool replied, uint64_t gone);

        /**
         * @brief Forgets these posts and their replies' votes; ids that are no posts are passed over.
         *        A post closed as a duplicate of one of them stays closed, linked to nothing.
         */
        void removeForumPosts(const std::vector<uint64_t>& ids);

        /** @brief Forgets everything about these forums: their posts, votes and settings. */
        void removeForums(const std::vector<uint64_t>& channelIds);

        /** @brief A forum's guidelines and tags as kept. */
        struct ForumSettingsRecord {
            QString content;      ///< Sealed under the forum's key; see model::forum::SettingsText.
            QStringList tagIds;
            bool qa = false;      ///< Question and answer mode: replies are answers, voted on.
        };

        /** @return A forum's settings; nothing for one never set. */
        std::optional<ForumSettingsRecord> forumSettings(uint64_t channelId);

        /** @brief Keeps a forum's settings, and takes the tags it no longer has off its posts. */
        void saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, bool qa, uint64_t by);

        /** @return Who wrote in a post: its author first, then whoever replied, at most @p max of them. */
        std::vector<uint64_t> forumParticipants(uint64_t threadId, uint64_t authorId, int max);

        // --- Docs (model/Docs.h) ---

        /** @brief A page as kept: what the tree knows of it, its channel, and its sealed words when asked for. */
        struct DocPageRecord {
            model::docs::PageInfo info;
            uint64_t channelId = 0;
            QString content;
        };

        /** @brief Where a page sits: under which page, and where among its siblings. */
        struct DocPlace {
            uint64_t id = 0;
            uint64_t parentId = 0;
            int position = 0;
        };

        /**
         * @return A docs channel's pages without their words, in no particular order; without their titles too
         *         when @p withTitles is false, for rights and tree work, which needs none and spares opening each.
         */
        std::vector<model::docs::PageInfo> docPages(uint64_t channelId, bool withTitles = true);

        /** @return The page with @p id, its words too if @p withContent; nothing for no page. */
        std::optional<DocPageRecord> docPage(uint64_t id, bool withContent);

        /** @return The channel page @p id is in; 0 for no page. */
        uint64_t docPageChannel(uint64_t id);

        /** @return Every docs page, by id, with the channel it is in; pages that fail their seal left out. */
        std::vector<std::pair<uint64_t, uint64_t>> docPagesWithChannels();

        /** @brief Sets a page's own access rows, the ones pages below it follow. */
        void setDocPageAccess(uint64_t id, const QVector<model::docs::AccessRow>& rows);

        /** @brief Sets the pages a page links to, for backlinks. */
        void setDocPageLinks(uint64_t id, const QVector<quint64>& links);

        /** @return A docs channel's templates, oldest first. */
        std::vector<model::docs::Template> docTemplates(uint64_t channelId);

        /** @return The channel template @p id is in; 0 for no template. */
        uint64_t docTemplateChannel(uint64_t id);

        /** @return Whether the template was kept: false when the channel has model::docs::kMaxTemplates already. */
        bool addDocTemplate(uint64_t id, uint64_t channelId, const QString& title, const QString& content, uint64_t by);

        /** @return Whether there was such a template, now gone. */
        bool removeDocTemplate(uint64_t id);

        /**
         * @brief A page's comments, threads and replies, thread by thread, each thread whole, words sealed.
         * @param afterThread Where to start: the threads started after this one; 0 for the first page.
         * @param maxBytes    About how much a page of them may be; one thread goes whatever its size.
         * @param more        Set to whether threads are left past this page.
         * @param last        Set to the last thread this page holds: where the next one starts.
         */
        std::vector<model::docs::Comment> docComments(uint64_t pageId, uint64_t afterThread, qsizetype maxBytes, bool* more,
                                                      uint64_t* last);

        /** @return How much sealed text a page's comments keep, in characters, from the sizes kept with them. */
        int64_t docCommentBytes(uint64_t pageId);

        /** @return Who replied in a thread, each once. */
        std::vector<uint64_t> docReplyAuthors(uint64_t threadId);

        /** @return One comment without its words; nothing if there is none. */
        std::optional<model::docs::Comment> docComment(uint64_t id);

        /** @return How many threads on a page are still open. */
        int64_t docOpenThreads(uint64_t pageId);

        /** @return How many replies a thread has. */
        int64_t docReplies(uint64_t threadId);

        /** @brief Keeps a new comment, in @p channelId. */
        void addDocComment(const model::docs::Comment& comment, uint64_t channelId);

        /** @brief Marks a thread resolved by @p by, or open again; a settled suggestion keeps its state. */
        bool setDocThreadResolved(uint64_t threadId, bool resolved, uint64_t by);

        /** @brief Settles an open suggestion: accepted or rejected, and resolved, by @p by. */
        bool settleDocSuggestion(uint64_t id, int state, uint64_t by);

        /** @brief Removes a reply, or a thread with its replies. @return How many went. */
        int64_t removeDocComment(uint64_t id, bool wholeThread);

        /**
         * @brief Keeps a page's newest @p keep resolved threads, by when they were started; the older go.
         * @param onlyBy Counts and removes only the threads this account started.
         */
        void pruneResolvedDocThreads(uint64_t pageId, int keep, std::optional<uint64_t> onlyBy = std::nullopt);

        /** @brief Keeps a new page as its first version. */
        void createDocPage(uint64_t id, uint64_t channelId, const DocPlace& place, const QString& title,
                           const QString& content, uint64_t by);

        /**
         * @brief Keeps a page's new version, if it is still at @p baseVersion.
         * @param restoredFrom The version it brings back; 0 for an edit.
         * @return The new version; 0 if the page is gone or another version came first.
         */
        int saveDocPage(uint64_t id, int baseVersion, const QString& title, const QString& content, uint64_t by,
                        int restoredFrom);

        /** @brief Moves pages to these places. */
        void setDocPlaces(const std::vector<DocPlace>& places);

        /** @brief Deletes these pages and their versions. */
        void removeDocPages(const std::vector<uint64_t>& ids);

        /**
         * @brief Whether anyone but this account wrote a kept version of any of these pages.
         * @param ids The pages.
         * @param by The account.
         * @return true if some version was saved by someone else.
         */
        bool docsEditedByOthers(const std::vector<uint64_t>& ids, uint64_t by);

        /**
         * @brief Deletes every page of these channels and their versions.
         * @return The pages that went, for their files.
         */
        std::vector<uint64_t> removeDocs(const std::vector<uint64_t>& channelIds);

        /**
         * @brief A page of a page's history, newest first.
         * @param more Set to whether there are older ones.
         * @param total Set to how many versions it keeps.
         */
        std::vector<model::docs::VersionInfo> docVersions(uint64_t pageId, int offset, int limit, bool* more, int64_t* total);

        /** @brief One version of a page, with its sealed title and words. */
        struct DocVersionRecord {
            model::docs::VersionInfo info;
            QString title;
            QString content;
        };

        /** @return Version @p version of a page; nothing if it does not keep it. */
        std::optional<DocVersionRecord> docVersion(uint64_t pageId, int version);

        /** @brief Pages, versions, templates and comments by @p userId no longer name them. */
        void anonymizeDocs(uint64_t userId, uint64_t anonymousId);

        /**
         * @brief Everything else that names @p userId no longer does.
         *
         * Who pinned a message, who started or follows a thread, who marked a
         * forum answer and who changed the rules: metadata, which goes with
         * an account deleted with its metadata.
         */
        void anonymizeMetadata(uint64_t userId, uint64_t anonymousId);

        // --- Lists (model/Lists.h) ---

        /** @brief An item as kept: what the board knows of it, its channel, who voted, and when asked, its words and activity. */
        struct ListItemRecord {
            model::lists::ItemInfo info;
            uint64_t channelId = 0;
            QVector<quint64> voters;
            QString content;
            QVector<model::lists::Activity> activity;
        };

        /** @brief Where an item sits: its column, and its place in it. */
        struct ListPlace {
            uint64_t id = 0;
            QString column;
            int position = 0;
        };

        /**
         * @return A list's items without their words or activity, in no particular order; without their titles too
         *         when @p withTitles is false, for work that only needs where each sits and counts them.
         */
        std::vector<ListItemRecord> listItems(uint64_t channelId, bool withTitles = true);

        /** @return The item with @p id, its words and activity too if @p full; nothing for none. */
        std::optional<ListItemRecord> listItem(uint64_t id, bool full);

        /** @return The item whose comments are thread @p threadId; nothing for none. */
        std::optional<ListItemRecord> listItemByThread(uint64_t threadId);

        /** @brief Keeps a new item, its first activity saying it was made. */
        void createListItem(const ListItemRecord& item);

        /** @brief What an edit changes; what it leaves out stays as it is. */
        struct ListEdit {
            std::optional<QString> title;
            std::optional<QString> content;
            std::optional<QVector<bool>> checks;
            std::optional<QString> label;
            std::optional<uint64_t> assignee;
            std::optional<QString> due;
            std::optional<int> repeat;
        };

        /** @brief Changes an item and adds to its activity, newest first. @return false if it is gone. */
        bool editListItem(uint64_t id, const ListEdit& edit, const QVector<model::lists::Activity>& activity);

        /** @brief Moves items to these places; adds @p activity to @p logged's. */
        void setListPlaces(const std::vector<ListPlace>& places, uint64_t logged, const QVector<model::lists::Activity>& activity);

        /** @brief Marks one checklist entry done or not. @return false if the item or the entry is gone. */
        bool setListCheck(uint64_t id, int index, bool done, const model::lists::Activity& activity);

        /** @brief Adds or takes back one account's vote. @return The item's votes after; nothing if it is gone. */
        std::optional<int> setListVote(uint64_t id, uint64_t userId, bool on);

        /** @brief Gives an item its comments' thread, unless it has one. @return The thread it has after; 0 if it is gone. */
        uint64_t setListThread(uint64_t id, uint64_t threadId);

        /** @brief Lets go of thread @p threadId as an item's comments. @return The item it was; 0 for none. */
        uint64_t clearListThread(uint64_t threadId);

        /** @brief Deletes these items. */
        void removeListItems(const std::vector<uint64_t>& ids);

        /**
         * @brief Deletes every item and the settings of these lists.
         * @return Their items' comment threads.
         */
        std::vector<uint64_t> removeLists(const std::vector<uint64_t>& channelIds);

        /** @brief A list's columns and labels as kept. */
        struct ListSettingsRecord {
            QString content;          ///< Sealed under the list's key; see model::lists::SettingsText.
            QStringList columnIds;
            QStringList labelIds;
        };

        /** @return A list's settings; nothing for one never set up. */
        std::optional<ListSettingsRecord> listSettings(uint64_t channelId);

        /** @brief Keeps a list's settings, and takes the labels it no longer has off its items. */
        void saveListSettings(uint64_t channelId, const ListSettingsRecord& settings, uint64_t by);

        /**
         * @brief A deleted account in lists: nothing is assigned to it any more. With @p removeMetadata,
         *        items and activity no longer name it, and its votes go, the counts with them.
         */
        void anonymizeLists(uint64_t userId, uint64_t anonymousId, bool removeMetadata);

        // --- Scheduled posts (model/Post.h) ---

        /** @return The posts waiting in a channel, soonest first; every one there is for 0. */
        std::vector<model::posts::ScheduledPost> scheduledPosts(uint64_t channelId);

        /** @return The copies of one post. */
        std::vector<model::posts::ScheduledPost> scheduledGroup(uint64_t groupId);

        /** @return One waiting post; nothing if it went out or was cancelled. */
        std::optional<model::posts::ScheduledPost> scheduledPost(uint64_t id);

        /** @return How many posts wait in a channel, those of @p notGroup left out. */
        int64_t scheduledCount(uint64_t channelId, uint64_t notGroup, uint64_t author = 0);

        /** @brief Keeps a waiting post, or writes it again over the one with its id. */
        bool saveScheduledPost(const model::posts::ScheduledPost& post, bool mustExist = false);

        /** @return The waiting posts removed: by id, by group, in channels, or by an author. */
        bool removeScheduledPost(uint64_t id);
        std::vector<uint64_t> removeScheduledGroup(uint64_t groupId);
        std::vector<uint64_t> removeScheduledIn(const std::vector<uint64_t>& channelIds);
        std::vector<uint64_t> removeScheduledBy(uint64_t authorId);

        // --- Posts that ask to be confirmed ---

        /** @brief Who pressed Got it on a post, and when its readers were last reminded. */
        struct PostAck {
            uint64_t messageId = 0;
            uint64_t channelId = 0;
            uint64_t authorId = 0;
            QSet<uint64_t> ackers;
            qint64 remindedAtMs = 0;
        };

        /** @brief Starts keeping who presses Got it on a post. */
        void createPostAck(uint64_t messageId, uint64_t channelId, uint64_t authorId);

        /** @return A post's Got it record; nothing for a post that does not ask. */
        std::optional<PostAck> postAck(uint64_t messageId);

        /** @return Whether @p userId pressed it now, not before; their reminder of it goes. */
        bool addPostAcker(uint64_t messageId, uint64_t userId);

        /** @return Whether the reminder may go now: the last was @p everyMs ago or more; it is then noted as now. */
        bool takeRemindTurn(uint64_t messageId, qint64 nowMs, qint64 everyMs);

        /** @brief Notes a reminder of a post for each of @p userIds, replacing one they had of it. */
        void addPostReminders(uint64_t messageId, uint64_t channelId, const QVector<uint64_t>& userIds, qint64 atMs);

        /** @brief A reminder, as kept: which post, where, and when. */
        struct PostReminder {
            uint64_t messageId = 0;
            uint64_t channelId = 0;
            qint64 atMs = 0;
        };

        /** @return @p userId's reminders since @p afterMs, newest first, at most @p limit. */
        std::vector<PostReminder> postReminders(uint64_t userId, qint64 afterMs, int limit);

        /** @brief Forgets what posts in channels, or an account, had to do with Got it. */
        void removePostAcksIn(const std::vector<uint64_t>& channelIds);
        void forgetPostAcker(uint64_t userId);

        /** @brief A list template kept for the whole server: its content as model::lists::templateFrom() wrote it. */
        struct ListTemplateRecord {
            uint64_t id = 0;
            QString content;
            uint64_t createdBy = 0;
        };

        /** @return The server's list templates, oldest first. */
        std::vector<ListTemplateRecord> listTemplates();

        /** @return One list template; nothing if there is none. */
        std::optional<ListTemplateRecord> listTemplate(uint64_t id);

        /** @return Whether the template was kept: false when the server has model::lists::kMaxTemplates already. */
        bool addListTemplate(const ListTemplateRecord& record);

        /** @return Whether there was one to remove. */
        bool removeListTemplate(uint64_t id);

    private:
        /**
         * @brief Adds to or takes from the message counts of the threads among some channels.
         *
         * A thread is a channel whose id is the thread's, so each count is
         * the thread of that id, if there is one; a channel that is no
         * thread matches nothing. Called after the write that changed the
         * messages, never inside it: one pool lease at a time.
         *
         * @param deltas Channel id, as messages store it, to the change in its count.
         */
        void adjustThreadCounts(const std::map<std::string, int>& deltas);

        /**
         * @brief Counts every thread's messages afresh, withdrawn ones and notices left out.
         *
         * At startup, before anyone connects: whatever a count may have
         * drifted by is set right once a run.
         */
        void recountThreadMessages();

        /** @brief Creates the indexes the queries here rely on, if they are not there yet. */
        void ensureIndexes();

        /**
         * @brief Seals the text stored before ContentCipher existed, once.
         *
         * Runs at start, before any client is served. Each value is sealed
         * where it still is the plain text that was read, so an interrupted
         * run picks up where it stopped. Marked done in meta, so later starts
         * skip it.
         */
        void sealStoredText();

        /**
         * @brief Seals what decides what a stored reflex may do beside it, once.
         *
         * Reflexes: enabled, saver, deleted; waiting runs and posts: owner, definition, shape. After it, a
         * reflex, a waiting run or a post whose plain fields no longer say what was sealed is refused when read.
         * Runs at start, after sealStoredText(); resumable, and marked done by a note beside the key file.
         */
        void bindReflexControl();

        /**
         * @brief Throws SealedUnderAnotherKey when a sealed value that is stored does not open.
         *
         * One value decides it, from the first of a few collections that hold
         * any; nothing sealed yet passes.
         */
        void checkSealedUnderThisKey();

        /**
         * @brief Whether the database's note that every value is sealed to its document can be believed.
         *
         * Always when the note beside the key is there; otherwise only when a sample of each field holds no
         * value sealed the first way. Read once.
         */
        bool sealedMarkerGenuine();
        int sealedMarkerGenuine_ = -1;   ///< -1 not asked yet, 0 not believed, 1 believed.

        /** @brief A message just written to @p channel: its newest moves on, if it is known. */
        void noteNewest(const QString& channel, int64_t id);

        /** @brief Messages just left @p channel, deleted or moved: its newest is read again when next asked. */
        void forgetNewest(const QString& channel);

        /** @brief As forgetNewest(), for every channel at once. */
        void forgetAllNewest();

        /** @brief What is known of one channel's newest message. */
        struct Newest {
            int64_t  id = 0;       ///< The newest id; 0 for a channel with none.
            bool     known = false;
            uint64_t touched = 0;  ///< Moved on by every write to the channel, so a read that raced one is not kept.
        };

        /** @brief Most threads threadsShownToAny() reads: a bound on one read, however many are followed. */
        static constexpr int kMaxThreadsRead = 20000;

        /** @brief Each channel's newest message, by channel id as messages store it. */
        QHash<QString, Newest> newest_;

        /** @brief Moved on when every channel is forgotten at once, for the same reason as Newest::touched. */
        uint64_t newestEpoch_ = 0;

        std::mutex newestMutex_;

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

        /** @brief The keys getChannelKey() has read, by channel or thread id; most it keeps. */
        static constexpr size_t kMaxChannelKeys = 100000;
        std::shared_mutex channelKeysMutex_;
        std::unordered_map<uint64_t, uint32_t> channelKeys_;

        std::unique_ptr<mongocxx::pool> pool_;
        std::string dbName_;
        std::string collName_;

        /** @brief After pool_, which it reads through; stopped before it goes. */
        std::unique_ptr<SearchIndex> search_;
        std::thread indexer_;
        std::atomic<bool> stopping_{false};
    };
}
