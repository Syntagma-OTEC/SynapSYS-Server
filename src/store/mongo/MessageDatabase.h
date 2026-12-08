/**
 * @file MessageDatabase.h
 * @brief The Mongo message store: messages, channels, threads and what channels hold.
 * @author SashexSRB
 */

#pragma once

#include <stdexcept>

#include <bsoncxx/document/value.hpp>
#include <mongocxx/pool.hpp>
#include <mongocxx/instance.hpp>
#include <mongocxx/uri.hpp>
#include <QHash>
#include <QJsonObject>
#include <QVector>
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
#include "src/model/ChannelType.h"
#include "src/model/Docs.h"
#include "src/model/Post.h"
#include "src/model/Events.h"
#include "src/model/Lists.h"
#include "src/model/Forum.h"
#include "src/model/Message.h"
#include "src/model/Scheduling.h"
#include "src/model/Thread.h"
#include <optional>
#include "src/services/SearchIndex.h"

using synapsys::model::Message;

namespace synapsys::services {

    /** @brief Thrown at start when the stored data is sealed under another key: lost, destroyed by Second Apoptosis, or swapped. */
    class SealedUnderAnotherKey : public std::runtime_error {
    public:
        SealedUnderAnotherKey() : std::runtime_error("the stored text is sealed under another server key") {}
    };
    /** @brief Messages, channels, categories and channel content in MongoDB. */
    class MessageDatabase {
    public:
        /** @brief Opens the MongoDB client. */
        MessageDatabase();

        /** @brief Stops indexing, if it is still going, and releases MongoDB resources. */
        ~MessageDatabase();

        /**
         * @brief Builds the search index from every channel message on a thread of its own. Searches are answered
         *        once it is done; changes made meanwhile are applied then. Call once, after the channels are tidied.
         */
        void startIndexing();

        /** @brief The search index, kept in step with every change made here. */
        SearchIndex& searchIndex() { return *search_; }

        /** @brief Seals every document at the first start, and checks the seals belong to this database; throws if not. */
        void startDocumentSeals();

        /** @brief Gives the integrity anchor its way to read the collections back. */
        void registerWithAnchor();
        /** @brief Makes the first category and channel, on the server's first run only. */
        void initializeDefaultStructure();

        /** @brief Stores a message under an id the caller chose. @p inThread: false saves the thread count write for a plain channel. */
        bool insertMessageWithId(const Message& message, uint64_t msgId, bool inThread = true);

        /** @brief Edits a message's content, already NCCrypt-encrypted by the client. @return false if not found or not the author's. */
        bool editMessage(
            const QString& messageId,
            const QString& newContent,
            uint64_t authorUserId
        );

        /**
         * @brief Deletes a message: @p hardDelete removes the document, else it is marked deleted and its content wiped.
         *        @p inThread: as insertMessageWithId().
         */
        bool deleteMessage(
            const QString& messageId,
            uint64_t authorUserId,
            bool hardDelete,
            bool inThread = true
        );

        /** @brief What purgeAuthor() changed, so the channels involved can be told. */
        struct AuthorPurge {
            std::vector<uint64_t> removedIds; ///< Messages taken off the channels, with or without a trace.
            QSet<QString> channels;           ///< Channels those were in.
        };

        /**
         * @brief Deals with what a deleted account wrote. @p removeMessages: they go, as tombstones in soft mode, entirely in
         *        hard mode or with @p removeMetadata (nothing left that names it). Only @p removeMetadata: they stay, given to
         *        @p anonymousId, and its old tombstones go. @p keep: forum posts and media items others replied under, which
         *        stay whatever the mode, given to @p anonymousId, so the replies do not go with them. Neither flag: no change.
         */
        AuthorPurge purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata,
                                bool hardDelete, uint64_t anonymousId, const std::vector<uint64_t>& keep = {});

        /** @brief What came of asking to pin or unpin a message. */
        enum class PinResult {
            Done,      ///< Pinned, or unpinned.
            Unchanged, ///< It already was.
            NotFound,  ///< No such message, a withdrawn one, or a notice.
        };

        /** @brief Pins or unpins a message, as @p by. @p channelId: set to its channel when it exists. */
        PinResult setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId);

        /**
         * @brief A page of a channel's pins, newest pin first. @p beforeAt, @p beforeId: the last of the page before; invalid
         *        for the first page. @p more: set to whether more follow.
         */
        std::vector<Message> pinnedMessages(const QString& channelIdStr, int limit, const QDateTime& beforeAt = {},
                                            const QString& beforeId = {}, bool* more = nullptr);

        /** @return How many messages of a channel are pinned. */
        int pinnedCount(const QString& channelIdStr);

        /** @brief What adding or taking back a reaction came to. */
        enum class ReactionResult { Done, Unchanged, NotFound, Full, OwnFull };

        /**
         * @brief Adds or takes back one person's reaction (@p key already checked); @p channelId gets the message's channel.
         * @return Full past @p maxKinds kinds on the message; OwnFull when they already have @p maxOwn others on it.
         */
        ReactionResult setReaction(const QString& messageId, const QString& key, uint64_t userId, bool on,
                                   int maxKinds, int maxOwn, QString* channelId);

        /** @brief Takes one reaction off a channel message, whoever put it there. @return Unchanged when nobody had it on. */
        ReactionResult clearReaction(const QString& messageId, const QString& key, QString* channelId);

        /** @brief Takes every reaction with @p key off every message: its emoji is gone. */
        void removeReactionKey(const QString& key);

        /** @brief Takes back everything @p userId reacted with. */
        void removeReactionsBy(uint64_t userId);

        /** @brief Removes the notices about a message, such as that it was pinned. @return The ids of the notices removed. */
        std::vector<QString> removeNoticesAbout(const QString& messageId);

        /** @brief Moves messages, given as (id, current channel), into @p targetChannelId. @return The ids actually moved. */
        std::vector<QString> bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId);

        /** @brief A page of a channel's messages, oldest first. @p before: empty for the latest. @p limit: capped at 100. */
        std::vector<Message> fetchMessagesByChannel(
            const QString& channelIdStr,
            const QString& before = {},
            int limit = 50
        );

        /** @brief A channel's messages newer than @p after, oldest first, at most @p limit; @p more set if there were more. */
        std::vector<Message> fetchMessagesAfter(
            const QString& channelIdStr,
            const QString& after,
            int limit,
            bool& more
        );

        /**
         * @brief The id of a channel's newest message, empty for none. From memory once asked: kept up as messages
         *        are written, read again after any leave it.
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
         * @brief Threads the channel list shows any of @p userIds, lately active or followed, newest activity first, in one
         *        read; Thread::shownTo() picks each one's own, as threadsShownTo() would. @p apartFrom: channels whose threads
         *        live elsewhere. @p onlyIn: channels any of them sees; no other is read, so hidden ones cannot crowd the rest.
         */
        std::vector<model::Thread> threadsShownToAny(const std::vector<uint64_t>& userIds,
                                                     const std::vector<uint64_t>& apartFrom,
                                                     const std::vector<uint64_t>& onlyIn,
                                                     const ThreadViewers& viewers = {});

        /** @brief Fetches messages by id, whatever channel they are in. @return The ones that exist, in no particular order. */
        std::vector<Message> fetchMessagesByIds(const QVector<int64_t>& ids);

        /** @brief Creates a new category. @return ID of the newly created category. */
        uint64_t createCategory(const std::string& name);

        /** @brief Creates a channel in @p categoryId; its @p type is kept for good. @return Its id. */
        uint64_t createChannel(uint64_t categoryId, const std::string& name,
                               model::ChannelType type = model::ChannelType::Text);

        /** @brief The channel key createChannel() generated. */
        uint32_t getChannelKey(uint64_t channelId);

        /** @brief One page of a data export: documents as JSON with sealed text opened, and where the next starts (empty: none). */
        struct ExportPage {
            QVector<QJsonObject> docs;
            QString next;
            int failed = 0;     ///< Matched but failing their seal: left out.
            int unopened = 0;   ///< Sealed values that did not open: written empty.
        };

        /** @brief Up to @p limit documents of any collection of this database that @p filter matches, in _id order, after @p after. */
        ExportPage exportDocs(const std::string& collection, bsoncxx::document::view filter, const QString& after, int limit = 200);

        /** @brief Forgets the keys kept for channels or threads that were deleted, so asking for one fails again. */
        void forgetChannelKeys(const std::vector<uint64_t>& ids);

        /** @brief Renames a channel or category. */
        bool updateItemName(uint64_t id, const std::string& newName, bool isCategory);

        /** @brief Deletes a channel, or a category with its channels; @p removedChannels: those that went, for their messages to follow. */
        bool deleteItem(uint64_t id, bool isCategory, std::vector<uint64_t>* removedChannels = nullptr);

        /**
         * @brief Deletes every message, tombstones too, in channels that no longer exist: nobody can read them, so keeping
         *        them only holds data for nothing. @return Their ids, for their files to follow.
         */
        std::vector<uint64_t> deleteMessagesInChannels(const std::vector<uint64_t>& channelIds);

        /** @brief Whether anyone but @p author has a standing message in these channels; reflex posts, pin notices, tombstones do not count. */
        bool othersWroteIn(const std::vector<uint64_t>& channelIds, uint64_t author);

        /** @brief An account's forum posts and media items, standing ones only. @return Each one's id and channel. */
        std::vector<std::pair<uint64_t, uint64_t>> containersBy(uint64_t userId);

        /** @return Everyone with a standing message in a channel or thread, each once. */
        std::vector<uint64_t> authorsIn(uint64_t channelId);

        /** @return Channels messages still name that are not in @p existing (every channel there is). */
        std::vector<uint64_t> orphanedChannels(const QSet<uint64_t>& existing);

        /** @brief The categories with their channels as JSON, in position order, by age where positions tie or are missing. */
        QJsonArray getChannelStructure();

        /**
         * @brief Whether anything was ever written in any channel: messages, notices, threads, docs pages, list items,
         *        events, availability polls, rules or cards. If not, the channels can go without losing anything.
         */
        bool holdsChannelContent();

        /** @brief One category of a new layout, with its channels in order. */
        struct LayoutCategory {
            uint64_t id = 0;                ///< The category.
            std::vector<uint64_t> channels; ///< Its channels, top first.
        };

        /** @brief A channel a layout put into another category. */
        struct LayoutMove {
            uint64_t channel = 0; ///< The channel.
            uint64_t from = 0;    ///< The category it was in.
            uint64_t to = 0;      ///< The one it is in now.
        };

        /**
         * @brief Puts categories and channels in the layout's order, moving channels between categories. Left-out categories
         *        follow the named ones, left-out channels stay last in theirs, in their old order: the sender could not see
         *        them, or they are new. @p moves and @p reordered are filled if given.
         * @return false, with nothing written and @p error set, if an id is unknown or named twice.
         */
        bool applyLayout(const std::vector<LayoutCategory>& layout, QString& error,
                         std::vector<LayoutMove>* moves = nullptr, bool* reordered = nullptr);

        /** @brief The name of a channel or category. @return Its name, empty if there is no such item. */
        QString itemName(uint64_t id, bool isCategory);

        /** @brief Who wrote a message, for authorisation checks. @return 0 if there is no such message. */
        uint64_t getMessageAuthorUserId(const QString& messageId);

        /** @return One message as kept, its sealed words too; nothing for one gone or deleted. */
        std::optional<Message> messageById(uint64_t id);

        /** @return What a message is: empty for one written, or its kind ("post", "forum", "media", a card's, a notice's). */
        QString getMessageKind(const QString& messageId);

        /** @return The channel a message is in; empty if there is no such message. */
        QString getChannelIdForMessage(const QString& messageId);

        /** @brief Whether a channel with this id exists. */
        bool channelExists(uint64_t channelId);

        /**
         * @brief Whether a channel or thread document is there at all, sealed or not. For deciding it is gone, which deletes
         *        what was in it: one whose seal fails is not served, but not gone either.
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

        /** @return Every channel's category and kind, by channel id. */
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
         * @brief Starts a thread in a channel (@p name already checked), from @p starterMessageId or 0 for none; @p by is
         *        its first follower. @p audience: a private thread's roles and people, checked; null for a public one.
         */
        ThreadStart createThread(uint64_t channelId, const QString& name, uint64_t starterMessageId, uint64_t by,
                                 model::Thread* made, const ThreadAudience* audience = nullptr);

        /** @return The thread with @p id, its messages counted. */
        std::optional<model::Thread> thread(uint64_t id);

        /** @return The threads started from these messages, their messages not counted. */
        std::vector<model::Thread> threadsStartedFrom(const std::vector<uint64_t>& messageIds);

        /** @brief A page of a channel's threads, most recently active first. @p viewers: see ThreadViewers. */
        std::vector<model::Thread> threadsOf(uint64_t channelId, int offset, int limit, bool* more, const ThreadViewers& viewers = {});

        /** @return How many private threads @p userId started in @p channelId that are not archived. */
        int64_t activePrivateThreadsOf(uint64_t channelId, uint64_t userId);

        /** @return Those of @p ids that are threads of @p channelId; at most model::kThreadPageSize are looked for. */
        std::vector<model::Thread> threadsByIds(uint64_t channelId, const std::vector<uint64_t>& ids);

        /**
         * @return The threads the channel list shows @p userId (active lately or followed), the model::kMaxShownThreads most
         *         recently active; forums in @p apartFrom show theirs there. Only channels in @p onlyIn, the ones it sees, are
         *         read, so the cap counts those alone; private threads it is not let into are not read either.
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

        /** @brief Replaces a private thread's roles and people; @p unfollow: those taken out by name. @return The thread, if private. */
        std::optional<model::Thread> setThreadAudience(uint64_t id, const QVector<quint64>& roles, const QVector<quint64>& members,
                                                       const QVector<quint64>& unfollow);

        /** @brief Deletes a thread, freeing its starter message; its messages are the caller's to delete. @return The thread as it was. */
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

        /** @brief Makes a card: keeps its checked @p spec, then stores @p message, its id @p id. @p closesAt: invalid for never. */
        void createCard(const Message& message, uint64_t id, const QJsonObject& spec, const QDateTime& closesAt);

        /** @return The card of message @p id. */
        std::optional<CardRecord> card(uint64_t id);

        /** @brief The state each card of @p ids is sent with (docs/PROTOCOL.md). @p viewer: whose vote goes with it; 0 for a broadcast. */
        QHash<uint64_t, QJsonObject> cardStates(const std::vector<uint64_t>& ids, uint64_t viewer);

        /** @brief How a vote or an answer went. */
        enum class CardAnswer { Done, NotFound, Closed };

        /** @brief Sets someone's vote on a poll and its counts; @p picks already checked, empty takes the vote back. */
        CardAnswer vote(uint64_t id, uint64_t userId, const QVector<int>& picks);

        /** @brief Sets someone's answers to a form, replacing any they gave before; already checked. */
        CardAnswer submit(uint64_t id, uint64_t userId, const QJsonArray& answers);

        /** @return Whether the card was there, and open, to close. */
        bool closeCard(uint64_t id);

        /** @return What @p userId answered on form @p id; nothing when they have not. */
        std::optional<QJsonArray> answersBy(uint64_t id, uint64_t userId);

        /** @brief A page of a form's responses, earliest first. @return [{userId, at, answers}]; @p more set if a page follows. */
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

        /** @brief Saves a new version of the rules; @p reagree: everyone must agree again. @return The rules after. */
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

        /** @brief A row reflexes keep: a run, version, waiting run, saved value or entry; JSON, sealed where it has words. */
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

        /** @brief ReflexRow collections. PostDefs: each definition posts used, once. Made: channels reflexes made, keyed by the channel's id (owner: the reflex). */
        enum class ReflexRows { Runs, Versions, Waiting, Values, ValueEntries, Posts, Undo, PostDefs, Made };

        /** @return A collection's rows, newest first; @p owner and @p limit 0 for all. */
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

        /** @return Posts by id with only who decided each, for a history page; a v 0 post comes whole, its decision in its data. */
        std::vector<ReflexRow> reflexPostDecisions(const std::vector<uint64_t>& ids);

        /** @brief Sets who decided a post, sealed; empty takes the decision off. */
        void setReflexPostDecided(uint64_t id, const QString& decided);

        /** @brief Keeps the parts of a reflex that change as it runs: not its definition, persona or picture. */
        void saveReflexState(const ReflexRecord& reflex);

        // --- Announcements (model/Post.h) ---

        /** @return A channel's posts per month: [{month: "yyyy-MM", count, firstId}], newest first. */
        QJsonArray postArchive(uint64_t channelId);

        // --- Calendars (model/Events.h) ---

        /** @brief An event as kept: what the server reads of it, and its sealed words. */
        struct EventRecord {
            model::events::EventInfo info;
            QString content;   ///< Sealed EventText.
        };

        /** @return A calendar's events that may happen between two instants: their first before the end, and not over before the start. */
        std::vector<model::events::EventInfo> eventsBetween(uint64_t channelId, qint64 fromMs, qint64 toMs, int limit);

        /** @return As eventsBetween(), times only: no title or form opened, reflex-made events left out. For looking ahead unseen. */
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

        // --- Scheduling (model/Scheduling.h) ---

        /** @return A channel's current poll, open or closed; nothing for none. */
        std::optional<model::scheduling::PollInfo> currentPoll(uint64_t channelId);

        /** @return One poll, current or earlier; nothing for none. */
        std::optional<model::scheduling::PollInfo> poll(uint64_t id);

        /**
         * @brief Makes @p poll its channel's current one. The one replaced stays as an earlier poll with its answer count
         *        and best times, its answers gone; earlier polls past the few kept go entirely.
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

        // --- Media (model/Media.h) ---

        /** @brief A page of a media gallery, newest first. @p kind: "picture", "video", "link" or empty for all. @p before: 0 for top. */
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

        /** @brief A page of a forum's post ids, pinned first, then by @p sort. @p tag: empty for all. @p among: search hits, or unset. */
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

        /** @brief Locks or unlocks a post, and closes it as a duplicate or reopens it. @p duplicateOf: unset keeps it; 0 clears it. */
        bool setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf);

        /** @brief Gives or takes back @p voter's vote on a Q&A reply; twice counts once. @return The votes after; nothing if not kept. */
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
         * @brief Notes the reply count of thread @p threadId's post. @p replied: one was just written, making it active now.
         *        @p gone: a reply just deleted, no longer its solution. @return The post after.
         */
        std::optional<ForumPostRecord> noteForumReplies(uint64_t threadId, int replies, bool replied, uint64_t gone);

        /** @brief Forgets these posts and their replies' votes; a post closed as a duplicate of one stays closed, linked to nothing. */
        void removeForumPosts(const std::vector<uint64_t>& ids);

        /** @brief Deletes what these channels held beside their messages. @return The pages and waiting posts whose files go. */
        std::vector<uint64_t> removeChannelContent(const std::vector<uint64_t>& channelIds);

        /** @brief An account gone: its answers and assignments go; with @p removeMetadata, nothing names it any more. */
        void anonymizeAccount(uint64_t userId, uint64_t anonymousId, bool removeMetadata);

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

        /** @return A docs channel's pages, unordered, without words; without titles too if @p withTitles is false, sparing opening each. */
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
         * @brief A page of a page's comment threads, each whole with its replies, words sealed. @p afterThread: 0 for the first
         *        page. @p maxBytes: rough page size; one thread goes whatever its size. @p last: where the next page starts.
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

        /** @brief Keeps a page's newest @p keep resolved threads by start; older go. @p onlyBy: only this account's count and go. */
        void pruneResolvedDocThreads(uint64_t pageId, int keep, std::optional<uint64_t> onlyBy = std::nullopt);

        /** @brief Keeps a new page as its first version. */
        void createDocPage(uint64_t id, uint64_t channelId, const DocPlace& place, const QString& title,
                           const QString& content, uint64_t by);

        /** @brief Keeps a new version if the page is still at @p baseVersion. @p restoredFrom: 0 for an edit. @return 0 if not, or gone. */
        int saveDocPage(uint64_t id, int baseVersion, const QString& title, const QString& content, uint64_t by,
                        int restoredFrom);

        /** @brief Moves pages to these places. */
        void setDocPlaces(const std::vector<DocPlace>& places);

        /** @brief Deletes these pages and their versions. */
        void removeDocPages(const std::vector<uint64_t>& ids);

        /** @brief Whether anyone but @p by saved a kept version of any of these pages. */
        bool docsEditedByOthers(const std::vector<uint64_t>& ids, uint64_t by);

        /** @brief A page of a page's history, newest first; @p total: set to how many versions it keeps. */
        std::vector<model::docs::VersionInfo> docVersions(uint64_t pageId, int offset, int limit, bool* more, int64_t* total);

        /** @brief One version of a page, with its sealed title and words. */
        struct DocVersionRecord {
            model::docs::VersionInfo info;
            QString title;
            QString content;
        };

        /** @return Version @p version of a page; nothing if it does not keep it. */
        std::optional<DocVersionRecord> docVersion(uint64_t pageId, int version);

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

        /** @return A list's items, unordered, without words or activity; without titles too if @p withTitles is false. */
        std::vector<ListItemRecord> listItems(uint64_t channelId, bool withTitles = true);

        /** @return The item with @p id, its words and activity too if @p full; nothing for none. */
        std::optional<ListItemRecord> listItem(uint64_t id, bool full);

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

        /** @return The waiting posts removed: by id, by group, or by an author. */
        bool removeScheduledPost(uint64_t id);
        std::vector<uint64_t> removeScheduledGroup(uint64_t groupId);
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

        /** @brief Forgets what an account had to do with Got it. */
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
         * @brief Applies @p deltas (channel id as messages store it, to a change) to the counts of the threads among them;
         *        a channel that is no thread matches nothing. Call after the write, never inside it: one pool lease at a time.
         */
        void adjustThreadCounts(const std::map<std::string, int>& deltas);

        /**
         * @brief Recounts every thread's messages, withdrawn ones and notices left out, at startup before anyone connects,
         *        so any drift is set right once a run.
         */
        void recountThreadMessages();

        /** @brief Creates the indexes the queries here rely on, if they are not there yet. */
        void ensureIndexes();

        /**
         * @brief Seals text stored before ContentCipher existed, once, at start before any client is served. Each value is
         *        sealed only where it still is the plain text read, so an interrupted run resumes; marked done in meta.
         */
        void sealStoredText();

        /** @brief A message checked without its text, or none (an unknown or unsealed one). */
        std::optional<bsoncxx::document::value> messageHeader(const QString& messageId);
        /** @brief Whether a checked marker of @p name is in meta. */
        bool metaMarked(const std::string& name);
        /** @brief Sets the marker @p name in meta, sealed. */
        void markMeta(const std::string& name);

        /**
         * @brief Seals, once, the fields that decide what a stored reflex may do (reflexes: enabled, saver, deleted; waiting
         *        runs and posts: owner, definition, shape); a row whose plain fields then disagree is refused when read.
         *        At start after sealStoredText(); resumable, marked done by a note beside the key file.
         */
        void bindReflexControl();

        /**
         * @brief Throws SealedUnderAnotherKey when a stored sealed value does not open. One value, from the first collection
         *        holding any, decides; nothing sealed yet passes.
         */
        void checkSealedUnderThisKey();

        /**
         * @brief Whether the note that every value is sealed to its document can be believed: always with the note beside
         *        the key, else only if a sample of each field holds no value sealed the first way. Read once.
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

        std::string dbName() const;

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
