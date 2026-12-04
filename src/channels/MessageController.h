/**
 * @file MessageController.h
 * @author SashexSRB
 */

#pragma once

#include <string>
#include <QJsonObject>
#include "src/shared/SecureLayer.h"
#include "src/shared/SecureProtocol.h"
#include "src/app/ServerState.h"
#include "src/channels/ChannelDirectory.h"
#include "src/model/Message.h"
#include "src/store/mongo/MessageDatabase.h"
#include "src/store/mongo/AttachmentDatabase.h"
#include "src/model/Role.h"
#include "src/model/AuditEntry.h"
#include "src/utils/KeyedMutex.h"

#include <QHash>
#include <QSet>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace synapsys::services { class RoleService; class RoleMenus; class MediaAlbums; }

using synapsys::model::Message;
using synapsys::network::SecureLayer;

using ServerState = synapsys::model::ServerState;

namespace synapsys::controller {
    /** @brief Defines supported channel management operations. */
    enum class ChannelOpType : uint8_t {
        CreateCategory,
        CreateChannel,
        UpdateItem,
        DeleteItem,
        SetPermissions,
        ClearPermissions,
        SyncPermissions,
        DetachPermissions,
        SetLayout,
        Unknown
    };

    /**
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

        MessageController(const MessageController&) = delete;
        MessageController& operator=(const MessageController&) = delete;

        /** @brief The channels and who may do what in each; see ChannelDirectory. */
        ChannelDirectory& directory() { return directory_; }
        /** @brief The store, for reads and writes nothing here adds to. */
        services::MessageDatabase& database() { return msgDb; }

        /**
         * @brief Deletes messages, and their files, whose channel is gone.
         *
         * Run once at startup. Deleting a channel deletes its messages too,
         * but not in one transaction with the channel, across two
         * databases: a server stopped between the two leaves them, and this
         * is where they go.
         */
        void purgeOrphanedMessages();

        /** @brief The role service, once it exists (must outlive this), for this and the directory; nothing works without it. */
        void setRoles(services::RoleService& roles);

        /** @brief The Roles channels' pages, which go with their channels. Set once, at startup, before any request. */
        void setRoleMenus(services::RoleMenus& menus) { roleMenus_ = &menus; }
        void setMediaAlbums(services::MediaAlbums& albums) { mediaAlbums_ = &albums; }

        /** @brief Who is told of media items deleted, beside their albums: sessions showing one end. Set once at startup. */
        void setMediaItemsGone(std::function<void(const std::vector<uint64_t>&)> told) { mediaItemsGone_ = std::move(told); }

        /**
         * @brief Stores and broadcasts a chat message.
         * @param msg The message, author already set.
         * @param attachmentIds The uploads it names, already checked to be the author's
         *        own unsent ones. They are kept for as long as the message is.
         * @param madeId Set to the new message's id; null when nobody asks.
         * @param reflexShown A reflex's blobs it shows, which it keeps while it lasts and lets its readers fetch.
         * @return false if the message was refused: malformed, or an attachment could not be claimed.
         */
        bool handleClientMessage(const Message& msg, const QVector<QString>& attachmentIds = {}, uint64_t* madeId = nullptr,
                                 const QVector<QString>& reflexShown = {});

        /**
         * @brief Sends a post that waited, as its author: a new message, the files held for @p heldBy now its own,
         *        told to everyone in the channel.
         * @return false if it was refused, as handleClientMessage() refuses.
         */
        bool publishPost(const Message& msg, uint64_t heldBy, uint64_t* madeId);

        /** @brief Cancels the copies of one post, and lets their files go. */
        void cancelScheduledGroup(uint64_t groupId);

        /** @brief Tells whoever may post or manage posts in a channel that what waits there changed. */
        void announceScheduled(uint64_t channelId);

        /** @brief Tells everyone who sees a post's channel how many got it now. */
        void announcePostAck(uint64_t channelId, uint64_t messageId, int count);

        /** @return The attachment store. */
        services::AttachmentDatabase& attachments() { return attachmentDb; }

        /**
         * @brief Tells every client that parts of the stored data went read-only.
         *
         * A code the client says in its reader's words, the channels among
         * them, and English text for clients from before.
         */
        void broadcastIntegrityReadOnly(const QStringList& channelIds);

        /**
         * @brief Frees the files of docs pages that neither a page nor any version it keeps names any more.
         *
         * A page's files are bound to it, not to a version: before this they
         * went only with the page. Run daily on the retention sweep's thread.
         * @return How many files were freed.
         */
        int sweepDocFiles();

        /** @brief Wrapper function for SecureLayer::sendSecure. */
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
         * @param applied Filled with an audit entry, actor not set, for each
         *        operation that took effect: on failure, the ones before it.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError,
                               std::vector<model::AuditEntry>* applied = nullptr);

        /** @brief Tells everyone logged in the server's limits, after one changed. */
        void broadcastLimits(const QJsonObject& limits) {
            broadcastPayload(QJsonObject{ {"limits", limits} }, MAGIC_SETTINGS_CHANGED);
        }

        /**
         * @brief Tells everyone logged in the server's profile, after its owner saved it.
         * @param profile {name, motd, icon (base64 still), animated (hash hex)}.
         */
        void broadcastServerProfile(const QJsonObject& profile) {
            broadcastPayload(profile, MAGIC_SERVER_PROFILE_CHANGED);
        }

        /** @brief Tells everyone logged in what the server's emoji and stickers are now. */
        void broadcastExpressions(const QJsonArray& expressions) {
            broadcastPayload(QJsonObject{ {"expressions", expressions} }, MAGIC_EXPRESSIONS_CHANGED);
        }

        /**
         * @brief Sends a payload to every logged-in client that may view a channel.
         * @param payload Body to send.
         * @param magic Protocol identifier.
         * @param channelId The channel it concerns; 0 sends to everyone.
         */
        void broadcastToChannel(const QJsonObject& payload, quint32 magic, uint64_t channelId);

        /**
         * @brief Pins or unpins a message; see MessageDatabase::setPinned().
         * @param messageId The message.
         * @param pin true to pin, false to unpin.
         * @param by Who pins it.
         * @param channelId Set to the channel it is in.
         * @return What happened.
         */
        services::MessageDatabase::PinResult setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId);

        // --- Threads ---

        /** @brief Starts a thread; see MessageDatabase::createThread(). Known to every check from then on. */
        services::MessageDatabase::ThreadStart createThread(uint64_t channelId, const QString& name, uint64_t starterMessageId,
                                                            uint64_t by, model::Thread* made,
                                                            const services::MessageDatabase::ThreadAudience* audience = nullptr);

        /**
         * @brief Puts these roles and people in a private thread, in place of those it had; whoever was taken out
         *        by name stops following it. Those let in now are told it whole; those no longer let in, that it
         *        is gone for them.
         * @return The thread after; none if it is gone or not private.
         */
        std::optional<model::Thread> setThreadAudience(const model::Thread& before, const QVector<quint64>& roles,
                                                       const QVector<quint64>& members);

        /**
         * @brief The threads that go when this message goes: a forum post's replies, a media item's comments.
         * @param messageId The message.
         * @param channelId The channel it is in.
         * @return Those threads; none for any other message.
         */
        std::vector<model::Thread> threadsGoingWith(uint64_t messageId, uint64_t channelId);

        /** @brief Whether anyone but @p author wrote in these threads; see MessageDatabase::othersWroteIn(). */
        bool othersWroteIn(const std::vector<model::Thread>& threads, uint64_t author);

        /** @brief A page of a channel's threads; see MessageDatabase::threadsOf(). */
        std::vector<model::Thread> threadsOf(uint64_t channelId, int offset, int limit, bool* more, uint64_t viewer);

        /** @brief See MessageDatabase::setThreadLock(), ::setThreadArchive(). Told to the channel. */
        bool setThreadLock(uint64_t id, bool on, bool byManager);
        bool setThreadArchive(uint64_t id, bool on, bool byManager);

        /** @brief The most messages a thread may have to be turned into a forum post. */
        static constexpr int kMaxMovedMessages = 500;

        /** @brief What turning a thread into a forum post came to. */
        enum class ThreadMoveResult { Done, NothingToMove, TooLong, ThreadLimit };

        /**
         * @brief Copies a thread into a new post of forum @p forumId: its first message the post, named as the
         *        thread is, the rest its replies, each by its author at its time, opened and sealed again under
         *        the forum's key. Files stay in the thread; each copy says how many it left. The thread is locked
         *        and points at the post.
         * @param postId Set to the post's id.
         */
        ThreadMoveResult moveThreadToForum(const model::Thread& thread, uint64_t forumId, const QStringList& tags, uint64_t by,
                                           uint64_t* postId);

        /** @brief Deletes a thread with its messages and their files. @return The thread as it was. */
        std::optional<model::Thread> deleteThread(uint64_t id);

        /**
         * @brief Tells whoever sees its channel how a thread now stands.
         * @param op "created", with its one follower; "updated" (a follow or unfollow) or "renamed"; or "activity"
         *           for a change of its count, name or last message. Only "created" carries the followers, and
         *           "updated" to @p actor: the list grows with the thread and every poster is in it, so everyone
         *           else gets "activity" and the client keeps the list it has.
         * @param actor Who followed or stopped, for "updated": told the followers as they now stand.
         */
        void broadcastThread(const model::Thread& thread, const QString& op, uint64_t actor = 0);

        /**
         * @brief Tells whoever saw its channel that a thread is gone.
         * @param gone The thread as it was, when it is gone for good: a private one is told only to those it was for.
         */
        void broadcastThreadDeleted(uint64_t id, uint64_t channelId, const model::Thread* gone = nullptr);

        // --- Forums (model/Forum.h) ---

        /** @brief How making a forum post went. */
        enum class ForumPostResult {
            Done,
            AttachmentInvalid, ///< A file it names is not the author's to send, or is sent already.
            ThreadLimit,       ///< The forum has as many posts as it may.
        };

        /**
         * @brief Makes a forum post: its message, the thread its replies go in, and what the list knows of it.
         * @param message Its message, kind "forum", without an id.
         * @param id Set to its id.
         */
        ForumPostResult createForumPost(Message message, const QVector<QString>& attachmentIds, const QStringList& tags,
                                        const QString& threadName, uint64_t* id);

        /** @brief Marks what solved a post, or reopens it, and tells whoever sees the forum. */
        bool setForumSolution(uint64_t postId, uint64_t solutionId, uint64_t solvedBy);

        /** @brief Gives a post tags, and tells whoever sees the forum. */
        bool setForumTags(uint64_t postId, const QStringList& tags);

        /** @brief Keeps a forum's guidelines, tags and mode, and tells whoever sees it to ask again. */
        void saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, bool qa, uint64_t by);

        /** @return Whether a forum is in question and answer mode. */
        bool forumQa(uint64_t channelId);

        /** @brief Locks or unlocks a post, closes it as a duplicate or reopens it; see MessageDatabase::setForumLock(). */
        bool setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf);

        /** @brief A vote given or taken back, and those who see the forum told the count. */
        std::optional<int> setForumVote(const services::MessageDatabase::ForumPostRecord& post, uint64_t replyId, uint64_t voter, bool on);

        /** @brief How merging a post into another went. */
        enum class ForumMergeResult {
            Done,
            TooLarge,   ///< It has more replies than model::forum::kMaxMergeReplies.
            Failed      ///< A thread or a key was not there.
        };

        /**
         * @brief Moves a post's replies, their votes and its followers into another post of its forum, then deletes it.
         *        The replies keep their authors and times, and are encoded again under the other thread's key.
         * @param hardDelete The server's delete mode, for the post that goes.
         * @param moved Set to how many replies moved.
         */
        ForumMergeResult mergeForumPost(const services::MessageDatabase::ForumPostRecord& from,
                                        const services::MessageDatabase::ForumPostRecord& into, bool hardDelete, int* moved);

        /** @brief Tells whoever sees its forum how a post now stands. */
        void broadcastForumUpdate(uint64_t postId);

        // --- Docs (model/Docs.h) ---

        /** @brief How a change to a docs channel went. */
        enum class DocsResult {
            Done,
            NotFound,          ///< No such page, or not in that channel.
            ParentInvalid,     ///< The page it was to go under is not there, or is itself or inside it.
            TooDeep,           ///< It would nest deeper than model::docs::kMaxDepth.
            TooMany,           ///< The channel has as many pages as it may.
            AttachmentInvalid, ///< A file named was not the writer's to give.
            NotHeld,           ///< Saved without holding the page.
            Locked,            ///< Somebody else is editing it.
            HoldLimit,         ///< This connection holds as many pages as it may.
            VersionChanged,    ///< It changed since the writer started from it.
            NotOwned           ///< Pages inside it are somebody else's.
        };

        /**
         * @return What @p userId may do with each of @p pages, a docs channel's: model::docs::rightsFor() with the roles
         *         they hold and what the channel lets them.
         */
        QHash<quint64, model::docs::Rights> docRights(uint64_t channelId, uint64_t userId, const std::vector<model::docs::PageInfo>& pages);

        /** @brief Sets a page's own access rows, and tells whoever sees the channel to read its tree again. */
        void setDocAccess(uint64_t pageId, uint64_t channelId, const QVector<model::docs::AccessRow>& rows);

        /** @brief How adding a comment to a page went. */
        enum class CommentResult {
            Done,
            NotFound,      ///< The thread replied to is not on that page, or is resolved.
            ThreadLimit,   ///< The page has model::docs::kMaxOpenThreads open already.
            ReplyLimit,    ///< The thread has model::docs::kMaxReplies already.
            SizeLimit,     ///< The page's comments hold model::docs::kMaxCommentBytesPerPage already.
        };

        /**
         * @brief Keeps a comment on a page of @p channelId, within the page's limits, and tells its readers.
         * @param comment Its page, its thread (0 for a new one), author, kind and sealed words; given its id here.
         */
        CommentResult addDocComment(model::docs::Comment& comment, uint64_t channelId);

        /**
         * @brief Resolves a thread, or opens it again, and tells the page's readers.
         * @param pruneAll True for an editor: the resolved threads kept are the page's newest. Otherwise only the
         *        thread's own author's older ones go, so nobody's talk is cleared by somebody else's.
         * @return Done; NotFound for no such thread; ThreadLimit for opening one when the page has as many open as it may.
         */
        CommentResult resolveDocThread(const model::docs::Comment& thread, bool resolved, uint64_t by, uint64_t channelId,
                                       bool pruneAll);

        /** @brief Settles an open suggestion, and tells the page's readers. @return Whether it was still open. */
        bool settleDocSuggestion(const model::docs::Comment& suggestion, bool accepted, uint64_t by, uint64_t channelId);

        /** @brief Removes a reply, or a thread with its replies, and tells the page's readers. */
        void removeDocComment(const model::docs::Comment& comment, uint64_t channelId);

        /**
         * @return A docs channel's pages, each with who is editing it; without titles when @p withTitles is false,
         *         which rights and tree work does not need.
         */
        std::vector<model::docs::PageInfo> docPages(uint64_t channelId, bool withTitles = true);

        /** @return The page with @p id, with who is editing it, its words too if @p withContent. */
        std::optional<services::MessageDatabase::DocPageRecord> docPage(uint64_t id, bool withContent);

        /**
         * @brief Makes a page, last under @p parentId, and tells whoever sees the channel.
         * @param attachmentIds New files it names, its writer's unsent uploads.
         * @param id Set to the new page's id.
         */
        DocsResult createDocPage(uint64_t channelId, uint64_t parentId, const QString& title, const QString& content,
                                 const QVector<QString>& attachmentIds, uint64_t by, uint64_t* id);

        /**
         * @brief Takes, renews or lets go of the hold on a page, for one connection of one account.
         * @param lockedBy Set to who holds it, when that is somebody else.
         */
        DocsResult lockDocPage(uint64_t pageId, uint64_t userId, SocketType socket, bool on, uint64_t* lockedBy);

        /**
         * @brief Lets go of every page a connection held, at once, before its socket can be reused.
         * @return Those pages, each as {channel, page}, for announceDocUnlocks().
         */
        std::vector<std::pair<uint64_t, uint64_t>> releaseDocLocks(SocketType socket);

        /** @brief Tells whoever sees them that these pages, each {channel, page}, are free. */
        void announceDocUnlocks(const std::vector<std::pair<uint64_t, uint64_t>>& pages);

        /** @brief Keeps a page's new version, from the connection holding it, and tells whoever sees the channel. */
        DocsResult saveDocPage(uint64_t pageId, int baseVersion, const QString& title, const QString& content,
                               const QVector<QString>& attachmentIds, uint64_t by, SocketType socket, int* version);

        /** @brief Brings back an old version as a new one, unless somebody else is editing the page. */
        DocsResult restoreDocPage(uint64_t pageId, int version, int baseVersion, uint64_t by, SocketType socket, int* newVersion);

        /**
         * @brief Moves a page, with what is inside it, to @p index under @p parentId.
         * @param mayChangeAudience Whether the mover may change who can read the page: a move that leaves the
         *        rows it follows different is refused with NotOwned without it.
         */
        DocsResult moveDocPage(uint64_t pageId, uint64_t parentId, int index, bool mayChangeAudience);

        /**
         * @brief Deletes a page, the pages inside it and their files, and tells whoever sees the channel.
         * @param removed Set to how many pages went.
         * @param onlyBy Deletes only if every page that would go was made by this
         *        account, and is refused with NotOwned otherwise; nothing for no check.
         * @param others Set to whether any page that went was made by someone
         *        other than @p actor.
         * @param actor Who is deleting, for @p others.
         * @param mayTake Asked for every page that would go; if it says no for any, nothing is
         *        deleted and NotOwned is the answer. Empty for no check.
         */
        DocsResult deleteDocPage(uint64_t pageId, int* removed, std::optional<uint64_t> onlyBy = std::nullopt,
                                 bool* others = nullptr, uint64_t actor = 0,
                                 const std::function<bool(const model::docs::PageInfo&)>& mayTake = {});

        // --- Lists (model/Lists.h) ---

        /** @brief How a change to a list went. */
        enum class ListResult {
            Done,
            NotFound,          ///< No such item, or not in a list.
            ColumnInvalid,     ///< A column the list does not have.
            LabelInvalid,      ///< A label the list does not have.
            AssigneeInvalid,   ///< Somebody who cannot see the list, or nobody at all.
            IndexInvalid,      ///< A checklist entry the item does not have.
            TooMany,           ///< The list has as many items as it may.
            DueRequired        ///< A repeating item without a due date to count from.
        };

        /** @return A list's columns, in order: its own, or the ones every list starts with. */
        QStringList listColumns(uint64_t channelId);

        /** @return A list's labels. */
        QStringList listLabels(uint64_t channelId);

        /** @return A list's items, each with whether @p viewer voted for it and how many comments it has. */
        std::vector<model::lists::ItemInfo> listItems(uint64_t channelId, uint64_t viewer);

        /** @return One item, its words and activity too if @p full, with whether @p viewer voted and its comments. */
        std::optional<services::MessageDatabase::ListItemRecord> listItem(uint64_t id, bool full, uint64_t viewer);

        /** @brief Adds an item at the end of its column, and tells whoever sees the list. */
        ListResult createListItem(uint64_t channelId, const model::lists::ItemInfo& item, const QString& content, uint64_t by,
                                  uint64_t* id);

        /**
         * @brief Changes an item, noting each change in its activity, and tells whoever sees the list.
         * @param threadName A new name for its comments' thread, if it has one; empty to leave it.
         */
        ListResult editListItem(uint64_t id, const services::MessageDatabase::ListEdit& edit, const QString& threadName, uint64_t by);

        /** @brief Moves an item to @p index in @p column, among what is there without it. */
        ListResult moveListItem(uint64_t id, const QString& column, int index, uint64_t by);

        /** @brief Marks one of an item's checklist entries done or not. */
        ListResult checkListItem(uint64_t id, int index, bool done, uint64_t by);

        /** @brief Gives or takes back @p userId's vote for an item. */
        ListResult voteListItem(uint64_t id, uint64_t userId, bool on, int* count = nullptr);

        /** @brief Deletes an item with its comments. */
        ListResult deleteListItem(uint64_t id);

        /** @brief An item's comments' thread, made named @p name if it has none yet. */
        ListResult listItemThread(uint64_t id, const QString& name, uint64_t by, uint64_t* threadId);

        /**
         * @brief Thread @p threadId is going: the item it held the comments of keeps on without it.
         *
         * Called before the thread is deleted, so nobody asking for the comments
         * meanwhile is handed a thread that is about to go; the next to ask makes
         * a new one.
         */
        void detachListThread(uint64_t threadId);

        /**
         * @brief Keeps a list's columns and labels. Items in a column it no longer has go to the end of its first;
         *        a label it no longer has comes off its items.
         */
        void saveListSettings(uint64_t channelId, const services::MessageDatabase::ListSettingsRecord& settings, uint64_t by);

        /** @brief A sample item of a template being applied: what the board knows of it, and its sealed words. */
        struct TemplateItem {
            model::lists::ItemInfo info;
            QString content;
        };

        /**
         * @brief Applies a template to a list: its columns and labels, as saveListSettings(), then its sample items at
         *        the ends of their columns. Nothing changes when the items would not fit in the list.
         */
        ListResult applyListTemplate(uint64_t channelId, const services::MessageDatabase::ListSettingsRecord& settings,
                                     const std::vector<TemplateItem>& items, uint64_t by);

        // --- Calendars (model/Events.h) ---

        /** @brief Keeps a new event under a new id. @return Its id; 0 when its calendar holds as many as it may. */
        uint64_t createEvent(services::MessageDatabase::EventRecord record);

        /** @brief Deletes an event with its discussion. @return false if it was gone. */
        bool removeEvent(uint64_t id);

        /** @brief What starting an event's discussion came to. */
        enum class EventThreadResult { Done, NotFound, TooMany };

        /** @brief An event's discussion thread, made named @p name in its calendar if it has none yet. */
        EventThreadResult eventThread(uint64_t id, const QString& name, uint64_t by, uint64_t* threadId);

        /** @brief Thread @p threadId is going: the event it was the discussion of keeps on without it, and its next Discuss starts anew. */
        void detachEventThread(uint64_t threadId);

        /** @brief Tells those who see a calendar what changed in it (MAGIC_EVENT_UPDATE). */
        void broadcastEvents(uint64_t channelId, const QString& change, QJsonObject payload);

        /**
         * @brief Tells those who see a calendar about an event made or changed in it.
         *
         * The channel it happens in only to those who see that channel too:
         * to the rest of the calendar's readers it is not even an id.
         */
        void broadcastEvent(const model::events::EventInfo& info);

        // --- Scheduling (model/Scheduling.h) ---

        /**
         * @brief Makes a new poll its channel's current one, under a new id, if what it replaces is what was expected.
         * @param poll The poll, its id unset.
         * @param mayReplace Whether the current poll, if there is one, may be replaced: asked with it in hand.
         * @param replaced Set to the poll it replaced; nothing for none.
         * @return Its id; 0 when the current poll may not be replaced.
         */
        uint64_t startPoll(model::scheduling::PollInfo poll, const std::function<bool(const model::scheduling::PollInfo&)>& mayReplace,
                           std::optional<model::scheduling::PollInfo>* replaced);

        /** @brief Tells those who see a scheduling channel what changed in it (MAGIC_SCHED_UPDATE). */
        void broadcastScheduling(uint64_t channelId, const QString& change, QJsonObject payload);

        /** @brief Tells those who may answer in a scheduling channel and are not in @p answered that its poll waits for them (MAGIC_SCHED_REMINDED). */
        void remindAboutPoll(uint64_t channelId, const QJsonObject& payload, const QSet<uint64_t>& answered);

        // --- Media (model/Media.h) ---

        // --- Cards: polls and forms ---

        /**
         * @brief Makes a card and sends its message to whoever sees the channel.
         * @param message Of the card's kind, its author, channel and sealed words set.
         * @param spec Its shape, already checked.
         * @param closesAt When it closes; invalid for never.
         * @return The message's id.
         */
        uint64_t createCard(Message message, const QJsonObject& spec, const QDateTime& closesAt);

        /** @brief Tells whoever sees the channel how a card stands now, without anybody's own vote. */
        void broadcastCardUpdate(uint64_t messageId, uint64_t channelId);

        // --- Rules (model/Rules.h) ---

        /** @brief Tells every logged-in client where the rules stand. */
        void broadcastRulesUpdate();

        /** @brief Sends the channel tree again to every session of one account, after what it may do changed. */
        void sendChannelStructureToUser(uint64_t userId);

        /**
         * @brief Writes the notice that a message was pinned into its channel, and sends it to everyone there.
         * @param channelId The channel.
         * @param pinner Who pinned it.
         * @param pinnerName Their name, as the notice shows it live.
         * @param messageId The message pinned.
         */
        void postPinNotice(const QString& channelId, uint64_t pinner, const QString& pinnerName, const QString& messageId);

        /**
         * @brief Deletes a message, or marks it deleted, and with it the files it named.
         * @param messageId The message to remove.
         * @param authorUserId Who is removing it, for the audit trail.
         * @param hardDelete true to remove the record, false to only flag it.
         * @param knownChannel The channel it stands in, when the caller has just read it; looked up when empty.
         * @return false if the message does not exist or the write failed.
         */
        bool deleteMessage(const QString& messageId,
                           uint64_t authorUserId,
                           bool hardDelete,
                           const QString& knownChannel = QString());

        /**
         * @brief Deals with the messages and files of a deleted account.
         *
         * See MessageDatabase::purgeAuthor and AttachmentDatabase::purgeOwner
         * for what goes and what stays under each option.
         *
         * @param userId The deleted account.
         * @param removeMessages Whether its channel messages go.
         * @param removeMetadata Whether nothing may be left that names it.
         * @param hardDelete The server's delete mode.
         * @return The channels that lost messages, whose readers must reload.
         */
        QSet<QString> purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata, bool hardDelete);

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
         * @brief Relays a typing indicator to the sessions showing the channel.
         *
         * Only those whose last MAGIC_VIEWING named it, and of those only the
         * ones that may see it: nobody shows typing anywhere else.
         *
         * @param payload Body to send, naming the channel and the typist.
         */
        void broadcastTypingStatus(const QJsonObject& payload);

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

        /** @brief Sends one client the channel tree as they see it. */
        void sendChannelStructureTo(SocketType clientSocket, SecureLayer* secureLayer, uint64_t userId);

    private:

        /** @brief A message just written in @p channel: a thread it is in comes back to the list, a forum post's counts. */
        void noteThreadActivity(uint64_t channel, uint64_t authorId);

        /** @brief A message just deleted: a forum post takes its replies with it, a reply comes off its post's count. */
        void forgetForumMessage(uint64_t id, uint64_t channel);

        /** @brief Messages just deleted: media items take their comments with them. @p channel 0 for any. */
        void forgetMediaItems(const std::vector<uint64_t>& ids, uint64_t channel);

        /** @brief Tells whoever sees its forum how a post now stands. */
        void broadcastForumState(const services::MessageDatabase::ForumPostRecord& post);

        /** @brief Tells whoever sees a list what changed in it. */
        void broadcastList(uint64_t channelId, const QString& change, QJsonObject payload);

        /** @brief Tells whoever sees a list how one of its items stands now. */
        void broadcastListItem(uint64_t itemId);

        /**
         * @brief Tells whoever sees a docs channel what changed in it.
         * @param pages The channel's pages as they were when the change is about pages that are gone by now; empty
         *        to read them.
         */
        void broadcastDocs(uint64_t channelId, const QString& change, QJsonObject payload,
                           const std::vector<model::docs::PageInfo>& pages = {});

        /** @return Whether any page of @p channelId has rows of its own, from a cache cleared when a page's rows are set. */
        bool docsNarrowed(uint64_t channelId);

        /** @brief What decides a member's rights over a docs channel's pages: the roles they hold and three permissions. */
        struct DocGrants {
            QSet<quint64> held;
            bool view = false;
            bool create = false;
            bool manage = false;
        };

        /** @return What decides what @p userId may do with the pages of @p channelId. */
        DocGrants docGrants(uint64_t channelId, uint64_t userId);

        /** @brief Forgets whether @p channelId has narrowed pages, for when its rows or its pages change. */
        void dropDocsNarrowed(uint64_t channelId);

        /** @return Who holds @p pageId now; 0 for nobody. */
        uint64_t docLockHolder(uint64_t pageId) const;

        /**
         * @return Whether this connection of this account holds @p pageId; a hold that ran out
         *         still counts while nobody else took it. @p renew starts it over if so.
         */
        bool holdsDocPage(uint64_t pageId, uint64_t userId, SocketType socket, bool renew);

        /** @brief Reference to the global server state. */
        ServerState& context;

        /** @brief Owns the Mongo connection pool. Was a file-scope global, which ran a throwing constructor before main(). */
        services::MessageDatabase msgDb;

        /** @brief Attachment blobs. After msgDb, which owns the driver instance it relies on. */
        services::AttachmentDatabase attachmentDb;

        /** @brief After msgDb, which its tree thread reads until it is joined. */
        ChannelDirectory directory_;

        /** @brief Roles and overwrites; set once the service exists. */
        services::RoleService* roles_ = nullptr;
        services::RoleMenus* roleMenus_ = nullptr;
        services::MediaAlbums* mediaAlbums_ = nullptr;
        std::function<void(const std::vector<uint64_t>&)> mediaItemsGone_;

        /** @brief Who is editing which page, until when; only in memory, so a restart lets every page go. */
        struct DocLock {
            uint64_t userId = 0;
            SocketType socket = -1;
            uint64_t channelId = 0;
            qint64 untilMs = 0;
        };
        QHash<uint64_t, DocLock> docLocks_;
        /** @brief Held around every change to a list's columns and the order of its items, one for each list. */
        utils::KeyedMutex listsMutex_;

        /** @brief Held while a calendar is counted and added to, so two at once cannot pass its limit. */
        std::mutex eventsMutex_;

        /** @brief Held while a channel's current poll is replaced, so two at once cannot both be current. */
        std::mutex pollsMutex_;

        /** @brief Held only around docLocks_, never around the database: a connection ending takes it on the reactor. */
        mutable std::mutex docLocksMutex_;
        /** @brief Held around every change to a docs channel's tree and every save, so each sees the last; one for each channel. */
        utils::KeyedMutex docsMutex_;
        /** @brief Whether each docs channel has pages with rows of their own; filled as asked, dropped when rows are set. */
        QHash<uint64_t, bool> docsNarrowed_;
        std::mutex docsNarrowedMutex_;
        /** @brief Counts every drop, so a read that began before one does not store what it found. */
        uint64_t docsNarrowedGeneration_ = 0;
        /** @brief Held around merging one forum post into another, one for each forum, so two merges there never cross. */
        utils::KeyedMutex forumMerges_;
        /** @brief Held around counting a page's comments and adding one, so no two go past a limit together. */
        std::mutex docCommentsMutex_;

        /**
         * @brief Sends a payload to the logged-in clients a predicate picks.
         * @param payload Body to send.
         * @param magic Protocol identifier.
         * @param wanted Decides by user id; null sends to everyone.
         */
        void broadcastWhere(const QJsonObject& payload, quint32 magic, const std::function<bool(uint64_t)>& wanted);

        /**
         * @brief As broadcastWhere(), deciding every recipient in one step.
         * @param decide Given every recipient's account, says which are to have it.
         */
        void broadcastToSome(const QJsonObject& payload, quint32 magic,
                             const std::function<QSet<uint64_t>(const std::vector<uint64_t>&)>& decide);

        /**
         * @brief As broadcastToSome(), each recipient with a body of its own.
         * @param decide Given every recipient's account, gives the sealed-to-be JSON of each that is to have one.
         */
        void broadcastToEach(quint32 magic, const std::function<QHash<uint64_t, QByteArray>(const std::vector<uint64_t>&)>& decide);

        /** @brief Where channels made or moved earlier in a batch are, before the cache knows: channel to category. */
        using BatchPlaces = QHash<uint64_t, uint64_t>;

        /** @return The category @p channelId is in, as far as the batch so far has put it. */
        uint64_t categoryInBatch(uint64_t channelId, const BatchPlaces& placed);

        /**
         * @brief Applies one overwrite operation.
         * @param op Operation JSON object: id or client_id, kind, roleId or userId, allow, deny.
         * @param mappings Temporary-to-real ID mapping.
         * @param placed Where channels made or moved earlier in the batch are.
         * @param clear true to remove the overwrite rather than set it.
         * @param error Output error message if the operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @return false on failure.
         */
        bool applyPermissionOp(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, const BatchPlaces& placed, bool clear,
                               QString& error, std::vector<model::AuditEntry>& done);

        /**
         * @brief Syncs a channel with its category, or gives it a copy of the category's set to hold as its own.
         * @param op Operation JSON object: id or client_id of a channel.
         * @param mappings Temporary-to-real ID mapping.
         * @param placed Where channels made or moved earlier in the batch are.
         * @param sync true to sync, false to detach.
         * @param error Output error message if the operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @return false on failure.
         */
        bool applySyncOp(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, const BatchPlaces& placed, bool sync,
                         QString& error, std::vector<model::AuditEntry>& done);

        /** @brief Converts a string operation type into a ChannelOpType enum. @return Corresponding ChannelOpType value. */
        static ChannelOpType toChannelOpType(const QString& typeStr) {
            static const QHash<QString, ChannelOpType> mapping = {
                { "create_category",        ChannelOpType::CreateCategory   },
                { "create_channel",         ChannelOpType::CreateChannel    },
                { "update_category",        ChannelOpType::UpdateItem       },
                { "update_channel",         ChannelOpType::UpdateItem       },
                { "delete_category",        ChannelOpType::DeleteItem       },
                { "delete_channel",         ChannelOpType::DeleteItem       },
                { "set_permissions",        ChannelOpType::SetPermissions   },
                { "clear_permissions",      ChannelOpType::ClearPermissions },
                { "sync_permissions",       ChannelOpType::SyncPermissions  },
                { "detach_permissions",     ChannelOpType::DetachPermissions },
                { "set_layout",             ChannelOpType::SetLayout        },
            };

            return mapping.value(typeStr, ChannelOpType::Unknown);
        }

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
         * @param done Where an audit entry goes once it has taken effect.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyCreateCategory(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error, std::vector<model::AuditEntry>& done);

        /**
         * @brief Handles creation of a channel.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyCreateChannel(const QJsonObject& op, QHash<QString, uint64_t>& mappings, BatchPlaces& placed, QString& error,
                                std::vector<model::AuditEntry>& done);

        /**
         * @brief Handles updating a channel or category.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyUpdateItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error, std::vector<model::AuditEntry>& done);

        /**
         * @brief Handles deletion of a channel or category.
         * @param op Operation JSON object.
         * @param mappings Temporary-to-real ID mapping.
         * @param error Output error message if operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyDeleteItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error, std::vector<model::AuditEntry>& done);

        /**
         * @brief Puts categories and channels in the order a layout gives, moving channels between categories.
         *
         * Who may move what is decided before the batch runs; this checks the
         * shape and that every id is real. See MessageDatabase::applyLayout().
         * A channel moved to another category keeps what applied to it, as a
         * set of its own, unless the operation's sync list names it: then it
         * follows the category it went to.
         *
         * @param op Operation JSON object: layout, an array of {category, channels}, and sync, the channels to sync.
         * @param mappings Temporary-to-real ID mapping, for items made earlier in the batch.
         * @param placed Where channels are moved to is noted here.
         * @param error Output error message if the operation fails.
         * @param done Where an audit entry goes once it has taken effect.
         * @return false on failure, with nothing moved.
         */
        bool applySetLayout(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, BatchPlaces& placed, QString& error,
                            std::vector<model::AuditEntry>& done);
    };
}
