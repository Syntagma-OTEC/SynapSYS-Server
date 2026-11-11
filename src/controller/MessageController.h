/**
 * @file MessageController.h
 * @author SashexSRB
 */

#pragma once

#include <string>
#include <QJsonObject>
#include "../network/SecureLayer.h"
#include "../network/SecureProtocol.h"
#include "../model/ServerState.h"
#include "../model/Message.h"
#include "../services/MessageDatabase.h"
#include "../services/AttachmentDatabase.h"
#include "../model/Role.h"
#include "../model/AuditEntry.h"
#include "../utils/KeyedMutex.h"

#include <QHash>
#include <QSet>
#include <functional>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>
#include <condition_variable>
#include <deque>
#include <utility>

namespace synapsys::services { class RoleService; class RoleMenus; class MediaAlbums; }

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
        SetPermissions,
        ClearPermissions,
        SyncPermissions,
        DetachPermissions,
        SetLayout,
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

        /** @brief Stops the thread that sends channel trees; see stopTreePushes(). */
        ~MessageController();

        /**
         * @brief Stops the thread that sends channel trees, after the round it is sending.
         *
         * At shutdown, once no connection can ask for one any more. Asks
         * after this are dropped. Safe to call twice.
         */
        void stopTreePushes();

        MessageController(const MessageController&) = delete;
        MessageController& operator=(const MessageController&) = delete;

        /**
         * @brief Deletes messages, and their files, whose channel is gone.
         *
         * Run once at startup. Deleting a channel deletes its messages too,
         * but not in one transaction with the channel, across two
         * databases: a server stopped between the two leaves them, and this
         * is where they go.
         */
        void purgeOrphanedMessages();

        /**
         * @brief Gives the controller the role service, once it exists.
         *
         * Channel visibility, per-channel permissions in the tree and the
         * overwrite operations all need it; nothing here works without it.
         *
         * Channels whose overwrites still wait to have their category's
         * folded in, from before channels were synced, get it here: this is
         * where both the roles and the channels are known.
         *
         * @param roles The service. Must outlive this.
         */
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

        /** @return The posts waiting; see MessageDatabase. */
        std::vector<model::posts::ScheduledPost> scheduledPosts(uint64_t channelId) { return msgDb.scheduledPosts(channelId); }
        std::vector<model::posts::ScheduledPost> scheduledGroup(uint64_t groupId) { return msgDb.scheduledGroup(groupId); }
        std::optional<model::posts::ScheduledPost> scheduledPost(uint64_t id) { return msgDb.scheduledPost(id); }
        int64_t scheduledCount(uint64_t channelId, uint64_t notGroup, uint64_t author = 0) { return msgDb.scheduledCount(channelId, notGroup, author); }
        bool saveScheduledPost(const model::posts::ScheduledPost& post, bool mustExist = false) { return msgDb.saveScheduledPost(post, mustExist); }
        bool removeScheduledPost(uint64_t id) { return msgDb.removeScheduledPost(id); }

        /** @brief Cancels the copies of one post, and lets their files go. */
        void cancelScheduledGroup(uint64_t groupId);

        /** @brief Tells whoever may post or manage posts in a channel that what waits there changed. */
        void announceScheduled(uint64_t channelId);

        /** @return Posts that ask to be confirmed; see MessageDatabase. */
        void createPostAck(uint64_t messageId, uint64_t channelId, uint64_t authorId) { msgDb.createPostAck(messageId, channelId, authorId); }
        std::optional<services::MessageDatabase::PostAck> postAck(uint64_t messageId) { return msgDb.postAck(messageId); }
        bool addPostAcker(uint64_t messageId, uint64_t userId) { return msgDb.addPostAcker(messageId, userId); }
        bool takeRemindTurn(uint64_t messageId, qint64 nowMs, qint64 everyMs) { return msgDb.takeRemindTurn(messageId, nowMs, everyMs); }
        void addPostReminders(uint64_t messageId, uint64_t channelId, const QVector<uint64_t>& userIds, qint64 atMs) {
            msgDb.addPostReminders(messageId, channelId, userIds, atMs);
        }
        std::vector<services::MessageDatabase::PostReminder> postReminders(uint64_t userId, qint64 afterMs, int limit) {
            return msgDb.postReminders(userId, afterMs, limit);
        }

        /** @brief Tells everyone who sees a post's channel how many got it now. */
        void announcePostAck(uint64_t channelId, uint64_t messageId, int count);

        /** @return The attachment store. */
        services::AttachmentDatabase& attachments() { return attachmentDb; }

        /**
         * @brief Broadcasts a plain message to all connected clients.
         * @param message Message to broadcast.
         */
        void broadcastMessage(const std::string& message);

        /**
         * @brief Tells every client that parts of the stored data went read-only (17a-3).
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
         * @param applied Filled with an audit entry, actor not set, for each
         *        operation that took effect: on failure, the ones before it.
         * @retval true Success.
         * @retval false Failure.
         */
        bool applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError,
                               std::vector<model::AuditEntry>* applied = nullptr);

        /**
         * @brief Returns the channel and category structure, unfiltered.
         *
         * For the console and for callers that will filter it themselves.
         * What a client gets is structureFor().
         *
         * @return JSON array representing the channel hierarchy.
         */
        QJsonArray returnChannelStructure();

        /** @return Whether anything was ever written in any channel. See MessageDatabase::holdsChannelContent(). */
        bool holdsChannelContent() { return msgDb.holdsChannelContent(); }

        /** @return The Rules channel, or 0 when the server has none. */
        uint64_t rulesChannelId() { return msgDb.rulesChannel(); }

        /**
         * @brief The channel tree as one user sees it.
         *
         * Only the channels they may view, each carrying the permission set
         * they hold there and the overwrites on it; a category with nothing
         * visible in it is left out, unless it has no channels at all and the
         * user manages channels or permissions, who has to see it to fill it,
         * and may view it. Keys ride along with the channels, so a
         * hidden channel's key never reaches someone who may not read it.
         *
         * @param userId The account the tree is for.
         * @return The filtered tree.
         */
        QJsonArray structureFor(uint64_t userId);

        /**
         * @brief The category a channel is in.
         * @param channelId The channel.
         * @return The category id, or 0 for an unknown channel.
         */
        uint64_t categoryOf(uint64_t channelId);

        /**
         * @brief The reflex that made a channel.
         * @return Its id; 0 for a channel nobody made for it (an ordinary one, or one taken over).
         */
        uint64_t reflexOf(uint64_t channelId);

        /** @brief Notes that a reflex made a channel, or with @p reflex 0 that it no longer holds it; the tree is read again. */
        void setReflexChannel(uint64_t channelId, uint64_t reflex);

        /**
         * @brief What kind a channel is.
         * @param channelId The channel.
         * @return Its kind; text for an unknown channel, which no check lets through anyway.
         */
        model::ChannelType channelType(uint64_t channelId);

        /**
         * @brief Whether a user's channel tree shows a category.
         *
         * As structureFor() decides it: a channel in it they may view, or,
         * when it has none at all, sight of the category itself and the
         * right to manage channels or permissions.
         *
         * @param userId The account.
         * @param categoryId The category.
         * @return true if it is in their tree.
         */
        bool showsCategory(uint64_t userId, uint64_t categoryId);

        /**
         * @brief The channels in a category, as the cache has them (no threads).
         * @param categoryId The category.
         * @return Their ids, in no particular order.
         */
        std::vector<uint64_t> channelsIn(uint64_t categoryId);

        /**
         * @brief The name of a channel or category, for an audit entry.
         * @param id The item.
         * @param isCategory True for a category.
         * @return Its name, empty if there is none.
         */
        QString itemName(uint64_t id, bool isCategory) { return msgDb.itemName(id, isCategory); }

        /**
         * @brief Tells everyone logged in the server's limits, after one changed.
         * @param limits Setting name to value.
         */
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
         * @brief The key a channel's messages are encoded under.
         * @param channelId The channel.
         * @return The key.
         * @throws std::runtime_error for a channel that does not exist or has none.
         */
        uint32_t channelKey(uint64_t channelId) { return msgDb.getChannelKey(channelId); }

        /** @brief Every channel message, by its words; kept in step with the database. */
        services::SearchIndex& searchIndex() { return msgDb.searchIndex(); }

        /** @return One message as kept; nothing for one gone or deleted. */
        std::optional<Message> message(uint64_t id) { return msgDb.messageById(id); }

        /** @name Reflexes, as kept (see ReflexEngine) */
        ///@{
        std::vector<services::MessageDatabase::ReflexRecord> reflexRecords() { return msgDb.reflexes(); }
        void saveReflexRecord(const services::MessageDatabase::ReflexRecord& r) { msgDb.saveReflex(r); }
        std::vector<services::MessageDatabase::ReflexWait> reflexWaitRecords() { return msgDb.reflexWaits(); }
        void addReflexWaitRecord(const services::MessageDatabase::ReflexWait& w) { msgDb.addReflexWait(w); }
        void removeReflexWaitRecord(uint64_t id) { msgDb.removeReflexWait(id); }
        /** @brief The rows reflexes keep beside themselves; see MessageDatabase::ReflexRow. */
        services::MessageDatabase& reflexStore() { return msgDb; }
        ///@}

        /** @brief Every channel there is. */
        std::vector<uint64_t> allChannels();

        /** @brief Every channel that is not a thread: the places access is decided for, threads go with their channel. */
        std::vector<uint64_t> topLevelChannels();

        /**
         * @brief Whether a user may view a channel.
         *
         * Answered from what was worked out before for the account, stamped
         * with the generations of the roles and the channels it was worked
         * out at: anything from before a change to either is forgotten, so
         * nothing is answered from before a change already made. See
         * RoleService::rolesGeneration(). A change to one account's held
         * roles forgets only that account's (holdersChanged()).
         *
         * @param userId The account.
         * @param channelId The channel.
         * @return true if ViewChannel is held there.
         */
        bool canView(uint64_t userId, uint64_t channelId);

        /**
         * @brief Which of @p userIds see @p channelId, a thread by its channel.
         *
         * From the same cached sets canView() reads, so asking about every
         * member at once costs a lookup each.
         */
        QSet<uint64_t> whoSees(const std::vector<uint64_t>& userIds, uint64_t channelId) { return viewersAmong(userIds, channelId); }

        /**
         * @return Whether @p userId is let into @p channelId when it is a private thread: its starter, put in it by
         *         name or by a role, or managing private threads where it is. Always for anything else. Whether
         *         they see its channel is not asked.
         */
        bool letsIn(uint64_t userId, uint64_t channelId);

        /** @return Whether @p userId is let into @p thread, as letsIn() but from the thread as read. */
        bool letsIn(uint64_t userId, const model::Thread& thread);

        /** @return Whether @p channelId is a private thread. */
        bool isPrivateThread(uint64_t channelId);

        /**
         * @brief Who sees a channel, as MAGIC_CHANNEL_VIEWERS_RESPONSE tells it: everyone, or the shorter list.
         *
         * Worked out once and kept until the roles, the channels or the
         * accounts change: after a role change every open client asks at
         * once, and they share one answer.
         *
         * @param channelId A channel or a thread.
         * @param membersAt UserDatabase::membersGeneration(), read before @p members is.
         * @param members Every account's id; only called when the answer is not kept.
         * @return {all: true}, {viewers: [...]} or {hidden: [...]}.
         */
        QJsonObject channelViewers(uint64_t channelId, uint64_t membersAt, const std::function<std::vector<uint64_t>()>& members);

        /** @return Whether @p userId sees @p channelId and may write in it: View Channel and Send Messages there. */
        bool canSendIn(uint64_t userId, uint64_t channelId);

        /**
         * @brief Everyone who sees @p channelId and may write in it, by id, lowest first.
         *
         * One answer per channel, shared by everyone asking until the roles, the channels, any
         * account's held roles or the accounts change; see canSendIn() for what each is asked.
         *
         * @param channelId The channel.
         * @param membersAt UserDatabase::membersGeneration(), read before @p members is.
         * @param members The accounts to ask about; only called when the answer is not kept.
         */
        std::shared_ptr<const std::vector<uint64_t>> writersOf(uint64_t channelId, uint64_t membersAt,
                                                               const std::function<std::vector<uint64_t>()>& members);

        /** @brief As writersOf(), everyone who sees @p channelId, whether they may write in it or not. */
        std::shared_ptr<const std::vector<uint64_t>> readersOf(uint64_t channelId, uint64_t membersAt,
                                                               const std::function<std::vector<uint64_t>()>& members);

        /**
         * @brief Sends a payload to every logged-in client that may view a channel.
         * @param payload Body to send.
         * @param magic Protocol identifier.
         * @param channelId The channel it concerns; 0 sends to everyone.
         */
        void broadcastToChannel(const QJsonObject& payload, quint32 magic, uint64_t channelId);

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
         * @brief Pins or unpins a message; see MessageDatabase::setPinned().
         * @param messageId The message.
         * @param pin true to pin, false to unpin.
         * @param by Who pins it.
         * @param channelId Set to the channel it is in.
         * @return What happened.
         */
        services::MessageDatabase::PinResult setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId);

        /** @brief A page of a channel's pinned messages, newest pin first; see MessageDatabase::pinnedMessages(). */
        std::vector<Message> pinnedMessages(const QString& channelId, int limit, const QDateTime& beforeAt,
                                            const QString& beforeId, bool* more) {
            return msgDb.pinnedMessages(channelId, limit, beforeAt, beforeId, more);
        }

        /** @return How many of a channel's messages are pinned. */
        int pinnedCount(const QString& channelId) { return msgDb.pinnedCount(channelId); }

        // --- Threads ---

        /** @return The channel a thread belongs to; 0 for a channel, or for nothing known. */
        uint64_t parentOf(uint64_t channelId);

        /** @return The channel whose permissions hold in @p channelId: its own, or for a thread its channel's. */
        uint64_t permissionsFrom(uint64_t channelId) {
            const uint64_t parent = parentOf(channelId);
            return parent != 0 ? parent : channelId;
        }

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

        /** @return The thread with @p id. */
        std::optional<model::Thread> thread(uint64_t id) { return msgDb.thread(id); }

        /**
         * @brief The threads that go when this message goes: a forum post's replies, a media item's comments.
         * @param messageId The message.
         * @param channelId The channel it is in.
         * @return Those threads; none for any other message.
         */
        std::vector<model::Thread> threadsGoingWith(uint64_t messageId, uint64_t channelId);

        /** @brief Whether anyone but @p author wrote in these threads; see MessageDatabase::othersWroteIn(). */
        bool othersWroteIn(const std::vector<model::Thread>& threads, uint64_t author);

        /** @brief Everyone with a message standing in a thread; see MessageDatabase::authorsIn(). */
        std::vector<uint64_t> authorsIn(uint64_t threadId) { return msgDb.authorsIn(threadId); }

        /** @brief A page of a channel's threads; see MessageDatabase::threadsOf(). */
        std::vector<model::Thread> threadsOf(uint64_t channelId, int offset, int limit, bool* more, uint64_t viewer);

        /** @return How many private threads @p userId started in @p channelId that are not archived. */
        int64_t activePrivateThreadsOf(uint64_t channelId, uint64_t userId) { return msgDb.activePrivateThreadsOf(channelId, userId); }

        /** @brief Some of a channel's threads by id; see MessageDatabase::threadsByIds(). */
        std::vector<model::Thread> threadsByIds(uint64_t channelId, const std::vector<uint64_t>& ids) {
            return msgDb.threadsByIds(channelId, ids);
        }

        /** @return Whether the thread was there to rename. */
        bool renameThread(uint64_t id, const QString& name) { return msgDb.renameThread(id, name); }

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

        /** @return The thread after @p userId follows it, or stops. */
        std::optional<model::Thread> setFollowing(uint64_t id, uint64_t userId, bool on) { return msgDb.setFollowing(id, userId, on); }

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

        /** @brief The answer to who sees a private thread: those of @p memberIds let in. */
        QJsonObject privateThreadViewers(uint64_t threadId, const std::vector<uint64_t>& memberIds);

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

        /** @return The forum post with @p id; nothing for a message that is not one. */
        std::optional<services::MessageDatabase::ForumPostRecord> forumPost(uint64_t id) { return msgDb.forumPost(id); }

        /** @return The forum post whose replies are thread @p threadId; nothing for any other thread. */
        std::optional<services::MessageDatabase::ForumPostRecord> forumPostByThread(uint64_t threadId) { return msgDb.forumPostByThread(threadId); }

        /** @return Each of @p ids that is a forum post, with its state; see MessageDatabase::forumStates(). */
        QHash<uint64_t, QJsonObject> forumStates(const std::vector<uint64_t>& ids) { return msgDb.forumStates(ids); }

        /** @brief A page of a forum's posts; see MessageDatabase::forumList(). */
        std::vector<uint64_t> forumList(uint64_t channelId, model::forum::Sort sort, const QString& tag,
                                        const std::optional<std::vector<uint64_t>>& among, int offset, int limit, bool* more) {
            return msgDb.forumList(channelId, sort, tag, among, offset, limit, more);
        }

        /** @return How many posts a forum has, and how many are solved. */
        std::pair<int64_t, int64_t> forumCounts(uint64_t channelId) { return msgDb.forumCounts(channelId); }

        /** @brief Marks what solved a post, or reopens it, and tells whoever sees the forum. */
        bool setForumSolution(uint64_t postId, uint64_t solutionId, uint64_t solvedBy);

        /** @brief Gives a post tags, and tells whoever sees the forum. */
        bool setForumTags(uint64_t postId, const QStringList& tags);

        /** @return A forum's guidelines and tags; nothing for one never set. */
        std::optional<services::MessageDatabase::ForumSettingsRecord> forumSettings(uint64_t channelId) {
            return msgDb.forumSettings(channelId);
        }

        /** @brief Keeps a forum's guidelines, tags and mode, and tells whoever sees it to ask again. */
        void saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, bool qa, uint64_t by);

        /** @return Whether a forum is in question and answer mode. */
        bool forumQa(uint64_t channelId);

        /** @brief Locks or unlocks a post, closes it as a duplicate or reopens it; see MessageDatabase::setForumLock(). */
        bool setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf);

        /** @brief A vote given or taken back, and those who see the forum told the count. */
        std::optional<int> setForumVote(const services::MessageDatabase::ForumPostRecord& post, uint64_t replyId, uint64_t voter, bool on);

        /** @return The votes on these replies; see MessageDatabase::forumVotes(). */
        QHash<uint64_t, services::MessageDatabase::AnswerVotes> forumVotes(const std::vector<uint64_t>& replyIds, uint64_t viewer) {
            return msgDb.forumVotes(replyIds, viewer);
        }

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

        /** @return Who wrote in a post; see MessageDatabase::forumParticipants(). */
        std::vector<uint64_t> forumParticipants(uint64_t threadId, uint64_t authorId, int max) {
            return msgDb.forumParticipants(threadId, authorId, max);
        }

        /** @brief Tells whoever sees its forum how a post now stands. */
        void broadcastForumUpdate(uint64_t postId);

        /** @return The forums: channels, not threads, of that kind. */
        std::vector<uint64_t> forumChannels();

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

        /** @brief Sets the pages a page links to; see MessageDatabase::setDocPageLinks(). */
        void setDocLinks(uint64_t pageId, const QVector<quint64>& links) { msgDb.setDocPageLinks(pageId, links); }

        /** @return A docs channel's templates; see MessageDatabase::docTemplates(). */
        std::vector<model::docs::Template> docTemplates(uint64_t channelId) { return msgDb.docTemplates(channelId); }

        /** @return The channel a template is in; 0 for none. */
        uint64_t docTemplateChannel(uint64_t id) { return msgDb.docTemplateChannel(id); }

        /** @return Whether a template was kept, as a new one with @p id; see MessageDatabase::addDocTemplate(). */
        bool addDocTemplate(uint64_t id, uint64_t channelId, const QString& title, const QString& content, uint64_t by) {
            return msgDb.addDocTemplate(id, channelId, title, content, by);
        }

        /** @return Whether there was such a template, now gone. */
        bool removeDocTemplate(uint64_t id) { return msgDb.removeDocTemplate(id); }

        /** @brief How adding a comment to a page went. */
        enum class CommentResult {
            Done,
            NotFound,      ///< The thread replied to is not on that page, or is resolved.
            ThreadLimit,   ///< The page has model::docs::kMaxOpenThreads open already.
            ReplyLimit,    ///< The thread has model::docs::kMaxReplies already.
            SizeLimit,     ///< The page's comments hold model::docs::kMaxCommentBytesPerPage already.
        };

        /** @return A page of a page's comments; see MessageDatabase::docComments(). */
        std::vector<model::docs::Comment> docComments(uint64_t pageId, uint64_t afterThread, qsizetype maxBytes, bool* more,
                                                      uint64_t* last) {
            return msgDb.docComments(pageId, afterThread, maxBytes, more, last);
        }

        /** @return Who replied in a thread, each once. */
        std::vector<uint64_t> docReplyAuthors(uint64_t threadId) { return msgDb.docReplyAuthors(threadId); }

        /** @return One comment, without its words. */
        std::optional<model::docs::Comment> docComment(uint64_t id) { return msgDb.docComment(id); }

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

        /** @return The channel page @p id is in; 0 for no page. */
        uint64_t docPageChannel(uint64_t id) { return msgDb.docPageChannel(id); }

        /** @brief A page of a page's history; see MessageDatabase::docVersions(). */
        std::vector<model::docs::VersionInfo> docVersions(uint64_t pageId, int offset, int limit, bool* more, int64_t* total) {
            return msgDb.docVersions(pageId, offset, limit, more, total);
        }

        /** @return One version of a page; see MessageDatabase::docVersion(). */
        std::optional<services::MessageDatabase::DocVersionRecord> docVersion(uint64_t pageId, int version) {
            return msgDb.docVersion(pageId, version);
        }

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

        /**
         * @brief Keeps a page's new version, from the connection holding it, and tells whoever sees the channel.
         * @param version Set to the new version.
         */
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

        /** @return A list's settings; see MessageDatabase::listSettings(). */
        std::optional<services::MessageDatabase::ListSettingsRecord> listSettings(uint64_t channelId) {
            return msgDb.listSettings(channelId);
        }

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

        /** @return The server's list templates; see MessageDatabase::listTemplates(). */
        std::vector<services::MessageDatabase::ListTemplateRecord> listTemplates() { return msgDb.listTemplates(); }

        /** @return One list template. */
        std::optional<services::MessageDatabase::ListTemplateRecord> listTemplate(uint64_t id) { return msgDb.listTemplate(id); }

        /** @return Whether a template was kept; see MessageDatabase::addListTemplate(). */
        bool addListTemplate(const services::MessageDatabase::ListTemplateRecord& record) { return msgDb.addListTemplate(record); }

        /** @return Whether there was one to remove. */
        bool removeListTemplate(uint64_t id) { return msgDb.removeListTemplate(id); }

        /** @return The lists: channels, not threads, of that kind. */
        std::vector<uint64_t> listChannels();

        // --- Calendars (model/Events.h) ---

        /** @brief See MessageDatabase::eventsBetween(). */
        std::vector<model::events::EventInfo> eventsBetween(uint64_t channelId, qint64 fromMs, qint64 toMs,
                                                            int limit = model::events::kMaxEvents);

        /** @brief See MessageDatabase::event(). */
        std::optional<services::MessageDatabase::EventRecord> event(uint64_t id);

        /** @brief Keeps a new event under a new id. @return Its id; 0 when its calendar holds as many as it may. */
        uint64_t createEvent(services::MessageDatabase::EventRecord record);

        /** @brief See MessageDatabase::editEvent(). */
        bool editEvent(const services::MessageDatabase::EventRecord& record);

        /** @brief Deletes an event with its discussion. @return false if it was gone. */
        bool removeEvent(uint64_t id);

        /** @brief What starting an event's discussion came to. */
        enum class EventThreadResult { Done, NotFound, TooMany };

        /** @brief An event's discussion thread, made named @p name in its calendar if it has none yet. */
        EventThreadResult eventThread(uint64_t id, const QString& name, uint64_t by, uint64_t* threadId);

        /** @brief Thread @p threadId is going: the event it was the discussion of keeps on without it, and its next Discuss starts anew. */
        void detachEventThread(uint64_t threadId);

        /** @brief See MessageDatabase::rsvpCounts(). */
        std::vector<services::MessageDatabase::RsvpCount> rsvpCounts(const std::vector<uint64_t>& eventIds, qint64 fromMs, qint64 toMs);

        /** @brief See MessageDatabase::rsvpsBy(). */
        std::vector<services::MessageDatabase::RsvpRecord> rsvpsBy(uint64_t userId, const std::vector<uint64_t>& eventIds,
                                                                    qint64 fromMs, qint64 toMs);

        /** @brief See MessageDatabase::rsvpsOf(). */
        std::vector<services::MessageDatabase::RsvpRecord> rsvpsOf(uint64_t eventId, qint64 occurrence, int offset, int limit,
                                                                    bool withAnswers, int* total);

        /** @brief See MessageDatabase::setRsvp(). */
        void setRsvp(uint64_t eventId, uint64_t channelId, qint64 occurrence, uint64_t userId, const QString& status,
                     const QJsonArray& answers);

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

        /** @brief See MessageDatabase::currentPoll(). */
        std::optional<model::scheduling::PollInfo> currentPoll(uint64_t channelId);

        /** @brief See MessageDatabase::poll(). */
        std::optional<model::scheduling::PollInfo> poll(uint64_t id);

        /**
         * @brief Makes a new poll its channel's current one, under a new id, if what it replaces is what was expected.
         * @param poll The poll, its id unset.
         * @param mayReplace Whether the current poll, if there is one, may be replaced: asked with it in hand.
         * @param replaced Set to the poll it replaced; nothing for none.
         * @return Its id; 0 when the current poll may not be replaced.
         */
        uint64_t startPoll(model::scheduling::PollInfo poll, const std::function<bool(const model::scheduling::PollInfo&)>& mayReplace,
                           std::optional<model::scheduling::PollInfo>* replaced);

        /** @brief See MessageDatabase::closePoll(). */
        bool closePoll(uint64_t id);

        /** @brief See MessageDatabase::markPollReminded(). */
        bool markPollReminded(uint64_t id, qint64 nowMs, qint64 everyMs);

        /** @brief See MessageDatabase::pastPolls(). */
        std::vector<model::scheduling::PastPoll> pastPolls(uint64_t channelId);

        /** @brief See MessageDatabase::pollAnswers(). */
        std::vector<services::MessageDatabase::PollAnswer> pollAnswers(uint64_t pollId);

        /** @brief See MessageDatabase::setPollAnswer(). */
        void setPollAnswer(uint64_t pollId, uint64_t channelId, uint64_t userId, const QByteArray& free);

        /** @brief Tells those who see a scheduling channel what changed in it (MAGIC_SCHED_UPDATE). */
        void broadcastScheduling(uint64_t channelId, const QString& change, QJsonObject payload);

        /** @brief Tells those who may answer in a scheduling channel and are not in @p answered that its poll waits for them (MAGIC_SCHED_REMINDED). */
        void remindAboutPoll(uint64_t channelId, const QJsonObject& payload, const QSet<uint64_t>& answered);

        // --- Media (model/Media.h) ---

        /** @brief A page of a media channel's gallery; see MessageDatabase::mediaItems(). */
        std::vector<Message> mediaItems(uint64_t channelId, const QString& kind, uint64_t before, int limit, bool& more);

        /** @return The media channels: channels, not threads, of that kind. */
        std::vector<uint64_t> mediaChannels();

        // --- Cards: polls and forms ---

        /**
         * @brief Makes a card and sends its message to whoever sees the channel.
         * @param message Of the card's kind, its author, channel and sealed words set.
         * @param spec Its shape, already checked.
         * @param closesAt When it closes; invalid for never.
         * @return The message's id.
         */
        uint64_t createCard(Message message, const QJsonObject& spec, const QDateTime& closesAt);

        /** @return The card of a message. */
        std::optional<services::MessageDatabase::CardRecord> card(uint64_t id) { return msgDb.card(id); }

        /** @brief The state of each card; see MessageDatabase::cardStates(). */
        QHash<uint64_t, QJsonObject> cardStates(const std::vector<uint64_t>& ids, uint64_t viewer) {
            return msgDb.cardStates(ids, viewer);
        }

        /** @brief See MessageDatabase::vote(). */
        services::MessageDatabase::CardAnswer vote(uint64_t id, uint64_t userId, const QVector<int>& picks) {
            return msgDb.vote(id, userId, picks);
        }

        /** @brief See MessageDatabase::submit(). */
        services::MessageDatabase::CardAnswer submit(uint64_t id, uint64_t userId, const QJsonArray& answers) {
            return msgDb.submit(id, userId, answers);
        }

        /** @brief See MessageDatabase::closeCard(). */
        bool closeCard(uint64_t id) { return msgDb.closeCard(id); }

        /** @brief See MessageDatabase::answersBy(). */
        std::optional<QJsonArray> answersBy(uint64_t id, uint64_t userId) { return msgDb.answersBy(id, userId); }

        /** @brief See MessageDatabase::responsesTo(). */
        QJsonArray responsesTo(uint64_t id, int offset, int limit, bool* more) { return msgDb.responsesTo(id, offset, limit, more); }

        /** @brief Tells whoever sees the channel how a card stands now, without anybody's own vote. */
        void broadcastCardUpdate(uint64_t messageId, uint64_t channelId);

        // --- Rules (model/Rules.h) ---

        /** @brief Where the rules stand: their channel, version, and the version members must have agreed to. */
        struct RulesState { uint64_t channel = 0; int version = 0; int required = 0; };
        RulesState rulesState();

        /**
         * @return Whether @p userId may not write until they agree to the rules:
         *         there is a version to agree to, they can read it, have not agreed
         *         to it, and neither own the server nor manage its channels.
         */
        bool mustAgreeToRules(uint64_t userId);

        /** @return @p permissions as they stand for @p userId: without what writes, while they must agree to the rules. */
        quint64 gatedByRules(uint64_t userId, quint64 permissions);

        /** @return The rules as kept; nothing until first saved. */
        std::optional<services::MessageDatabase::RulesRecord> rules() { return msgDb.rules(); }

        /** @brief Saves a new version; see MessageDatabase::saveRules(). */
        services::MessageDatabase::RulesRecord saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree);

        /** @brief Notes that @p userId agreed to @p version. */
        void agreeToRules(uint64_t userId, int version);

        /** @return The version @p userId last agreed to; 0 for none. */
        int agreedVersion(uint64_t userId);

        /** @return How many have agreed to the version that last asked. */
        int agreedCount();

        /** @brief Forgets an account's agreement: the account is gone. */
        void forgetRuleAgreement(uint64_t userId);

        /** @brief Tells every logged-in client where the rules stand. */
        void broadcastRulesUpdate();

        /** @brief Sends the channel tree again to every session of one account, after what it may do changed. */
        void sendChannelStructureToUser(uint64_t userId);

        /** @brief See MessageDatabase::postArchive(). */
        QJsonArray postArchive(uint64_t channelId) { return msgDb.postArchive(channelId); }

        /** @brief Adds or takes back a reaction; see MessageDatabase::setReaction(). */
        services::MessageDatabase::ReactionResult setReaction(const QString& messageId, const QString& key, uint64_t userId,
                                                              bool on, int maxKinds, int maxOwn, QString* channelId) {
            return msgDb.setReaction(messageId, key, userId, on, maxKinds, maxOwn, channelId);
        }

        /** @brief Takes a reaction off a message for everyone; see MessageDatabase::clearReaction(). */
        services::MessageDatabase::ReactionResult clearReaction(const QString& messageId, const QString& key, QString* channelId) {
            return msgDb.clearReaction(messageId, key, channelId);
        }

        /** @brief Takes every reaction with @p key off every message. */
        void removeReactionKey(const QString& key) { msgDb.removeReactionKey(key); }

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
         * @brief Looks up who wrote a message, for authorisation checks.
         * @param messageId The message to look up.
         * @return The author's user id, or 0 if there is no such message.
         */
        uint64_t getMessageAuthorUserId(const QString& messageId);

        /** @return What a message is; see MessageDatabase::getMessageKind(). */
        QString getMessageKind(const QString& messageId);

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
         * @brief Sends every logged-in client the channel tree as they see it.
         *
         * Called after a channel batch succeeds and after any role or
         * overwrite change, since either can change who sees what. Each
         * client gets its own tree; see structureFor().
         *
         * Sent from a thread of its own, kTreeFoldMs after the first ask, so
         * the caller is not held while every client's tree is built, and the
         * asks that come meanwhile fold into the same round: a burst of
         * changes costs a round or two, not one each.
         */
        void broadcastChannelStructure();

        /**
         * @brief Sends one client the channel tree as they see it.
         * @param clientSocket The connection.
         * @param secureLayer Its session crypto.
         * @param userId The account on it.
         */
        void sendChannelStructureTo(SocketType clientSocket, SecureLayer* secureLayer, uint64_t userId);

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

    /** @brief channelExists(), or a channel or thread document there whose seal fails: not served, but not gone. */
    bool channelDocumentExists(uint64_t channelId);

        /**
         * @brief Moves several messages into one channel.
         * @param items Message id and current channel id, per message.
         * @param targetChannelId Where they should end up.
         * @return The ids that were actually moved.
         */
        std::vector<QString> bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId);

    private:
        /**
         * @brief The whole channel tree, unfiltered, from memory.
         *
         * Read from the database when the structure has changed since the
         * last read; see refreshChannelCache().
         */
        QJsonArray wholeTree();

        /**
         * @brief What a member's tree is filtered by.
         *
         * The roles they hold, ownership included, whether the rules hold them
         * back, and who they are when a target says something about them as a
         * member: two members with the same key see the same tree.
         */
        QString treeKey(uint64_t userId);

        /** @brief @p whole as @p userId sees it, without threads; see structureFor(). */
        QJsonArray filteredTree(const QJsonArray& whole, uint64_t userId);

        /** @brief @p tree with @p threads under their channels; one in a channel it does not show is left out. */
        static QJsonArray withThreads(QJsonArray tree, const std::vector<model::Thread>& threads);

        /** @brief Channels whose threads are kept in their own place: forums, lists and media. */
        std::vector<uint64_t> threadsApart();

        /** @brief Sends every logged-in client its tree, once; see broadcastChannelStructure(). */
        void pushTreesNow();

        /** @brief The tree thread: waits for an ask, lets more gather for kTreeFoldMs, sends a round. */
        void runTreePushes();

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

        /** @brief Roles and overwrites; set once the service exists. */
        services::RoleService* roles_ = nullptr;
        services::RoleMenus* roleMenus_ = nullptr;
        services::MediaAlbums* mediaAlbums_ = nullptr;
        std::function<void(const std::vector<uint64_t>&)> mediaItemsGone_;

        /**
         * @brief Every channel with its category and kind, so permission checks never read Mongo.
         *
         * Rebuilt from the database whenever the structure changes, which
         * only ever happens through this class.
         */
        QHash<uint64_t, services::MessageDatabase::ChannelPlace> channels_;
        std::mutex channelCacheMutex_;

        /** @brief Which reflex made each channel it did, for the tree and for refusing what only that reflex may change; under channelCacheMutex_. */
        QHash<uint64_t, uint64_t> reflexMade_;

        /**
         * @brief Held across a reload's read and its swap, and across a thread's
         *        write and its entry, so a slower reload never installs a picture
         *        older than one already in place. Taken before channelCacheMutex_.
         */
        std::mutex channelRefreshMutex_;

        /**
         * @brief See channelViewers(): an answer and the generations it was worked out at.
         *
         * Kept as the ids it lists as well as the JSON, so one member's role
         * change patches it (holdersAt) instead of starting it over.
         */
        struct ViewerAnswer {
            uint64_t rolesAt = 0;
            uint64_t channelsAt = 0;
            uint64_t membersAt = 0;
            uint64_t holdersAt = 0;        ///< holdersAt_ when it was last brought up to date.
            bool listsViewers = false;     ///< listed are those who see it; else those who do not.
            QSet<uint64_t> listed;
            QJsonObject answer;
        };
        QHash<uint64_t, ViewerAnswer> viewerAnswers_;
        std::mutex viewerAnswersMutex_;

        /** @brief See writersOf(): an answer and the generations it was worked out at. */
        struct WriterAnswer {
            uint64_t rolesAt = 0;
            uint64_t channelsAt = 0;
            uint64_t membersAt = 0;
            uint64_t holdersAt = 0;
            std::shared_ptr<const std::vector<uint64_t>> ids;
        };
        QHash<uint64_t, WriterAnswer> writerAnswers_;
        QHash<uint64_t, WriterAnswer> readerAnswers_;   ///< As writerAnswers_, for readersOf().
        std::mutex writerAnswersMutex_;

        /** @brief The JSON for an answer: {all: true}, {viewers: [...]} or {hidden: [...]}. */
        static QJsonObject viewersJson(const ViewerAnswer& answer);

        /** @brief Moved on, under channelCacheMutex_, with every change to the channels (threads apart) in channels_. */
        std::atomic<uint64_t> channelsGeneration_{0};

        /**
         * @brief Whether one account sees each channel asked about, threads apart,
         *        and the generations that was worked out at; see canView().
         *
         * Filled a channel at a time, as broadcasts ask: a first broadcast
         * costs what checking each recipient did, the ones after it a lookup.
         */
        struct VisibleChannels {
            uint64_t roles = 0;
            uint64_t channels = 0;
            QHash<uint64_t, bool> sees;
        };
        QHash<uint64_t, VisibleChannels> visible_;

        /**
         * @brief Guards visible_ and the record of held-role changes below.
         *
         * Lock order: RoleService's writers' lock, then this (holdersChanged());
         * never held while RoleService or viewerAnswersMutex_ is asked for anything.
         */
        std::mutex visibleMutex_;

        /** @brief How many single accounts' held roles have changed so far. */
        uint64_t holdersAt_ = 0;

        /** @brief Per account, holdersAt_ as of its last change; what visible_ was worked out at is checked against it. */
        QHash<uint64_t, uint64_t> holderChangedAt_;

        /** @brief The latest changes, as (holdersAt_, account), oldest first; at most kHolderLog. */
        std::deque<std::pair<uint64_t, uint64_t>> holderLog_;

        /** @brief Changes remembered for patching viewer answers; an answer older than these starts over. */
        static constexpr std::size_t kHolderLog = 4096;

        /**
         * @brief Told by RoleService that one account's held roles changed and nothing else did.
         *
         * Forgets only what was worked out for that account. Viewer answers
         * are patched for it when next asked for.
         */
        void holdersChanged(uint64_t userId);

        /** @brief Whether @p userId sees channel @p from, in category @p category, worked out now. */
        bool seesNow(uint64_t userId, uint64_t from, uint64_t category);

        /** @return Whether @p userId is in @p audience, a private thread's of channel @p parent, or manages private threads there. */
        bool admits(uint64_t userId, const services::MessageDatabase::ThreadAudience& audience, uint64_t parent, uint64_t category);

        /** @return A private thread's audience, with its channel and that channel's category; null for anything else. */
        std::shared_ptr<const services::MessageDatabase::ThreadAudience> audienceOf(uint64_t channelId, uint64_t* parent = nullptr,
                                                                                   uint64_t* category = nullptr);

        /**
         * @brief Notes what was worked out, unless anything it depends on changed since.
         * @param rolesAt RoleService::rolesGeneration() before it was worked out.
         * @param channelsAt channelsGeneration_ likewise.
         * @param holderAt holderChangedAt_ for @p userId likewise.
         */
        void rememberSeen(uint64_t userId, uint64_t from, bool sees, uint64_t rolesAt, uint64_t channelsAt, uint64_t holderAt);

        /**
         * @brief The whole tree as last read, while treeKnown_; see wholeTree().
         *
         * treeGeneration_ moves on with every change, so a read that raced
         * one is not kept.
         */
        QJsonArray tree_;
        bool treeKnown_ = false;
        uint64_t treeGeneration_ = 0;
        std::mutex treeMutex_;

        /** @brief Whether a round of trees is wanted, and whether the tree thread is to stop; see broadcastChannelStructure(). */
        bool treesWanted_ = false;
        bool treesStop_ = false;
        std::mutex treesMutex_;
        std::condition_variable treesAsked_;

        /** @brief How long asks gather before a round of trees goes out. */
        static constexpr int kTreeFoldMs = 100;

        /** @brief Sends the trees; started last in the constructor, joined in the destructor. */
        std::thread treePusher_;

        /** @brief Where the rules stand, and who agreed to what; kept with the database. */
        RulesState rules_;
        QHash<uint64_t, int> agreed_;
        std::mutex rulesMutex_;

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

        /** @brief Reads the rules and the agreements, at start. */
        void loadRules();

        /** @brief Reloads channels_ from the database. */
        void refreshChannelCache();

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

        /** @return Whether @p userId manages private threads in @p parent, a channel in @p category; remembered with canView()'s. */
        bool managesPrivateThreads(uint64_t userId, uint64_t parent, uint64_t category);

        /** @return Which of @p userIds see @p channelId, from their sets of channels; see canView(). */
        QSet<uint64_t> viewersAmong(const std::vector<uint64_t>& userIds, uint64_t channelId);

        /**
         * @brief Where channels made or moved earlier in a batch are, before the cache knows: channel to category.
         */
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
