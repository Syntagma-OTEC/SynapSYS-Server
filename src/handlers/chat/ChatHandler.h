/**
 * @file ChatHandler.h
 * @brief Channel messages: sending, history, editing, deletion and structure.
 * @author SashexSRB
 *
 * The last of the five clusters extracted from CommandController.
 *
 * Named ChatHandler rather than MessageHandler to avoid reading as a sibling
 * of MessageController, which is a different layer - this class validates and
 * authorises requests, MessageController persists and broadcasts the results.
 *
 * Unlike DMHandler, everything here passes through the server in a form the
 * server can read: the per-channel obfuscation key is issued by the server, so
 * channel content is not end-to-end encrypted. See SECURITY.md.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/services/SearchIndex.h"

#include <QJsonArray>

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Handles channel-scoped message and structure requests. */
    class ChatHandler : public FramesOf<ChatHandler> {
    public:
        using FramesOf::FramesOf;

        // --- Messages ----------------------------------------------------------

        /** @brief Accepts a message and hands it to MessageController to store and broadcast. */
        void handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Returns a page of channel history, resolving author names in one batched lookup. */
        void handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Tells a client what arrived in each channel after the point it last read.
         *
         * The client sends its own read positions and gets back, per channel,
         * the newest message id and up to a hundred messages after the position
         * it gave. Nothing about the request is stored: where a user has read
         * up to never leaves their machine.
         */
        void handleChannelUnreadQuery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Says who may see a channel, for the member list beside it.
         *
         * Only of a channel the asker sees: whoever sees it may know who else
         * does. Answered with whichever is shorter, those who see it or those
         * who do not, or that everyone does.
         */
        void handleChannelViewers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Returns messages by id, for reply previews whose parent is not loaded.
         *
         * Up to fifty ids; the ones that do not exist come back under "missing".
         */
        void handleMessageLookup(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /** @brief Edits a message. Ownership is enforced by the database filter. */
        void handleMessageEdit(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Deletes a message, soft or hard per MSG_DELETE_MODE.
         *
         * Own messages are always deletable; deleting someone else's requires
         * outranking its author.
         */
        void handleMessageDelete(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        // --- Bulk moderation ---------------------------------------------------

        /** @brief Deletes up to 200 messages, rank-checking each one individually. */
        void handleMessageBulkDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Moves up to 200 messages to another channel, re-encoded here.
         *
         * Needs Manage Messages at both ends, and outranking the author of any
         * message that is not the mover's own.
         */
        void handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        // --- Structure and presence --------------------------------------------

        /** @brief Applies a batch of category/channel create, rename and delete operations. */
        void handleChannelUpdates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Relays a typing indicator to the rest of the channel. */
        void handleTypingStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool isTyping);

        /**
         * @brief Pins or unpins a message, for those who may pin in its channel.
         *
         * Answers on MAGIC_PIN_SET_RESPONSE; a change goes to everyone who
         * sees the channel, a pin with a notice in it, and into the audit log.
         */
        void handlePinSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Lists a channel's pinned messages, for those who see it. */
        void handlePinList(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Finds messages in the channels the asker may read.
         *
         * Answers on MAGIC_SEARCH_RESPONSE with a page of messages, newest
         * first, and how many match in all; with INDEXING and how far along
         * it is while the index is still being built at startup.
         */
        void handleSearch(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief The asker's inbox: messages that ping them, newest first, from the last 30 days.
         *
         * {pings, skipChannelIds?, olderThan?, after?}: pings is model::search::Pings bits, the skipped places
         * are those muted on the asker's device (their threads go with them), after (ms) asks only for newer
         * ones (the total is how many are new). Never their own messages, nor
         * those of anyone they blocked. Answers on MAGIC_INBOX_RESPONSE as handleSearch() does.
         */
        void handleInbox(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Adds or takes back a reaction to a channel message, for those who see the channel.
         *
         * An emoji written as text, or one of the server's emoji that is
         * still there; at most expressions::kMaxReactionsPerMessage kinds a
         * message. Answers on MAGIC_REACTION_SET_RESPONSE; a change goes to
         * everyone who sees the channel.
         */
        void handleReactionSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Takes one reaction off a message for everyone, for a moderator.
         * @param messageId The message, already checked for shape.
         * @param key The reaction.
         * @param actorId Who asks; needs Manage Messages where the message is.
         */
        void handleReactionClear(const QString& messageId, const QString& key, uint64_t actorId,
                                 SocketType clientSocket, SecureLayer* secureLayer);

    private:
        /** @return The channel a thread's messages may be found through for @p userId: none for a private one they are not in. */
        uint64_t readableParent(uint64_t userId, uint64_t channel);

        /** @brief Tells a sender which of the people their message in a private thread mentions are not let in, so were not reached. */
        void tellUnreached(SocketType clientSocket, SecureLayer* secureLayer, uint64_t threadId, const QString& sealedContent);

        /**
         * @brief Applies a batch of set_slowmode and set_lock operations, and nothing else.
         *
         * Each needs Manage Channels in a channel the actor sees, never a
         * thread. All are checked before any is applied. Answers on
         * MAGIC_CHANNEL_RESPONSE, then sends everyone their tree.
         */
        void applyModerationOps(const QJsonArray& ops, uint64_t actorId, SocketType clientSocket, SecureLayer* secureLayer);

        /**
         * @brief Sends a page of what the search index found, as handleSearch() and handleInbox() answer.
         * @param magic The response's magic.
         * @param where Where the asker may read: anything found elsewhere since is left out.
         * @param reminders The inbox's reminders of posts to confirm, each {message, at}: counted in the total.
         */
        void sendFound(SocketType clientSocket, SecureLayer* secureLayer, quint32 magic, int requestId,
                       const services::SearchIndex::Result& found, const services::SearchIndex::Query& where,
                       uint64_t userId, const QJsonArray& reminders = QJsonArray());

    public:
        static constexpr FrameSpec kFrames[] = {
            // kMaxChatContentLength characters, six bytes each escaped, ten attachments, the mentions and a reply.
            { MAGIC_CHAT_SEND,            0,                              128 * KiB,           Access::LoggedIn, on<&ChatHandler::handleChat> },
            { MAGIC_MSG_EDIT,             0,                              128 * KiB,           Access::LoggedIn, on<&ChatHandler::handleMessageEdit> },
            // Up to 200 operations: a layout of thousands of channels with every role's overwrites.
            { MAGIC_CHANNEL_UPDATE,       MAGIC_CHANNEL_RESPONSE,         kLargestRequestBody, Access::LoggedIn, on<&ChatHandler::handleChannelUpdates> },
            { MAGIC_CHANNEL_HISTORY,      0,                              kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleMessageHistoryRequest> },
            { MAGIC_CHANNEL_UNREAD_QUERY, MAGIC_CHANNEL_UNREAD_RESPONSE,  kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleChannelUnreadQuery> },
            { MAGIC_MSG_LOOKUP,           MAGIC_MSG_LOOKUP_RESPONSE,      kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleMessageLookup> },
            { MAGIC_MSG_DELETE,           0,                              kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleMessageDelete> },
            { MAGIC_MSG_BULK_DELETE,      0,                              kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleMessageBulkDelete> },
            { MAGIC_MSG_BULK_MOVE,        0,                              kAnyBody,            Access::LoggedIn, on<&ChatHandler::handleMessageBulkMove> },
            { MAGIC_PIN_SET,              MAGIC_PIN_SET_RESPONSE,         kAnyBody,            Access::LoggedIn, on<&ChatHandler::handlePinSet> },
            { MAGIC_PIN_LIST,             MAGIC_PIN_LIST_RESPONSE,        kAnyBody,            Access::LoggedIn, on<&ChatHandler::handlePinList> },
            // A resume token; a channel id; a presence; an invite pause.
            { MAGIC_CHANNEL_VIEWERS,      MAGIC_CHANNEL_VIEWERS_RESPONSE, 4 * KiB,             Access::LoggedIn, on<&ChatHandler::handleChannelViewers> },
            { MAGIC_TYPING_START,         0,                              4 * KiB,             Access::LoggedIn, on<&ChatHandler::handleTypingStatus, true> },
            { MAGIC_TYPING_STOP,          0,                              4 * KiB,             Access::LoggedIn, on<&ChatHandler::handleTypingStatus, false> },
            // A query: a few hundred characters and up to 200 channel ids.
            { MAGIC_SEARCH,               MAGIC_SEARCH_RESPONSE,          16 * KiB,            Access::LoggedIn, on<&ChatHandler::handleSearch> },
            // Which pings, and up to 500 muted places' ids.
            { MAGIC_INBOX,                MAGIC_INBOX_RESPONSE,           24 * KiB,            Access::LoggedIn, on<&ChatHandler::handleInbox> },
            // A message id and an emoji; two row ids.
            { MAGIC_REACTION_SET,         MAGIC_REACTION_SET_RESPONSE,    4 * KiB,             Access::LoggedIn, on<&ChatHandler::handleReactionSet> },
        };
    };

}
