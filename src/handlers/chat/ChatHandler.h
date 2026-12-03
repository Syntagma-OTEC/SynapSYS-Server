/** @file ChatHandler.h @brief Channel messages: sending, history, edits, deletes and moves, pins, reactions, search and the inbox. */
#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/services/SearchIndex.h"

#include <QJsonArray>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Checks and authorizes channel message requests; MessageController stores and broadcasts. Channel text is not end to end encrypted. */
    class ChatHandler : public FramesOf<ChatHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Accepts a message and hands it to MessageController to store and broadcast. */
        void handleChat(ClientRequest& r);

        /** @brief Returns a page of channel history, resolving author names in one batched lookup. */
        void handleMessageHistoryRequest(ClientRequest& r);

        /** @brief Per channel, the newest id and up to a hundred messages after the read position sent; positions are never stored. */
        void handleChannelUnreadQuery(ClientRequest& r);

        /** @brief Who may see a channel the asker sees: whichever list is shorter, or everyone. */
        void handleChannelViewers(ClientRequest& r);

        /** @brief Up to fifty messages by id, for reply previews; those not there come back under "missing". */
        void handleMessageLookup(ClientRequest& r);

        /** @brief Edits a message; the database enforces ownership. */
        void handleMessageEdit(ClientRequest& r);

        /** @brief Deletes a message, soft or hard per MSG_DELETE_MODE; someone else's only by outranking its author. */
        void handleMessageDelete(ClientRequest& r);

        /** @brief Deletes up to 200 messages, rank-checking each one. */
        void handleMessageBulkDelete(ClientRequest& r);

        /** @brief Moves up to 200 messages to another channel, re-encoded here; Manage Messages at both ends and outranking each other author. */
        void handleMessageBulkMove(ClientRequest& r);

        /** @brief Relays a typing indicator to the rest of the channel. */
        void handleTypingStatus(ClientRequest& r, bool isTyping);

        /** @brief Pins or unpins a message, for those who may pin there; the change is broadcast, noticed and audited. */
        void handlePinSet(ClientRequest& r);

        /** @brief Lists a channel's pinned messages, for those who see it. */
        void handlePinList(ClientRequest& r);

        /** @brief Finds messages where the asker may read, newest first; INDEXING with progress while the index builds. */
        void handleSearch(ClientRequest& r);

        /** @brief Messages from the last 30 days that ping the asker, never their own or those of anyone they blocked. */
        void handleInbox(ClientRequest& r);

        /** @brief Adds or takes back a reaction to a message in a channel the asker sees; within the per-message limits. */
        void handleReactionSet(ClientRequest& r);

    private:
        /** @brief Takes one reaction off a message for everyone; Manage Messages where the message is. */
        void clearReaction(ClientRequest& r, const QString& messageId, const QString& key);

        /** @return The channel a thread's messages may be found through for @p userId: none for a private one they are not in. */
        uint64_t readableParent(uint64_t userId, uint64_t channel);

        /** @brief Tells a sender which of the people their message in a private thread mentions are not let in, so were not reached. */
        void tellUnreached(SocketType clientSocket, SecureLayer* secureLayer, uint64_t threadId, const QString& sealedContent);

        /** @brief Answers a page of what the search index found, only where @p where reads; @p reminders count in the total. */
        void sendFound(ClientRequest& r, int requestId, const services::SearchIndex::Result& found,
                       const services::SearchIndex::Query& where, uint64_t userId, const QJsonArray& reminders = QJsonArray());

    public:
        static constexpr FrameSpec kFrames[] = {
            // kMaxChatContentLength characters, six bytes each escaped, ten attachments, the mentions and a reply.
            { MAGIC_CHAT_SEND,            0,                              128 * KiB,           Access::LoggedIn, on<&ChatHandler::handleChat> },
            { MAGIC_MSG_EDIT,             0,                              128 * KiB,           Access::LoggedIn, on<&ChatHandler::handleMessageEdit> },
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
