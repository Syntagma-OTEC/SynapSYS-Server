/**
 * @file ForumHandler.h
 * @brief Forums: their lists, posts, solutions, tags and settings.
 * @author SashexSRB
 *
 * Whoever sees a forum reads its list and its posts. A post's author, or
 * whoever manages its posts, marks the reply that solved it and changes its
 * tags; whoever manages its channels sets its guidelines, tags and mode. In
 * question and answer mode anyone who may write there votes on replies, not
 * their own. Whoever manages its posts locks them, closes them as
 * duplicates and merges them, each on the record.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @brief A forum's list, its posts' details, solutions, tags and settings: MAGIC_FORUM_*.
     *
     * Posts themselves are made as messages (ChatHandler, kind "forum"); their
     * replies are their threads' messages.
     */
    class ForumHandler : public FramesOf<ForumHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A page of a forum's posts, in an order, perhaps of one tag, perhaps matching words. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One post: its message, its thread, who wrote in it. */
        void handlePost(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Marks the reply that solved a post, or reopens it. */
        void handleSolve(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Gives a post other tags. */
        void handleTags(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief A forum's guidelines and tags, and how many posts it has. */
        void handleSettingsGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Keeps a forum's guidelines, tags and mode. */
        void handleSettingsSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Votes a reply of a question and answer post up, or takes the vote back. */
        void handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Locks a post against new replies, or unlocks it. */
        void handleLock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Closes a post as a duplicate of another of its forum, or reopens it. */
        void handleDuplicate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Moves a post's replies and followers into another post of its forum, and deletes it. */
        void handleMerge(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief The posts of a forum most like a title being typed. */
        void handleSimilar(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A forum, an order, a tag and words; a post and a reply, a vote or five tags; a title being typed.
            { MAGIC_FORUM_LIST,          MAGIC_FORUM_LIST_RESPONSE,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleList> },
            { MAGIC_FORUM_POST,          MAGIC_FORUM_POST_RESPONSE,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handlePost> },
            { MAGIC_FORUM_SOLVE,         MAGIC_FORUM_SOLVE_RESPONSE,         4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSolve> },
            { MAGIC_FORUM_TAGS,          MAGIC_FORUM_TAGS_RESPONSE,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleTags> },
            { MAGIC_FORUM_SETTINGS_GET,  MAGIC_FORUM_SETTINGS_GET_RESPONSE,  4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSettingsGet> },
            { MAGIC_FORUM_VOTE,          MAGIC_FORUM_VOTE_RESPONSE,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleVote> },
            { MAGIC_FORUM_LOCK,          MAGIC_FORUM_LOCK_RESPONSE,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleLock> },
            { MAGIC_FORUM_DUPLICATE,     MAGIC_FORUM_DUPLICATE_RESPONSE,     4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleDuplicate> },
            { MAGIC_FORUM_MERGE,         MAGIC_FORUM_MERGE_RESPONSE,         4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleMerge> },
            { MAGIC_FORUM_SIMILAR,       MAGIC_FORUM_SIMILAR_RESPONSE,       4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSimilar> },
            // A forum's sealed guidelines and tag names, at their longest, and its tag ids.
            { MAGIC_FORUM_SETTINGS_SAVE, MAGIC_FORUM_SETTINGS_SAVE_RESPONSE, 128 * KiB, Access::LoggedIn, on<&ForumHandler::handleSettingsSave> },
        };
    };
}
