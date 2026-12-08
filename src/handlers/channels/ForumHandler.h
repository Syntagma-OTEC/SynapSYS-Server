/**
 * @file ForumHandler.h
 * @brief Forums: their lists, posts, solutions, tags and settings.
 * @author SashexSRB
 *
 * A post's author or its managers solve and tag it; only managers lock, close as duplicate and merge, on the record.
 * Manage Channels sets guidelines, tags and mode.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A forum's list, its posts' details, solutions, tags and settings; posts are made as messages (ChatHandler). */
    class ForumHandler : public FramesOf<ForumHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief A page of a forum's posts, in an order, perhaps of one tag, perhaps matching words. */
        void handleList(ClientRequest& r);

        /** @brief One post: its message, its thread, who wrote in it. */
        void handlePost(ClientRequest& r);

        /** @brief Marks the reply that solved a post, or reopens it. */
        void handleSolve(ClientRequest& r);

        /** @brief Gives a post other tags. */
        void handleTags(ClientRequest& r);

        /** @brief A forum's guidelines and tags, and how many posts it has. */
        void handleSettingsGet(ClientRequest& r);

        /** @brief Keeps a forum's guidelines, tags and mode. */
        void handleSettingsSave(ClientRequest& r);

        /** @brief Votes a reply of a question and answer post up, or takes the vote back. */
        void handleVote(ClientRequest& r);

        /** @brief Locks a post against new replies, or unlocks it. */
        void handleLock(ClientRequest& r);

        /** @brief Closes a post as a duplicate of another of its forum, or reopens it. */
        void handleDuplicate(ClientRequest& r);

        /** @brief Moves a post's replies and followers into another post of its forum, and deletes it. */
        void handleMerge(ClientRequest& r);

        /** @brief The posts of a forum most like a title being typed. */
        void handleSimilar(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A forum, an order, a tag and words; a post and a reply, a vote or five tags; a title being typed.
            { Magic::ForumList,          Magic::ForumListResponse,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleList> },
            { Magic::ForumPost,          Magic::ForumPostResponse,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handlePost> },
            { Magic::ForumSolve,         Magic::ForumSolveResponse,         4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSolve> },
            { Magic::ForumTags,          Magic::ForumTagsResponse,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleTags> },
            { Magic::ForumSettingsGet,  Magic::ForumSettingsGetResponse,  4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSettingsGet> },
            { Magic::ForumVote,          Magic::ForumVoteResponse,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleVote> },
            { Magic::ForumLock,          Magic::ForumLockResponse,          4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleLock> },
            { Magic::ForumDuplicate,     Magic::ForumDuplicateResponse,     4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleDuplicate> },
            { Magic::ForumMerge,         Magic::ForumMergeResponse,         4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleMerge> },
            { Magic::ForumSimilar,       Magic::ForumSimilarResponse,       4 * KiB,   Access::LoggedIn, on<&ForumHandler::handleSimilar> },
            // A forum's sealed guidelines and tag names, at their longest, and its tag ids.
            { Magic::ForumSettingsSave, Magic::ForumSettingsSaveResponse, 128 * KiB, Access::LoggedIn, on<&ForumHandler::handleSettingsSave> },
        };
    };
}
