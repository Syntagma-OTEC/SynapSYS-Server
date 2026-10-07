/**
 * @file ForumHandler.h
 * @brief Forums: their lists, posts, solutions, tags and settings.
 * @author SashexSRB
 *
 * Whoever sees a forum reads its list and its posts. A post's author, or
 * whoever manages messages there, marks the reply that solved it and changes
 * its tags; whoever manages its channels sets its guidelines and tags.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class ForumHandler
     * @brief A forum's list, its posts' details, solutions, tags and settings: MAGIC_FORUM_*.
     *
     * Posts themselves are made as messages (ChatHandler, kind "forum"); their
     * replies are their threads' messages.
     */
    class ForumHandler {
    public:
        explicit ForumHandler(ServerContext& context);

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

        /** @brief Keeps a forum's guidelines and tags. */
        void handleSettingsSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
