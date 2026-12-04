/**
 * @file ThreadHandler.h
 * @brief Starts, lists, renames, deletes and follows threads.
 * @author SashexSRB
 *
 * A thread is a conversation branching off a text channel. Whoever may
 * write in the channel may start one, from one of its messages or from
 * nothing; whoever may see the channel sees its threads and may follow
 * them. Its starter or someone who manages the channel's messages renames
 * it; only the latter deletes it, with everything said in it.
 *
 * Its messages go through the channel requests like any channel's, under
 * the thread's id: ChannelDirectory knows a thread by its channel and
 * gives it the channel's permissions; it shares the channel's key.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The thread requests: MAGIC_THREAD_*. */
    class ThreadHandler : public FramesOf<ThreadHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Starts a thread in a channel, from one of its messages or from nothing. */
        void handleCreate(ClientRequest& r);

        /** @brief A page of a channel's threads, the most recently active first. */
        void handleList(ClientRequest& r);

        /** @brief Renames a thread: its starter, or someone who manages the channel's messages. */
        void handleRename(ClientRequest& r);

        /** @brief Deletes a thread and everything said in it: someone who manages the channel's messages. */
        void handleDelete(ClientRequest& r);

        /** @brief Follows a thread, or stops. */
        void handleFollow(ClientRequest& r);

        /** @brief Locks or unlocks (@p archive false), archives or brings back (true) a thread: its starter's own, or a manager's. */
        void handleMark(ClientRequest& r, bool archive);

        /** @brief Copies a thread into a new forum post, which it then points to, locked. */
        void handleToForum(ClientRequest& r);

        /** @brief Who is in a private thread: set by its starter or a manager, or left by one put in it. */
        void handleAudience(ClientRequest& r);

    private:
        /**
         * @return Why a private thread's roles and people may not be these, or nothing: roles that are there and
         *         not @everyone, accounts that are there and not its starter. Those in @p had are not looked up again.
         */
        QString checkAudience(const QVector<quint64>& roles, const QVector<quint64>& members, uint64_t starter,
                              const QVector<quint64>& had);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Ids, an offset, a flag, and a thread's name of up to a hundred characters.
            { MAGIC_THREAD_CREATE,   MAGIC_THREAD_CREATE_RESPONSE,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleCreate> },
            { MAGIC_THREAD_LIST,     MAGIC_THREAD_LIST_RESPONSE,     4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleList> },
            { MAGIC_THREAD_RENAME,   MAGIC_THREAD_RENAME_RESPONSE,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleRename> },
            { MAGIC_THREAD_DELETE,   MAGIC_THREAD_DELETE_RESPONSE,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleDelete> },
            { MAGIC_THREAD_FOLLOW,   MAGIC_THREAD_FOLLOW_RESPONSE,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleFollow> },
            { MAGIC_THREAD_LOCK,     MAGIC_THREAD_LOCK_RESPONSE,     4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleMark, false> },
            { MAGIC_THREAD_ARCHIVE,  MAGIC_THREAD_ARCHIVE_RESPONSE,  4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleMark, true> },
            { MAGIC_THREAD_TO_FORUM, MAGIC_THREAD_TO_FORUM_RESPONSE, 4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleToForum> },
            // A private thread's people: a hundred ids and five roles.
            { MAGIC_THREAD_AUDIENCE, MAGIC_THREAD_AUDIENCE_RESPONSE, 8 * KiB, Access::LoggedIn, on<&ThreadHandler::handleAudience> },
        };
    };
}
