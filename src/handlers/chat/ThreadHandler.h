/**
 * @file ThreadHandler.h
 * @brief Starts, lists, renames, deletes and follows threads.
 * @author SashexSRB
 *
 * Its messages go through the channel requests under the thread's id, with the channel's permissions and key.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief The thread requests: Magic::Thread*. */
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
        /** @return Why a private thread's roles and people may not be these, or nothing; @p had: not looked up again. */
        QString checkAudience(const QVector<quint64>& roles, const QVector<quint64>& members, uint64_t starter,
                              const QVector<quint64>& had);

    public:
        static constexpr FrameSpec kFrames[] = {
            // Ids, an offset, a flag, and a thread's name of up to a hundred characters.
            { Magic::ThreadCreate,   Magic::ThreadCreateResponse,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleCreate> },
            { Magic::ThreadList,     Magic::ThreadListResponse,     4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleList> },
            { Magic::ThreadRename,   Magic::ThreadRenameResponse,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleRename> },
            { Magic::ThreadDelete,   Magic::ThreadDeleteResponse,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleDelete> },
            { Magic::ThreadFollow,   Magic::ThreadFollowResponse,   4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleFollow> },
            { Magic::ThreadLock,     Magic::ThreadLockResponse,     4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleMark, false> },
            { Magic::ThreadArchive,  Magic::ThreadArchiveResponse,  4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleMark, true> },
            { Magic::ThreadToForum, Magic::ThreadToForumResponse, 4 * KiB, Access::LoggedIn, on<&ThreadHandler::handleToForum> },
            // A private thread's people: a hundred ids and five roles.
            { Magic::ThreadAudience, Magic::ThreadAudienceResponse, 8 * KiB, Access::LoggedIn, on<&ThreadHandler::handleAudience> },
        };
    };
}
