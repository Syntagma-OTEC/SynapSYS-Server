/**
 * @file PresenceController.h
 * @author SashexSRB
 */

#pragma once

#include <QObject>
#include <QThread>
#include <mutex>
#include "MessageController.h"
#include "../model/User.h"
#include "../services/UserDatabase.h"
#include "../model/ServerState.h"

using synapsys::services::UserDatabase;
using ServerState = synapsys::model::ServerState;
using synapsys::controller::MessageController;
using synapsys::model::User;

namespace synapsys::controller {
    /**
     * @class PresenceController
     * @brief Tracks user connections and broadcasts active user lists.
     *
     * Integrates with ServerState, MessageHandler, and UserDatabase to keep track of
     * currently connected users and notify interested components via Qt signals.
     */
    class PresenceController : public QObject {
        Q_OBJECT

    public:
        /**
         * @brief Constructs a PresenceController.
         * @param ctx Reference to global ServerState.
         * @param handler Pointer to MessageController for sending presence updates.
         * @param userDb Pointer to UserDatabase for user info lookups.
         * @param parent Optional QObject parent.
         */
        explicit PresenceController(ServerState& ctx, MessageController* handler, UserDatabase* userDb, QObject* parent = nullptr);

        /**
         * @brief Moves this object to a worker thread for asynchronous broadcasts.
         * @param thread QThread to run this object in.
         */
        void moveToWorkerThread(QThread* thread);

        /**
         * @brief Call when a user connects to the server.
         * @param user The connected User object.
         *
         * Emits userConnectedSignal and updates internal state.
         */
        void userConnected(const User& user);

        /**
         * @brief Call when a user disconnects from the server.
         * @param username Username of the disconnected user.
         *
         * Emits userDisconnectedSignal and updates internal state.
         */
        void userDisconnected(const QString& username);

        /**
         * @brief Forces an immediate active/inactive user list broadcast.
         * Used after admin actions that change a user's DB state without a
         * corresponding connect/disconnect event (promote, demote, ban, unban, delete).
         */
        void refreshUserList();

    signals:
        /**
         * @brief Emitted when a user connects.
         * @param user Connected User object.
         */
        void userConnectedSignal(const User& user);

        /**
         * @brief Emitted when a user disconnects.
         * @param username Disconnected user's username.
         */
        void userDisconnectedSignal(const QString& username);

    private:
        /** @brief Reference to server state. */
        ServerState& context;
        /** @brief Pointer to the message handler for broadcasting. */
        MessageController* messageHandler;
        /** @brief Pointer to the user database for lookups. */
        UserDatabase* userDatabase;

        /** @brief Cached JSON string for optimization. */
        static std::string cachedJson;
        /** @brief Mutex protecting cachedJson */
        static std::mutex cacheMtx;

    private slots:
        /**
         * @brief Broadcasts the current list of active users to all clients.
         * @note Runs asynchronously in the worker thread.
         */
        void broadcastActiveUsers() const;
    };
}

