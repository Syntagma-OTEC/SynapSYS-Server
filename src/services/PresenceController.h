/**
 * @file PresenceController.h
 * @brief Keeps every client's copy of the member roster current.
 * @author SashexSRB
 */

#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QThread>
#include <mutex>
#include <set>
#include "src/app/ServerContext.h"
#include "src/model/User.h"

using synapsys::model::ServerContext;
using synapsys::model::User;

// Declared rather than included: this header is reached after ncurses in the
// console, whose timeout() macro breaks QTimer's declaration.
class QTimer;

namespace synapsys::controller {
    /** @brief Rebuilds and sends the roster on its own thread, never on the connection that caused it. */
    class PresenceController : public QObject {
        Q_OBJECT

    public:
        explicit PresenceController(ServerContext& context, QObject* parent = nullptr);

        /** @brief Moves this object onto @p thread and starts it. */
        void moveToWorkerThread(QThread* thread);

        /** @brief Refreshes the roster for a login; @p socket has none yet. */
        void userConnected(SocketType socket);

        /** @brief Refreshes the roster after a departure. */
        void userDisconnected();

        /** @brief Rebuilds and sends the roster, with no arrival or departure. */
        void refreshUserList();

    private:
        ServerContext& context;

        /** @brief Each account's entry as last sent, serialised; the next round sends what differs. This thread only. */
        QHash<uint64_t, QByteArray> lastSent_;

        /** @brief Guards freshSockets_. */
        std::mutex freshMutex_;

        /**
         * @brief Connections that logged in since the last roster and have none yet.
         *
         * An unchanged roster goes to these alone: sent to everyone, it would say somebody just connected, which an
         * invisible account must not.
         */
        std::set<SocketType> freshSockets_;

        /** @brief Builds and sends the roster and may throw, so broadcastActiveUsers stays a slot that cannot. */
        void broadcastActiveUsersOrThrow();

        /** @brief One account's roster entry, without fields that are the account's own business. */
        QJsonObject rosterEntry(const User& user) const;

        /** @brief Shortest time between two rosters; changes within it are folded together. */
        static constexpr qint64 kRosterIntervalMs = 1000;

        /** @brief Sends the folded roster at the end of an interval. Created on this object's thread. */
        QTimer* rosterTimer_ = nullptr;

        /** @brief Time since the last roster was sent; invalid before the first. */
        QElapsedTimer sinceLastRoster_;

    private slots:
        /** @brief Sends the roster now or at the interval's end, so a burst of logins or departures costs one roster. */
        void scheduleRoster();

        /** @brief Notes the time and sends the roster. */
        void sendRosterNow();

        /**
         * @brief Sends each client what changed: all of it (MAGIC_USER_LIST_UPDATE) to a connection without a roster,
         * else changed and removed entries (MAGIC_USER_LIST_DELTA), or nothing. Account ids only with ViewAccountIds.
         */
        void broadcastActiveUsers();
    };
}