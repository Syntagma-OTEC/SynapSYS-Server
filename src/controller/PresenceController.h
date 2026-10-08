/**
* @file PresenceController.h
 * @author SashexSRB
 */

#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QThread>
#include <mutex>
#include <set>
#include "../model/ServerContext.h"
#include "../model/User.h"

using synapsys::model::ServerContext;
using synapsys::model::User;

// Declared rather than included: this header is reached after ncurses in the
// console, whose timeout() macro breaks QTimer's declaration.
class QTimer;

namespace synapsys::controller {
    /**
     * @class PresenceController
     * @brief Tracks user connections and broadcasts active user lists.
     */
    /**
     * @class PresenceController
     * @brief Keeps every client's copy of the user list current.
     *
     * Rebuilds and sends the roster on its own thread, so a broadcast never
     * runs on the connection that triggered it.
     */
    class PresenceController : public QObject {
        Q_OBJECT

    public:
        /**
         * @brief Constructs a PresenceController.
         * @param context Shared server context (state, user DB, message handler, services).
         * @param parent Optional QObject parent.
         */
        explicit PresenceController(ServerContext& context, QObject* parent = nullptr);

        /**
         * @brief Moves this object onto a thread and starts it.
         * @param thread The thread to run on. Started by this call.
         */
        void moveToWorkerThread(QThread* thread);

        /**
         * @brief Announces an arrival and refreshes the roster.
         * @param user The user who just logged in.
         * @param socket Their connection, which has no roster yet.
         */
        void userConnected(const User& user, model::SocketType socket);

        /**
         * @brief Announces a departure and refreshes the roster.
         * @param username The user who just left.
         */
        void userDisconnected(const QString& username);

        /** @brief Rebuilds and sends the roster, with no arrival or departure. */
        void refreshUserList();

        signals:
            /**
             * @brief Emitted when a user logs in.
             * @param user The user who arrived.
             */
            void userConnectedSignal(const User& user);

        /**
         * @brief Emitted when a user disconnects.
         * @param username The user who left.
         */
        void userDisconnectedSignal(const QString& username);

    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& context;

        /**
         * @brief Every account's entry as last sent, by account, serialised.
         *
         * What every connection that has a roster holds: the next round sends
         * them only the entries that differ from these. Touched only on this
         * object's thread.
         */
        QHash<uint64_t, QByteArray> lastSent_;

        /** @brief Guards freshSockets_. */
        std::mutex freshMutex_;

        /**
         * @brief Connections that logged in since the last roster went out, and have none.
         *
         * A roster that has not changed goes to these alone. Sent to everyone,
         * it would say that somebody had just connected, which for an
         * invisible account is what it must not say.
         */
        std::set<model::SocketType> freshSockets_;

        /**
         * @brief Builds and sends the roster, letting failures out.
         *
         * Separate so broadcastActiveUsers stays a slot that cannot throw.
         */
        void broadcastActiveUsersOrThrow();

        /**
         * @brief One user as the roster carries them.
         * @param user The account.
         * @return Its record, without fields that are the account's own business.
         */
        QJsonObject rosterEntry(const User& user) const;

        /** @brief Shortest time between two rosters; changes within it are folded together. */
        static constexpr qint64 kRosterIntervalMs = 1000;

        /** @brief Sends the folded roster at the end of an interval. Created on this object's thread. */
        QTimer* rosterTimer_ = nullptr;

        /** @brief Time since the last roster was sent; invalid before the first. */
        QElapsedTimer sinceLastRoster_;

    private slots:
        /**
         * @brief Sends the roster now, or once the current interval is over.
         *
         * Every change to who is online lands here, on this object's thread,
         * so a burst of logins or departures costs one roster rather than one
         * each.
         */
        void scheduleRoster();

        /** @brief Notes the time and sends the roster. */
        void sendRosterNow();

        /**
         * @brief Sends every client what changed in the roster.
         *
         * A connection that has none yet gets all of it, MAGIC_USER_LIST_UPDATE;
         * every other one only the entries that changed and the accounts that
         * went, MAGIC_USER_LIST_DELTA, and nothing at all when nothing did.
         * Administrators receive account ids, everyone else a redacted copy.
         */
        void broadcastActiveUsers();
    };
}