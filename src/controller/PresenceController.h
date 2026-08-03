/**
* @file PresenceController.h
 * @author SashexSRB
 */

#pragma once

#include <QObject>
#include <QThread>
#include <mutex>
#include "../model/ServerContext.h"
#include "../model/User.h"

using synapsys::model::ServerContext;
using synapsys::model::User;

namespace synapsys::controller {
    /**
     * @class PresenceController
     * @brief Tracks user connections and broadcasts active user lists.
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

        void moveToWorkerThread(QThread* thread);

        void userConnected(const User& user);
        void userDisconnected(const QString& username);
        void refreshUserList();

        signals:
            void userConnectedSignal(const User& user);
        void userDisconnectedSignal(const QString& username);

    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& context;

        static std::string cachedJson;
        static std::mutex cacheMtx;

    private slots:
        void broadcastActiveUsers() const;
    };
}