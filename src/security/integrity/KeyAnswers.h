/** @file KeyAnswers.h @brief The signed answers that hand out a member's keys, the same to a member and to a linked server. */
#pragma once

#include "src/store/sql/UserDatabase.h"

#include <QJsonObject>

namespace synapsys::network { class ServerIdentity; }

namespace synapsys::services {

    class KeyLog;

    /** @brief A member's keys as this server signs them now, each under a key log head that covers it: the asker refuses it without. */
    struct KeyAnswers {
        const network::ServerIdentity& identity;
        KeyLog* log;

        /** @brief The DM identity keys, named by @p userIdStr as the asker wrote it. */
        QJsonObject identityKeys(uint64_t userId, const QString& userIdStr, const UserDatabase::DmIdentityKeys& keys) const;
        /** @brief The device list: its identity key's signature says what it is, the server's that it is the one on file now. */
        QJsonObject deviceList(uint64_t userId, const UserDatabase::DeviceList& list) const;
        /** @brief The prekey bundle under @p list, in its device order; a device with no signed prekey yet has no part (not reachable). */
        QJsonObject bundle(uint64_t userId, const UserDatabase::DeviceList& list, const UserDatabase::DmBundles& bundles) const;
    };

}
