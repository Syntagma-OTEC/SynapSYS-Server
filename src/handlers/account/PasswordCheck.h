/** @file PasswordCheck.h @brief How a login and a signed-in session check a password, one check per account at a time. */
#pragma once

#include "src/handlers/base/ClientRequest.h"

#include <QString>

namespace synapsys::controller {

    /** @brief Whether @p credential, or the older-format @p legacy one beside it, opens @p stored (a password or a code) of @p accountId. */
    bool opens(const QString& stored, const QString& accountId, const QString& credential, const QString& legacy);

    /** @brief The budget key for password checks made from inside a session. */
    QString sessionLimiterKeyFor(const model::Client& client);

    /** @brief Holds one password check per account from asking the limiter to telling it, so parallel guesses all count. */
    class OneCheckAtATime {
    public:
        /** @brief @p key: the account as the limiter knows it; a second check waits briefly for its turn. */
        explicit OneCheckAtATime(const QString& key);
        ~OneCheckAtATime();
        OneCheckAtATime(const OneCheckAtATime&) = delete;
        OneCheckAtATime& operator=(const OneCheckAtATime&) = delete;

        /** @return false when another check for the account ran on for too long. */
        bool held() const { return held_; }

    private:
        QString key_;
        bool held_ = false;
    };

    /** @brief Spends one of the account's password operations, a correct password too; refused with the wait when none are left. */
    bool spendPasswordOp(ClientRequest& r);

    /** @brief Checks the request's "current" password (and "currentLegacy") under the session's login key; refuses on @p r when it fails. */
    bool verifyCurrentPassword(ClientRequest& r);

}
