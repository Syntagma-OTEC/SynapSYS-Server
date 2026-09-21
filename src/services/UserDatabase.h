/**
 * @file UserDatabase.h
 * @brief Thread-safe MySQL connection pool for user database access.
 * @author SashexSRB
 *
 * Replaces the single-connection UserDatabase singleton with a pool of
 * QSqlDatabase connections. Each thread borrows a connection via acquire(),
 * uses it through the returned guard, and the connection is automatically
 * returned when the guard goes out of scope.
 *
 * Pool size is configurable via the DB_POOL_SIZE .env variable (default: 4).
 */

#pragma once

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QString>
#include <QHash>
#include <QSet>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <memory>
#include "../model/User.h"
#include "../utils/dotenv.h"

using synapsys::model::User;

namespace synapsys::services {

    /**
     * @class UserDatabase
     * @brief Owns a fixed pool of QSqlDatabase connections.
     *
     * Thread-safe. Threads block on acquire() if all connections are in use,
     * and are woken up when one becomes available.
     */
    class UserDatabase {
    public:
        /**
         * @brief Constructs the pool and opens all connections.
         * @throws std::runtime_error if any connection fails to open.
         */
        UserDatabase();
        ~UserDatabase();

        // Non-copyable, non-movable
        UserDatabase(const UserDatabase&) = delete;
        UserDatabase& operator=(const UserDatabase&) = delete;

        class ConnectionGuard {
        public:
            ConnectionGuard(UserDatabase* pool, QSqlDatabase* conn)
                : pool_(pool), conn_(conn) {}

            ~ConnectionGuard() {
                if (pool_ && conn_)
                    pool_->release(conn_);
            }

            // Non-copyable
            ConnectionGuard(const ConnectionGuard&) = delete;
            ConnectionGuard& operator=(const ConnectionGuard&) = delete;

            // Movable
            ConnectionGuard(ConnectionGuard&& o) noexcept
                : pool_(o.pool_), conn_(o.conn_) {
                o.pool_ = nullptr;
                o.conn_ = nullptr;
            }

            /** @brief Access the underlying QSqlDatabase. */
            QSqlDatabase& db() { return *conn_; }
            const QSqlDatabase& db() const { return *conn_; }

        private:
            UserDatabase* pool_ = nullptr;
            QSqlDatabase* conn_ = nullptr;
        };

        /**
         * @brief Acquires a connection from the pool.
         *
         * Blocks until one is available if the pool is exhausted.
         * @return RAII guard holding the connection/
         */
        ConnectionGuard acquire();

        /**
         * @brief Initializes the users table if it does not exist.
         * @retval true Success.
         * @retval false Failure.
         */
        bool initializeDatabase();

        /**
        * @brief Applies every migration newer than the recorded version.
        *
        * Must be called with the schema advisory lock held, on @p db - the
        * same connection the lock was taken on.
        */
        bool runMigrations(QSqlDatabase& db);

        // --- User operations ---
        bool insertUser(const User& user);

        User getUser(
            const qint64& userId,
            const std::string& username = {}
        );

        User getUser(uint64_t userId);

        /**
         * @enum UpdateResult
         * @brief Outcome of updateUser().
         *
         * A bool could not distinguish "changed nothing" from "changed
         * something", and callers treated both as success - which is what let
         * a missing authorization check in the profile-update handler become
         * a privilege escalation. Callers that genuinely do not care may
         * compare against UpdateResult::Updated.
         */
        enum class UpdateResult {
            Updated,        ///< At least one field changed and was committed.
            NoChange,       ///< Valid request, but every field already matched.
            NotFound,       ///< No active user with that id.
            WrongPassword,  ///< Password change requested, current password did not match.
            Failed          ///< Transaction, constraint or query error - see the log.
        };

        UpdateResult updateUser(
            uint64_t userId,
            const std::string& oldPassword,
            const std::string& newUsername,
            const std::string& newPassword,
            const std::string& newProfilePic,
            bool skipPasswordVerification = false
        );

        bool deleteUser(const qint64& userId);

        std::vector<User> getUsers();

        bool deactivateUser(const qint64& userId);

        bool verifyAndConsumeBackupCode(
            const QString& accountId,
            const QString& code
        );


        /**
         * @brief Replaces every backup code for @p userId with @p hashedCodes.
         *
         * Used and unused codes alike are discarded - issuing a new set
         * invalidates the old one entirely, which is the point. @p hashedCodes
         * are Argon2 strings; the plaintext never reaches this class.
         *
         * @return false if the user does not exist or the write failed.
         */
        bool replaceBackupCodes(
            uint64_t userId,
            const QStringList& hashedCodes
        );

        bool storeRecoveryKey(
            uint64_t userId,
            const QString& publicHexKey
        );

        QString getRecoveryKey(const QString& accountId);

        /**
         * @brief The role currently recorded for @p userId.
         *
         * One indexed column read, deliberately not getUser() - that builds a
         * whole User including the base64 avatar, which is far too much to pull
         * on an authorisation check.
         *
         * @return The role string, or empty if no active user has that id.
         *         Callers treat empty as "no privileges" rather than an error.
         */
        QString getUserRole(uint64_t userId);

        bool setUserRole(uint64_t userId, const QString& newRole);
        bool reactivateUser(qint64 userId);

        User getUserAnyStatus(uint64_t userId);

        QHash<uint64_t, User> getUsersByIds(const QSet<uint64_t>& userIds);

        bool setDmIdentityKeys(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyHex);

        struct DmBundle {
            bool found = false;
            QString dhPublicKey;
            QString signPublicKey;
            qint64 spkKeyId = 0;
            QString spkPublicKey;
            QString spkSignature;
            bool hasOpk = false;
            qint64 opkKeyId = 0;
            QString opkPublicKey;
        };

        DmBundle fetchDmBundleAndConsumeOpk(uint64_t targetUserId);   // atomic: pops one OPK

        struct DmIdentityKeys {
            bool found = false;
            QString dhPublicKey;
            QString signPublicKey;
        };

        DmIdentityKeys getDmIdentityKeys(uint64_t targetUserId);

        bool upsertSignedPrekey(uint64_t userId, qint64 keyId, const QString& pubKeyHex, const QString& sigHex, qint64 createdAtMs);
        bool insertOneTimePrekeys(uint64_t userId, const QVector<QPair<qint64, QString>>& keys);
        int  countOneTimePrekeys(uint64_t userId);

        bool queueDmControl(uint64_t toUserId, uint64_t fromUserId, const QString& kind, const QJsonObject& payload);

        struct DmControlMessage {
            uint64_t fromUserId = 0;
            QString kind;
            QJsonObject payload;
        };

        QVector<DmControlMessage> drainDmControlMailbox(uint64_t toUserId);

        bool setDmMailboxPreference(uint64_t userId, bool enabled);
        bool getDmMailboxPreference(uint64_t userId);

        bool queueDmMessageMailbox(uint64_t toUserId, uint64_t fromUserId, const QString& ciphertextB64,
                                    const QString& nonceB64, qint64 timestampMs);
        struct MailboxedDmMessage {
            uint64_t fromUserId = 0;
            QString ciphertext;
            QString nonce;
            qint64 timestampMs = 0;
        };
        QVector<MailboxedDmMessage> drainDmMessageMailbox(uint64_t toUserId);

    private:
        void release(QSqlDatabase* conn);

        std::vector<std::unique_ptr<QSqlDatabase>> connections_;
        std::vector<QSqlDatabase*>                 available_;
        std::mutex                                 mutex_;
        std::condition_variable                    cv_;
        std::vector<std::string>                   connectionNames_;
    };
}