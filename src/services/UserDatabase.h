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
 * Pool size is configurable via the DB_POOL_SIZE .env variable (default: 16).
 */

#pragma once

#include <optional>

#include <QSqlDatabase>
#include <stdexcept>
#include <QSqlQuery>
#include <QSqlError>
#include <QString>
#include <QHash>
#include <QSet>
#include <vector>
#include <mutex>
#include <chrono>
#include <condition_variable>
#include <memory>
#include "../model/AuditEntry.h"
#include "../model/User.h"
#include "../utils/dotenv.h"
#include "FieldCipher.h"

using synapsys::model::User;

namespace synapsys::services {

    /**
     * @struct ProfileExtras
     * @brief The member-card fields a profile update may carry.
     *
     * Each is "leave alone" unless set: a bio or a custom status is written
     * when present (empty clears it), a banner when non-empty, or removed on
     * request.
     * Outside UserDatabase so it is complete where the default argument
     * that takes it is declared.
     */
    struct ProfileExtras {
        std::optional<QString> bio;   ///< The new bio, if the request carried one.
        std::optional<QString> customStatus; ///< The new custom status, if the request carried one.
        QString banner;               ///< The normalised banner, base64; empty for no change.
        bool clearBanner = false;     ///< true to remove the banner.
    };

    /**
     * @class PoolTimeout
     * @brief Thrown by acquire() when no pooled connection comes free in time.
     *
     * Its own type so callers can tell "the server is saturated", which is
     * transient and worth telling the client about, from a handler that failed
     * for its own reasons.
     */
    class PoolTimeout : public std::runtime_error {
    public:
        using std::runtime_error::runtime_error;
    };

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

            /**
             * @brief The borrowed connection.
             * @return The underlying QSqlDatabase.
             */
            QSqlDatabase& db() { return *conn_; }

            /**
             * @brief The borrowed connection, for const callers.
             * @return The underlying QSqlDatabase.
             */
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
        /**
         * @brief Creates an account.
         * @param user The record to write, including its Argon2 hash.
         * @return false if the username or account id is taken, or on error.
         */
        bool insertUser(const User& user);

        /**
         * @brief Loads one active account by id, or else by name or account id.
         * @param userId The account to load, or 0 to look up @p username.
         * @param username A username (matched without regard to case, through
         *        the username index) or an account id.
         * @return The user, or a default-constructed one if there is none.
         */
        User getUser(
            const qint64& userId,
            const std::string& username = {}
        );

        /**
         * @brief Loads one active account by id.
         * @param userId The account to load.
         * @return The user, or a default-constructed one if there is none.
         */
        User getUser(uint64_t userId);

        /**
         * @brief Looks a user up by account id and nothing else.
         *
         * Recovery verifies against the account id, so it must resolve the row
         * by the same column: getUser() also matches usernames, and a username
         * can be made to look like an account id.
         *
         * @param accountId The account id, upper-case hex.
         * @return The user, or a default one if there is no active match.
         */
        User getUserByAccountId(const QString& accountId);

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

        /** @brief The member-card fields an update may carry; see services::ProfileExtras. */
        using ProfileExtras = synapsys::services::ProfileExtras;

        UpdateResult updateUser(
            uint64_t userId,
            const std::string& oldPassword,
            const std::string& newUsername,
            const std::string& newPassword,
            const std::string& newProfilePic,
            bool skipPasswordVerification = false,
            const ProfileExtras& extras = ProfileExtras()
        );

        /**
         * @brief Removes an account and everything keyed to it.
         * @param userId The account to delete.
         * @param forgetInAudit Also take it out of every audit log entry, in the same transaction.
         * @return false if there was no such account, or on error; then nothing changed.
         */
        bool deleteUser(const qint64& userId, bool forgetInAudit = false);

        /**
         * @brief Every account, for the roster.
         *
         * Reads the avatar hash rather than the image: this runs on every
         * presence change, for every user.
         *
         * @return All accounts, ordered by id.
         */
        std::vector<User> getUsers();

        /**
         * @brief The avatar images named by @p hashes.
         *
         * The read half of content-addressed avatars: the roster hands clients
         * a hash per user, and a client asks here for the ones it has never
         * seen. Nothing is secret - every hash in the request came from a
         * roster the caller was already sent - so there is no per-user
         * authorisation beyond being logged in.
         *
         * Uses idx_users_avatar_hash. Hashes nobody has are simply absent from
         * the result; a caller must not read that as an error, only as "not
         * here".
         *
         * @return hash -> base64 image, for those found.
         */
        QHash<QString, QString> getAvatarsByHash(const QSet<QString>& hashes);


        /**
         * @brief Marks an account inactive, which is what a ban does.
         * @param userId The account to deactivate.
         * @return false if it was not active, or on error.
         */
        bool deactivateUser(const qint64& userId);

        /** @brief What a client is told to derive its login credential with. */
        struct LoginSalt {
            QString salt;     ///< 32 hex characters.
            int scheme = 2;   ///< 1 while the account still has the SHA-256 of its password; see User::passwordScheme().
        };

        /**
         * @brief The salt a login by @p username is derived with.
         *
         * A name no active account has gets a salt too, the same one every
         * time, from the keyed name index: the answer does not say whether
         * the account exists. A scheme-1 account has no salt yet and gets
         * that same kind of salt, which it keeps once it logs in with it.
         *
         * @param username The name as typed.
         */
        LoginSalt loginSaltFor(const QString& username);

        /**
         * @brief What is stored for one backup code: a hash of its verifier.
         *
         * A verifier is Argon2id over a code of 60 random bits, so one hash
         * more is all it needs at rest, and checking it costs nothing an
         * unauthenticated caller could use to tie the server up.
         *
         * @param verifierHex The verifier, 64 hex characters.
         * @return The stored form, or an empty string for something not shaped like a verifier.
         */
        static QString backupCodeDigest(const QString& verifierHex);

        /**
         * @brief Checks a backup code's verifier and spends the code.
         *
         * Every stored code is compared, in constant time, whether or not one
         * matched, and an account that does not exist answers like a wrong code.
         *
         * @param accountId The account being recovered.
         * @param verifierHex The verifier the client derived from the code.
         * @return true if it matched an unspent code, which is now spent.
         */
        bool verifyAndConsumeBackupCode(const QString& accountId, const QString& verifierHex);

        /**
         * @brief Checks a code from before verifiers, which the server made
         *        and stored under Argon2, and spends it.
         *
         * The Argon2 checks run outside the transaction, through the hash
         * gate, and the code is spent only if it is still there afterwards.
         *
         * @param accountId The account being recovered.
         * @param code The code as it was issued, XXXXX-XXXXX.
         * @return true if it matched an unspent code, which is now spent.
         * @throws synapsys::auth_detail::HashGateBusy if no hashing slot came free.
         */
        bool verifyAndConsumeLegacyBackupCode(const QString& accountId, const QString& code);

        /**
         * @brief Replaces every backup code for @p userId with the codes behind @p verifiers.
         *
         * Used and unused codes alike are discarded: issuing a new set
         * invalidates the old one entirely, which is the point.
         *
         * @param userId The account.
         * @param verifiers One verifier per new code; see backupCodeDigest().
         * @return false if the user does not exist, a verifier is malformed, or the write failed.
         */
        bool replaceBackupCodes(uint64_t userId, const QStringList& verifiers);

        /**
         * @brief Sets a new recovery key and a new set of backup codes, both or neither.
         * @param userId The account.
         * @param publicKeyHex The Ed25519 public key, 64 hex characters.
         * @param saltHex The 16-byte Argon2 salt it was derived with, 32 hex characters.
         * @param verifiers One verifier per new code.
         * @return false if nothing was changed.
         */
        bool provisionRecovery(uint64_t userId, const QString& publicKeyHex, const QString& saltHex,
                               const QStringList& verifiers);

        /**
         * @brief Moves a scheme-1 account to the login credential.
         *
         * Only if the account is still scheme 1 with @p oldHash: a password
         * set meanwhile is not overwritten with the one just checked.
         *
         * @param userId The account.
         * @param oldHash The stored hash the legacy password was checked against.
         * @param newHash Argon2 over the credential.
         * @param saltHex The salt the credential was derived with.
         * @return true if the row was changed.
         */
        bool upgradeCredential(uint64_t userId, const QString& oldHash, const QString& newHash, const QString& saltHex);

        /**
         * @brief Sets a new credential, as a recovery does.
         *
         * Also clears a pending password change: a recovered account has
         * just chosen its password.
         *
         * @param userId The account.
         * @param newHash Argon2 over the credential.
         * @param saltHex The salt the credential was derived with.
         * @return true if the row was changed.
         */
        bool resetCredential(uint64_t userId, const QString& newHash, const QString& saltHex);

        /**
         * @brief Records the account's recovery public key and the salt it was derived with.
         * @param userId The account.
         * @param publicKeyHex The Ed25519 public key, 64 hex characters.
         * @param saltHex The 16-byte Argon2 salt, 32 hex characters.
         * @return false if the row was not updated.
         */
        bool storeRecoveryKey(uint64_t userId, const QString& publicKeyHex, const QString& saltHex);


        /**

         * @brief The salt an account's recovery key was derived with.

         * @param accountId The account id.

         * @return 32 hex characters, or empty if the account has no recovery key.

         */

        QString getRecoverySalt(const QString& accountId);

        /**
         * @brief The salt answered for an account id that has no account, or no recovery key.
         *
         * Stable for the life of the data key and meaningless without it, so
         * the answer to a recovery request has one shape whether or not the
         * account exists, and tells nobody which.
         *
         * @param accountId The id asked about.
         * @return 32 lowercase hex characters.
         */
        QString decoyRecoverySalt(const QString& accountId);


        /**

         * @brief How many accounts exist, active or not.

         * @return The count, or -1 on error.

         */

        int countUsers();


        /**

         * @brief Marks whether an account must choose a password before doing anything else.

         * @param userId The account.

         * @param value true to require a change.

         * @return false if the row was not updated.

         */

        bool setMustChangePassword(uint64_t userId, bool value);

        /**
         * @brief Gives every account still holding an oversized still avatar the one passed in.
         *
         * Accounts used to start with the default picture as it lay on disk,
         * well over what an upload may be and what clients take, so nobody
         * else ever saw it. Every still avatar uploaded since is a PNG of at
         * most @p maxStillBase64; one larger is that old default.
         *
         * @param replacement The default as it is now made, base64.
         * @param maxStillBase64 The largest a still avatar may be.
         * @return How many accounts were changed; -1 on failure.
         */
        int replaceOversizedStillAvatars(const QString& replacement, qsizetype maxStillBase64);


        /**

         * @brief Records a DM request from one user to another.

         * @param fromUserId Who asked.

         * @param toUserId Who was asked.

         * @return false on a database error.

         */

        bool upsertDmSessionRequest(uint64_t fromUserId, uint64_t toUserId);


        /**

         * @brief Marks a request accepted, if @p accepterId was the one asked.

         * @param accepterId Who is accepting.

         * @param requesterId Who asked.

         * @return false if there was no such open request.

         */

        bool acceptDmSession(uint64_t accepterId, uint64_t requesterId);


        /**

         * @brief Drops a request, if @p rejecterId was the one asked.

         * @param rejecterId Who is rejecting.

         * @param requesterId Who asked.

         * @return false if there was no such open request.

         */

        bool rejectDmSession(uint64_t rejecterId, uint64_t requesterId);


        /**

         * @brief Drops whatever session state the pair has.

         * @param a One user.

         * @param b The other.

         */

        bool endDmSession(uint64_t a, uint64_t b);


        /**

         * @brief Whether the pair has an accepted session.

         * @param a One user.

         * @param b The other.

         * @return true if traffic between them may be relayed.

         */

        bool dmSessionAccepted(uint64_t a, uint64_t b);

        QString getRecoveryKey(const QString& accountId);

        /**
         * @brief Marks an account active again, undoing a ban.
         * @param userId The account to restore.
         * @return false if it was not inactive, or on error.
         */
        bool reactivateUser(qint64 userId);

        /**
         * @brief Loads one account whether or not it is active.
         * @param userId The account to load.
         * @return The user, or a default-constructed one if there is none.
         */
        User getUserAnyStatus(uint64_t userId);

        /**
         * @brief Loads several accounts at once, for resolving author names.
         * @param userIds The accounts to load.
         * @return Account id to user, for those that exist.
         */
        QHash<uint64_t, User> getUsersByIds(const QSet<uint64_t>& userIds);

        /**
         * @brief Stores a user's long-term DM identity keys.
         * @param userId The account the keys belong to.
         * @param dhPubKeyHex X25519 public key, hex.
         * @param signPubKeyHex Ed25519 public key, base64.
         * @return false on a write error.
         */
        bool setDmIdentityKeys(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyHex);

        /**
         * @struct DmBundle
         * @brief Everything a caller needs to open a session with one user.
         */
        struct DmBundle {
            bool found = false;        ///< false if the user has uploaded no keys.
            QString dhPublicKey;       ///< Their X25519 identity key, hex.
            QString signPublicKey;     ///< Their Ed25519 identity key, base64.
            qint64 spkKeyId = 0;       ///< Signed prekey id.
            QString spkPublicKey;      ///< Signed prekey, hex.
            QString spkSignature;      ///< Signature over the signed prekey.
            bool hasOpk = false;       ///< Whether a one-time prekey was available.
            qint64 opkKeyId = 0;       ///< One-time prekey id, if any.
            QString opkPublicKey;      ///< One-time prekey, hex, if any.
        };

        /**
         * @brief Reads a user's prekey bundle, consuming one one-time prekey.
         *
         * Atomic: the prekey is removed in the same transaction it is read in,
         * so two callers never receive the same one.
         *
         * @param targetUserId The user whose bundle is wanted.
         * @return The bundle, with found false if they have uploaded no keys.
         */
        DmBundle fetchDmBundleAndConsumeOpk(uint64_t targetUserId);

        /**
         * @struct DmIdentityKeys
         * @brief A user's long-term DM identity, without any prekeys.
         */
        struct DmIdentityKeys {
            bool found = false;    ///< false if the user has uploaded no keys.
            QString dhPublicKey;   ///< X25519 identity key, hex.
            QString signPublicKey; ///< Ed25519 identity key, base64.
        };

        /**
         * @brief Reads a user's long-term DM identity keys.
         * @param targetUserId The user whose keys are wanted.
         * @return The keys, with found false if they have uploaded none.
         */
        DmIdentityKeys getDmIdentityKeys(uint64_t targetUserId);

        /**
         * @brief Stores or replaces a user's signed prekey.
         * @param userId The account the prekey belongs to.
         * @param keyId The prekey's id.
         * @param pubKeyHex The prekey, hex.
         * @param sigHex Signature over the prekey.
         * @param createdAtMs When it was generated.
         * @return false on a write error.
         */
        bool upsertSignedPrekey(uint64_t userId, qint64 keyId, const QString& pubKeyHex, const QString& sigHex, qint64 createdAtMs);

        /**
         * @brief Adds one-time prekeys to a user's pool.
         * @param userId The account they belong to.
         * @param keys Key id and public key, per prekey.
         * @return false on a write error.
         */
        bool insertOneTimePrekeys(uint64_t userId, const QVector<QPair<qint64, QString>>& keys);

        /**
         * @brief How many one-time prekeys a user has left.
         * @param userId The account to count for.
         * @return The remaining count, which the client uses to top up.
         */
        int  countOneTimePrekeys(uint64_t userId);

        /**
         * @brief How many messages are queued for a recipient who is offline.
         * @param toUserId The recipient.
         * @return The count, zero on error.
         */
        int  countDmMessageMailbox(uint64_t toUserId);

        /**
         * @brief Holds a DM control message until the recipient connects.
         * @param toUserId Recipient.
         * @param fromUserId Sender.
         * @param kind Which control message this is, used to pick a magic.
         * @param payload Body to deliver unchanged.
         * @return false on a write error.
         */
        bool queueDmControl(uint64_t toUserId, uint64_t fromUserId, const QString& kind, const QJsonObject& payload);

        /**
         * @struct DmControlMessage
         * @brief One held control message, as it comes back out.
         */
        struct DmControlMessage {
            uint64_t fromUserId = 0; ///< Who sent it.
            QString kind;            ///< Which control message it is.
            QJsonObject payload;     ///< The body, unchanged.
        };

        /**
         * @brief Takes every held control message for a user.
         * @param toUserId The recipient now connecting.
         * @return The messages, oldest first. They are deleted as they are read.
         */
        QVector<DmControlMessage> drainDmControlMailbox(uint64_t toUserId);

        /**
         * @brief Sets whether messages are held while a user is offline.
         * @param userId The account to change.
         * @param enabled true to hold messages.
         * @return false on a write error.
         */
        bool setDmMailboxPreference(uint64_t userId, bool enabled);

        /**
         * @brief Whether a user accepts messages while offline.
         * @param userId The account to check.
         * @return true if messages should be held.
         */
        bool getDmMailboxPreference(uint64_t userId);

        /** @brief What queueDmMessageMailbox() did. */
        enum class MailboxResult { Queued, Full, Failed };

        /**
         * @brief Holds a direct message until the recipient next connects.
         *
         * @p ratchetKeyB64, @p previousChainLength and @p messageNumber are the
         * sender's Double Ratchet header. Opaque here - the server cannot read
         * the message and does not try - but they have to come back out
         * unchanged, or the recipient cannot tell which chain the ciphertext
         * belongs to and the conversation stops decrypting.
         *
         * Counted and inserted under one lock, so two senders cannot both
         * slip in under the bounds at once.
         *
         * @param maxTotal Most messages the mailbox holds for this recipient, from anyone.
         * @param maxPerSender Most it holds from this one sender.
         * @return Queued, Full when either bound is reached, Failed on a database error.
         */
        MailboxResult queueDmMessageMailbox(uint64_t toUserId, uint64_t fromUserId, const QString& ciphertextB64,
                                            const QString& nonceB64, qint64 timestampMs,
                                            const QString& ratchetKeyB64,
                                            quint32 previousChainLength, quint32 messageNumber,
                                            int maxTotal, int maxPerSender);
        struct MailboxedDmMessage {
            uint64_t fromUserId = 0;
            QString ciphertext;
            QString nonce;
            qint64 timestampMs = 0;
            QString ratchetKey;
            quint32 previousChainLength = 0;
            quint32 messageNumber = 0;
        };

        /**
         * @brief Takes every held direct message for a user.
         * @param toUserId The recipient now connecting.
         * @return The messages, oldest first. They are deleted as they are read.
         */
        QVector<MailboxedDmMessage> drainDmMessageMailbox(uint64_t toUserId);

        // --- Audit log ---------------------------------------------------------

        /**
         * @brief Records one entry.
         *
         * Its time is its id's: a snowflake carries the millisecond it was
         * made in, so entries sort and expire by id alone.
         *
         * @param entry The entry, its id already set.
         * @return false if it could not be written.
         */
        bool appendAuditEntry(const model::AuditEntry& entry);

        /**
         * @brief Reads entries, newest first.
         * @param query Which ones; its limit is clamped to 1-100.
         * @param more Set to whether older ones match as well.
         * @return The entries.
         */
        std::vector<model::AuditEntry> auditEntries(const model::AuditQuery& query, bool* more);

        /**
         * @brief Removes entries made before an id, so the log keeps only so many days.
         * @param beforeId A snowflake for the cut-off moment.
         * @return How many went.
         */
        int pruneAuditLog(uint64_t beforeId);

        /**
         * @brief Whether a username would pass for one already taken.
         * @param username The name wanted, valid by policy.
         * @param exceptUserId An account whose own name does not count, for a rename; 0 for none.
         * @return true if another account's name has the same skeleton (utils::usernameSkeleton()).
         */
        bool usernameLooksTaken(const QString& username, uint64_t exceptUserId);

    private:
        /**
         * @brief Spends one stored backup-code entry, if the account still has it.
         * @param accountId The account.
         * @param entry The stored form of the code, compared in constant time.
         * @return true if it was there and is now gone.
         */
        bool consumeBackupEntry(const QString& accountId, const QString& entry);

        /**
         * @brief Takes an account out of every audit entry, as actor and as target.
         *
         * Its entries as actor keep one random alias in place of the id, so
         * they still read as one actor without leading back to the account.
         *
         * @param db A connection inside a transaction.
         * @param userId The account.
         * @return false on error.
         */
        bool forgetInAuditLog(QSqlDatabase& db, uint64_t userId);

        /**
         * @brief The keyed index of a username's skeleton.
         * @param username The name.
         * @return 64 hex characters.
         */
        QString skeletonIndex(const QString& username) const;

        /**
         * @brief Opens a sealed column of the row @p query is on.
         *
         * A value that does not open, with the wrong DATA_KEY_B64 or after
         * tampering, reads as empty: an account with no name is one nothing
         * can log into or be shown as, which is the safe way to fail.
         *
         * @param query A query positioned on a users row that selected user_id.
         * @param column "username", "bio" or "custom_status".
         * @return The plain value.
         */
        QString openColumn(const QSqlQuery& query, const char* column) const;

        /**
         * @brief Returns a connection to the pool and wakes one waiter.
         * @param conn The connection to give back.
         */
        void release(QSqlDatabase* conn);

        std::vector<std::unique_ptr<QSqlDatabase>> connections_;
        std::vector<QSqlDatabase*>                 available_;
        std::mutex                                 mutex_;
        std::condition_variable                    cv_;
        std::vector<std::string>                   connectionNames_;

        /** @brief Seals usernames, bios and custom statuses; set once the .env is loaded. */
        std::optional<FieldCipher>                 cipher_;

        /** @brief How many callers are currently blocked in acquire(). */
        int waiting_ = 0;

        /**
         * @brief When the last "pool exhausted" warning went out.
         *
         * Shared by every waiter rather than kept per thread: an exhausted pool
         * means every client thread is queued in acquire(), and one line each
         * would bury the reason in the log it belongs in.
         */
        std::chrono::steady_clock::time_point lastStallReport_{};

        /** @brief How long a wait goes unreported, and how often it repeats. */
        static constexpr int kStallReportSeconds = 5;


        /**
         * @brief How long acquire() waits before giving up on the pool.
         *
         * Queries here take milliseconds. Half a minute without a free
         * connection does not mean the server is busy, it means the database
         * has stopped answering, and continuing to wait only converts that
         * into a hang with no explanation. Throwing instead costs the one
         * request; ClientController catches it, logs it and keeps the rest of
         * the server running.
         */
        static constexpr int kAcquireTimeoutSeconds = 30;

        /** @brief Most held control messages for one recipient. */
        static constexpr int kMaxDmControlPerUser = 2000;

        /** @brief Largest control payload held for a recipient; a request or an ending is a few hundred bytes. */
        static constexpr int kMaxDmControlPayloadBytes = 128 * 1024;

    };
}