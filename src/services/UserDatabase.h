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
#include <exception>
#include <stdexcept>
#include <QSqlQuery>
#include <QSqlError>
#include <QString>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QVector>
#include <QByteArray>
#include <vector>
#include <mutex>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <unordered_map>
#include "../model/AuditEntry.h"
#include "../model/Expressions.h"
#include "../model/User.h"
#include "../utils/dotenv.h"
#include "FieldCipher.h"

using synapsys::model::User;

namespace synapsys::services {

    class KeyLog;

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
        std::optional<QString> displayName;  ///< The new display name, if the request carried one; empty clears it.
        QString banner;               ///< The normalised banner, base64; empty for no change.
        bool clearBanner = false;     ///< true to remove the banner.
        bool clearAvatar = false;     ///< true to remove the picture: the client makes one of the initial.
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
                : pool_(pool), conn_(conn), unwinding_(std::uncaught_exceptions()) {}

            ~ConnectionGuard() {
                if (!pool_ || !conn_) return;

                // Given back while an exception unwinds past it, the
                // connection may still be inside a transaction its holder
                // never ended: rolled back here, or the next borrower would
                // write into it (and wait on its row locks) unknowingly. A
                // rollback with none open does nothing.
                if (std::uncaught_exceptions() > unwinding_)
                    conn_->rollback();
                pool_->release(conn_);
            }

            // Non-copyable
            ConnectionGuard(const ConnectionGuard&) = delete;
            ConnectionGuard& operator=(const ConnectionGuard&) = delete;

            // Movable
            ConnectionGuard(ConnectionGuard&& o) noexcept
                : pool_(o.pool_), conn_(o.conn_), unwinding_(o.unwinding_) {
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
            int unwinding_ = 0;   ///< Exceptions in flight when it was taken.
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
         * @brief Whether initializeDatabase() stopped because the accounts are sealed under another server key.
         *
         * The key file is not the one the data was sealed with: lost,
         * destroyed by Second Apoptosis, or swapped for another.
         */
        bool sealedUnderAnotherKey() const { return sealedUnderAnotherKey_; }

        /** @brief Whether the migrations created the schema at this start. */
        bool freshSchema() const { return freshSchema_; }

        /**
         * @brief The key log every identity key and device list write appends to (17b-2).
         *
         * Set once at start, before any connection. Without it those writes fail.
         */
        void setKeyLog(KeyLog* log) { keyLog_ = log; }

        /**
        * @brief Applies every migration newer than the recorded version.
        *
        * Must be called with the schema advisory lock held, on @p db - the
        * same connection the lock was taken on.
        */
        bool runMigrations(QSqlDatabase& db);

        /**
         * @brief Whether the accounts open under this server key; true when there are none yet.
         *
         * One sealed username decides it: under another key, none opens.
         */
        bool opensUnderThisKey(QSqlDatabase& db);

        /** @brief Set by initializeDatabase() when opensUnderThisKey() said no. */
        bool sealedUnderAnotherKey_ = false;
        bool freshSchema_ = false;  ///< The migrations created the schema at this start.
        KeyLog* keyLog_ = nullptr;  ///< See setKeyLog().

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
         * @brief Loads one active account by id, without its avatar image.
         *
         * Everything getUser() reads but the picture, which can be megabytes:
         * the record names it by its hash alone, as the roster does.
         *
         * @param userId The account to load.
         * @return The user, or a default-constructed one if there is none.
         */
        User getUserWithoutAvatar(uint64_t userId);

        /**
         * @brief Loads what a password check needs of one active account, and no more.
         *
         * Id, account id, name, password hash, state and salt: no avatar, bio
         * or banner, so what it costs does not depend on how much the account
         * keeps. An unknown name does the same work (a decoy value is opened)
         * and returns nothing. For the sign-in and for checks of a password
         * already held; whoever needs the whole account asks getUser().
         *
         * @param userId The account, or 0 to look up @p username.
         * @param username A username, matched through the username index.
         * @return The user, or a default-constructed one if there is none.
         */
        User getUserForLogin(qint64 userId, const std::string& username = {});

        /**
         * @brief Whether an active account has this id, without loading it.
         * @param userId The account.
         * @return true if it exists and is active.
         */
        bool userExists(uint64_t userId);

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

        /**
         * @brief Changes an account's name, password, picture or card fields in one transaction.
         *
         * A password change is written only while @p checkedHash is still the
         * stored hash: the caller checks the current password against it
         * first, outside any transaction, so no row lock or pooled connection
         * ever waits on password hashing.
         * @param checkedHash The stored hash the current password was checked against (password changes only).
         */
        UpdateResult updateUser(
            uint64_t userId,
            const std::string& checkedHash,
            const std::string& newUsername,
            const std::string& newPassword,
            const std::string& newProfilePic,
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
         * From memory: the public fields of every account (name, avatar and
         * banner hashes, bio, status, when it was made, whether it is active),
         * read once and kept up as accounts change. Never a password or a key.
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
         * @brief Seals words kept outside the user tables with the same data key, such as a reflex's.
         * @param plain The words; empty seals to empty.
         * @param column What they are, bound into the seal.
         * @param rowId Whose they are, bound into the seal.
         * @return base64 of nonce and ciphertext.
         */
        QString sealField(const QString& plain, const char* column, quint64 rowId) const;

        /** @return Words sealed by sealField(); nullopt if they do not open under these. */
        std::optional<QString> openField(const QString& sealed, const char* column, quint64 rowId) const;


        /**
         * @brief Marks an account inactive, which is what a ban does.
         * @param userId The account to deactivate.
         * @return false if it was not active, or on error.
         */
        bool deactivateUser(const qint64& userId);

        /**
         * @brief The salt a login by @p username is derived with.
         *
         * A name no active account has gets a salt too, the same one every
         * time, from the keyed name index: the answer does not say whether
         * the account exists.
         *
         * @param username The name as typed.
         * @return 32 hex characters.
         */
        QString loginSaltFor(const QString& username);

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

        /** @brief How resetWithBackupCode() ended. */
        enum class BackupReset { Done, InvalidCode, Failed };

        // --- Recovery on any device (17d-3) -------------------------------------
        //
        // Each backup code may come with its wrap of the account's code key,
        // made on a device and opaque here (dm_code_wraps, one row per slot,
        // tied to the verifier set by its id: utils/CodeSet.h setIdOf()), and
        // the account with its keyring wrap (dm_keyring_wrap). A code that
        // opens its wrap hands out an admit token, kept here by its hash
        // (dm_admit_tokens), for one device list publish.

        /** @brief One code's wrap of the code key, as stored. */
        struct CodeWrap {
            QByteArray salt;  ///< 16 bytes.
            QByteArray blob;  ///< The wrap: 72 bytes.
        };

        /** @brief The account's keyring wrap, as stored. */
        struct KeyringWrap {
            bool found = false;   ///< false while the account has none, or its row does not carry its seal.
            quint32 version = 0;  ///< The keys' version.
            QByteArray blob;      ///< The wrap.
        };

        /** @brief What a code that opened its wrap hands back. */
        struct CodeOpening {
            bool opened = false;  ///< false: the code's slot had no wrap, or the account no keyring wrap.
            int slot = -1;        ///< The code's slot, 0..7.
            CodeWrap wrap;        ///< Its wrap.
            KeyringWrap keyring;  ///< The keyring wrap.
            QByteArray admit;     ///< A fresh admit token, 32 bytes; only its hash is kept.
        };

        /**
         * @brief Checks a backup code's verifier and, if it matches, resets the credential.
         *
         * Check and reset are one transaction: a failure after the check (a
         * busy pool, a deadlock) leaves the code unspent. Every stored code is
         * compared, in constant time, whether or not one matched, and an
         * account that does not exist answers like a wrong code. A reset
         * clears every backup code, so the matched one is spent with it; see
         * resetCredential() for what else it voids.
         *
         * @param accountId The account being recovered.
         * @param verifierHex The verifier the client derived from the code.
         * @param newHash Argon2 over the new credential.
         * @param saltHex The salt the credential was derived with.
         * @param userId Set to the account's id on Done.
         * @param opening When given, filled on Done: the matched slot's wrap, the
         *        keyring wrap and a new admit token, if the slot had a wrap. The
         *        reset clears the set, and its wraps go with it.
         * @return Done, InvalidCode (no such account or no such unspent code) or Failed.
         */
        BackupReset resetWithBackupCode(const QString& accountId, const QString& verifierHex, const QString& newHash,
                                        const QString& saltHex, uint64_t& userId, CodeOpening* opening = nullptr);

        /**
         * @brief The connection writing the codes, asked on the locked account row (codeset::writerRefusal()).
         *
         * Its device becomes users.codes_writer: a list that removes that
         * device clears the set.
         */
        struct CodesAuthor {
            QString deviceId;          ///< The device the connection named, or claims while not linked; empty for none.
            bool linkedState = false;  ///< Whether the connection is bound Linked.
        };

        /** @brief What replaceBackupCodes() and provisionRecovery() did. */
        enum class CodesWrite {
            Stored,         ///< The new set is the account's, with its wraps if they came.
            NotLinked,      ///< The account has a list and the author is no device it holds (codeset::writerRefusal()): nothing changed.
            WrapsRequired,  ///< The account has a device list, and no wraps came: nothing changed.
            StaleKeyring,   ///< The keyring wrap is older than the one on file: nothing changed.
            KeyringTooNew,  ///< The keyring wrap is past the device list version + 1: nothing changed.
            Failed,         ///< No such account, a malformed verifier, or a write error: nothing changed.
        };

        /**
         * @brief Replaces every backup code for @p userId with the codes behind @p verifiers.
         *
         * Used and unused codes alike are discarded: issuing a new set
         * invalidates the old one entirely, which is the point. The old set's
         * wraps go with it; the new one's are stored when given, with the
         * keyring wrap (same version as on file or newer, and at most the
         * device list version + 1: codeset::keyringWithinCap()). An account
         * with a device list must give them (@p requireWraps).
         *
         * @param userId The account.
         * @param verifiers One verifier per new code; see backupCodeDigest().
         * @param wraps One wrap per code, in the verifiers' order; nullptr for none.
         * @param keyring The keyring wrap, given with @p wraps.
         * @param requireWraps Whether an account with a device list must give wraps.
         * @param author The connection writing them.
         */
        CodesWrite replaceBackupCodes(uint64_t userId, const QStringList& verifiers, const QVector<CodeWrap>* wraps,
                                      const KeyringWrap* keyring, bool requireWraps, const CodesAuthor& author);

        /**
         * @brief Sets a new recovery key and a new set of backup codes, both or neither.
         *
         * Wraps are optional here, whether or not the account has a device
         * list: a recovered account sets this up at its next login, before
         * its device holds the code key. CODE_WRAPS_SET adds them later.
         *
         * @param userId The account.
         * @param publicKeyHex The Ed25519 public key, 64 hex characters.
         * @param saltHex The 16-byte Argon2 salt it was derived with, 32 hex characters.
         * @param verifiers One verifier per new code.
         * @param wraps One wrap per code, in the verifiers' order; nullptr for none.
         * @param keyring The keyring wrap, given with @p wraps.
         * @param author The connection writing them.
         */
        CodesWrite provisionRecovery(uint64_t userId, const QString& publicKeyHex, const QString& saltHex,
                                     const QStringList& verifiers, const QVector<CodeWrap>* wraps,
                                     const KeyringWrap* keyring, const CodesAuthor& author);

        /** @brief What setCodeWraps() did. */
        enum class WrapsWrite {
            Stored,        ///< The wraps and the keyring wrap are on file.
            NotLinked,     ///< The author is no device the account's list holds: nothing changed.
            AlreadySet,    ///< The current set has wraps already: nothing changed.
            NoCodes,       ///< The account has no set of codes: nothing changed.
            SetMismatch,   ///< The set named is not the one on file (new codes came meanwhile): nothing changed.
            StaleKeyring,  ///< The keyring wrap is older than the one on file: nothing changed.
            KeyringTooNew, ///< The keyring wrap is past the device list version + 1: nothing changed.
            Failed,        ///< A write error, or a row without its seal: nothing changed.
        };

        /**
         * @brief Gives the current set of codes its wraps, once: CODE_WRAPS_SET.
         *
         * For the first device after registration, whose codes were made
         * before it had a code key. Only to the set the device made (@p setId),
         * and only while no wrap of it is on file; wraps of an earlier set
         * are cleared first.
         *
         * @param userId The account.
         * @param setId The set the wraps are for, as the device names it (codeset::setIdOf()).
         * @param wraps One wrap per code, in the set's order.
         * @param keyring The keyring wrap.
         * @param author The connection writing them; its device becomes the set's writer.
         * @param storedVersion Set to the keyring version on file on StaleKeyring, to the highest accepted on KeyringTooNew.
         */
        WrapsWrite setCodeWraps(uint64_t userId, const QByteArray& setId, const QVector<CodeWrap>& wraps,
                                const KeyringWrap& keyring, const CodesAuthor& author, quint32* storedVersion = nullptr);

        /** @brief What setKeyringWrap() did. */
        enum class KeyringWrite { Stored, NotLinked, Stale, TooNew, Failed };

        /**
         * @brief Replaces the keyring wrap with a newer one: KEYRING_SET.
         * @param userId The account.
         * @param keyring The new wrap; its version must be above the one on file, and at most the device list version + 1.
         * @param author The connection writing it.
         * @param storedVersion Set to the version on file on Stale, to the highest accepted on TooNew.
         */
        KeyringWrite setKeyringWrap(uint64_t userId, const KeyringWrap& keyring, const CodesAuthor& author,
                                    quint32* storedVersion = nullptr);

        /** @brief How openWithBackupCode() ended. */
        enum class CodeOpen {
            Opened,       ///< The code is spent; its wrap, the keyring and an admit token are in the opening.
            InvalidCode,  ///< No unspent code of the account has this verifier.
            NoWrap,       ///< The code is good but its slot has no wrap (or the account no keyring): not spent.
            Failed,       ///< A write error: nothing spent.
        };

        /**
         * @brief Spends one backup code to open its wrap: BACKUP_CODE_OPEN.
         *
         * The password stays; only this code is spent (it keeps its slot,
         * marked), and its wrap goes. Compared like resetWithBackupCode().
         *
         * @param userId The account.
         * @param verifierHex The verifier the client derived from the code.
         * @param opening Filled on Opened.
         * @param unspentLeft Set on Opened to how many codes of the set are left.
         */
        CodeOpen openWithBackupCode(uint64_t userId, const QString& verifierHex, CodeOpening* opening, int* unspentLeft = nullptr);

        /** @brief Whether the account's current set of codes has wraps on file, and the keyring wrap they open: HELLO's codeWraps. */
        bool hasCodeWraps(uint64_t userId);

        /**
         * @brief Sets a new credential, as a recovery does.
         *
         * Also clears a pending password change: a recovered account has
         * just chosen its password. And voids the recovery key and every
         * backup code, and the Apoptosis Code: whoever forced the recovery may
         * have set their own up first, and the account is not its holder's
         * again while they work. The client sets up new ones at the next
         * login; see hasRecoveryKey() and apoptosisOf().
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
         * @return Whether the account has a recovery key; true when it cannot be read.
         * @param userId The account.
         */
        bool hasRecoveryKey(uint64_t userId);

        /**
         * @struct ApoptosisSlot
         * @brief An account's Apoptosis Code, as the users table holds it.
         *
         * One slot, so every login checks exactly one hash besides the
         * password's. A code that was used becomes an extra sign-in in the
         * same slot: it still logs in, and erases nothing.
         */
        struct ApoptosisSlot {
            /** @brief What the slot holds. */
            enum class Kind {
                None,  ///< Never set, or cleared by a recovery: the client sets one up.
                Code,  ///< A code that erases the account's data when typed at sign-in.
                Extra  ///< A code that was used: it only signs in.
            };

            Kind    kind = Kind::None; ///< What it holds.
            QString hash;              ///< The Argon2 hash of its credential; empty for None.
            bool    own = false;       ///< Whether its holder chose it, rather than taking a generated one.
            qint64  usedMs = 0;        ///< When it was used, for Extra; 0 otherwise.
            QString wipeMark;          ///< The account's current wipe mark, 32 hex characters.
        };

        /**
         * @brief Reads an account's Apoptosis Code and wipe mark.
         *
         * An account without a wipe mark is given one here.
         *
         * @param userId The account.
         * @param ok Set to false when it could not be read; the slot is then empty.
         */
        ApoptosisSlot apoptosisOf(uint64_t userId, bool* ok = nullptr);

        /**
         * @brief Replaces what an account keeps of its password, if it is still @p expected.
         *
         * For converting a hash from before protocol 53 once its password was
         * proved: a password changed meanwhile is left alone.
         *
         * @param replacement A keyed verifier (CredentialVerifier.h).
         * @return false if nothing was written.
         */
        bool replaceHashedPassword(uint64_t userId, const QString& expected, const QString& replacement);

        /**
         * @brief Replaces what the account's Apoptosis Code slot keeps, if it is still @p expected.
         *
         * For converting a code from before protocol 53 once it was proved;
         * the slot's kind, chooser and time of use stay as they are.
         *
         * @param replacement A keyed verifier (CredentialVerifier.h).
         * @return false if nothing was written.
         */
        bool replaceApoptosisHash(uint64_t userId, const QString& expected, const QString& replacement);

        /**
         * @brief Sets an account's Apoptosis Code, replacing whatever the slot held.
         * @param userId The account.
         * @param hash What is kept of the code's credential: a keyed verifier.
         * @param own Whether its holder chose it.
         * @return false if nothing was written.
         */
        bool setApoptosisCode(uint64_t userId, const QString& hash, bool own);

        /**
         * @brief Sets an account's first Apoptosis Code, if it has none yet.
         * @return false if it already had one, or nothing was written.
         */
        bool setFirstApoptosisCode(uint64_t userId, const QString& hash, bool own);

        /**
         * @brief Empties the slot, if it holds an extra sign-in.
         * @return false if it held something else, or nothing was written.
         */
        bool removeApoptosisExtra(uint64_t userId);

        /** @brief What erasing an account's data leaves in place of its profile. */
        struct ErasedProfile {
            QString avatarBase64; ///< The default picture.
            QString wipeMark;     ///< The account's new wipe mark.
            QString extraHash;    ///< The used code's hash, kept as an extra sign-in.
            bool    own = false;  ///< Whether its holder had chosen that code.
            qint64  usedMs = 0;   ///< When it was used.
            QString keepChain;    ///< The resume chain of the sign-in doing the erasing, which outlives it; empty for none.
        };

        /**
         * @brief Erases what the users database holds of an account, in one transaction.
         *
         * Its profile goes back to a new account's, its DM keys, prekeys,
         * mailboxes and conversations go, and so do its blocks of others and
         * its resume chains, bar the one named in the profile. Its name leaves the audit log. The username,
         * password, recovery key, backup codes and roles stay. The code that
         * was used moves to the extra sign-in, last: a failure part-way leaves
         * it armed, so the next sign-in with it erases again.
         *
         * @param userId The account.
         * @param profile What takes the profile's place.
         * @return false if nothing was changed.
         */
        bool eraseAccountData(uint64_t userId, const ErasedProfile& profile);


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
         * @brief Takes an account's password away: no login with it works any more.
         *
         * For an operator who thinks it was learned by someone else. The
         * account comes back only through recovery, with a backup code or
         * its recovery phrase, which sets a new one.
         *
         * @return false if the row was not updated.
         */
        bool revokePassword(uint64_t userId);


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
         * @brief Several accounts at once, for resolving author names.
         *
         * From memory, as getUsers() keeps them.
         *
         * @param userIds The accounts to load.
         * @return Account id to user, for those that exist.
         */
        QHash<uint64_t, User> getUsersByIds(const QSet<uint64_t>& userIds);

        /**
         * @struct DmDevicePrekeys
         * @brief One device's part of a prekey bundle.
         */
        struct DmDevicePrekeys {
            QString deviceId;          ///< The device.
            qint64 spkKeyId = 0;       ///< Its signed prekey's id.
            QString spkPublicKey;      ///< The signed prekey, base64.
            QString spkSignature;      ///< The identity key's signature over it, base64.
            bool hasOpk = false;       ///< Whether a one-time prekey was spent for it.
            qint64 opkKeyId = 0;       ///< That key's id.
            QString opkPublicKey;      ///< That key, base64.
        };

        /**
         * @struct DmBundles
         * @brief Everything a caller needs to open sessions with one account's devices.
         */
        struct DmBundles {
            bool found = false;        ///< false if the account has no identity keys.
            QString dhPublicKey;       ///< Their X25519 identity key, hex.
            QString signPublicKey;     ///< Their Ed25519 identity key, base64.
            QVector<DmDevicePrekeys> devices; ///< One per asked-for device with a signed prekey, in the order asked.
        };

        /**
         * @brief Reads the identity keys and the prekeys of the named devices, spending one one-time prekey of each.
         *
         * Atomic: each one-time prekey is removed in the transaction it is
         * read in, so two callers never receive the same one. A device with no
         * signed prekey on file is left out.
         *
         * @param targetUserId The account whose bundle is wanted.
         * @param deviceIds The devices, sorted; others it has are not read.
         * @param withOpk false for a bundle without one-time prekeys, which spends nothing.
         */
        DmBundles fetchDmBundles(uint64_t targetUserId, const QStringList& deviceIds, bool withOpk);

        // --- Linked devices ------------------------------------------------------

        /**
         * @struct DeviceList
         * @brief An account's device list as the server has it on file.
         */
        struct DeviceList {
            bool found = false;    ///< false while the account has none, or its row does not carry its seal.
            quint32 version = 0;   ///< Its version, from 1.
            QStringList devices;   ///< Its device ids, sorted.
            QString signature;     ///< The identity key's signature over deviceListMessage(), base64.
            QStringList reachable; ///< The listed devices with a signed prekey on file, sorted; only when asked for.
        };

        /**
         * @brief Reads an account's device list.
         * @param userId The account.
         * @param withReachable Also which listed devices have a signed prekey on file.
         */
        DeviceList deviceList(uint64_t userId, bool withReachable = false);

        /** @brief What storeDeviceList() did. */
        enum class ListWrite {
            Stored,
            Stale,
            NotAdmitted,  ///< An admitted publish whose token is unknown, used or expired: nothing changed.
            Failed,
        };

        /**
         * @brief Replaces an account's device list, and everything that follows it, in one transaction.
         *
         * Stored only over the version the caller checked against (0 for
         * none): another publish in between makes it Stale. The dm_devices
         * rows follow the list; each removed device's prekeys, mailbox rows
         * and resume chains go.
         *
         * @param userId The account.
         * @param expectedVersion The version on file the publish was checked against; 0 for none.
         * @param version The new version.
         * @param devices The new list, sorted.
         * @param signatureB64 The identity key's signature, base64.
         * @param removed The devices that leave, sorted.
         * @param admitHash For a publish a backup code admitted: the hash of its
         *        token (utils/CodeSet.h admitHashOf()), spent in the same
         *        transaction; nullptr for any other publish.
         * @param codesCleared Set to whether the set of backup codes and their
         *        wraps went with it: a removed device wrote the set
         *        (codeset::removalClearsCodes()). The keyring wrap stays.
         *
         * Lock order: a list that removes devices locks the account's row
         * first, as every writer of the codes does; then the list, then the
         * admit tokens.
         */
        ListWrite storeDeviceList(uint64_t userId, quint32 expectedVersion, quint32 version, const QStringList& devices,
                                  const QString& signatureB64, const QStringList& removed,
                                  const QByteArray* admitHash = nullptr, bool* codesCleared = nullptr);

        /**
         * @brief Gives an account new identity keys and nothing else of its devices.
         *
         * For Start over, and for a first device that made its keys anew: the
         * list, every dm_devices row, every prekey, every mailbox row held for
         * the account, its whole sync log (entries, pins and state), the set
         * of backup codes with their wraps, the keyring wrap and any admit
         * token go, in the transaction that writes the keys. The old codes
         * die with the old keys: the device makes new ones.
         *
         * Lock order as storeDeviceList()'s: the account's row, the list, then the admit tokens.
         *
         * @param userId The account.
         * @param dhPubKeyHex X25519 public key, hex.
         * @param signPubKeyB64 Ed25519 public key, base64.
         * @param syncPins Filled, once it is done, with the attachments the sync log kept, for the caller to let go of.
         * @return false on a write error, with nothing changed.
         */
        bool resetDevices(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyB64, QStringList* syncPins = nullptr);

        /** @brief What setFirstDmIdentityKeys() did. */
        enum class KeyWrite {
            Stored, ///< The account had no keys; these are its keys now.
            Same,   ///< It had these very keys: nothing changed.
            Exists, ///< It has other keys: nothing changed; only starting over replaces them.
            Failed, ///< A write error, or a row without its seal: nothing changed.
        };

        /**
         * @brief Gives an account its first identity keys, and only if it has none.
         *
         * Asked and written in one transaction, on the locked row, so two
         * devices uploading at once cannot both give theirs. Nothing of any
         * device list is touched: replacing keys is resetDevices(), for
         * starting over.
         *
         * @param userId The account.
         * @param dhPubKeyHex X25519 public key, hex.
         * @param signPubKeyB64 Ed25519 public key, base64.
         */
        KeyWrite setFirstDmIdentityKeys(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyB64);

        /**
         * @brief Notes that a listed device is active now.
         * @param userId The account.
         * @param deviceId The device.
         */
        void touchDevice(uint64_t userId, const QString& deviceId);

        /**
         * @brief When each of an account's devices was last active.
         * @param userId The account.
         * @return Device id to milliseconds since the epoch; a device never seen has no entry.
         */
        QHash<QString, qint64> deviceLastSeen(uint64_t userId);

        /**
         * @brief Records which device a chain of resume tokens belongs to.
         * @param chain The chain's id.
         * @param userId The account it must belong to.
         * @param deviceId The device its connection named.
         * @return false on a write error.
         */
        bool bindResumeChainDevice(const QString& chain, uint64_t userId, const QString& deviceId);

        /**
         * @brief Every account that has an accepted conversation with @p userId.
         * @param userId The account.
         * @return Their ids; rows without their seal are left out.
         */
        QVector<uint64_t> acceptedDmPeers(uint64_t userId);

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
         * @brief Stores or replaces one device's signed prekey.
         * @param userId The account the prekey belongs to.
         * @param deviceId The device.
         * @param keyId The prekey's id.
         * @param pubKeyHex The prekey, hex.
         * @param sigHex Signature over the prekey.
         * @param createdAtMs When it was generated.
         * @return false on a write error.
         */
        bool upsertSignedPrekey(uint64_t userId, const QString& deviceId, qint64 keyId, const QString& pubKeyHex,
                                const QString& sigHex, qint64 createdAtMs);

        /**
         * @brief Adds one-time prekeys to one device's pool.
         * @param userId The account they belong to.
         * @param deviceId The device.
         * @param keys Key id and public key, per prekey.
         * @return false on a write error.
         */
        bool insertOneTimePrekeys(uint64_t userId, const QString& deviceId, const QVector<QPair<qint64, QString>>& keys);

        /**
         * @brief Drops every one-time prekey one device has on file.
         *
         * For a device that made its keys anew: the ones before are keys it
         * no longer holds, and a request made with one could never be answered.
         *
         * @param userId The account they belong to.
         * @param deviceId The device.
         * @return false on a write error.
         */
        bool deleteOneTimePrekeys(uint64_t userId, const QString& deviceId);

        /**
         * @brief How many one-time prekeys one device has left.
         * @param userId The account to count for.
         * @param deviceId The device.
         * @return The remaining count, which the client uses to top up.
         */
        int  countOneTimePrekeys(uint64_t userId, const QString& deviceId);

        /**
         * @brief How many messages are queued for a recipient who is offline.
         * @param toUserId The recipient.
         * @return The count, zero on error.
         */
        int  countDmMessageMailbox(uint64_t toUserId);

        /**
         * @brief Holds a DM control message until the recipient device connects.
         *
         * A request or an ending replaces the one before it from the same
         * device to the same device.
         *
         * @param toUserId Recipient.
         * @param toDeviceId The recipient's device.
         * @param fromUserId Sender.
         * @param fromDeviceId The sender's device.
         * @param kind Which control message this is, used to pick a magic.
         * @param payload Body to deliver unchanged.
         * @return The held row's id, which the recipient acknowledges; 0 on a write error.
         */
        quint64 queueDmControl(uint64_t toUserId, const QString& toDeviceId, uint64_t fromUserId, const QString& fromDeviceId,
                               const QString& kind, const QJsonObject& payload);

        /**
         * @struct DmControlMessage
         * @brief One held control message, as it comes back out.
         */
        struct DmControlMessage {
            quint64 id = 0;          ///< Its row, which the recipient acknowledges.
            uint64_t fromUserId = 0; ///< Who sent it.
            QString fromDeviceId;    ///< From which device.
            QString kind;            ///< Which control message it is.
            QJsonObject payload;     ///< The body, unchanged.
        };

        /**
         * @brief Reads a page of the control messages held for one device, deleting nothing.
         *
         * They stay until the recipient acknowledges them (acknowledgeDmMailbox()),
         * so a connection that ends mid-delivery loses none.
         *
         * @param toUserId The recipient.
         * @param toDeviceId The recipient's device.
         * @param afterId Only rows with a higher id, so the next page starts where this one ended.
         * @param maxRows Most rows in the page.
         * @param maxBytes Most payload bytes in it, past its first row.
         * @return The messages, oldest first; empty when none are left.
         */
        QVector<DmControlMessage> dmControlPage(uint64_t toUserId, const QString& toDeviceId, quint64 afterId, int maxRows,
                                                qint64 maxBytes);

        /**
         * @brief Deletes what a recipient has acknowledged.
         *
         * Only rows held for @p userId's device @p deviceId, whatever ids are
         * named: nobody can delete another account's or another device's mailbox.
         *
         * @param userId The acknowledging account.
         * @param deviceId The acknowledging device.
         * @param messagesUpTo Highest direct-message row handled, or 0 for none.
         * @param controlsUpTo Highest control-message row handled, or 0 for none.
         * @return false on a write error.
         */
        bool acknowledgeDmMailbox(uint64_t userId, const QString& deviceId, quint64 messagesUpTo, quint64 controlsUpTo);

        /**
         * @brief The server settings set from the app.
         * @return Name to value; a setting never set has no entry.
         */
        QHash<QString, QString> serverSettings();

        /**
         * @brief Keeps a server setting.
         * @param name The setting.
         * @param value Its value.
         * @return false on a write error.
         */
        bool storeServerSetting(const QString& name, const QString& value);

        /** @brief The server's name, message of the day and picture, as its owner last saved them. */
        struct ServerProfileRow {
            QString    name;
            QString    motd;
            QByteArray icon;          ///< A still PNG; empty for none.
            QByteArray iconAnimated;  ///< A GIF; empty for none.
        };

        /**
         * @brief The server's profile as last saved from the app.
         * @return It, or nothing while it has never been saved and the .env still decides.
         */
        std::optional<ServerProfileRow> serverProfile();

        /**
         * @brief Keeps the server's profile, whole.
         * @return false on a write error.
         */
        bool storeServerProfile(const ServerProfileRow& profile);

        /**
         * @brief Keeps a server setting only if it has none yet, never overwriting one that is there.
         * @param name The setting.
         * @param value Its value.
         * @return true if this call stored it; false if one was there already, or on a write error.
         */
        bool addServerSetting(const QString& name, const QString& value);

        /**
         * @brief Once for a database: the picture every account was once given goes from every account
         *        still holding it, the owner's becoming @p ownerPicture.
         *
         * Nobody is given a picture any more; the client makes one of their
         * initial. Each picture held is read once by its hash, and recognised
         * by its pixels, not its bytes. Marked done in server_settings.
         *
         * @return How many accounts changed; -1 when it was done before, or on error.
         */
        int replaceFormerDefaultAvatars(uint64_t ownerId, const QString& ownerPicture);

        /** @brief What writing an emoji or sticker came to. */
        enum class ExpressionWrite { Done, NameTaken, NotFound, Failed };

        /** @return The server's emoji and stickers, oldest first, without their pictures. */
        std::vector<model::expressions::Expression> expressions();

        /**
         * @brief Keeps a new emoji or sticker.
         * @param e What it is; its hash must be of @p image.
         * @param image Its picture, as base64.
         */
        ExpressionWrite addExpression(const model::expressions::Expression& e, const QString& image);

        /**
         * @brief Renames an emoji or sticker.
         * @param out What it is now, when it was found.
         */
        ExpressionWrite renameExpression(quint64 id, const QString& name, model::expressions::Expression* out);

        /**
         * @brief Removes an emoji or sticker.
         * @param out What it was, when it was found.
         */
        ExpressionWrite removeExpression(quint64 id, model::expressions::Expression* out);

        /** @return What kind of picture @p id is, or nothing if there is none. */
        std::optional<model::expressions::Kind> expressionKind(quint64 id);

        /**
         * @brief The presence an account chose.
         * @param userId The account.
         * @return Its choice; Online if it has none or cannot be read.
         */
        model::Presence presenceOf(uint64_t userId);

        /**
         * @brief Keeps the presence an account chose, for its next logins.
         * @param userId The account.
         * @param presence The choice.
         * @return false on a write error.
         */
        bool setPresence(uint64_t userId, model::Presence presence);

        /** @brief What came of presenting a resume token. */
        struct Resumption {
            /** @brief The verdict. */
            enum class Outcome {
                Resumed,   ///< The token was good: the account and the next token are filled in.
                Refused,   ///< No such chain, an expired one, or resuming is off.
                Replayed,  ///< A chain's secret that is no longer its own: the chain is ended.
                Unavailable ///< The database failed: nothing was decided, and asking again may work.
            };

            Outcome  outcome = Outcome::Refused; ///< The verdict.
            uint64_t userId  = 0;                ///< The account, unless Refused.
            QString  chain;                      ///< The chain, unless Refused.
            QString  nextToken;                  ///< What the device resumes with next time, when Resumed.
            bool     viaCode = false;            ///< Whether the chain began with the account's Apoptosis Code.
        };

        /** @return Whether resume tokens are handed out and taken; RESUME_DAYS of 0 turns them off. */
        bool resumesEnabled() const { return resumeDays_ > 0; }

        /**
         * @brief Starts a device's chain of resume tokens, after a password login.
         *
         * The account's expired chains go, and its oldest ones while it has
         * kMaxResumeChains or more.
         *
         * @param userId The account that logged in.
         * @param chain Set to the new chain's id.
         * @param viaCode Whether it logged in with its Apoptosis Code, which its resumed sessions remember.
         * @return The first token, or an empty string when resuming is off or the write failed.
         */
        QString startResumeChain(uint64_t userId, QString& chain, bool viaCode = false);

        /**
         * @brief Checks a resume token and hands out the next one.
         *
         * Each token works until the device has used the one after it. A
         * secret the chain no longer holds ends the chain: either the device
         * or someone with a copy of its token used it before, and which one
         * cannot be told.
         *
         * @param token The token as sent, already shaped by isResumeToken().
         * @return The verdict.
         */
        Resumption resume(const QString& token);

        /**
         * @brief Whether a chain still stands for an account.
         * @param chain The chain's id.
         * @param userId The account it must belong to.
         */
        bool resumeChainStands(const QString& chain, uint64_t userId);

        /**
         * @brief Ends an account's chains of resume tokens.
         * @param userId The account.
         * @param keep A chain to leave standing, or empty for none.
         */
        void endResumeChains(uint64_t userId, const QString& keep = {});

        /**
         * @brief Ends one chain of resume tokens.
         * @param chain The chain's id.
         */
        void endResumeChain(const QString& chain);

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

        /**
         * @brief Whether a user takes requests from people on linked servers (17g-2): "linked" (the default) or "off".
         * @param userId The account.
         * @return true for linked; false for off, and for a row that fails its seal or is not there.
         */
        bool plexusRequestsOn(uint64_t userId);

        /**
         * @brief Sets whether a user takes requests from people on linked servers.
         * @param userId The account.
         * @param on true for linked, false for off.
         * @return false on a write error.
         */
        bool setPlexusRequests(uint64_t userId, bool on);

        /** @brief What queueDmMessageMailbox() did. */
        enum class MailboxResult { Queued, Full, Failed };

        /**
         * @struct MailboxedDmMessage
         * @brief One direct message held for one device, as it goes in and comes back out.
         *
         * Opaque here: the body sealed under a key, and that key sealed for
         * this one device with the ratchet header beside it. They come back
         * out unchanged, or the device cannot open the message.
         */
        struct MailboxedDmMessage {
            quint64 id = 0;                   ///< Its row, which the device acknowledges.
            uint64_t fromUserId = 0;          ///< Who sent it.
            QString fromDeviceId;             ///< From which device.
            QString ciphertext;               ///< The body, base64.
            QString nonce;                    ///< The body's nonce, base64.
            qint64 timestampMs = 0;           ///< When the sender says it was sent.
            QString ratchetKey;               ///< The key envelope's ratchet key, base64.
            quint32 previousChainLength = 0;  ///< Its ratchet header's previous chain length.
            quint32 messageNumber = 0;        ///< Its ratchet header's message number.
            QString keyNonce;                 ///< The key envelope's nonce, base64.
            QString keyCiphertext;            ///< The sealed message key, base64.
            uint64_t copyTo = 0;              ///< For a copy of the sender's own message, the conversation's peer; 0 for a received one.
            quint64 copyToLinkId = 0;         ///< That peer's link when the peer is on a linked server (17g-2); 0 for a local one.
            quint64 fromLinkId = 0;           ///< A message from a linked server: its link; 0 for a local sender (fromUserId).
            uint64_t fromRemoteUser = 0;      ///< Its sender's id on that server.
            QString sendId;                   ///< The send it was (base64), for a remote message or its copy; empty for a local one.
        };

        /**
         * @brief Holds a direct message until the recipient device next connects.
         *
         * Counted and inserted under one lock, so two senders cannot both
         * slip in under the bounds at once.
         *
         * @param toUserId The account it is held for.
         * @param toDeviceId The device it is held for.
         * @param message What to hold; its id is ignored.
         * @param maxTotal Most messages the mailbox holds for this device, from anyone.
         * @param maxPerSender Most it holds from this one sender; 0 for no such bound.
         * @param rowId Set to the new row's id when it was queued, which the device acknowledges.
         * @return Queued, Full when either bound is reached, Failed on a database error.
         */
        MailboxResult queueDmMessageMailbox(uint64_t toUserId, const QString& toDeviceId, const MailboxedDmMessage& message,
                                            int maxTotal, int maxPerSender, quint64* rowId = nullptr);

        /**
         * @brief Reads a page of the direct messages held for one device, deleting nothing.
         *
         * See dmControlPage(): they stay until acknowledged.
         *
         * @param toUserId The recipient.
         * @param toDeviceId The recipient's device.
         * @param afterId Only rows with a higher id.
         * @param maxRows Most rows in the page.
         * @param maxBytes Most ciphertext characters in it, past its first row.
         * @return The messages, oldest first; empty when none are left.
         */
        QVector<MailboxedDmMessage> dmMessagePage(uint64_t toUserId, const QString& toDeviceId, quint64 afterId, int maxRows,
                                                  qint64 maxBytes);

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
         * @brief Rewrites the action and details of an entry already kept; its id, actor and target stay.
         * @return false if no such entry is there (pruned meanwhile) or it could not be written.
         */
        bool updateAuditEntry(uint64_t entryId, const QString& action, const QJsonObject& details);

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

        /** @brief How long a username given up by a rename or a deletion stays out of everyone else's reach. */
        static constexpr int kReleasedUsernameDays = 30;

        /**
         * @brief Whether a username would pass for one already taken.
         * @param username The name wanted, valid by policy.
         * @param exceptUserId An account whose own name does not count, for a rename; 0 for none.
         * @return true if another account's name has the same skeleton (utils::usernameSkeleton()),
         *         or one with it was given up by any other account in the last kReleasedUsernameDays.
         */
        bool usernameLooksTaken(const QString& username, uint64_t exceptUserId);

        /**
         * @brief Removes what is kept only for a while and whose time has passed.
         *
         * Resume chains unused or too old, usernames held back past
         * kReleasedUsernameDays, and admit tokens past their 15 minutes.
         * At startup and hourly.
         */
        void sweepExpired();

        /**
         * @brief Whether a display name would pass for another account's username.
         *
         * Compared by lookAlikeKey(), so neither another script's letters,
         * accents, spacing nor case make a moderator's name free to wear.
         *
         * @param displayName The name, as it would be stored.
         * @param exceptUserId The account choosing it, whose own username it may look like.
         * @return true if someone else's username or display name looks the same.
         */
        bool displayNameLooksLikeSomeone(const QString& displayName, uint64_t exceptUserId);

        /**
         * @brief Whether a username passes for another member's display name.
         *
         * The other way round from displayNameLooksLikeSomeone(): a name
         * registered or taken later must not become the one people were told
         * to trust under someone else's display name.
         *
         * @param username The username being claimed.
         * @param exceptUserId The account claiming it, 0 for a new one.
         */
        bool usernameLooksLikeADisplayName(const QString& username, uint64_t exceptUserId);

        /** @return Every account's id, banned ones too: everyone a member list can show. From the cache members() keeps. */
        std::vector<uint64_t> memberIds();

        /** @return Moved on with every change to any account; what memberIds() was read at is current while it has not. */
        uint64_t membersGeneration();

    private:
        /**
         * @brief What getUser() and getUserWithoutAvatar() read.
         * @param userId The account, or 0 to look up @p username.
         * @param username A username, matched through the username index.
         * @param withAvatar Whether to read the avatar image, or only its hash.
         * @return The user, or a default-constructed one if there is none.
         */
        User readUser(qint64 userId, const std::string& username, bool withAvatar);

        /** @brief One try of storeDeviceList(), which tries again when a try fails (a lost deadlock rolls back whole). */
        ListWrite storeDeviceListOnce(uint64_t userId, quint32 expectedVersion, quint32 version, const QStringList& devices,
                                      const QString& signatureB64, const QStringList& removed, const QByteArray* admitHash,
                                      bool* codesCleared);

        /**
         * @brief Takes an account out of every audit entry, as actor and as target.
         *
         * Its entries as actor keep one random alias in place of the id, so
         * they still read as one actor without leading back to the account.
         * Only what the indexes find: what the details name is for
         * forgetNamedInAuditDetails().
         *
         * @param db A connection inside a transaction.
         * @param userId The account.
         * @return false on error.
         */
        bool forgetInAuditLog(QSqlDatabase& db, uint64_t userId);

        /**
         * @brief Takes an account's id out of the audit log's details, in chunks of its own.
         *
         * The details are an unindexed text column, so finding the entries
         * that name the account reads the whole log. Done on a connection of
         * its own, a few thousand entries at a time by id, each chunk in
         * READ COMMITTED and committed alone: nothing that records an audit
         * entry waits on it for more than a chunk. Run before the
         * transaction that erases or deletes the account, never inside it;
         * done again by a retry if that fails.
         *
         * @param userId The account.
         * @return false on error, with the log scrubbed as far as it got.
         */
        bool forgetNamedInAuditDetails(uint64_t userId);

        /**
         * @brief The keyed index of a username's skeleton.
         * @param username The name.
         * @return 64 hex characters.
         */
        QString skeletonIndex(const QString& username) const;

        /**
         * @brief Holds back a name an account gave up, and lets go of one it took back.
         * @param db A connection inside the rename's transaction.
         * @param releasedSkeleton The skeleton index of the name given up.
         * @param takenSkeleton The skeleton index of the name taken.
         * @param userId The account.
         * @return false on error.
         */
        bool reserveReleasedUsername(QSqlDatabase& db, const QString& releasedSkeleton, const QString& takenSkeleton,
                                     uint64_t userId);

        /**
         * @brief Opens a sealed column of the row @p query is on.
         *
         * A value that does not open, under the wrong server key or after
         * tampering, reads as empty: an account with no name is one nothing
         * can log into or be shown as, which is the safe way to fail.
         *
         * @param query A query positioned on a users row that selected user_id.
         * @param column "username", "bio", "custom_status" or "display_name".
         * @return The plain value.
         */
        QString openColumn(const QSqlQuery& query, const char* column) const;

        /**
         * @brief Returns a connection to the pool and wakes one waiter.
         * @param conn The connection to give back.
         */
        void release(QSqlDatabase* conn);

        /**
         * @brief Makes sure a borrowed connection still reaches the database.
         *
         * A database restart, a backup tool or the server's wait_timeout kills
         * the pooled connections without telling anyone, and every statement
         * on a dead one fails as "no row". Runs a trivial statement and, when
         * it fails, closes and opens the connection again.
         *
         * @param db The borrowed connection.
         * @return False when it could not be brought back (the database is down).
         */
        bool revive(QSqlDatabase& db);

        /** @brief When a pooled connection was given back, and whether the last check on it failed. */
        struct Idle {
            std::chrono::steady_clock::time_point since{};
            bool suspect = false;
        };

        std::vector<std::unique_ptr<QSqlDatabase>> connections_;
        std::vector<QSqlDatabase*>                 available_;
        std::unordered_map<QSqlDatabase*, Idle>    idle_;
        std::mutex                                 mutex_;
        std::condition_variable                    cv_;
        std::vector<std::string>                   connectionNames_;

        /** @brief Seals usernames, bios and custom statuses; set once the .env is loaded. */
        std::optional<FieldCipher>                 cipher_;

        /** @brief A sealed value no account owns, opened for an unknown name so it costs what a known one does. */
        QString                                    decoySealed_;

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
         * @brief A connection idle this long is tested before it is lent out.
         *
         * Short enough that a connection killed by a database restart is
         * found by the check and not by a member's request; connections in
         * steady use never pay the round trip.
         */
        static constexpr int kIdleCheckSeconds = 5;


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

        /**
         * @brief Every account's public fields, as kept in memory; see getUsers().
         *
         * Read whole the first time, then only the accounts changed since.
         */
        QHash<uint64_t, User> members();

        /**
         * @brief Reads accounts' public fields from the database.
         * @param only The accounts to read, or nullptr for every one.
         */
        QHash<uint64_t, User> readMembers(const QSet<uint64_t>* only);

        /** @brief An account's public fields were written, or it was removed: read it again when next wanted. */
        void memberChanged(uint64_t userId);

        /** @brief Calls memberChanged() on every way out of a write. */
        struct MemberWrite {
            UserDatabase& db;
            uint64_t userId;
            ~MemberWrite() { db.memberChanged(userId); }
        };

        /** @brief See members(): what is known, and which accounts changed since they were read. */
        QHash<uint64_t, User> members_;
        bool membersLoaded_ = false;
        QSet<uint64_t> membersStale_;

        /** @brief Moved on by every change, so a read that raced one is not kept. */
        uint64_t membersGeneration_ = 0;

        /**
         * @brief The look-alike keys (utils::lookAlikeKey()) of every account's username and display name.
         *
         * Kept with members_, under membersMutex_, so a name checked against
         * every account is one lookup, not a key worked out per account.
         */
        struct LookKeys { QString username; QString displayName; };
        QHash<uint64_t, LookKeys> lookKeysOf_;
        QHash<QString, QSet<uint64_t>> byUsernameLook_;
        QHash<QString, QSet<uint64_t>> byDisplayLook_;

        /** @brief Files an account's keys, or takes them out (@p user nullptr). Call with membersMutex_ held. */
        void indexLookKeysLocked(uint64_t userId, const User* user);

        /**
         * @brief Whether an account other than @p exceptUserId has a name with this look-alike key.
         * @param key The key.
         * @param usernames Count usernames.
         * @param displayNames Count display names.
         */
        bool lookAlikeTaken(const QString& key, uint64_t exceptUserId, bool usernames, bool displayNames);

        std::mutex membersMutex_;

        /**
         * @brief Ends the chains past their time, at startup and from sweepExpired().
         * @param db The connection the migrations ran on.
         */
        void purgeExpiredResumeChains(QSqlDatabase& db);

        /**
         * @brief Days a chain of resume tokens stands unused, from RESUME_DAYS.
         *
         * 30 by default, at most kMaxResumeDays; 0 turns resuming off.
         */
        int resumeDays_ = 30;

        /** @brief Days a chain stands at most, used or not: then the password is asked again. */
        static constexpr int kMaxResumeDays = 90;

        /** @brief Chains one account may hold: one per device it stays logged in on. */
        static constexpr int kMaxResumeChains = 10;

        /** @brief Most held control messages for one recipient device. */
        static constexpr int kMaxDmControlPerUser = 2000;

        /** @brief Most edits one sender may have waiting for one recipient: a tenth of the room, so one cannot take it all. */
        static constexpr int kMaxDmEditsPerSender = 200;

        /** @brief Most bytes of control messages held for one recipient device, all of which a login reads at once. */
        static constexpr qint64 kMaxDmControlBytesPerUser = 32 * 1024 * 1024;

        /** @brief Largest control payload held for a recipient; a request is a few hundred bytes, an edit a message's worth. */
        static constexpr int kMaxDmControlPayloadBytes = 160 * 1024;

    };
}