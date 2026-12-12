/**
 * @file UserDatabase.h
 * @brief The accounts and what the users database holds about them, over a ConnectionPool.
 * @author SashexSRB
 */

#pragma once

#include <optional>

#include <QSqlDatabase>
#include <stdexcept>
#include <QSqlQuery>
#include <QSqlError>
#include <QString>
#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QStringList>
#include <QVector>
#include <QByteArray>
#include <vector>
#include <mutex>
#include <memory>
#include "src/model/AuditEntry.h"
#include "src/model/Expressions.h"
#include "src/model/User.h"
#include "src/utils/dotenv.h"
#include "src/security/FieldCipher.h"
#include "src/store/sql/ConnectionPool.h"

using synapsys::model::User;

namespace synapsys::services {

    class KeyLog;

    /**
     * @brief The member-card fields a profile update may carry; unset means leave alone.
     * Outside UserDatabase so it is complete where the default argument that takes it is declared.
     */
    struct ProfileExtras {
        std::optional<QString> bio;   ///< The new bio, if the request carried one.
        std::optional<QString> customStatus; ///< The new custom status, if the request carried one.
        std::optional<QString> displayName;  ///< The new display name, if the request carried one; empty clears it.
        QString banner;               ///< The normalised banner, base64; empty for no change.
        bool clearBanner = false;     ///< true to remove the banner.
        bool clearAvatar = false;     ///< true to remove the picture: the client makes one of the initial.
    };

    /** @brief The accounts and everything the users database holds about them, over a ConnectionPool. */
    class UserDatabase {
    public:
        /** @throws std::runtime_error if the .env is missing or the pool cannot open. */
        UserDatabase();
        ~UserDatabase();

        UserDatabase(const UserDatabase&) = delete;
        UserDatabase& operator=(const UserDatabase&) = delete;

        using ConnectionGuard = ConnectionPool::ConnectionGuard;

        /** @brief Borrows a pooled connection; see ConnectionPool::acquire(). */
        ConnectionGuard acquire() { return pool_->acquire(); }

        /** @brief See ConnectionPool::armTimeouts(). */
        void armTimeouts() { pool_->armTimeouts(); }

        /** @return The pool, for the stores that share it. */
        ConnectionPool& pool() { return *pool_; }

        /** @brief Initializes the users table if it does not exist. @return false on failure. */
        bool initializeDatabase();

        /** @brief Whether initializeDatabase() stopped: the accounts are sealed under another key (lost, Second Apoptosis, swapped). */
        bool sealedUnderAnotherKey() const { return sealedUnderAnotherKey_; }

        /** @brief Whether the migrations created the schema at this start. */
        bool freshSchema() const { return freshSchema_; }

        /** @brief The key log every identity key and device list write appends to; set once at start, without it those writes fail. */
        void setKeyLog(KeyLog* log) { keyLog_ = log; }

        /** @brief Applies every migration newer than the recorded version; call with the schema advisory lock held on @p db. */
        bool runMigrations(QSqlDatabase& db);

        /** @brief Whether the accounts open under this server key (true when there are none); one sealed username decides it. */
        bool opensUnderThisKey(QSqlDatabase& db);

        /** @brief Set by initializeDatabase() when opensUnderThisKey() said no. */
        bool sealedUnderAnotherKey_ = false;
        bool freshSchema_ = false;  ///< The migrations created the schema at this start.
        KeyLog* keyLog_ = nullptr;  ///< See setKeyLog().

        // --- User operations ---
        /** @brief Creates an account, with its Argon2 hash. @return false if the username or account id is taken, or on error. */
        bool insertUser(const User& user);

        /**
         * @brief Loads one active account by id, or else by name or account id; a default User if there is none.
         * @p userId: 0 to look up @p username, matched without case through the username index, or an account id.
         */
        User getUser(
            const qint64& userId,
            const std::string& username = {}
        );

        /** @brief Loads one active account by id. @return The user, or a default-constructed one if there is none. */
        User getUser(uint64_t userId);

        /** @brief Loads one active account by id without its avatar image, which can be megabytes; it is named by hash, as in the roster. */
        User getUserWithoutAvatar(uint64_t userId);

        /**
         * @brief Loads only what a password check needs: id, account id, name, hash, state and salt.
         * No avatar, bio or banner, so the cost does not depend on what the account keeps. An unknown name does the
         * same work (a decoy is opened) and returns nothing. @p userId: 0 to look up @p username.
         */
        User getUserForLogin(qint64 userId, const std::string& username = {});

        /** @brief Whether an active account has this id, without loading it. */
        bool userExists(uint64_t userId);

        /**
         * @brief Looks a user up by account id (upper-case hex) only; a default User if there is no active match.
         * Recovery verifies against the account id, and getUser() also matches usernames, which can be made to look like one.
         */
        User getUserByAccountId(const QString& accountId);

        /** @brief Outcome of updateUser(); NoChange is not Updated: callers reading both as success once let a missing authorization check escalate privilege. */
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
         * A password change is written only while @p checkedHash is still the stored hash: the caller checks the
         * current password against it first, outside any transaction, so no row lock or connection waits on hashing.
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
         * @brief Removes an account and everything keyed to it; @p forgetInAudit also takes it out of the audit log: actor and
         * target in the same transaction, the details before it. @return false if no such account or on error; the account stays.
         */
        bool deleteUser(const qint64& userId, bool forgetInAudit = false);

        /** @brief Every account's public fields for the roster, by id, from memory kept up to date; never a password or a key. */
        std::vector<User> getUsers();

        /**
         * @brief The avatar images named by @p hashes (hash -> base64); a hash nobody has is absent, not an error.
         * No per-user check beyond login: every hash came from a roster the caller was already sent.
         */
        QHash<QString, QString> getAvatarsByHash(const QSet<QString>& hashes);

        /** @return @p user's banner (base64); empty for none. */
        QString bannerOf(const model::User& user) {
            return user.bannerHash().isEmpty() ? QString() : getAvatarsByHash({ user.bannerHash() }).value(user.bannerHash());
        }

        /**
         * @brief Seals words kept outside the user tables with the same data key, such as a reflex's; empty seals to empty.
         * @p column and @p rowId are bound into the seal. @return base64 of nonce and ciphertext.
         */
        QString sealField(const QString& plain, const char* column, quint64 rowId) const;

        /** @return Words sealed by sealField(); nullopt if they do not open under these. */
        std::optional<QString> openField(const QString& sealed, const char* column, quint64 rowId) const;


        /** @brief Marks an account inactive, which is what a ban does. @return false if it was not active, or on error. */
        bool deactivateUser(const qint64& userId);

        /**
         * @brief The salt a login by @p username is derived with, 32 hex. A name no active account has gets the same
         * one every time, from the keyed name index, so the answer does not say whether the account exists.
         */
        QString loginSaltFor(const QString& username);

        /**
         * @brief What is stored for one backup code: a hash of its verifier; empty for something not shaped like one.
         * The verifier is Argon2id over 60 random bits, so one hash is enough at rest and checking costs nothing
         * an unauthenticated caller could use to tie the server up.
         */
        static QString backupCodeDigest(const QString& verifierHex);

        /** @brief How resetWithBackupCode() ended. */
        enum class BackupReset { Done, InvalidCode, Failed };

        // --- Recovery on any device -------------------------------------
        // A backup code may carry a device-made wrap of the code key (dm_code_wraps, tied to the verifier set by
        // its id: rules/CodeSet.h setIdOf()), the account a keyring wrap (dm_keyring_wrap). A code that opens its
        // wrap hands out an admit token, kept by its hash (dm_admit_tokens), for one device list publish.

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
         * @brief Checks a backup code's verifier and, on a match, resets the credential in the same transaction.
         * A failure after the check leaves the code unspent. Every code is compared in constant time, matched or not,
         * and an unknown account answers like a wrong code. The reset clears every code and its wraps (resetCredential()).
         * @p userId: set on Done. @p opening: filled on Done; opened only when the slot's wrap and the keyring wrap are on file, with a new admit token.
         */
        BackupReset resetWithBackupCode(const QString& accountId, const QString& verifierHex, const QString& newHash,
                                        const QString& saltHex, uint64_t& userId, CodeOpening* opening = nullptr);

        /**
         * @brief The connection writing the codes, asked on the locked account row (codeset::writerRefusal()).
         * Its device becomes users.codes_writer: a list that removes that device clears the set.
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
         * @brief Replaces every backup code, used or not, with the codes behind @p verifiers; the old wraps go too.
         * New wraps (one per verifier, in order; nullptr for none) are stored with @p keyring: the version on file or
         * newer, at most the device list version + 1 (codeset::keyringWithinCap()). @p requireWraps: an account with a
         * device list must give them.
         */
        CodesWrite replaceBackupCodes(uint64_t userId, const QStringList& verifiers, const QVector<CodeWrap>* wraps,
                                      const KeyringWrap* keyring, bool requireWraps, const CodesAuthor& author);

        /**
         * @brief Sets a new recovery key (Ed25519, 64 hex; salt 32 hex) and a new set of backup codes, both or neither.
         * Wraps are optional even with a device list: a recovered account sets this up at its next login, before its
         * device holds the code key. CODE_WRAPS_SET adds them later.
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
         * @brief Gives the current codes their wraps, once (CODE_WRAPS_SET), for a first device whose codes came before its code key.
         * Only to the set the device made (@p setId, codeset::setIdOf()), and only while it has no wrap; an earlier set's
         * wraps are cleared first. The author's device becomes the set's writer. @p storedVersion: set to the version on
         * file on StaleKeyring, to the highest accepted on KeyringTooNew.
         */
        WrapsWrite setCodeWraps(uint64_t userId, const QByteArray& setId, const QVector<CodeWrap>& wraps,
                                const KeyringWrap& keyring, const CodesAuthor& author, quint32* storedVersion = nullptr);

        /** @brief What setKeyringWrap() did. */
        enum class KeyringWrite { Stored, NotLinked, Stale, TooNew, Failed };

        /**
         * @brief Replaces the keyring wrap (KEYRING_SET): above the version on file, at most the device list version + 1.
         * @p storedVersion: set to the version on file on Stale, to the highest accepted on TooNew.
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
         * @brief Spends one backup code to open its wrap (BACKUP_CODE_OPEN); compared like resetWithBackupCode().
         * The password stays; the code keeps its slot, marked spent, and its wrap goes. @p unspentLeft: set on Opened.
         */
        CodeOpen openWithBackupCode(uint64_t userId, const QString& verifierHex, CodeOpening* opening, int* unspentLeft = nullptr);

        /** @brief Whether the account's current set of codes has wraps on file, and the keyring wrap they open: HELLO's codeWraps. */
        bool hasCodeWraps(uint64_t userId);

        /**
         * @brief Sets a new credential, as a recovery does. @return true if the row was changed.
         * Also clears a pending password change and voids the recovery key, every backup code and the Apoptosis Code:
         * whoever forced the recovery may have set their own up first. The client sets up new ones at the next login.
         */
        bool resetCredential(uint64_t userId, const QString& newHash, const QString& saltHex);

        /** @brief Records the recovery public key (Ed25519, 64 hex) and its Argon2 salt (32 hex). @return false if no row was updated. */
        bool storeRecoveryKey(uint64_t userId, const QString& publicKeyHex, const QString& saltHex);

        /** @return Whether the account has a recovery key; true when it cannot be read. */
        bool hasRecoveryKey(uint64_t userId);

        /**
         * @brief An account's Apoptosis Code slot. One slot, so every login checks exactly one hash besides the password's.
         * A used code becomes an extra sign-in in the same slot: it still logs in, and erases nothing.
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

        /** @brief Reads an account's Apoptosis Code and wipe mark, giving it one if it has none. @p ok: false when unreadable (slot empty). */
        ApoptosisSlot apoptosisOf(uint64_t userId, bool* ok = nullptr);

        /**
         * @brief Replaces the stored password hash with @p replacement (a keyed verifier, CredentialVerifier.h) if it is
         * still @p expected: converts an old-format hash once proved. @return false if nothing was written.
         */
        bool replaceHashedPassword(uint64_t userId, const QString& expected, const QString& replacement);

        /**
         * @brief Replaces what the Apoptosis Code slot keeps with @p replacement (a keyed verifier) if it is still
         * @p expected: converts an old-format code once proved; kind, chooser and time of use stay. @return false if nothing was written.
         */
        bool replaceApoptosisHash(uint64_t userId, const QString& expected, const QString& replacement);

        /** @brief Sets an account's Apoptosis Code (@p hash: a keyed verifier), replacing the slot. @return false if nothing was written. */
        bool setApoptosisCode(uint64_t userId, const QString& hash, bool own);

        /** @brief Sets an account's first Apoptosis Code, if it has none yet. @return false if it had one, or nothing was written. */
        bool setFirstApoptosisCode(uint64_t userId, const QString& hash, bool own);

        /** @brief Empties the slot, if it holds an extra sign-in. @return false if it held something else, or nothing was written. */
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
         * @brief Erases what the users database holds of an account, in one transaction. @return false if nothing changed.
         * The profile resets; DM keys, prekeys, mailboxes, conversations, its blocks of others and its resume chains (bar
         * keepChain) go, and its name leaves the audit log. Username, password, recovery key, backup codes and roles stay.
         * The used code moves to the extra sign-in last: a failure part-way leaves it armed, so the next sign-in erases again.
         */
        bool eraseAccountData(uint64_t userId, const ErasedProfile& profile);


        /** @brief The salt an account's recovery key was derived with: 32 hex, or empty without a recovery key. */
        QString getRecoverySalt(const QString& accountId);

        /**
         * @brief The salt answered for an account id with no account or no recovery key: 32 lowercase hex.
         * Stable for the life of the data key and meaningless without it, so the answer tells nobody whether the account exists.
         */
        QString decoyRecoverySalt(const QString& accountId);


        /** @brief How many accounts exist, active or not. @return The count, or -1 on error. */
        int countUsers();


        /** @brief Marks whether an account must choose a password before doing anything else. @return false if the row was not updated. */
        bool setMustChangePassword(uint64_t userId, bool value);

        /** @brief A data export's rows: @p columns of the rows of @p table whose @p column is @p userId, and how many failed their seal. */
        struct ExportRows {
            QVector<QJsonObject> rows;
            int failed = 0;
        };

        /** @brief The rows of @p table naming @p userId in @p column, each through its seal; throws on a database error. */
        ExportRows exportRows(const QString& table, const QString& column, uint64_t userId, const QStringList& columns);

        /** @brief Restricts an account (kept as it is, no sign-in) or lifts that. @return false if the row was not updated. */
        bool setRestricted(uint64_t userId, bool value);

        /**
         * @brief Takes an account's password away, for an operator who thinks it leaked. @return false if the row was not updated.
         * The account comes back only through recovery (a backup code or its recovery phrase), which sets a new one.
         */
        bool revokePassword(uint64_t userId);


        /** @brief Records a DM request from one user to another. @return false on a database error. */
        bool upsertDmSessionRequest(uint64_t fromUserId, uint64_t toUserId);


        /** @brief Marks a request accepted, if @p accepterId was the one asked. @return false if there was no such open request. */
        bool acceptDmSession(uint64_t accepterId, uint64_t requesterId);


        /** @brief Drops a request, if @p rejecterId was the one asked. @return false if there was no such open request. */
        bool rejectDmSession(uint64_t rejecterId, uint64_t requesterId);


        /** @brief Drops whatever session state the pair has. */
        bool endDmSession(uint64_t a, uint64_t b);


        /** @brief Whether the pair has an accepted session. @return true if traffic between them may be relayed. */
        bool dmSessionAccepted(uint64_t a, uint64_t b);

        QString getRecoveryKey(const QString& accountId);

        /** @brief Marks an account active again, undoing a ban. @return false if it was not inactive, or on error. */
        bool reactivateUser(qint64 userId);

        /** @brief Loads one account whether or not it is active. @return The user, or a default-constructed one if there is none. */
        User getUserAnyStatus(uint64_t userId);

        /** @brief Several accounts at once from memory, for resolving author names; those that exist. */
        QHash<uint64_t, User> getUsersByIds(const QSet<uint64_t>& userIds);

        /** @brief One device's part of a prekey bundle. */
        struct DmDevicePrekeys {
            QString deviceId;          ///< The device.
            qint64 spkKeyId = 0;       ///< Its signed prekey's id.
            QString spkPublicKey;      ///< The signed prekey, base64.
            QString spkSignature;      ///< The identity key's signature over it, base64.
            bool hasOpk = false;       ///< Whether a one-time prekey was spent for it.
            qint64 opkKeyId = 0;       ///< That key's id.
            QString opkPublicKey;      ///< That key, base64.
        };

        /** @brief Everything a caller needs to open sessions with one account's devices. */
        struct DmBundles {
            bool found = false;        ///< false if the account has no identity keys.
            QString dhPublicKey;       ///< Their X25519 identity key, hex.
            QString signPublicKey;     ///< Their Ed25519 identity key, base64.
            QVector<DmDevicePrekeys> devices; ///< One per asked-for device with a signed prekey, in the order asked.
        };

        /**
         * @brief Reads the identity keys and the prekeys of @p deviceIds (sorted), spending one one-time prekey of each.
         * Atomic: each one-time prekey is removed in the transaction it is read in, so two callers never get the same one.
         * A device with no signed prekey is left out. @p withOpk: false reads no one-time prekeys and spends nothing.
         */
        DmBundles fetchDmBundles(uint64_t targetUserId, const QStringList& deviceIds, bool withOpk);

        // --- Linked devices ------------------------------------------------------

        /** @brief An account's device list as the server has it on file. */
        struct DeviceList {
            bool found = false;    ///< false while the account has none, or its row does not carry its seal.
            quint32 version = 0;   ///< Its version, from 1.
            QStringList devices;   ///< Its device ids, sorted.
            QString signature;     ///< The identity key's signature over deviceListMessage(), base64.
            QStringList reachable; ///< The listed devices with a signed prekey on file, sorted; only when asked for.
        };

        /** @brief Reads an account's device list; @p withReachable also says which listed devices have a signed prekey. */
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
         * Stored only over @p expectedVersion (0 for none), else Stale. The dm_devices rows follow the list; each removed
         * device's prekeys, mailbox rows and resume chains go. @p admitHash: for a publish a backup code admitted, its
         * token's hash (rules/CodeSet.h admitHashOf()), spent in the same transaction. @p codesCleared: whether the codes
         * and their wraps went because a removed device wrote them (codeset::removalClearsCodes()); the keyring wrap stays.
         * Lock order: a list that removes devices locks the account row first, as every codes writer does; then the
         * list, then the admit tokens.
         */
        ListWrite storeDeviceList(uint64_t userId, quint32 expectedVersion, quint32 version, const QStringList& devices,
                                  const QString& signatureB64, const QStringList& removed,
                                  const QByteArray* admitHash = nullptr, bool* codesCleared = nullptr);

        /**
         * @brief Gives an account new identity keys and nothing else of its devices: Start over, or a first device that
         * made its keys anew. In the key write's transaction the list, every dm_devices row, prekey and mailbox row, the
         * whole sync log (entries, pins, state), the codes with their wraps, the keyring wrap and any admit token go: the
         * old codes die with the old keys. Lock order as storeDeviceList()'s. @p syncPins: filled once done with the
         * attachments the sync log kept, for the caller to let go of. @return false on a write error, nothing changed.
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
         * @brief Gives an account its first identity keys, only if it has none.
         * Asked and written in one transaction on the locked row, so two devices uploading at once cannot both give
         * theirs. Replacing keys is resetDevices().
         */
        KeyWrite setFirstDmIdentityKeys(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyB64);

        /** @brief Notes that a listed device is active now. */
        void touchDevice(uint64_t userId, const QString& deviceId);

        /** @brief When each of an account's devices was last active, in ms since the epoch; a device never seen has no entry. */
        QHash<QString, qint64> deviceLastSeen(uint64_t userId);

        /** @brief Records which device a resume chain belongs to; it must be @p userId's. @return false on a write error. */
        bool bindResumeChainDevice(const QString& chain, uint64_t userId, const QString& deviceId);

        /** @brief Every account with an accepted conversation with @p userId; rows without their seal are left out. */
        QVector<uint64_t> acceptedDmPeers(uint64_t userId);

        /** @brief A user's long-term DM identity, without any prekeys. */
        struct DmIdentityKeys {
            bool found = false;    ///< false if the user has uploaded no keys.
            QString dhPublicKey;   ///< X25519 identity key, hex.
            QString signPublicKey; ///< Ed25519 identity key, base64.
        };

        /** @brief Reads a user's long-term DM identity keys; found is false if they uploaded none. */
        DmIdentityKeys getDmIdentityKeys(uint64_t targetUserId);

        /** @brief Stores or replaces one device's signed prekey. @return false on a write error. */
        bool upsertSignedPrekey(uint64_t userId, const QString& deviceId, qint64 keyId, const QString& pubKeyHex,
                                const QString& sigHex, qint64 createdAtMs);

        /** @brief Adds one-time prekeys (key id, public key) to one device's pool. @return false on a write error. */
        bool insertOneTimePrekeys(uint64_t userId, const QString& deviceId, const QVector<QPair<qint64, QString>>& keys);

        /**
         * @brief Drops every one-time prekey one device has on file. @return false on a write error.
         * For a device that made its keys anew: it no longer holds them, so a request made with one could never be answered.
         */
        bool deleteOneTimePrekeys(uint64_t userId, const QString& deviceId);

        /** @brief How many one-time prekeys one device has left. @return The remaining count, which the client uses to top up. */
        int  countOneTimePrekeys(uint64_t userId, const QString& deviceId);

        /**
         * @brief Holds a DM control message until the recipient device connects; a request or an ending replaces the
         * one before it between the same two devices. @p kind picks a magic; @p payload goes out unchanged.
         * @return The held row's id, which the recipient acknowledges; 0 on a write error.
         */
        quint64 queueDmControl(uint64_t toUserId, const QString& toDeviceId, uint64_t fromUserId, const QString& fromDeviceId,
                               const QString& kind, const QJsonObject& payload);

        /** @brief One held control message, as it comes back out. */
        struct DmControlMessage {
            quint64 id = 0;          ///< Its row, which the recipient acknowledges.
            uint64_t fromUserId = 0; ///< Who sent it.
            QString fromDeviceId;    ///< From which device.
            QString kind;            ///< Which control message it is.
            QJsonObject payload;     ///< The body, unchanged.
        };

        /**
         * @brief Reads a page of the control messages held for one device, oldest first, deleting nothing.
         * They stay until acknowledged (acknowledgeDmMailbox()), so a connection that ends mid-delivery loses none.
         * @p afterId: only higher ids, so pages follow on. @p maxBytes: payload bytes past the first row.
         */
        QVector<DmControlMessage> dmControlPage(uint64_t toUserId, const QString& toDeviceId, quint64 afterId, int maxRows,
                                                qint64 maxBytes);

        /**
         * @brief Deletes what a device acknowledged (@p messagesUpTo, @p controlsUpTo: highest rows handled, 0 for none).
         * Only rows held for @p userId's @p deviceId, whatever ids are named: nobody can delete another account's or device's mailbox.
         */
        bool acknowledgeDmMailbox(uint64_t userId, const QString& deviceId, quint64 messagesUpTo, quint64 controlsUpTo);

        /** @brief The server settings set from the app. @return Name to value; a setting never set has no entry. */
        QHash<QString, QString> serverSettings();

        /** @brief Keeps a server setting. @return false on a write error. */
        bool storeServerSetting(const QString& name, const QString& value);

        /** @brief The server's name, message of the day and picture, as its owner last saved them. */
        struct ServerProfileRow {
            QString    name;
            QString    motd;
            QByteArray icon;          ///< A still PNG; empty for none.
            QByteArray iconAnimated;  ///< A GIF; empty for none.
        };

        /** @return The server's profile as last saved from the app; nothing while never saved and the .env still decides. */
        std::optional<ServerProfileRow> serverProfile();

        /** @brief Keeps the server's profile, whole. @return false on a write error. */
        bool storeServerProfile(const ServerProfileRow& profile);

        /** @brief Keeps a server setting only if it has none yet. @return true if this call stored it; false if one was there, or on error. */
        bool addServerSetting(const QString& name, const QString& value);

        /**
         * @brief Once per database: the picture every account was formerly given goes, the owner's becoming @p ownerPicture.
         * The client draws the initial instead. Each picture is read once by hash and recognised by its pixels, not its
         * bytes; marked done in server_settings. @return How many accounts changed; -1 when done before, or on error.
         */
        int replaceFormerDefaultAvatars(uint64_t ownerId, const QString& ownerPicture);

        /** @brief What writing an emoji or sticker came to. */
        enum class ExpressionWrite { Done, NameTaken, NotFound, Failed };

        /** @return The server's emoji and stickers, oldest first, without their pictures. */
        std::vector<model::expressions::Expression> expressions();

        /** @brief Keeps a new emoji or sticker; its hash must be of @p image (base64). */
        ExpressionWrite addExpression(const model::expressions::Expression& e, const QString& image);

        /** @brief Renames an emoji or sticker; @p out gets what it is now, when found. */
        ExpressionWrite renameExpression(quint64 id, const QString& name, model::expressions::Expression* out);

        /** @brief Removes an emoji or sticker; @p out gets what it was, when found. */
        ExpressionWrite removeExpression(quint64 id, model::expressions::Expression* out);

        /** @return What kind of picture @p id is, or nothing if there is none. */
        std::optional<model::expressions::Kind> expressionKind(quint64 id);

        /** @brief The presence an account chose. @return Its choice; Online if it has none or cannot be read. */
        model::Presence presenceOf(uint64_t userId);

        /** @brief Keeps the presence an account chose, for its next logins. @return false on a write error. */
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

        /** @return RESUME_DAYS: how long an unused sign-in lasts; 0 for none. */
        int resumeDays() const { return resumeDays_; }

        /**
         * @brief Starts a device's chain of resume tokens after a password login, setting @p chain to its id.
         * The account's expired chains go, and its oldest while it has kMaxResumeChains or more. @p viaCode: logged in with
         * the Apoptosis Code, which its resumed sessions remember. @return The first token; empty when off or on a write failure.
         */
        QString startResumeChain(uint64_t userId, QString& chain, bool viaCode = false);

        /**
         * @brief Checks a resume token (already shaped by isResumeToken()) and hands out the next one.
         * Each token works until the device has used the one after it. A secret the chain no longer holds ends the
         * chain: the device or someone with a copy of its token used it first, and which cannot be told.
         */
        Resumption resume(const QString& token);

        /** @brief Whether @p chain still stands for @p userId. */
        bool resumeChainStands(const QString& chain, uint64_t userId);

        /** @brief Ends an account's chains of resume tokens, bar @p keep (empty for none). */
        void endResumeChains(uint64_t userId, const QString& keep = {});

        /** @brief Ends one chain of resume tokens. */
        void endResumeChain(const QString& chain);

        /** @brief Sets whether messages are held while a user is offline. @return false on a write error. */
        bool setDmMailboxPreference(uint64_t userId, bool enabled);

        /** @brief Whether a user accepts messages while offline. @return true if messages should be held. */
        bool getDmMailboxPreference(uint64_t userId);

        /** @brief Whether a user takes requests from people on linked servers: linked (the default) or off. */
        bool plexusRequestsOn(uint64_t userId);

        /** @brief Sets whether a user takes requests from people on linked servers. @return false on a write error. */
        bool setPlexusRequests(uint64_t userId, bool on);

        /** @brief Whether people on linked servers see the user's banner, bio and status: everyone (the default) or nobody. */
        bool plexusProfileShared(uint64_t userId);

        /** @brief Sets who on linked servers sees the user's banner, bio and status. @return false on a write error. */
        bool setPlexusProfile(uint64_t userId, bool everyone);

        /** @brief What queueDmMessageMailbox() did. */
        enum class MailboxResult { Queued, Full, Failed };

        /**
         * @brief One direct message held for one device, opaque here: the body sealed under a key, that key sealed for
         * this device beside the ratchet header. They come back out unchanged, or the device cannot open the message.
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
            quint64 copyToLinkId = 0;         ///< That peer's link when the peer is on a linked server; 0 for a local one.
            quint64 fromLinkId = 0;           ///< A message from a linked server: its link; 0 for a local sender (fromUserId).
            uint64_t fromRemoteUser = 0;      ///< Its sender's id on that server.
            QString sendId;                   ///< The send it was (base64), for a remote message or its copy; empty for a local one.
        };

        /**
         * @brief Holds a direct message until the recipient device next connects; @p message's id is ignored.
         * Counted and inserted under one lock, so two senders cannot both slip in under the bounds. @p maxPerSender: 0
         * for no such bound. @p rowId: set to the new row when Queued. @return Full when either bound is reached.
         */
        MailboxResult queueDmMessageMailbox(uint64_t toUserId, const QString& toDeviceId, const MailboxedDmMessage& message,
                                            int maxTotal, int maxPerSender, quint64* rowId = nullptr);

        /** @brief Reads a page of the direct messages held for one device, like dmControlPage(); @p maxBytes counts ciphertext chars. */
        QVector<MailboxedDmMessage> dmMessagePage(uint64_t toUserId, const QString& toDeviceId, quint64 afterId, int maxRows,
                                                  qint64 maxBytes);

        // --- Audit log ---------------------------------------------------------

        /**
         * @brief Records one entry, its id already set. @return false if it could not be written.
         * A snowflake id carries the millisecond it was made in, so entries sort and expire by id alone.
         */
        bool appendAuditEntry(const model::AuditEntry& entry);

        /**
         * @brief Rewrites the action and details of an entry already kept; its id, actor and target stay.
         * @return false if no such entry is there (pruned meanwhile) or it could not be written.
         */
        bool updateAuditEntry(uint64_t entryId, const QString& action, const QJsonObject& details);

        /** @brief Reads entries, newest first; the query's limit is clamped to 1-100, and @p more says whether older ones match. */
        std::vector<model::AuditEntry> auditEntries(const model::AuditQuery& query, bool* more);

        /** @brief Removes entries made before snowflake @p beforeId, so the log keeps only so many days. @return How many went. */
        int pruneAuditLog(uint64_t beforeId);

        /** @brief How long a username given up by a rename or a deletion stays out of everyone else's reach. */
        static constexpr int kReleasedUsernameDays = 30;

        /**
         * @brief Whether a username would pass for one taken: another account's name has the same skeleton (utils::usernameSkeleton()),
         * or another account gave one up within kReleasedUsernameDays. @p exceptUserId: the renaming account; 0 for none.
         */
        bool usernameLooksTaken(const QString& username, uint64_t exceptUserId);

        /**
         * @brief Removes what is kept only for a while and whose time has passed, at startup and hourly: stale resume
         * chains, usernames held back past kReleasedUsernameDays, and admit tokens past their 15 minutes.
         */
        void sweepExpired();

        /**
         * @brief Whether a display name would pass for someone else's username or display name, by lookAlikeKey(), so no
         * other script's letters, accents, spacing or case free a moderator's name. @p exceptUserId: the account choosing it.
         */
        bool displayNameLooksLikeSomeone(const QString& displayName, uint64_t exceptUserId);

        /**
         * @brief Whether a username passes for another member's display name (@p exceptUserId: 0 for a new account).
         * A name taken later must not become the one people were told to trust under someone else's display name.
         */
        bool usernameLooksLikeADisplayName(const QString& username, uint64_t exceptUserId);

        /** @return Every account's id, banned ones too: everyone a member list can show. From the cache members() keeps. */
        std::vector<uint64_t> memberIds();

        /** @return Moved on with every change to any account; what memberIds() was read at is current while it has not. */
        uint64_t membersGeneration();

    private:
        /** @brief One column of an account's row, checked against its seal; invalid when the row is missing or fails it. */
        QVariant userColumn(uint64_t userId, const char* column);

        /** @brief Writes one column of an account's row with its seal. @return Rows changed, or -1 on a write error. */
        int setUserColumn(uint64_t userId, const char* column, const QVariant& value, const char* operation);

        /** @brief What getUser() and getUserWithoutAvatar() read; @p withAvatar false reads only the avatar's hash. */
        User readUser(qint64 userId, const std::string& username, bool withAvatar);

        /** @brief What userFromRow() reads besides the id, username, account id and active flag. */
        enum RowPart : int { RowPicture = 1, RowPassword = 2, RowAccount = 4, RowMailbox = 8, RowProfile = 16 };

        /** @brief The User a sealed users row on @p query holds, with the RowPart @p parts of it. */
        User userFromRow(const QSqlQuery& query, int parts) const;

        /** @brief Reads an active account's sealed row by id, or by @p username when @p userId is 0. @return False when none. */
        bool activeUserRow(QSqlQuery& query, qint64 userId, const std::string& username, const QString& extra = {});

        /** @brief One try of storeDeviceList(), which tries again when a try fails (a lost deadlock rolls back whole). */
        ListWrite storeDeviceListOnce(uint64_t userId, quint32 expectedVersion, quint32 version, const QStringList& devices,
                                      const QString& signatureB64, const QStringList& removed, const QByteArray* admitHash,
                                      bool* codesCleared);

        /**
         * @brief Takes an account out of every audit entry, as actor and target; @p db must be inside a transaction.
         * Its actor entries keep one random alias in place of the id, so they still read as one actor without leading
         * back. Only what the indexes find; the details are forgetNamedInAuditDetails()'s.
         */
        bool forgetInAuditLog(QSqlDatabase& db, uint64_t userId);

        /**
         * @brief Takes an account's id out of the audit details, an unindexed text column, so it reads the whole log.
         * On its own connection, a few thousand entries at a time by id, each chunk READ COMMITTED and committed alone:
         * no audit write waits more than a chunk. Run before the erase or delete transaction, never inside it; a retry
         * runs it again. @return false on error, with the log scrubbed as far as it got.
         */
        bool forgetNamedInAuditDetails(uint64_t userId);

        /** @brief The keyed index of a username's skeleton. @return 64 hex characters. */
        QString skeletonIndex(const QString& username) const;

        /** @brief Holds back a name given up and lets go of one taken back (skeleton indexes); @p db is in the rename's transaction. */
        bool reserveReleasedUsername(QSqlDatabase& db, const QString& releasedSkeleton, const QString& takenSkeleton,
                                     uint64_t userId);

        /**
         * @brief Opens a sealed column ("username", "bio", "custom_status" or "display_name") of the users row @p query is on.
         * A value that does not open (wrong server key, tampering) reads as empty: an account with no name can neither
         * log in nor be shown, which is the safe way to fail. The query must have selected user_id.
         */
        QString openColumn(const QSqlQuery& query, const char* column) const;

        std::unique_ptr<ConnectionPool>            pool_;   ///< Opened once the .env is loaded.

        /** @brief Seals usernames, bios and custom statuses; set once the .env is loaded. */
        std::optional<FieldCipher>                 cipher_;

        /** @brief A sealed value no account owns, opened for an unknown name so it costs what a known one does. */
        QString                                    decoySealed_;

        /** @brief Every account's public fields in memory (see getUsers()): read whole once, then only the accounts changed since. */
        QHash<uint64_t, User> members();

        /** @brief Reads accounts' public fields from the database; @p only nullptr for every one. */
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
         * @brief The look-alike keys (utils::lookAlikeKey()) of every username and display name, kept with members_
         * under membersMutex_, so a name checked against every account is one lookup.
         */
        struct LookKeys { QString username; QString displayName; };
        QHash<uint64_t, LookKeys> lookKeysOf_;
        QHash<QString, QSet<uint64_t>> byUsernameLook_;
        QHash<QString, QSet<uint64_t>> byDisplayLook_;

        /** @brief Files an account's keys, or takes them out (@p user nullptr). Call with membersMutex_ held. */
        void indexLookKeysLocked(uint64_t userId, const User* user);

        /** @brief Whether an account other than @p exceptUserId has a name with this look-alike key. */
        bool lookAlikeTaken(const QString& key, uint64_t exceptUserId, bool usernames, bool displayNames);

        std::mutex membersMutex_;

        /** @brief Ends the chains past their time, at startup on the migrations' connection and from sweepExpired(). */
        void purgeExpiredResumeChains(QSqlDatabase& db);

        /** @brief Days a resume chain stands unused, from RESUME_DAYS: 30 by default, at most kMaxResumeDays; 0 turns resuming off. */
        int resumeDays_ = 30;

        /** @brief Days a chain stands at most, used or not: then the password is asked again. */
        static constexpr int kMaxResumeDays = 90;

        /** @brief Chains one account may hold: one per device it stays logged in on. */
        static constexpr int kMaxResumeChains = 10;

        /** @brief Most held control messages for one recipient device. */
        static constexpr int kMaxDmControlPerUser = 2000;

        /** @brief Most edits one sender may have waiting for one recipient: a tenth of the room, so one cannot take it all. */
        static constexpr int kMaxDmEditsPerSender = 200;
        static constexpr qint64 kMaxDmEditBytesPerSender = 2 * 1024 * 1024;   ///< And their bytes: ACCEPT, END and COPY keep room.

        /** @brief Most bytes of control messages held for one recipient device, all of which a login reads at once. */
        static constexpr qint64 kMaxDmControlBytesPerUser = 32 * 1024 * 1024;

        /** @brief Largest control payload held for a recipient; a request is a few hundred bytes, an edit a message's worth. */
        static constexpr int kMaxDmControlPayloadBytes = 160 * 1024;

    };
}