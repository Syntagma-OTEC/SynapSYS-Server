/**
 * @file RoleService.h
 * @brief Roles, who holds them, and channel overwrites: held in memory, kept in MariaDB.
 * @author SashexSRB
 *
 * Every authorisation check on the server ends up here, and some of them run
 * once per recipient per message, so the answers come from memory. The
 * tables are read once at startup and every change goes through this class,
 * which writes the row and then updates what it holds. Nothing else writes
 * those tables while the server runs; the console and the handlers both come
 * through here.
 *
 * Changes are made one at a time, in order (WriteLock), and the database
 * write comes first, without the lock every reader takes: a role picked from
 * a menu, a time-out or a slow mode never keeps permission checks waiting on
 * MariaDB. Only the change in memory, after the write, is made under it.
 *
 * The rules of what combines into what live in Role.h, shared with the
 * client. This class only knows how to load, store and look up.
 */

#pragma once

#include "../model/Role.h"
#include "UserDatabase.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QSqlDatabase>
#include <QString>
#include <QVector>
#include <functional>
#include <optional>
#include <atomic>
#include <mutex>
#include <shared_mutex>
#include <utility>

namespace synapsys::services {

    /**
     * @class RoleService
     * @brief The role tables, in memory, with every change written through.
     */
    class RoleService {
    public:
        /**
         * @brief Loads every role, assignment and overwrite.
         * @param db The pool the tables live in. Must outlive this.
         * @throws std::runtime_error if the tables cannot be read.
         */
        explicit RoleService(UserDatabase& db);

        // --- Reads ---------------------------------------------------------

        /** @return Every role, highest position first. */
        QVector<model::RoleDef> roles() const;

        /**
         * @brief One role by id.
         * @param id The role.
         * @return The role, or nothing.
         */
        std::optional<model::RoleDef> role(quint64 id) const;

        /**
         * @brief One role by name, case-insensitively.
         * @param name The name as shown.
         * @return The role, or nothing.
         */
        std::optional<model::RoleDef> roleByName(const QString& name) const;

        /**
         * @brief The roles a user holds, the owner role included for the owner.
         * @param userId The account.
         * @return Role ids; @everyone is implicit and not listed.
         */
        QVector<quint64> rolesOf(uint64_t userId) const;

        /**
         * @brief Whether members may pick a role for themselves now.
         *
         * Flagged self-assignable, and still allowing only everyday things,
         * on itself and in every overwrite. Asked at each pick: the flag is
         * dropped when a role gains more, and this holds even if it was not.
         *
         * @param roleId The role.
         */
        bool pickable(quint64 roleId) const;

        /**
         * @brief How many accounts hold each of some roles; kept as roles are given and taken, not counted per call.
         * @param roleIds The roles.
         * @return Each role's count; a role nobody holds, 0.
         */
        QHash<quint64, int> holderCounts(const QVector<quint64>& roleIds) const;

        /**
         * @return Whether an active lock somewhere leaves its channel open to @p roleId, so that holding the role would
         *         get past it. Looks only at the channels that have a lock or a slow mode set.
         */
        bool exemptFromAnActiveLock(quint64 roleId, qint64 nowMs) const;

        /** @return The owner's user id, or 0 while there is none. */
        uint64_t ownerId() const;

        /**
         * @brief Whether an account is the owner.
         * @param userId The account.
         * @return true for the one owner.
         */
        bool isOwner(uint64_t userId) const;

        /**
         * @brief A user's server-wide permissions. See model::serverPermissions.
         * @param userId The account.
         * @return The permission set.
         */
        quint64 serverPermissions(uint64_t userId) const;

        /**
         * @brief Moved on by every change made here, of any kind.
         *
         * For a caller that checked something and wants its change refused
         * if anything moved since; see assign()'s checkedAt.
         */
        uint64_t generation() const { return generation_.load(std::memory_order_acquire); }

        /**
         * @brief Moved on by every change that can change what anyone sees:
         *        the roles themselves, their order, the overwrites, the channel sets and the owner.
         *
         * Not by one account's held roles (see setHoldersChanged()), nor by
         * time-outs, slow mode or locks, which never take ViewChannel away.
         * Whoever remembers what someone sees remembers this with it, and
         * works it out again once it has moved on.
         */
        uint64_t rolesGeneration() const { return rolesGeneration_.load(std::memory_order_acquire); }

        /** @brief Told which account's held roles changed; see setHoldersChanged(). */
        using HoldersChanged = std::function<void(uint64_t userId)>;

        /**
         * @brief Who to tell when one account's held roles change and nothing else does.
         *
         * Called after the change is in memory and before the change returns,
         * with no lock of this class held but the one that orders writers, so
         * it may read from here; it must not change anything here. Set once,
         * before any request is handled.
         *
         * Taken under the writers' lock, which every call of the listener
         * holds too: once this returns, no writer is still inside the old one,
         * so clearing it is enough for its owner to go away.
         *
         * @param listener Told the account; empty for nobody.
         */
        void setHoldersChanged(HoldersChanged listener) {
            std::lock_guard<std::mutex> order(writeMutex_);
            std::swap(holdersChanged_, listener);
        }

        /**
         * @brief A user's permissions in one channel, or in a category. See model::channelPermissions.
         * @param userId The account.
         * @param channelId The channel; 0 for the category itself.
         * @param categoryId The channel's category.
         * @return The permission set there.
         */
        quint64 channelPermissions(uint64_t userId, uint64_t channelId, uint64_t categoryId) const;

        /**
         * @brief Whether any category or channel says something about an account as a member.
         *
         * Members with the same roles see the same channels unless this is
         * true of one of them.
         *
         * @param userId The account.
         */
        bool hasMemberOverwrites(uint64_t userId) const;

        /**
         * @brief Everything the categories and channels say about an account as a member, as one key.
         *
         * Two accounts with the same key, the same held roles and the same
         * time-out see the same channels with the same permissions, so they
         * can share one channel tree.
         *
         * @param userId The account.
         * @return Empty when nothing names them.
         */
        QString memberOverwritesKey(uint64_t userId) const;

        /**
         * @brief The position of a user's highest role.
         * @param userId The account.
         * @return The position; kOwnerPosition for the owner.
         */
        int topPosition(uint64_t userId) const;

        /**
         * @brief A user's highest role, for display.
         * @param userId The account.
         * @return The role; @everyone if they hold none.
         */
        model::RoleDef topRole(uint64_t userId) const;

        /**
         * @brief Whether one user outranks another. See model::canTarget.
         * @param actorId Who is acting.
         * @param targetId Who is acted on.
         * @return true if the hierarchy allows it.
         */
        bool canTarget(uint64_t actorId, uint64_t targetId) const;

        /**
         * @brief The overwrites a channel or category holds itself.
         * @param targetId The channel or category.
         * @param category true for a category.
         * @return The overwrites, possibly empty; empty for a synced channel.
         */
        QVector<model::Overwrite> overwrites(uint64_t targetId, bool category) const;

        /**
         * @brief Whether a channel follows its category's overwrites rather than holding its own.
         * @param channelId The channel.
         * @return true unless it holds a set of its own; true for one never changed.
         */
        bool synced(uint64_t channelId) const;

        /**
         * @brief The overwrites that apply in a channel: its category's while synced, else its own.
         * @param channelId The channel; 0 for the category itself.
         * @param categoryId The channel's category.
         */
        QVector<model::Overwrite> effectiveOverwrites(uint64_t channelId, uint64_t categoryId) const;

        /**
         * @struct RoleOverwrite
         * @brief One overwrite that names a role, with where it is.
         */
        struct RoleOverwrite {
            uint64_t targetId = 0;     ///< The channel or category.
            bool category = false;     ///< True for a category.
            model::Overwrite overwrite; ///< What it says.
        };

        /**
         * @brief Every overwrite that names one role, wherever it is; never one about a member.
         * @param roleId The role.
         * @return The overwrites, in no particular order.
         */
        QVector<RoleOverwrite> overwritesForRole(quint64 roleId) const;

        /** @return Every role as JSON, highest first, for the role list push. */
        QJsonArray rolesJson() const;

        /**
         * @brief The overwrites on a target as JSON, for the channel tree.
         * @param targetId The channel or category.
         * @param category true for a category.
         * @return The overwrites.
         */
        QJsonArray overwritesJson(uint64_t targetId, bool category) const;

        // --- Writes. Each returns an error code, empty on success. ----------

        /**
         * @brief Creates a role at the bottom of the order.
         * @param def Name, colour, permissions, hoist and mentionable; id and position are chosen here.
         * @param newId Receives the new role's id.
         * @return Empty, or NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, SERVER_ERROR.
         */
        QString createRole(const model::RoleDef& def, quint64* newId);

        /**
         * @brief Creates several roles at once, above every role there is.
         *
         * In one transaction, all or none, and without moving any role there
         * was: what one createRole() per role would do, without renumbering
         * the whole table after each.
         *
         * @param defs The roles, lowest first; ids and positions are chosen here.
         * @param newIds Receives their ids, in the same order.
         * @return Empty, or NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, TOO_MANY_ROLES, SERVER_ERROR.
         */
        QString createRoles(const QVector<model::RoleDef>& defs, QVector<quint64>* newIds);

        /**
         * @brief Changes a role's name, colour, permissions, hoist or mentionable.
         *
         * The owner role is fixed. @everyone takes only permissions, and
         * never the ones in kNeverOnEveryone; a divider only a name.
         * Position is not changed here.
         *
         * @param def The role with its new values; matched by id.
         * @param expected The role as the caller read it and checked the
         *        change against; refused when its permissions or position
         *        have moved on since. Nothing for no check.
         * A role made self-assignable must allow only everyday things, on
         * itself and in every overwrite; one that was and now allows more
         * stops being so.
         *
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, NOT_EVERYDAY,
         *         BUILTIN, SERVER_ERROR.
         */
        QString updateRole(const model::RoleDef& def, const model::RoleDef* expected = nullptr);

        /**
         * @brief Deletes a role and every assignment and overwrite of it.
         * @param id The role.
         * @return Empty, or ROLE_NOT_FOUND, BUILTIN, SERVER_ERROR.
         */
        QString deleteRole(quint64 id);

        /**
         * @brief Turns a role that gives nothing into a divider of the same place.
         *
         * Whoever held it stops holding it. Refused for a role with any
         * permission, or named by any overwrite: losing it would change
         * what its holders can do.
         *
         * @param id The role.
         * @param name The divider's name.
         * @param formerHolders Receives the accounts that held it.
         * @return Empty, or ROLE_NOT_FOUND, BUILTIN, DIVIDER, HAS_PERMISSIONS, NAME_TAKEN, INVALID_NAME, SERVER_ERROR.
         */
        QString toDivider(quint64 id, const QString& name, QVector<uint64_t>* formerHolders);

        /**
         * @brief Sets the order of the roles that can be ordered.
         * @param idsHighToLow Every non-builtin role, highest first. Roles left out keep their relative order below the listed ones.
         * @return Empty, or ROLE_NOT_FOUND, BUILTIN, SERVER_ERROR.
         */
        QString reorder(const QVector<quint64>& idsHighToLow);

        /**
         * @brief Gives a user a role.
         * @param userId The account.
         * @param roleId The role; never the owner role, @everyone or a divider.
         * @param checkedAt generation() when the caller checked it might; refused
         *        when anything has changed since. Nothing for no check.
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, BUILTIN, DIVIDER, SERVER_ERROR. Already held is not an error.
         */
        QString assign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt = std::nullopt);

        /**
         * @brief Takes some roles from a user and gives them one, as one change: all of it or none of it.
         *
         * For a pick that swaps a role: the old ones go and the new one comes in one write, so a change by anyone else
         * in between cannot leave them with neither.
         * @param drop Roles to take; one not held is skipped.
         * @param add The role to give, if any; already held is not an error.
         * @param checkedAt As for assign().
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, BUILTIN, DIVIDER, SERVER_ERROR. Nothing changed on an error.
         */
        QString swapRoles(uint64_t userId, const QVector<quint64>& drop, std::optional<quint64> add, std::optional<uint64_t> checkedAt = std::nullopt);

        /**
         * @brief Takes a role away from a user.
         * @param userId The account.
         * @param roleId The role; never the owner role, @everyone or a divider.
         * @param checkedAt As for assign().
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, BUILTIN, DIVIDER, SERVER_ERROR. Not held is not an error.
         */
        QString unassign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt = std::nullopt);

        /**
         * @brief Makes an account the owner, taking it from whoever had it.
         *
         * For the console and the first run only; no client request reaches this.
         *
         * @param userId The account.
         * @return Empty, or SERVER_ERROR.
         */
        QString setOwner(uint64_t userId);

        /**
         * @brief Sets what a channel or category says about one role or member.
         *
         * A synced channel takes a copy of its category's set first, in the
         * same transaction, and holds its own from then on.
         *
         * @param targetId The channel or category.
         * @param categoryId For a channel, its category; ignored for a category.
         * @param category true for a category.
         * @param overwrite The role or member and its allow and deny bits; both empty clears it.
         * @param memberExists Whether the account a member overwrite names is there; the caller looked it up.
         * @param pickDropped Set when the role it names was self-assignable and this allows it more than everyday
         *        things: members may pick it no more, in the same transaction.
         * @return Empty, or ROLE_NOT_FOUND, DIVIDER, USER_NOT_FOUND, TOO_MANY_OVERWRITES, SERVER_ERROR.
         */
        QString setOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const model::Overwrite& overwrite,
                             bool memberExists = false, bool* pickDropped = nullptr);

        /**
         * @brief Removes what a target says about one role or member.
         *
         * A synced channel whose category says something about them takes a
         * copy first, as for setOverwrite(), and the copy loses that entry.
         *
         * @param targetId The channel or category.
         * @param categoryId For a channel, its category; ignored for a category.
         * @param category true for a category.
         * @param subject Any overwrite about the role or member.
         * @return Empty, or SERVER_ERROR. Nothing to remove is not an error.
         */
        QString clearOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const model::Overwrite& subject);

        /**
         * @brief Gives a synced channel a copy of its category's set, to hold as its own.
         *
         * What anyone may do there does not change; later changes to the
         * category no longer reach it.
         *
         * @param channelId The channel.
         * @param categoryId Its category.
         * @return Empty, or SERVER_ERROR. A channel holding its own already is not an error.
         */
        QString detach(uint64_t channelId, uint64_t categoryId);

        /**
         * @brief Drops a channel's own set: it follows its category again.
         * @param channelId The channel.
         * @return Empty, or SERVER_ERROR. A synced channel is not an error.
         */
        QString sync(uint64_t channelId);

        /**
         * @brief Drops every overwrite on a target that no longer exists.
         * @param targetId The deleted channel or category.
         * @param category true for a category.
         */
        void removeOverwritesFor(uint64_t targetId, bool category);

        /**
         * @brief Folds a category's set into each channel that held overwrites before channels were synced.
         *
         * Once, after the upgrade that brought syncing: until then a
         * channel's overwrites applied on top of its category's, and now one
         * set applies. Each such channel gets the category's set with its
         * own entries laid over it, bit by bit, so nobody gains or loses
         * sight of anything. Run at startup; does nothing once done.
         *
         * @param categoryOf The category each channel is in; 0 for a channel that is gone.
         */
        void foldPendingChannels(const std::function<uint64_t(uint64_t)>& categoryOf);

        /**
         * @brief Forgets a deleted account, and what any target said about it. The database cascades; this keeps up.
         * @param userId The account that is gone.
         */
        void forgetUser(uint64_t userId);

        /**
         * @brief Takes a deleted account's id off the time-outs and locks it set, for one that leaves no trace.
         * @param userId The account that is gone.
         * @return false if the rows could not be written; what is in memory is cleared anyway.
         */
        bool forgetModerator(uint64_t userId);

        // --- Time-outs, slow mode and locks ---------------------------------
        //
        // What stops someone writing for a while. Kept here, with the roles,
        // because they change what a member may do: serverPermissions() and
        // channelPermissions() apply them (model::restricted), so every
        // handler and the channel tree the client draws from agree. Each
        // check compares with the clock; nothing depends on a timer firing.

        /** @brief A channel's slow mode and lock, as set. */
        struct ChannelModeration {
            int slowSeconds = 0;       ///< 0 is off.
            bool locked = false;       ///< Set by hand or by a reflex.
            qint64 lockUntilMs = 0;    ///< When it lifts by itself; 0 is not until it is lifted.
            uint64_t lockedBy = 0;     ///< Who set it.
            QVector<quint64> exempt;   ///< The roles it leaves the channel open to.

            /** @return Whether the lock holds at a moment. */
            bool lockActive(qint64 nowMs) const { return locked && (lockUntilMs == 0 || lockUntilMs > nowMs); }
        };

        /**
         * @brief Until when an account is timed out.
         * @param userId The account.
         * @return Milliseconds since the epoch, or 0 when it is not timed out now.
         */
        qint64 timedOutUntil(uint64_t userId) const;

        /** @return Whether an account is timed out now. */
        bool isTimedOut(uint64_t userId) const { return timedOutUntil(userId) != 0; }

        /**
         * @brief A channel's slow mode and lock.
         * @param channelId The channel; a thread's own id is not looked through to its channel.
         * @return What is set, all off for a channel with nothing set.
         */
        ChannelModeration moderation(uint64_t channelId) const;

        /**
         * @brief Whether a lock keeps someone from writing in a channel now.
         * @return false when there is no lock, it has lifted, they hold an exempt role, or they are the owner or an administrator.
         */
        bool lockedOut(uint64_t userId, uint64_t channelId) const;

        /**
         * @brief The channel tree's view of a channel's slow mode and lock.
         * @return {slowSeconds} while slow mode is on and {lock: {until, by, exempt}} while the lock holds; empty otherwise.
         */
        QJsonObject moderationJson(uint64_t channelId) const;

        /**
         * @brief Times an account out, or changes when its time-out ends.
         * @param untilMs When it ends, in milliseconds since the epoch; must lie ahead.
         * @param setBy Who did it, for the record.
         * @return An error code, empty on success.
         */
        QString setTimeout(uint64_t userId, qint64 untilMs, uint64_t setBy);

        /**
         * @brief Lifts a time-out.
         * @param onlyIfUntil Lift it only if it still ends at this moment: an expiry that raced a new time-out leaves the new one.
         * @return true if one was lifted.
         */
        bool clearTimeout(uint64_t userId, std::optional<qint64> onlyIfUntil = std::nullopt);

        /**
         * @brief Sets a channel's slow mode.
         * @param seconds One of model::isSlowModeChoice's lengths; 0 turns it off.
         * @return An error code, empty on success.
         */
        QString setSlowMode(uint64_t channelId, int seconds);

        /**
         * @brief Locks or unlocks a channel.
         * @param untilMs When it lifts by itself, 0 for not until it is lifted; ignored when unlocking.
         * @param exempt Roles it leaves the channel open to: existing, not @everyone, not dividers, at most model::kLockMaxExempt.
         * @return An error code, empty on success.
         */
        QString setLock(uint64_t channelId, bool locked, qint64 untilMs, uint64_t by, const QVector<quint64>& exempt);

        /**
         * @brief Lifts a lock whose time has come.
         * @param onlyIfUntil Only if it still ends then: a lock changed since stays.
         * @return true if one was lifted.
         */
        bool liftExpiredLock(uint64_t channelId, qint64 onlyIfUntil);

        /** @return Every time-out in force and when it ends, to set the timers by at start. */
        QVector<QPair<uint64_t, qint64>> timeoutDeadlines() const;

        /** @return Every lock with an end and when that is, to set the timers by at start. */
        QVector<QPair<uint64_t, qint64>> lockDeadlines() const;

    private:
        /** @brief Reads the tables into memory. Caller holds the write lock. */
        void load();

        /**
         * @brief Gives every non-builtin role in @p next a dense position from 1 up, in its order there.
         *
         * Every role whose position then differs from the one stored is
         * written, in one transaction: one commit, not one per role. Only
         * once it commits are the positions in @p next changed. Caller holds
         * the WriteLock and applies @p next itself.
         *
         * @param next The roles as they are to be, positions as given.
         * @return Empty, or SERVER_ERROR with @p next's positions left as given.
         */
        QString renumberInto(QHash<quint64, model::RoleDef>& next);

        /**
         * @brief Whether a role other than @p exceptId is called @p name, or something that passes for it.
         * Caller holds the write lock.
         */
        bool nameTakenBy(quint64 exceptId, const QString& name) const;

        /**
         * @brief Key for the overwrite map: the id, and one bit for a category.
         *
         * Ids are snowflakes below 2^63, so the shift loses nothing.
         */
        static quint64 targetKey(uint64_t targetId, bool category) {
            return (static_cast<quint64>(targetId) << 1) | (category ? 1u : 0u);
        }

        /**
         * @brief The set that applies in a channel or category. Caller holds a lock.
         * @param channelId The channel; 0 for the category itself.
         * @param categoryId The channel's category.
         */
        QVector<model::Overwrite> effectiveLocked(uint64_t channelId, uint64_t categoryId) const;

        /**
         * @brief Writes a channel's copy of its category's set, inside the caller's transaction.
         *
         * Caller holds the write lock and has started a transaction; the
         * memory is updated by the caller once it commits.
         *
         * @return Whether every row was written.
         */
        bool writeCopyLocked(QSqlDatabase& db, uint64_t channelId, uint64_t categoryId);

        /** @brief Writes and seals one entry, or deletes it when it allows and denies nothing. Inside the caller's transaction. */
        static bool writeEntry(QSqlDatabase& db, uint64_t targetId, bool category, const model::Overwrite& entry);

        /** @brief Counts @p role one holder more. Caller holds mutex_ exclusively. */
        void holderAddedLocked(quint64 role);

        /** @brief Counts each of @p held one holder fewer. Caller holds mutex_ exclusively. */
        void holdersDroppedLocked(const QVector<quint64>& held);

        /** @brief Indexes the member overwrites again, after any change to them. Caller holds mutex_ exclusively. */
        void recountMembersLocked();

        /** @brief Whether every overwrite that names a role allows it only everyday things. Caller holds a lock. */
        bool overwritesEverydayLocked(quint64 roleId) const;

        /** @brief Every role sorted highest first: kept, not sorted per call. Caller holds a lock. */
        const QVector<model::RoleDef>& sortedLocked() const { return sorted_; }

        /** @brief Sorts the roles again, after any change to them. Caller holds mutex_ exclusively. */
        void resortLocked();

        /**
         * @brief Whether @p userId is the owner. Caller holds a lock.
         *
         * Zero is nobody, and owner_ is zero while nobody owns the server,
         * so a lookup for an id that failed to parse must not match it.
         *
         * @param userId The account.
         * @return true only for a real owner.
         */
        bool ownsLocked(uint64_t userId) const { return owner_ != 0 && owner_ == userId; }

        /** @brief timedOutUntil() under a lock already held. */
        qint64 timedOutUntilLocked(uint64_t userId, qint64 nowMs) const;

        /** @brief lockedOut() under a lock already held, before the owner and Administrator are set apart. */
        bool lockedOutLocked(uint64_t userId, uint64_t channelId, qint64 nowMs) const;

        /** @brief Writes a channel's moderation row and exempt roles, or removes them when nothing is set. */
        bool writeModerationLocked(uint64_t channelId, const ChannelModeration& m);

        UserDatabase& db_;

        /**
         * @brief Guards what is held below: shared for every read, exclusive
         *        only while a change already written is put in memory.
         */
        mutable std::shared_mutex mutex_;

        /**
         * @brief Orders the writers, across their database write and their change in memory.
         *
         * Lock order: writeMutex_, then mutex_, then whatever the
         * setHoldersChanged() listener takes. A writer holding this reads
         * what is held without mutex_ (nobody else changes it) and only
         * through const access, so a shared container is never detached
         * under a reader.
         */
        std::mutex writeMutex_;

        /**
         * @brief The roles an overwrite allows more than everyday things, rebuilt when the roles' generation moved.
         *
         * pickable() is asked per role on every page view and pick; without this each ask walked every overwrite set.
         * Lock order: mutex_ (shared), then everydayMutex_.
         */
        mutable std::mutex everydayMutex_;
        mutable uint64_t everydayAt_ = ~uint64_t(0);
        mutable QSet<quint64> beyondEveryday_;

        /** @brief See generation(). */
        std::atomic<uint64_t> generation_{0};

        /** @brief See rolesGeneration(). */
        std::atomic<uint64_t> rolesGeneration_{0};

        /** @brief See setHoldersChanged(). */
        HoldersChanged holdersChanged_;

        /**
         * @brief Held by every change, from its first check to its last effect.
         *
         * Moves the generations on before letting go, once the change is in
         * memory, so whoever reads a generation after a change sees it moved:
         * rolesGeneration() unless the writer narrowed what it changed, and
         * generation() always. Failed writes move them too; they are rare
         * and that is the safe side.
         */
        class WriteLock {
        public:
            explicit WriteLock(RoleService& service) : service_(service), order_(service.writeMutex_) {}
            ~WriteLock();

            WriteLock(const WriteLock&) = delete;
            WriteLock& operator=(const WriteLock&) = delete;

            /** @brief This change touches one account's held roles and nothing else. */
            void onlyHolder(uint64_t userId) { reach_ = Reach::Holder; holder_ = userId; }

            /** @brief This change touches time-outs, slow mode or locks, which never hide a channel. */
            void onlyModeration() { reach_ = Reach::Moderation; }

            /**
             * @brief Puts a change already written into memory, under mutex_ exclusively.
             * @param change Changes what is held; must not wait on anything.
             */
            template <typename F>
            void apply(F&& change) {
                std::unique_lock<std::shared_mutex> lock(service_.mutex_);
                change();
            }

        private:
            enum class Reach { Roles, Holder, Moderation };

            RoleService& service_;
            std::unique_lock<std::mutex> order_;
            Reach reach_ = Reach::Roles;
            uint64_t holder_ = 0;
        };

        /** @brief One thing a target says about an account as a member, for memberOverwritesKey(). */
        struct MemberEntry {
            quint64 target = 0;   ///< targetKey() of the channel or category.
            quint64 allow = 0;
            quint64 deny = 0;
        };

        QHash<quint64, model::RoleDef>          roles_;
        QVector<model::RoleDef>                 sorted_;     ///< roles_, highest first: every permission check reads it.
        QHash<uint64_t, QVector<quint64>>       userRoles_;
        QHash<quint64, int>                     holders_;      ///< Role to how many accounts hold it: userRoles_ counted, kept as it changes.
        QHash<quint64, QVector<model::Overwrite>> overwrites_;  ///< By targetKey(); roles and members alike.
        QSet<uint64_t>                          ownSets_;      ///< Channels holding a set of their own; every other one is synced.
        QHash<uint64_t, QVector<MemberEntry>>   memberEntries_; ///< Per account, the entries about them, in target order.
        QHash<uint64_t, qint64>                 timeouts_;     ///< Account to when its time-out ends; past ones may linger until cleared.
        QHash<uint64_t, ChannelModeration>      moderation_;   ///< Channels with a slow mode or a lock set.
        uint64_t owner_ = 0;
    };

}
