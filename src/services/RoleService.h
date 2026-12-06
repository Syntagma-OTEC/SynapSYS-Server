/**
 * @file RoleService.h
 * @brief Roles, who holds them, and channel overwrites: held in memory, kept in MariaDB.
 * @author SashexSRB
 *
 * Some checks run once per recipient per message, so the answers come from memory. Nothing else writes these tables
 * while the server runs. Writers go one at a time (WriteLock) and write the database first, outside the readers'
 * lock, so no permission check waits on MariaDB. What combines into what lives in Role.h, shared with the client.
 */

#pragma once

#include "src/model/Role.h"
#include "src/store/sql/SqlStore.h"
#include "src/store/sql/UserDatabase.h"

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

    /** @brief The role tables, in memory, with every change written through. */
    class RoleService : SqlStore {
    public:
        /** @brief Loads every role, assignment and overwrite; @p db must outlive this. @throws std::runtime_error if unreadable. */
        explicit RoleService(UserDatabase& db);

        // --- Reads ---------------------------------------------------------

        /** @return Every role, highest position first. */
        QVector<model::RoleDef> roles() const;

        std::optional<model::RoleDef> role(quint64 id) const;

        /** @brief Matched case-insensitively. */
        std::optional<model::RoleDef> roleByName(const QString& name) const;

        /** @return Held role ids, the owner role included for the owner; @everyone is implicit and not listed. */
        QVector<quint64> rolesOf(uint64_t userId) const;

        /**
         * @brief Whether members may pick the role now: self-assignable and allowing only everyday things, on itself
         *        and in every overwrite. Checked at each pick, so it holds even if the flag was not dropped.
         */
        bool pickable(quint64 roleId) const;

        /** @return How many accounts hold each role, 0 for none; kept as roles change, not counted per call. */
        QHash<quint64, int> holderCounts(const QVector<quint64>& roleIds) const;

        /**
         * @return Whether an active lock leaves its channel open to @p roleId, so holding it gets past the lock.
         *         Looks only at channels with a lock or slow mode set.
         */
        bool exemptFromAnActiveLock(quint64 roleId, qint64 nowMs) const;

        /** @return The owner's user id, or 0 while there is none. */
        uint64_t ownerId() const;

        bool isOwner(uint64_t userId) const;

        /** @brief See model::serverPermissions. */
        quint64 serverPermissions(uint64_t userId) const;

        /** @brief Moved on by every change made here; see assign()'s checkedAt for refusing a change if it moved. */
        uint64_t generation() const { return generation_.load(std::memory_order_acquire); }

        /**
         * @brief Moved on by every change that can change what anyone sees: the roles, their order, the overwrites,
         *        the channel sets and the owner. Not by one account's held roles (see setHoldersChanged()), nor by
         *        time-outs, slow mode or locks, which never take ViewChannel away. A cache of what someone sees keeps
         *        this with it and works it out again once it moved.
         */
        uint64_t rolesGeneration() const { return rolesGeneration_.load(std::memory_order_acquire); }

        /** @brief Told which account's held roles changed. */
        using HoldersChanged = std::function<void(uint64_t userId)>;

        /**
         * @brief Who to tell when one account's held roles change and nothing else does.
         * Empty for nobody; set before any request. Called after the change is in memory and before it returns,
         * holding only the writers' lock: it may read from here, never change anything. Swapped under that lock, so
         * once this returns no writer is still in the old listener and clearing it is enough for its owner to go
         * away.
         */
        void setHoldersChanged(HoldersChanged listener) {
            std::lock_guard<std::mutex> order(writeMutex_);
            std::swap(holdersChanged_, listener);
        }

        /** @brief Permissions in a channel (0 for the category itself); see model::channelPermissions. */
        quint64 channelPermissions(uint64_t userId, uint64_t channelId, uint64_t categoryId) const;

        /**
         * @brief Everything the categories and channels say about an account as a member, as one key; empty when
         *        nothing names them. Same key, held roles and time-out means the same channel tree, so it is shared.
         */
        QString memberOverwritesKey(uint64_t userId) const;

        /** @return The position of the highest role held; kOwnerPosition for the owner. */
        int topPosition(uint64_t userId) const;

        /** @return The highest role held, for display; @everyone if none. */
        model::RoleDef topRole(uint64_t userId) const;

        /** @brief Whether the hierarchy lets one user act on another; see model::canTarget. */
        bool canTarget(uint64_t actorId, uint64_t targetId) const;

        /** @brief The overwrites a channel or category holds itself; empty for a synced channel. */
        QVector<model::Overwrite> overwrites(uint64_t targetId, bool category) const;

        /** @brief Whether a channel follows its category's overwrites: true while it holds no set of its own. */
        bool synced(uint64_t channelId) const;

        /** @brief The overwrites that apply: the category's while synced, else the channel's; channel 0 is the category. */
        QVector<model::Overwrite> effectiveOverwrites(uint64_t channelId, uint64_t categoryId) const;

        /** @brief One overwrite that names a role, with where it is. */
        struct RoleOverwrite {
            uint64_t targetId = 0;     ///< The channel or category.
            bool category = false;     ///< True for a category.
            model::Overwrite overwrite; ///< What it says.
        };

        /** @brief Every overwrite that names the role, in no particular order; never one about a member. */
        QVector<RoleOverwrite> overwritesForRole(quint64 roleId) const;

        /** @return Every role as JSON, highest first, for the role list push. */
        QJsonArray rolesJson() const;

        /** @brief The overwrites on a target as JSON, for the channel tree. */
        QJsonArray overwritesJson(uint64_t targetId, bool category) const;

        // --- Writes. Each returns an error code, empty on success. ----------

        /**
         * @brief Creates a role at the bottom of the order; id and position are chosen here.
         * @return Empty, or NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, SERVER_ERROR.
         */
        QString createRole(const model::RoleDef& def, quint64* newId);

        /**
         * @brief Creates roles above every one there is, @p defs lowest first, all or none in one transaction; no
         *        role moves and the table is not renumbered per role. @p newIds gets their ids in the same order.
         * @return Empty, or NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, TOO_MANY_ROLES, SERVER_ERROR.
         */
        QString createRoles(const QVector<model::RoleDef>& defs, QVector<quint64>* newIds);

        /**
         * @brief Changes a role's name, colour, permissions, hoist or mentionable.
         * Matched by id; never its position. The owner role takes only a name and colour; @everyone takes only
         * permissions, never kNeverOnEveryone; a divider only a name. @p expected is the role as the caller checked
         * it (nullptr for no check): refused when its permissions or position moved since. A self-assignable role
         * must allow only everyday things, on itself and in every overwrite; one that now allows more stops being
         * self-assignable.
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, NOT_EVERYDAY,
         *         BUILTIN, SERVER_ERROR.
         */
        QString updateRole(const model::RoleDef& def, const model::RoleDef* expected = nullptr);

        /** @brief Deletes a role and every assignment and overwrite of it. @return Empty, or ROLE_NOT_FOUND, BUILTIN, SERVER_ERROR. */
        QString deleteRole(quint64 id);

        /**
         * @brief Turns a role that gives nothing into a divider named @p name in the same place; @p formerHolders gets
         *        who held it. Refused for a role with any permission or named by any overwrite: losing it would
         *        change what its holders can do.
         * @return Empty, or ROLE_NOT_FOUND, BUILTIN, DIVIDER, HAS_PERMISSIONS, NAME_TAKEN, INVALID_NAME, SERVER_ERROR.
         */
        QString toDivider(quint64 id, const QString& name, QVector<uint64_t>* formerHolders);

        /** @brief Orders the non-builtin roles, highest first; ones left out keep their order below. @return Empty, or ROLE_NOT_FOUND, BUILTIN, SERVER_ERROR. */
        QString reorder(const QVector<quint64>& idsHighToLow);

        /** @brief Gives a role, never the owner role, @everyone or a divider; @p checkedAt: the generation() checked, refused if anything moved since (nothing: no check). Already held is no error. */
        QString assign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt = std::nullopt);

        /** @brief Takes @p drop and gives @p add in one write, all or none, so no change in between leaves neither; @p checkedAt as for assign(). A dropped role not held is skipped, an added one already held is no error; nothing changes on an error. */
        QString swapRoles(uint64_t userId, const QVector<quint64>& drop, std::optional<quint64> add, std::optional<uint64_t> checkedAt = std::nullopt);

        /** @brief Takes a role away, never the owner role, @everyone or a divider; @p checkedAt as for assign(). Not held is no error. */
        QString unassign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt = std::nullopt);

        /** @brief Moves ownership to an account; console and first run only, no client request reaches this. @return Empty, or SERVER_ERROR. */
        QString setOwner(uint64_t userId);

        /**
         * @brief Sets what a channel or category says about one role or member.
         * Empty allow and deny clears it. A synced channel first takes a copy of its category's set, in the same
         * transaction, and holds its own from then on. @p categoryId is a channel's category, ignored for a category.
         * @p memberExists: the caller looked up the account a member overwrite names. @p pickDropped is set when this
         * lets a self-assignable role do more than everyday things: members may pick it no more, in the same
         * transaction.
         * @return Empty, or ROLE_NOT_FOUND, DIVIDER, USER_NOT_FOUND, TOO_MANY_OVERWRITES, SERVER_ERROR.
         */
        QString setOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const model::Overwrite& overwrite,
                             bool memberExists = false, bool* pickDropped = nullptr);

        /**
         * @brief Removes what a target says about the role or member @p subject names. A synced channel whose category
         *        says something about them takes a copy first, as for setOverwrite(), without that entry.
         * @return Empty, or SERVER_ERROR. Nothing to remove is not an error.
         */
        QString clearOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const model::Overwrite& subject);

        /**
         * @brief Gives a synced channel a copy of its category's set as its own: nothing changes there now, but later
         *        changes to the category no longer reach it.
         * @return Empty, or SERVER_ERROR. A channel holding its own already is not an error.
         */
        QString detach(uint64_t channelId, uint64_t categoryId);

        /** @brief Drops a channel's own set so it follows its category again. @return Empty, or SERVER_ERROR; synced is fine. */
        QString sync(uint64_t channelId);

        /** @brief Drops every overwrite on a deleted channel or category. */
        void removeOverwritesFor(uint64_t targetId, bool category);

        /**
         * @brief At startup, once: before syncing a channel's overwrites applied on top of its category's; now one set
         *        applies. Each such channel gets the category's set with its own entries laid over it bit by bit, so
         *        nobody gains or loses sight of anything. @p categoryOf gives 0 for a channel that is gone.
         */
        void foldPendingChannels(const std::function<uint64_t(uint64_t)>& categoryOf);

        /** @brief Forgets a deleted account, and what any target said about it. The database cascades; this keeps up. */
        void forgetUser(uint64_t userId);

        /**
         * @brief Takes a deleted account's id off the time-outs and locks it set, for one that leaves no trace.
         * @return false if the rows could not be written; memory is cleared anyway.
         */
        bool forgetModerator(uint64_t userId);

        // --- Time-outs, slow mode and locks ---------------------------------
        // Kept with the roles because they change what a member may do: serverPermissions() and channelPermissions()
        // apply them (model::restricted), so every handler and the client's channel tree agree. Each check reads the
        // clock; nothing depends on a timer firing.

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

        /** @return When the account's time-out ends, in ms since the epoch; 0 when it is not timed out now. */
        qint64 timedOutUntil(uint64_t userId) const;

        bool isTimedOut(uint64_t userId) const { return timedOutUntil(userId) != 0; }

        /** @brief A channel's slow mode and lock, all off when nothing is set; a thread's id is not looked through to its channel. */
        ChannelModeration moderation(uint64_t channelId) const;

        /** @brief Whether a lock keeps someone from writing there now; an exempt role, the owner and administrators pass. */
        bool lockedOut(uint64_t userId, uint64_t channelId) const;

        /** @return {slowSeconds} while slow mode is on and {lock: {until, by, exempt}} while the lock holds; empty otherwise. */
        QJsonObject moderationJson(uint64_t channelId) const;

        /** @brief Times an account out, or moves its end, to @p untilMs (ms since the epoch, ahead); @p setBy for the record. */
        QString setTimeout(uint64_t userId, qint64 untilMs, uint64_t setBy);

        /**
         * @brief Lifts a time-out; with @p onlyIfUntil only if it still ends then, so an expiry that raced a new
         *        time-out leaves the new one. @return Whether one was lifted.
         */
        bool clearTimeout(uint64_t userId, std::optional<qint64> onlyIfUntil = std::nullopt);

        /** @brief Sets slow mode to one of model::isSlowModeChoice's lengths; 0 turns it off. */
        QString setSlowMode(uint64_t channelId, int seconds);

        /**
         * @brief Locks or unlocks a channel. @p untilMs: when it lifts by itself, 0 for never, ignored when unlocking.
         *        @p exempt: roles it stays open to; existing, not @everyone, not dividers, at most model::kLockMaxExempt.
         */
        QString setLock(uint64_t channelId, bool locked, qint64 untilMs, uint64_t by, const QVector<quint64>& exempt);

        /** @brief Lifts a lock whose time has come, only if it still ends at @p onlyIfUntil, so a lock changed since stays. @return Whether one was lifted. */
        bool liftExpiredLock(uint64_t channelId, qint64 onlyIfUntil);

        /** @return Every time-out in force and when it ends, to set the timers by at start. */
        QVector<QPair<uint64_t, qint64>> timeoutDeadlines() const;

        /** @return Every lock with an end and when that is, to set the timers by at start. */
        QVector<QPair<uint64_t, qint64>> lockDeadlines() const;

    private:
        /** @brief Reads the tables into memory. Caller holds the write lock. */
        void load();

        /**
         * @brief Gives every non-builtin role in @p next a dense position from 1 up, in its order there, writing the
         *        moved ones in one transaction; @p next changes only once it commits. Caller holds the WriteLock and
         *        applies @p next itself. @return Empty, or SERVER_ERROR.
         */
        QString renumberInto(QHash<quint64, model::RoleDef>& next);

        /** @brief Whether a role other than @p exceptId is called @p name, or something that passes for it. Caller holds the write lock. */
        bool nameTakenBy(quint64 exceptId, const QString& name) const;

        /** @brief Overwrite map key: the id and one bit for a category; ids are snowflakes below 2^63, so the shift loses nothing. */
        static quint64 targetKey(uint64_t targetId, bool category) {
            return (static_cast<quint64>(targetId) << 1) | (category ? 1u : 0u);
        }

        /** @brief effectiveOverwrites() under a lock already held. */
        QVector<model::Overwrite> effectiveLocked(uint64_t channelId, uint64_t categoryId) const;

        /** @brief Writes a channel's copy of its category's set in the caller's transaction, under the write lock; memory waits for the commit. */
        bool writeCopyLocked(QSqlDatabase& db, uint64_t channelId, uint64_t categoryId);

        /** @brief Writes and seals one entry, or deletes it when it allows and denies nothing. Inside the caller's transaction. */
        bool writeEntry(QSqlDatabase& db, uint64_t targetId, bool category, const model::Overwrite& entry) const;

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

        /** @brief Owner check under a lock; owner_ is 0 while nobody owns the server, so an id that failed to parse never matches. */
        bool ownsLocked(uint64_t userId) const { return owner_ != 0 && owner_ == userId; }

        /** @brief timedOutUntil() under a lock already held. */
        qint64 timedOutUntilLocked(uint64_t userId, qint64 nowMs) const;

        /** @brief lockedOut() under a lock already held, before the owner and Administrator are set apart. */
        bool lockedOutLocked(uint64_t userId, uint64_t channelId, qint64 nowMs) const;

        /** @brief Writes a channel's moderation row and exempt roles, or removes them when nothing is set. */
        bool writeModerationLocked(uint64_t channelId, const ChannelModeration& m);

        /** @brief Guards what is held below: shared for every read, exclusive only while a change already written is put in memory. */
        mutable std::shared_mutex mutex_;

        /**
         * @brief Orders the writers across their database write and change in memory. Lock order: writeMutex_,
         *        mutex_, then whatever the setHoldersChanged() listener takes. A writer holding it reads without mutex_
         *        (nobody else changes anything), only through const access, so no shared container detaches under a reader.
         */
        std::mutex writeMutex_;

        /**
         * @brief The roles an overwrite allows more than everyday things, rebuilt when the roles' generation moved, so
         *        pickable(), asked per role on every page view and pick, need not walk every overwrite set.
         *        Lock order: mutex_ (shared), then everydayMutex_.
         */
        mutable std::mutex everydayMutex_;
        mutable uint64_t everydayAt_ = ~uint64_t(0);
        mutable QSet<quint64> beyondEveryday_;

        std::atomic<uint64_t> generation_{0};

        std::atomic<uint64_t> rolesGeneration_{0};

        HoldersChanged holdersChanged_;

        /**
         * @brief Held by every change from its first check to its last effect. On release, once the change is in
         *        memory, moves generation() on, and rolesGeneration() unless narrowed, so a later reader sees them
         *        moved. Failed writes move them too: rare, and the safe side.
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

            /** @brief Puts a change already written into memory, under mutex_ exclusively; @p change must not wait on anything. */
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
