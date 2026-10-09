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
 * The rules of what combines into what live in Role.h, shared with the
 * client. This class only knows how to load, store and look up.
 */

#pragma once

#include "../model/Role.h"
#include "UserDatabase.h"

#include <QHash>
#include <QJsonArray>
#include <QSet>
#include <QSqlDatabase>
#include <QString>
#include <QVector>
#include <functional>
#include <optional>
#include <atomic>
#include <shared_mutex>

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
         * @brief Moved on by every change to roles, who holds them, the owner or the overwrites.
         *
         * Whoever remembers a permission remembers this with it, and works it
         * out again once it has moved on.
         */
        uint64_t generation() const { return generation_.load(std::memory_order_acquire); }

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
         * @return Empty, or ROLE_NOT_FOUND, ROLE_CHANGED, NAME_TAKEN, INVALID_NAME, INVALID_PERMISSIONS, BUILTIN, SERVER_ERROR.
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
         * @return Empty, or ROLE_NOT_FOUND, DIVIDER, USER_NOT_FOUND, TOO_MANY_OVERWRITES, SERVER_ERROR.
         */
        QString setOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const model::Overwrite& overwrite,
                             bool memberExists = false);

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

    private:
        /** @brief Reads the tables into memory. Caller holds the write lock. */
        void load();

        /**
         * @brief Gives every non-builtin role a dense position from 1 up, in its current order.
         *
         * What moved is written in one transaction: one commit, not one per
         * role. Caller holds the write lock.
         */
        QString renumberLocked();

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

        /** @brief Writes one entry, or deletes it when it allows and denies nothing. Inside the caller's transaction. */
        static bool writeEntry(QSqlDatabase& db, uint64_t targetId, bool category, const model::Overwrite& entry);

        /** @brief Counts the member overwrites again, after any change to them. Caller holds the write lock. */
        void recountMembersLocked();

        /** @brief Every role sorted highest first: kept, not sorted per call. Caller holds a lock. */
        const QVector<model::RoleDef>& sortedLocked() const { return sorted_; }

        /** @brief Sorts the roles again, after any change to them. Caller holds the write lock. */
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

        UserDatabase& db_;
        mutable std::shared_mutex mutex_;

        /** @brief See generation(). Moved on by every WriteLock, before it lets go. */
        std::atomic<uint64_t> generation_{0};

        /**
         * @brief The lock every change is made under: moves generation() on before letting go.
         *
         * Every write goes through this, failed ones too, so nothing that
         * remembers an answer can miss a change: whoever reads the
         * generation after a change was made sees it moved.
         */
        struct WriteLock {
            explicit WriteLock(RoleService& service) : service_(service), lock_(service.mutex_) {}
            ~WriteLock() { service_.generation_.fetch_add(1, std::memory_order_release); }
            WriteLock(const WriteLock&) = delete;
            WriteLock& operator=(const WriteLock&) = delete;

        private:
            RoleService& service_;
            std::unique_lock<std::shared_mutex> lock_;
        };
        QHash<quint64, model::RoleDef>          roles_;
        QVector<model::RoleDef>                 sorted_;     ///< roles_, highest first: every permission check reads it.
        QHash<uint64_t, QVector<quint64>>       userRoles_;
        QHash<quint64, QVector<model::Overwrite>> overwrites_;  ///< By targetKey(); roles and members alike.
        QSet<uint64_t>                          ownSets_;      ///< Channels holding a set of their own; every other one is synced.
        QHash<uint64_t, int>                    memberOverwriteCount_; ///< Per account, how many entries are about them.
        uint64_t owner_ = 0;
    };

}
