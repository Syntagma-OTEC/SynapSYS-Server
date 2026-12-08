/**
 * @file MemberActions.h
 * @brief Ban, unban, kick, role changes, owner moves and account deletion, one way for every actor.
 * @author SashexSRB
 *
 * The console, a moderator's client, an account deleting itself and a reflex all act on members here. Each caller
 * keeps its own refusals in its own order; the rank check among them is authorize(), and only it builds the
 * CheckedActor every action asks for. An action writes its audit entry, tells reflexes where a member leaves, comes
 * back or changes roles (a kick is not leaving), and refreshes the roster.
 */
#pragma once

#include "src/app/ServerContext.h"
#include "src/model/User.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"

#include <QSet>

#include <optional>

namespace synapsys::services {

    /** @brief Who acts on a member: the server console or a signed-in account. */
    struct Actor {
        bool isConsole = false;
        uint64_t userId = 0;   ///< The account; for a reflex, whoever saved it.

        static Actor console() { return { true, 0 }; }
        static Actor user(uint64_t id) { return { false, id }; }
    };

    /** @brief An actor the rank check let through; only MemberActions::authorize() makes one. */
    class CheckedActor {
    public:
        const Actor actor;
    private:
        friend class MemberActions;
        explicit CheckedActor(Actor a) : actor(a) {}
    };

    /** @brief What goes with an account besides the account row and what the users database holds about it. */
    struct AccountDeletion {
        bool removeMessages = false; ///< Its channel messages and their files go.
        bool removeMetadata = false; ///< Nothing is left that names it: no tombstones, no author on kept messages.
    };

    /** @brief What linked servers know of a member, read before its rows go. */
    struct Departure {
        uint64_t userId = 0;
        std::optional<PlexusDm::ForgetPlan> forget;   ///< Set when the linked servers forget it; else its queue drops.
        PlexusHubs::LeavePlan hubs;
    };

    /** @brief The member actions; cheap to make where needed. */
    class MemberActions {
    public:
        /** @brief How far the rank check reaches. */
        enum class Rank {
            Always,      ///< Only on members ranked below the actor.
            NotOnSelf,   ///< On oneself no rank is needed: one's own roles, one's own account.
            Never,       ///< A reflex taking back a role it gave for a while: taken back whatever changed since.
        };

        explicit MemberActions(model::ServerContext& ctx) : ctx_(ctx) {}

        /** @return The actor, checked, when it may act on @p targetId; the console always may. */
        std::optional<CheckedActor> authorize(Actor actor, uint64_t targetId, Rank rank = Rank::Always) const;

        /** @brief Closes the account and takes it out of every linked server. @return Sessions ended; nullopt if not closed. */
        std::optional<int> ban(const CheckedActor& by, const model::User& target);

        /** @brief Opens a banned account again. @return false if not opened. */
        bool unban(const CheckedActor& by, const model::User& target);

        /** @brief Restricts an account (kept as it is, no sign-in, its sessions end) or lets it back in. @return Sessions ended; nullopt if unchanged. */
        std::optional<int> setRestricted(const CheckedActor& by, const model::User& target, bool restricted);

        /** @brief Ends every session of @p targetId. @return How many ended. */
        int kick(const CheckedActor& by, uint64_t targetId);

        /** @brief Gives or takes a role as of @p checkedAt and tells the member, or adds them to @p later; @p reflex goes in the audit entry and sets no reflex off. @return Empty, or the refusal code. */
        QString changeRole(const CheckedActor& by, uint64_t targetId, quint64 roleId, bool give, std::optional<uint64_t> checkedAt = {},
                           const QJsonObject& reflex = {}, QSet<uint64_t>* later = nullptr);

        /** @brief Sends each member's roles and channel tree to their sessions, then refreshes the roster once. */
        void tellRoles(const QSet<uint64_t>& userIds);

        /** @brief Makes @p target the owner and tells everyone. @return Empty, or why not. */
        QString setOwner(const CheckedActor& by, const model::User& target);

        /** @brief Deletes an account (a self delete when @p by is it) and what @p options say; its other sessions end, @p requesterSocket is only logged out. @return false if not deleted. */
        bool deleteAccount(const CheckedActor& by, const model::User& target, const AccountDeletion& options,
                           SocketType requesterSocket = -1);

        /** @brief Reads what linked servers know of @p userId; @p forgetting when its rows go. */
        Departure departure(uint64_t userId, bool forgetting) const;

        /** @brief The member leaves the linked servers: its queued DMs, its hubs (with @p reason), its calls. */
        void depart(const Departure& d, const QString& reason, bool removePosts, bool removeReactions);

    private:
        /** @brief Writes the action's audit entry under @p by. */
        void audit(const CheckedActor& by, model::AuditAction action, uint64_t targetId, const QJsonObject& details = {});

        model::ServerContext& ctx_;
    };

} // namespace synapsys::services
