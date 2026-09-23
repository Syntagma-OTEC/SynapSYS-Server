/**
 * @file Role.h
 * @brief The role hierarchy and the action-permission matrix.
 * @author SashexSRB
 *
 * The single source of truth for who can do what. The server includes it to
 * enforce permissions and the client to decide what to offer, so the two
 * cannot drift apart.
 */
#pragma once

#include <QString>

namespace synapsys::model {
    /**
     * @enum Role
     * @brief What a user is allowed to do, ordered by privilege.
     */
    enum class Role : uint8_t {
        Member = 0,        ///< No moderation powers.
        Moderator = 1,     ///< May kick, ban and unban.
        Administrator = 2, ///< May also promote, demote and delete accounts.
    };

    /**
     * @brief Parses a role as it is stored and sent.
     * @param s Role name, lowercase.
     * @return The matching role, or Role::Member for anything unrecognised.
     */
    inline Role roleFromString(const QString& s) {
        if (s == "administrator") return Role::Administrator;
        if (s == "moderator") return Role::Moderator;
        return Role::Member;
    }

    /**
     * @brief Formats a role for storage and transport.
     * @param r The role.
     * @return Its lowercase name.
     */
    inline QString roleToString(Role r) {
        switch (r) {
            case Role::Administrator: return "administrator";
            case Role::Moderator: return "moderator";
            case Role::Member: return "member";
        }
        return "member";
    }

    /**
     * @brief Tests a role against a minimum privilege level.
     * @param r The role to test.
     * @param minimum The level required.
     * @return true if @p r is at least @p minimum.
     */
    inline bool roleAtLeast(Role r, Role minimum) {
        return static_cast<uint8_t>(r) >= static_cast<uint8_t>(minimum);
    }

    /**
     * @enum UserAction
     * @brief A moderation action one user can take against another.
     */
    enum class UserAction : uint8_t {
        Promote,  ///< Raise the target's role.
        Demote,   ///< Lower the target's role.
        Kick,     ///< Disconnect the target.
        Ban,      ///< Deactivate the account and disconnect it.
        Unban,    ///< Reactivate a banned account.
        Delete,   ///< Remove the account entirely.
        Unknown   ///< Unrecognised, always refused.
    };

    /**
     * @brief Parses an action name from a request.
     * @param s Action name, lowercase.
     * @return The matching action, or UserAction::Unknown.
     */
    inline UserAction userActionFromString(const QString& s) {
        if (s == "promote") return UserAction::Promote;
        if (s == "demote") return UserAction::Demote;
        if (s == "kick") return UserAction::Kick;
        if (s == "ban") return UserAction::Ban;
        if (s == "unban") return UserAction::Unban;
        if (s == "delete") return UserAction::Delete;
        return UserAction::Unknown;
    }

    /**
     * @brief Whether performing this on yourself would lock you out.
     * @param a The action.
     * @return true for actions that must not be self-targeted.
     */
    inline bool isSelfLockoutAction(UserAction a) {
        switch (a) {
            case UserAction::Demote:
            case UserAction::Kick:
            case UserAction::Ban:
            case UserAction::Delete:
                return true;
            default:
                return false;
        }
    }

    /**
     * @brief Whether one role may act on another at all.
     *
     * Administrators may target anyone, including each other. Everyone else
     * may only target strictly lower roles.
     *
     * @param actorRole The role of the user acting.
     * @param targetRole The role of the user being acted on.
     * @return true if the action may proceed on privilege grounds.
     */
    inline bool roleCanTarget(Role actorRole, Role targetRole) {
        if (actorRole == Role::Administrator) return true;

        return static_cast<uint8_t>(actorRole) > static_cast<uint8_t>(targetRole);
    }

    /**
     * @brief Whether a role may perform an action.
     *
     * The only place role to action permissions are defined. Everything else
     * asks here.
     *
     * @param role The role of the user acting.
     * @param action The action requested.
     * @return true if the role is permitted to perform it.
     */
    inline bool roleCanPerform(Role role, UserAction action) {
        switch (role) {
            case Role::Administrator:
                switch (action) {
                    case UserAction::Promote:
                    case UserAction::Demote:
                    case UserAction::Kick:
                    case UserAction::Ban:
                    case UserAction::Unban:
                    case UserAction::Delete:
                        return true;
                    default:
                        return false;
                }
            case Role:: Moderator:
                switch (action) {
                    case UserAction::Kick:
                    case UserAction::Ban:
                    case UserAction::Unban:
                        return true;
                    default:
                        return false;
                }
            case Role::Member:
                return false;
        }
        return false;
    }
}
