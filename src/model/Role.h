/**
 * @file Role.h
 * @brief Defines teh role hierarchy and the action-permission matrix.
 * @author SashexSRB
 *
 * Single source of truth for "who can do what". Both the server (enforcement) and the client (UI gating) include this so the two can never drift out of sync.
 */
#pragma once

#include <QString>

namespace synapsys::model {
    enum class Role : uint8_t {
        Member = 0,
        Moderator = 1,
        Administrator = 2,
    };

    inline Role roleFromString(const QString& s) {
        if (s == "administrator") return Role::Administrator;
        if (s == "moderator") return Role::Moderator;
        return Role::Member;
    }

    inline QString roleToString(Role r) {
        switch (r) {
            case Role::Administrator: return "administrator";
            case Role::Moderator: return "moderator";
            case Role::Member: return "member";
        }
        return "member";
    }

    inline bool roleAtLeast(Role r, Role minimum) {
        return static_cast<uint8_t>(r) >= static_cast<uint8_t>(minimum);
    }

    enum class UserAction : uint8_t {
        Promote,
        Demote,
        Kick,
        Ban,
        Unban,
        Delete,
        Unknown
    };

    inline UserAction userActionFromString(const QString& s) {
        if (s == "promote") return UserAction::Promote;
        if (s == "demote") return UserAction::Demote;
        if (s == "kick") return UserAction::Kick;
        if (s == "ban") return UserAction::Ban;
        if (s == "unban") return UserAction::Unban;
        if (s == "delete") return UserAction::Delete;
        return UserAction::Unknown;
    }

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

    inline bool roleCanTarget(Role actorRole, Role targetRole) {
        if (actorRole == Role::Administrator) return true;

        return static_cast<uint8_t>(actorRole) > static_cast<uint8_t>(targetRole);
    }

    /** @brief Permission matrix. The ONLY place role->action permissions are defined.*/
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
