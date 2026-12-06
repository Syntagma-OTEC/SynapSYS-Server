/**
 * @file Presence.h
 * @brief What a member shows of being there: online, idle, do not disturb, or nothing at all.
 * @author SashexSRB
 *
 * Shown is the account's choice, kept by the server across logins and devices, except that Online shows as Idle once every
 * session says its device was untouched for kIdleAfterSeconds. Invisible is listed with those not connected and its logins
 * and logouts are not announced; Idle and Do Not Disturb are listed as online. Kept byte-identical on both sides.
 */

#pragma once

#include <QString>
#include <cstdint>
#include <optional>

namespace synapsys::model {

    /** @brief A presence, as chosen or as shown. Stored as its number. */
    enum class Presence : std::uint8_t {
        Online       = 0, ///< There, and idle by itself after kIdleAfterSeconds untouched.
        Idle         = 1, ///< Away.
        DoNotDisturb = 2, ///< There, with notifications held.
        Invisible    = 3, ///< Connected, and shown as not.
    };

    /** @brief How long a device goes untouched before its session counts as away. */
    inline constexpr int kIdleAfterSeconds = 5 * 60;

    /** @brief A presence as the protocol names it: "online", "idle", "dnd" or "invisible". */
    inline QString presenceName(Presence presence) {
        switch (presence) {
            case Presence::Idle:         return QStringLiteral("idle");
            case Presence::DoNotDisturb: return QStringLiteral("dnd");
            case Presence::Invisible:    return QStringLiteral("invisible");
            case Presence::Online:       break;
        }
        return QStringLiteral("online");
    }

    /** @brief Reads a presence the protocol named; nothing for anything else. */
    inline std::optional<Presence> presenceFromName(const QString& name) {
        if (name == QLatin1String("online"))    return Presence::Online;
        if (name == QLatin1String("idle"))      return Presence::Idle;
        if (name == QLatin1String("dnd"))       return Presence::DoNotDisturb;
        if (name == QLatin1String("invisible")) return Presence::Invisible;
        return std::nullopt;
    }

    /** @brief Reads a stored presence; Online for a number that is none. */
    inline Presence presenceFromStored(int value) {
        return value >= 0 && value <= 3 ? static_cast<Presence>(value) : Presence::Online;
    }

    /** @brief What others see of a connected account: Idle for Online when @p everySessionAway, nothing for Invisible, which shows as not connected. */
    inline std::optional<Presence> shownPresence(Presence choice, bool everySessionAway) {
        if (choice == Presence::Invisible) return std::nullopt;
        if (choice == Presence::Online && everySessionAway) return Presence::Idle;
        return choice;
    }

}
