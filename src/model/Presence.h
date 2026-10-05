/**
 * @file Presence.h
 * @brief What a member shows of being there: online, idle, do not disturb, or nothing at all.
 * @author SashexSRB
 *
 * Two things make up what everyone else sees. The account's choice, which
 * the server keeps across logins and devices: Online, Idle, Do Not Disturb
 * or Invisible. And, under Online, whether every session of the account
 * says nobody has used its device for kIdleAfterSeconds: then it shows as
 * Idle. Invisible shows nothing: the account is listed with everyone who is
 * not connected, and its logins and logouts are not announced.
 *
 * Idle and Do Not Disturb members are connected, and are listed with those
 * online.
 *
 * Kept byte-identical between the server and the client.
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

    /**
     * @brief A presence as the protocol names it.
     * @param presence The presence.
     * @return "online", "idle", "dnd" or "invisible".
     */
    inline QString presenceName(Presence presence) {
        switch (presence) {
            case Presence::Idle:         return QStringLiteral("idle");
            case Presence::DoNotDisturb: return QStringLiteral("dnd");
            case Presence::Invisible:    return QStringLiteral("invisible");
            case Presence::Online:       break;
        }
        return QStringLiteral("online");
    }

    /**
     * @brief Reads a presence the protocol named.
     * @param name What arrived.
     * @return The presence; nothing for anything else.
     */
    inline std::optional<Presence> presenceFromName(const QString& name) {
        if (name == QLatin1String("online"))    return Presence::Online;
        if (name == QLatin1String("idle"))      return Presence::Idle;
        if (name == QLatin1String("dnd"))       return Presence::DoNotDisturb;
        if (name == QLatin1String("invisible")) return Presence::Invisible;
        return std::nullopt;
    }

    /**
     * @brief Reads a stored presence.
     * @param value The number kept for it.
     * @return The presence; Online for a number that is none.
     */
    inline Presence presenceFromStored(int value) {
        return value >= 0 && value <= 3 ? static_cast<Presence>(value) : Presence::Online;
    }

    /**
     * @brief What everyone else sees of an account that is connected.
     * @param choice What the account chose.
     * @param everySessionAway Whether each of its sessions says it has been left alone.
     * @return Online, Idle or Do Not Disturb; nothing for Invisible, which shows as not connected.
     */
    inline std::optional<Presence> shownPresence(Presence choice, bool everySessionAway) {
        if (choice == Presence::Invisible) return std::nullopt;
        if (choice == Presence::Online && everySessionAway) return Presence::Idle;
        return choice;
    }

}
