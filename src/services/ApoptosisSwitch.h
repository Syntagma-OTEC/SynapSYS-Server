/**
 * @file ApoptosisSwitch.h
 * @brief Whether this server's Apoptosis Codes are armed.
 * @author SashexSRB
 *
 * Every account has an Apoptosis Code, and the console may have a Second
 * Apoptosis, whether or not they are armed. Only while they are does typing one
 * do anything; otherwise it is a wrong password like any other. The owner arms
 * them with SYNAPSYS_APOPTOSIS=on in the .env, read once when the server
 * starts, so turning them on or off takes a restart and can never be done
 * from a client, not even the owner's.
 */

#pragma once

#include <atomic>
#include <optional>
#include <string>

namespace synapsys::services::apoptosis {

    namespace detail {
        inline std::atomic<bool> armed{false};
    }

    /**
     * @brief Reads the setting's value.
     * @param value As written in the .env; empty when it is not there.
     * @return Whether it arms the codes, or nullopt for a value that is neither on nor off.
     */
    inline std::optional<bool> parse(const std::string& value) {
        if (value.empty() || value == "off" || value == "0" || value == "false") return false;
        if (value == "on" || value == "1" || value == "true") return true;
        return std::nullopt;
    }

    /** @brief Set once at start, before any client connects. */
    inline void setArmed(bool on) { detail::armed.store(on, std::memory_order_release); }

    /** @brief Whether the codes do anything on this server. */
    inline bool armed() { return detail::armed.load(std::memory_order_acquire); }

}
