/**
 * @file ApoptosisSwitch.h
 * @brief Whether this server's Apoptosis Codes are armed.
 * @author SashexSRB
 *
 * Account codes and the console's Second Apoptosis exist either way, but act only
 * while armed; otherwise a code is a wrong password like any other. The owner arms
 * them with SYNAPSYS_APOPTOSIS=on in the .env, read once at start, so switching takes
 * a restart and can never be done from a client, not even the owner's.
 */

#pragma once

#include <atomic>
#include <optional>
#include <string>

namespace synapsys::services::apoptosis {

    namespace detail {
        inline std::atomic<bool> armed{false};
    }

    /** @brief Reads the setting as written in the .env (empty when absent). @return Whether it arms the codes; nullopt when neither on nor off. */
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
