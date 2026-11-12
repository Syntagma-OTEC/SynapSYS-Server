/**
 * @file DeviceState.h
 * @brief What a connection is to its account's device list, once it has named its device.
 * @author SashexSRB
 *
 * A connection logs in as an account, then names the device it runs on
 * (MAGIC_DEVICE_HELLO). What it may do with direct messages from then on
 * depends on whether that device is one the account's signed list holds.
 */

#pragma once

#include <cstdint>

namespace synapsys::model {

    /** @brief A connection's standing in its account's device list. */
    enum class DeviceState : std::uint8_t {
        None     = 0, ///< No device named yet: no direct-message frame is served.
        First    = 1, ///< The account has no list: this device may publish the first one, with only itself in it.
        Linked   = 2, ///< The device is in the account's list: everything is served.
        Unlinked = 3, ///< The account has a list without this device: only linking, or starting over.
    };

}
