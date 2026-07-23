/**
 * @file ServerServices.h
 * @brief Bundles references to the server's long-lived singleton services
 *        (identity, invite codes, rate limiters) so they can be threaded
 *        through ClientTask/handleClient/CommandController as one object
 *        instead of an ever-growing param list.
 * @author SashexSRB
 */
#pragma once

#include "../network/ServerIdentity.h"
#include "../services/InviteCodeService.h"
#include "../services/RateLimiter.h"
#include "../network/ServerIcon.h"

using nerv::network::ServerIdentity;
using nerv::services::InviteCodeService;
using nerv::services::RateLimiter;
using nerv::network::ServerIcon;

namespace nerv::model {
    struct ServerServices {
        ServerIdentity& identity;
        InviteCodeService& invites;
        RateLimiter& loginLimiter;
        RateLimiter& inviteLimiter;
        ServerIcon&  icon;
    };
}

