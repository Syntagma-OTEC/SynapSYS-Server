/**
 * @file ServerServices.h
 * @brief Bundles references to the server's long-lived singleton services
 *        (identity, invite codes, rate limiters) so they can be threaded
 *        through ClientTask/ClientController/the command handlers as one
 *        object instead of an ever-growing param list.
 * @author SashexSRB
 */
#pragma once

#include "../network/ServerIdentity.h"
#include "../services/InviteCodeService.h"
#include "../services/RateLimiter.h"
#include "../network/ServerIcon.h"

using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::network::ServerIcon;

namespace synapsys::model {
    struct ServerServices {
        ServerIdentity& identity;
        InviteCodeService& invites;
        RateLimiter& loginLimiter;
        RateLimiter& inviteLimiter;
        RateLimiter& prekeyLimiter;
        ServerIcon&  icon;
    };
}

