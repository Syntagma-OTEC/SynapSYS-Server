/**
 * @file ServerServices.h
 * @brief The server's long-lived singleton services, as one reference.
 * @author SashexSRB
 *
 * Held by ServerContext, for the same reason: one parameter instead of six.
 */
#pragma once

#include "src/security/ServerIdentity.h"
#include "src/services/InviteCodeService.h"
#include "src/app/RateLimiters.h"
#include "src/services/ServerProfile.h"
#include "src/services/GifSearch.h"
#include "src/services/ServerSettings.h"
#include "src/services/InvitePause.h"
#include "src/services/SlowMode.h"
#include "src/services/Scheduler.h"
#include "src/services/BlockList.h"

using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::services::ServerProfile;
using synapsys::services::GifSearch;

namespace synapsys::model {
    /** @brief References to the services that exist once per server. */
    struct ServerServices {
        /** @brief Long-term signing key used to authenticate the server. */
        ServerIdentity& identity;

        /** @brief Single-use registration codes. */
        InviteCodeService& invites;

        /** @brief Every server-wide rate limiter, by app::Limit. */
        app::RateLimiters& limiters;

        /** @brief The server's name, message of the day and picture, as its owner set them. */
        ServerProfile& profile;

        /** @brief GIF search through KLIPY, disabled without a key. */
        GifSearch& gifs;

        /** @brief The limits the owner can change while the server runs. */
        services::ServerSettings& settings;

        /** @brief Runs what ends by itself at its time: time-outs, locks, the invite pause. */
        services::Scheduler& scheduler;

        /** @brief Whether invites register accounts right now. */
        services::InvitePause& invitePause;

        /** @brief When each member last wrote in each slow channel. */
        services::SlowModeTracker& slowMode;
        services::BlockList& blocks;
    };
}

