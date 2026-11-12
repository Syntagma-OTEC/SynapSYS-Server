/**
 * @file ServerServices.h
 * @brief The server's long-lived singleton services, as one reference.
 * @author SashexSRB
 *
 * Held by ServerContext, for the same reason: one parameter instead of six.
 */
#pragma once

#include "../network/ServerIdentity.h"
#include "../services/InviteCodeService.h"
#include "../services/RateLimiter.h"
#include "../services/ServerProfile.h"
#include "../services/GifSearch.h"
#include "../services/ServerSettings.h"
#include "../services/ModerationState.h"
#include "../services/Scheduler.h"
#include "../services/BlockList.h"

using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::services::ServerProfile;
using synapsys::services::GifSearch;

namespace synapsys::model {
    /**
     * @struct ServerServices
     * @brief References to the services that exist once per server.
     */
    struct ServerServices {
        /** @brief Long-term signing key used to authenticate the server. */
        ServerIdentity& identity;

        /** @brief Single-use registration codes. */
        InviteCodeService& invites;

        /** @brief Throttles login attempts per username. */
        RateLimiter& loginLimiter;

        /** @brief Throttles invite-code guesses per source address. */
        RateLimiter& inviteLimiter;

        /** @brief Throttles prekey and identity lookups per requester. */
        RateLimiter& prekeyLimiter;

        /** @brief The server's name, message of the day and picture, as its owner set them. */
        ServerProfile& profile;

        /** @brief Throttles login attempts per source address, so one address cannot lock accounts out. */
        RateLimiter& loginIpLimiter;

        /** @brief Throttles the unauthenticated recovery endpoints per source address. */
        RateLimiter& recoveryLimiter;

        /** @brief Throttles attachment uploads per user. */
        RateLimiter& uploadLimiter;

        /** @brief GIF search through KLIPY, disabled without a key. */
        GifSearch& gifs;

        /** @brief Throttles GIF searches and file requests per user. */
        RateLimiter& gifLimiter;

        /** @brief Throttles channel messages per user, so one account cannot flood everyone. */
        RateLimiter& chatLimiter;

        /** @brief Throttles typing notices per user; past the limit they are dropped. */
        RateLimiter& typingLimiter;

        /** @brief Throttles reads that cost the database and the line: history pages, lookups, avatars. */
        RateLimiter& queryLimiter;

        /**
         * @brief Throttles attachment chunks per user, sent and fetched alike.
         *
         * Each one is a database read or write of a quarter megabyte, and
         * nothing else bounds how often one account asks for them.
         */
        RateLimiter& transferLimiter;

        /** @brief Throttles searches per user, kept apart so searching never stops history from loading. */
        RateLimiter& searchLimiter;

        /** @brief The limits the owner can change while the server runs. */
        services::ServerSettings& settings;

        /**
         * @brief Password logins per source address, a budget that refills, counted whether they pass or fail.
         *
         * Each costs a full password hash, which only a few may run at once:
         * an address that logs in correctly over and over, to accounts it
         * holds, would otherwise keep those slots for itself.
         */
        RateLimiter& loginAttemptLimiter;

        /** @brief Runs what ends by itself at its time: time-outs, locks, the invite pause. */
        services::Scheduler& scheduler;

        /** @brief Whether invites register accounts right now. */
        services::InvitePause& invitePause;

        /** @brief When each member last wrote in each slow channel. */
        services::SlowModeTracker& slowMode;
        services::BlockList& blocks;

        /**
         * @brief Password-gated requests per account, a budget that refills, successes counted too.
         *
         * Every one costs one to three password hashes. A correct password is
         * not a failure, so the login limiter never slows an account that
         * sends valid ones in a loop; this does.
         */
        RateLimiter& passwordOpLimiter;

        /**
         * @brief New connections per source address, a budget that refills.
         *
         * Held by the server's accept loop; here so the console can list and
         * clear an address that tripped it.
         */
        RateLimiter& acceptLimiter;

        /**
         * @brief Wrong passwords per name, over every address.
         *
         * Past its limit, devices the account does not know are turned away
         * for a while; its known devices and remembered logins are not, so a
         * stranger cannot lock its holder out.
         */
        RateLimiter& loginNameLimiter;

        /** @brief Throttles saves of the server's profile: ten an hour, each one sent to everyone. */
        RateLimiter& profileLimiter;

        /**
         * @brief Wrong passwords per network, one tier above loginIpLimiter.
         *
         * An IPv4 /24 or an IPv6 /48 (see NetworkKeys.h), with room for several
         * hosts: many addresses next to each other are one guesser more often
         * than many people. Known devices skip it.
         */
        RateLimiter& loginNetLimiter;

        /** @brief Password logins per network, one tier above loginAttemptLimiter; known devices skip it. */
        RateLimiter& loginAttemptNetLimiter;

        /**
         * @brief Joins of a pending device link, per account: each is a guess at its six words.
         *
         * Five an hour, passed or failed, then a quarter of an hour's pause.
         */
        RateLimiter& linkJoinLimiter;
    };
}

