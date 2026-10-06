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
#include "../network/ServerIcon.h"
#include "../services/GifSearch.h"
#include "../services/ServerSettings.h"

using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::network::ServerIcon;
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

        /** @brief The optional server icon sent during the handshake. */
        ServerIcon&  icon;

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
    };
}

