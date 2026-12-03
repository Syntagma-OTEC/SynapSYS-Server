/** @file RateLimiters.h @brief Every server-wide rate limiter, built from one table of rows. */
#pragma once

#include "src/services/RateLimiter.h"

#include <array>
#include <memory>
#include <utility>
#include <vector>

namespace synapsys::app {

    /** @brief Each server-wide limiter, in the order the console lists them. */
    enum class Limit {
        Login, LoginIp, InviteIp, Prekey, Recovery, Upload, Gif, Chat, Typing, Query, Search, Transfer, PasswordOp,
        LoginAttempt, LoginNet, LoginAttemptNet, Accept, LoginName, Profile, LinkJoin
    };
    inline constexpr std::size_t kLimits = static_cast<std::size_t>(Limit::LinkJoin) + 1;

    /** @brief Failures that lock a key out, or a budget that refills and never does. */
    enum class LimiterKind { Failures, Budget };

    struct LimiterRow {
        Limit limit;
        const char* name;    ///< As the console names it.
        LimiterKind kind;
        const char* envKey;  ///< The .env key that sets the number; null when none does.
        int number;          ///< Failures before a lockout, or requests per window.
        int window;          ///< Seconds.
        int lockout;         ///< Seconds; 0 for a budget.
        int longest;         ///< Longest lockout once doubled; the lockout when it never doubles.
        int envMax;          ///< Largest number the .env may set.
    };

    class RateLimiters {
    public:
        /** @brief Builds every limiter from its row, the number from the .env where the row has a key. */
        RateLimiters();

        services::RateLimiter& operator[](Limit limit) { return *limiters_[static_cast<std::size_t>(limit)]; }

        /** @brief Each limiter with its console name, in table order. */
        std::vector<std::pair<const char*, services::RateLimiter*>> all();

        static const std::array<LimiterRow, kLimits>& rows();

    private:
        std::array<std::unique_ptr<services::RateLimiter>, kLimits> limiters_;
    };

}
