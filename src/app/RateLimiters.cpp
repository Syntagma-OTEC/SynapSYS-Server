#include "src/app/RateLimiters.h"
#include "src/utils/dotenv.h"

#include <algorithm>

namespace synapsys::app {

namespace {
    using services::RateLimiter;
    constexpr LimiterKind Failures = LimiterKind::Failures, Budget = LimiterKind::Budget;

    constexpr int kBudgetMax = 1000000;

    // Guessing is counted in failures and locked out; everything else is a budget that slows a busy key to its rate.
    constexpr std::array<LimiterRow, kLimits> kRows = {{
        // Per address and name, doubling to an hour: a stranger guessing locks out only themselves.
        { Limit::Login,           "login",             Failures, nullptr,                     5,    300,  60,  3600, 0 },
        // Per address, so a name-keyed limiter alone cannot be used to lock any account.
        { Limit::LoginIp,         "login-ip",          Failures, nullptr,                     20,   300,  300, 300,  0 },
        { Limit::InviteIp,        "invite-ip",         Failures, nullptr,                     10,   600,  300, 300,  0 },
        // Prekey bundles hand out one-time keys.
        { Limit::Prekey,          "prekey",            Budget,   "PREKEY_RATE_LIMIT",         30,   60,   0,   0,    kBudgetMax },
        // Per address, every request counted: each costs an Argon2 before any login.
        { Limit::Recovery,        "recovery",          Failures, "RECOVERY_RATE_LIMIT",       10,   600,  600, 600,  1000 },
        { Limit::Upload,          "upload",            Budget,   "UPLOAD_RATE_LIMIT",         60,   600,  0,   0,    kBudgetMax },
        { Limit::Gif,             "gif",               Budget,   "GIF_RATE_LIMIT",            120,  60,   0,   0,    kBudgetMax },
        // Every message, stored or not: it bounds how often one account makes the server broadcast.
        { Limit::Chat,            "chat",              Budget,   "CHAT_RATE_LIMIT",           30,   10,   0,   0,    kBudgetMax },
        { Limit::Typing,          "typing",            Budget,   "TYPING_RATE_LIMIT",         20,   10,   0,   0,    kBudgetMax },
        // Reads that cost the database and the line: history, lookups, avatars, what a channel asks for as it opens.
        { Limit::Query,           "query",             Budget,   "QUERY_RATE_LIMIT",          360,  60,   0,   0,    kBudgetMax },
        { Limit::Search,          "search",            Budget,   "SEARCH_RATE_LIMIT",         180,  60,   0,   0,    kBudgetMax },
        // Attachment chunks of 256 KiB, sent and fetched: some 300 MB a minute.
        { Limit::Transfer,        "transfer",          Budget,   "TRANSFER_RATE_LIMIT",       1200, 60,   0,   0,    kBudgetMax },
        // Password changes and checks before destructive actions, per account, right or wrong.
        { Limit::PasswordOp,      "password",          Budget,   "PASSWORD_OP_RATE_LIMIT",    6,    600,  0,   0,    kBudgetMax },
        // Password logins per address, passed or failed: each holds a hash slot.
        { Limit::LoginAttempt,    "login-attempt",     Budget,   "LOGIN_RATE_LIMIT",          30,   300,  0,   0,    kBudgetMax },
        // The two above one tier up, an IPv4 /24 or IPv6 /48; known devices skip them.
        { Limit::LoginNet,        "login-net",         Failures, nullptr,                     80,   300,  300, 300,  0 },
        { Limit::LoginAttemptNet, "login-attempt-net", Budget,   "LOGIN_NET_RATE_LIMIT",      120,  300,  0,   0,    kBudgetMax },
        // New connections per address: churning through the pre-login slots pushes others out.
        { Limit::Accept,          "accept",            Budget,   "ACCEPT_RATE_LIMIT",         60,   10,   0,   0,    kBudgetMax },
        // One name from every address: unknown devices are turned away, known ones still get in.
        { Limit::LoginName,       "login-name",        Failures, nullptr,                     10,   300,  300, 300,  0 },
        // Each profile save goes to everyone online, the picture with it.
        { Limit::Profile,         "profile",           Budget,   "SERVER_PROFILE_RATE_LIMIT", 10,   3600, 0,   0,    kBudgetMax },
        // Each join of a device link is a guess at its six words, per account.
        { Limit::LinkJoin,        "link-join",         Failures, nullptr,                     5,    3600, 900, 900,  0 },
    }};

    constexpr bool rowsInOrder() {
        for (std::size_t i = 0; i < kRows.size(); ++i)
            if (static_cast<std::size_t>(kRows[i].limit) != i) return false;
        return true;
    }
    static_assert(rowsInOrder(), "one row per Limit, in its order");
}

RateLimiters::RateLimiters() {
    for (const LimiterRow& r : kRows) {
        const int number = r.envKey ? std::clamp(dotenv::config.get<int>(r.envKey, r.number), 1, r.envMax) : r.number;
        auto& limiter = limiters_[static_cast<std::size_t>(r.limit)];
        if (r.kind == Budget) {
            limiter = std::make_unique<RateLimiter>(RateLimiter::refilling(number, r.window));
        } else {
            limiter = std::make_unique<RateLimiter>(number, r.window, r.lockout);
            limiter->escalateUpTo(r.longest);
        }
    }
}

std::vector<std::pair<const char*, services::RateLimiter*>> RateLimiters::all() {
    std::vector<std::pair<const char*, RateLimiter*>> out;
    for (const LimiterRow& r : kRows) out.emplace_back(r.name, limiters_[static_cast<std::size_t>(r.limit)].get());
    return out;
}

const std::array<LimiterRow, kLimits>& RateLimiters::rows() { return kRows; }

}
