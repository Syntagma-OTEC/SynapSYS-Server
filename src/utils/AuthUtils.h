/**
 * @file AuthUtils.h
 * @brief Server-side authentication utilities.
 *
 * Receives login credentials from the client (see LoginCredential.h) and
 * applies Argon2 before storage. Verification re-applies Argon2 against the
 * stored hash. The server never sees the raw plaintext password.
 *
 * Every Argon2 computation costs MEMLIMIT_MODERATE of memory and a good
 * part of a second of one core, and a login attempt is something anyone
 * on the network can ask for before proving who they are. How many run at
 * once is therefore bounded here, across every connection: past the bound
 * a caller waits its turn, and one that waits too long is refused rather
 * than left holding a worker thread.
 * @author SashexSRB
 */

#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <sodium.h>
#include <stdexcept>

namespace synapsys::auth_detail {

    /**
     * @class HashGate
     * @brief Admits a bounded number of Argon2 computations at a time.
     */
    class HashGate {
    public:
        /** @brief Most computations running at once: a few, whatever the core count. */
        static constexpr int kMaxConcurrent = 4;

        /** @brief Longest a login waits for a slot before it is refused: on a pool of its own, waiting holds nobody up. */
        static constexpr int kWaitSeconds = 10;

        /** @brief Longest a logged-in member's request waits: on the pool every member shares, it answers busy instead. */
        static constexpr int kMemberWaitSeconds = 2;

        /** @return The gate logins use. */
        static HashGate& instance() {
            static HashGate gate(std::clamp(static_cast<int>(std::thread::hardware_concurrency()) / 2, 1, kMaxConcurrent));
            return gate;
        }

        /**
         * @return The gate for what a signed-in member asks for: a password
         *         change, a check before a destructive action. One slot, apart
         *         from the login gate, so no member can keep the slots logins
         *         wait for busy.
         */
        static HashGate& members() {
            static HashGate gate(1);
            return gate;
        }

        /** @return The gate a hash on this thread goes through; see WaitScope. */
        static HashGate& forThisThread() { return onMemberPool() ? members() : instance(); }

        /** @return How many computations run at once: the size the login pool is made around. */
        static int concurrency() { return instance().limit_; }

        /**
         * @brief How long a hash on this thread waits for a slot, for as long as it lives.
         *
         * Set by whoever runs handlers, for the pool it runs them on.
         */
        class WaitScope {
        public:
            /** @param member Whether the thread serves signed-in members: its hashes use the members' gate. */
            explicit WaitScope(int seconds, bool member = false)
                : previous_(waitSeconds()), previousMember_(onMemberPool()) {
                waitSeconds() = seconds;
                onMemberPool() = member;
            }
            ~WaitScope() {
                waitSeconds() = previous_;
                onMemberPool() = previousMember_;
            }
            WaitScope(const WaitScope&) = delete;
            WaitScope& operator=(const WaitScope&) = delete;

        private:
            int previous_;
            bool previousMember_;
        };

        /**
         * @brief Takes a slot, waiting for one to come free.
         * @return false if none came free within this thread's wait; see WaitScope.
         */
        bool acquire() {
            std::unique_lock<std::mutex> lock(mutex_);
            if (!available_.wait_for(lock, std::chrono::seconds(waitSeconds()), [this] { return running_ < limit_; }))
                return false;
            ++running_;
            return true;
        }

        /** @brief Gives a slot back. */
        void release() {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                --running_;
            }
            available_.notify_one();
        }

    private:
        explicit HashGate(int limit) : limit_(limit) {}

        /** @brief Whether this thread serves signed-in members; false unless a WaitScope says so. */
        static bool& onMemberPool() {
            thread_local bool member = false;
            return member;
        }

        /** @brief This thread's wait; kWaitSeconds unless a WaitScope says otherwise. */
        static int& waitSeconds() {
            thread_local int seconds = kWaitSeconds;
            return seconds;
        }

        std::mutex mutex_;
        std::condition_variable available_;
        int limit_;
        int running_ = 0;
    };

    /**
     * @class HashGateBusy
     * @brief Thrown when no slot came free in time.
     *
     * Its own type so that a caller can answer "busy, try again", which it
     * is, rather than "server error", which it is not.
     */
    class HashGateBusy : public std::runtime_error {
    public:
        HashGateBusy() : std::runtime_error("Password hashing is saturated; try again shortly") {}
    };

    /**
     * @struct HashSlot
     * @brief Holds a gate slot for the life of one computation.
     * @throws HashGateBusy if no slot came free in time.
     */
    struct HashSlot {
        HashSlot() : gate_(HashGate::forThisThread()) {
            if (!gate_.acquire())
                throw HashGateBusy();
        }
        ~HashSlot() { gate_.release(); }
        HashSlot(const HashSlot&) = delete;
        HashSlot& operator=(const HashSlot&) = delete;

    private:
        HashGate& gate_;
    };

}

/**
 * @brief Hashes a login credential using Argon2 for database storage.
 *        Call this on registration before inserting into the database.
 * @param transportHash The credential received from the client.
 * @return Argon2 hash string safe for database storage.
 * @throws HashGateBusy if too many hashes are already running.
 * @throws std::runtime_error if hashing fails.
 */
inline std::string hashPassword(const std::string& transportHash) {
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");

    synapsys::auth_detail::HashSlot slot;
    char hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(
        hash,
        transportHash.c_str(), transportHash.size(),
        crypto_pwhash_OPSLIMIT_MODERATE,
        crypto_pwhash_MEMLIMIT_MODERATE
    )!= 0) {
        throw std::runtime_error("Argon2 hashing failed (out of memory?)");
    }
    return std::string(hash);
}

/**
 * @brief Verifies a login credential against a stored Argon2 hash.
 *        Call this on login.
 * @param transportHash The credential received from the client.
 * @param storedArgon2Hash The Argon2 hash retrieved from the database.
 * @return true if the password matches, false otherwise.
 * @throws HashGateBusy if too many verifications are already running.
 */
inline bool validateUser(const std::string& transportHash, const std::string& storedArgon2Hash) {
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");

    synapsys::auth_detail::HashSlot slot;
    return crypto_pwhash_str_verify(
        storedArgon2Hash.c_str(),
        transportHash.c_str(),
        transportHash.size()
    ) == 0;
}
