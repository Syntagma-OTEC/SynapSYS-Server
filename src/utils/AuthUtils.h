/**
 * @file AuthUtils.h
 * @brief Server-side authentication utilities.
 *
 * Receives login credentials from the client (see LoginCredential.h, or
 * for accounts from before it the SHA-256 of the password) and applies
 * Argon2 before storage. Verification re-applies Argon2 against the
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

        /** @brief Longest a caller waits for a slot before it is refused. */
        static constexpr int kWaitSeconds = 10;

        /** @return The one gate for the process. */
        static HashGate& instance() {
            static HashGate gate;
            return gate;
        }

        /**
         * @brief Takes a slot, waiting for one to come free.
         * @return false if none came free within kWaitSeconds.
         */
        bool acquire() {
            std::unique_lock<std::mutex> lock(mutex_);
            if (!available_.wait_for(lock, std::chrono::seconds(kWaitSeconds), [this] { return running_ < limit_; }))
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
        HashGate()
            : limit_(std::clamp(static_cast<int>(std::thread::hardware_concurrency()) / 2, 1, kMaxConcurrent)) {}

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
        HashSlot() {
            if (!HashGate::instance().acquire())
                throw HashGateBusy();
        }
        ~HashSlot() { HashGate::instance().release(); }
        HashSlot(const HashSlot&) = delete;
        HashSlot& operator=(const HashSlot&) = delete;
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
