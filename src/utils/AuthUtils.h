/**
 * @file AuthUtils.h
 * @brief Server-side authentication utilities.
 *
 * Receives SHA-256 pre-hashed passwords from the client and applies
 * Argon2 before storage. Verification re-applies Argon2 against the
 * stored hash. The server never sees the raw plaintext password.
 * @author SashexSRB
 */

#pragma once

#include <string>
#include <sodium.h>
#include <stdexcept>

/**
 * @brief Hashes a SHA-256 pre-hashed password using Argon2 for database storage.
 *        Call this on registration before inserting into the database.
 * @param transportHash The SHA-256 hash received from the client.
 * @return Argon2 hash string safe for database storage.
 */
inline std::string hashPassword(const std::string& transportHash) {
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");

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
 * @brief Verifies a SHA-256 pre-hashed password against a stored Argon2 hash.
 *        Call this on login.
 * @param transportHash The SHA-256 hash received from the client.
 * @param storedArgon2Hash The Argon2 hash retrieved from the database.
 * @return true if the password matches, false otherwise.
 */
inline bool validateUser(const std::string& transportHash, const std::string& storedArgon2Hash) {
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");

    return crypto_pwhash_str_verify(
        storedArgon2Hash.c_str(),
        transportHash.c_str(),
        transportHash.size()
    ) == 0;
}

