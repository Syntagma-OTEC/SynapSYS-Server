/**
 * @file SecondApoptosis.h
 * @brief The operator's code that destroys the server key, for theft and robbery.
 * @author SashexSRB
 *
 * Second Apoptosis lives at the server console only, never in a client. The
 * operator sets it with /second-apoptosis; only its Argon2id hash is kept, in
 * a file of its own beside the key file. It does anything only while
 * SYNAPSYS_APOPTOSIS=on, and then in two places:
 *   - typed at the console's passphrase prompt, at start or at the lock, it
 *     fires at once, with no question asked: someone who forces the operator
 *     to unlock the console gets a server that stops instead;
 *   - /erase-server, at an unlocked console, fires it after the passphrase,
 *     the code and the server's name: a willful shutdown of the server.
 *
 * Firing destroys the key file and nothing else. The databases stay where
 * they are, sealed under a key that no longer exists, so nothing in them can
 * be read again; a later start refuses to run over them.
 *
 * It is protection against theft and robbery. It must never be used against
 * a lawful seizure or a preservation order (SECURITY.md).
 */

#pragma once

#include "src/utils/SecretBuffer.h"

#include <string>

namespace synapsys::services::secondapoptosis {

    /** @brief The shortest code accepted, in bytes: the same as for the passphrase. */
    inline constexpr std::size_t kMinCodeBytes = 12;

    /** @brief Where the hash is: SECOND_APOPTOSIS_FILE in the .env, or second-apoptosis beside the key file. */
    std::string path();

    /** @brief Whether a code is set. */
    bool isSet();

    /**
     * @brief The hash file is this user's own and nobody else's, as the key file must be.
     * @return true when it is, or when there is none; false after saying why on standard error.
     */
    bool fileIsPrivate();

    /**
     * @brief Sets a new code, replacing the old one, all or nothing.
     * @param code At least kMinCodeBytes long.
     * @return false when it is too short or the file could not be written.
     */
    bool set(const utils::SecretBuffer& code);

    /**
     * @brief Whether @p code is the one set, in constant time.
     *
     * Runs the full Argon2id check whenever a code is set, so a wrong code
     * and the right one take the same time. Answers false at once when none is.
     */
    bool matches(const utils::SecretBuffer& code);

    /**
     * @brief Destroys the key file, then removes the code's hash.
     *
     * Safe to call again after a crash halfway: each step is.
     *
     * @return true once the key file is gone, even when its bytes could not be overwritten.
     */
    bool fire();

}
