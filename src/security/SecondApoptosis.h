/**
 * @file SecondApoptosis.h
 * @brief The operator's code that destroys the server key, for theft and robbery.
 * @author SashexSRB
 *
 * Console only, never in a client. Set with /second-apoptosis; only its Argon2id hash
 * is kept, in its own file beside the key file. It acts only while SYNAPSYS_APOPTOSIS=on:
 *   - typed at the passphrase prompt (start or lock) it fires at once, no question
 *     asked: someone forcing the operator to unlock gets a server that stops;
 *   - /erase-server at an unlocked console fires it after the passphrase, the code
 *     and the server's name: a willful shutdown.
 *
 * Firing destroys the key file, the sealed identity and the code's hash. The databases stay, sealed under a
 * key that no longer exists, so nothing in them can be read again; a later start
 * refuses to run over them. For theft and robbery only, never against a lawful
 * seizure or a preservation order (SECURITY.md).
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

    /** @brief Sets a new code (at least kMinCodeBytes), replacing the old one, all or nothing. @return false when too short or not written. */
    bool set(const utils::SecretBuffer& code);

    /**
     * @brief Whether @p code is the one set, in constant time: the full Argon2id check runs whenever a code is set,
     * so a wrong and the right code take the same time. False at once when none is set.
     */
    bool matches(const utils::SecretBuffer& code);

    /**
     * @brief Destroys the key file, then the sealed identity, then removes the code's hash; each step is safe to repeat after a crash halfway.
     * @return true once the key file is gone, even when its bytes could not be overwritten.
     */
    bool fire();

}
