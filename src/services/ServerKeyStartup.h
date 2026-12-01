/**
 * @file ServerKeyStartup.h
 * @brief Opens the server key before anything else starts, asking for the passphrase.
 * @author SashexSRB
 *
 * Three cases, decided by what is on disk:
 *   - a key file: the passphrase opens it (three tries at a terminal, one otherwise);
 *   - no key file, but DATA_KEY_B64 in the .env (a server from before Phase 13):
 *     that key is wrapped under a new passphrase, written to the key file, and
 *     its line taken out of the .env;
 *   - neither (a new server): a random key is made and wrapped the same way.
 *
 * Nothing listens before this succeeds. A key file and a DATA_KEY_B64 together
 * are refused: the key must not sit in the .env in the clear beside its
 * wrapped copy.
 */

#pragma once

#include "src/utils/SecretBuffer.h"

namespace synapsys::services::serverkey {

    /**
     * @brief Opens or creates the key file and installs the data key for FieldCipher.
     * @return false after saying why, when the server must not start.
     */
    bool unlockAtStart();

    /**
     * @brief Removes the key file unlockAtStart() wrote on this start, if it wrote one.
     *
     * For a start that turns out to sit on databases sealed under another
     * key: the new file would only hide that on the next start.
     */
    void discardIfCreatedThisStart();

    /**
     * @brief Whether the last unlockAtStart() ended because Second Apoptosis fired.
     *
     * The key file is gone either way; this distinguishes that from an
     * ordinary wrong passphrase, so main() can drop the databases too, when
     * SECOND_APOPTOSIS_DROP is on.
     */
    bool firedAtStart();

    /**
     * @brief The server's Ed25519 identity seed, from its file sealed under the server key.
     *
     * The file (SERVER_IDENTITY_FILE, or server.identity beside the key file)
     * is made on the first start that needs it: from SERVER_IDENTITY_SEED_B64
     * when the .env still sets it, otherwise from a new random seed. Without
     * the passphrase the seed cannot be read, as nothing else the server keeps.
     * Call while the data key is installed (between unlockAtStart() and
     * FieldCipher::forgetDataKey()).
     *
     * @param seed Receives the 32 bytes; capacity at least that.
     * @return false after saying why, when the server must not start.
     */
    bool identitySeedAtStart(utils::SecretBuffer& seed);


    /**
     * @brief Once the server is up: takes SERVER_IDENTITY_SEED_B64 out of the .env, if its seed was sealed.
     *
     * Not before, so a start that fails on the way (discardIfCreatedThisStart())
     * still has the seed in the .env.
     * @return false after saying why, when the server must not run on.
     */
    bool finishIdentityMove();

}
