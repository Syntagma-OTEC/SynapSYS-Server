/**
 * @file ServerKeyStartup.h
 * @brief Opens the server key before anything else starts, asking for the passphrase.
 * @author SashexSRB
 *
 * By what is on disk: a key file opens with the passphrase (three tries at a terminal,
 * one otherwise); with none but DATA_KEY_B64 in the .env (an older server), that key is
 * wrapped under a new passphrase and its line taken out of the .env; with neither, a
 * random key is made and wrapped. Nothing listens before this succeeds. A key file and
 * DATA_KEY_B64 together are refused: the key must not sit in the clear beside its
 * wrapped copy.
 */

#pragma once

#include "src/utils/SecretBuffer.h"

#include <string>

namespace synapsys::services::serverkey {

    /** @brief Opens or creates the key file and installs the data key for FieldCipher. @return false after saying why, when the server must not start. */
    bool unlockAtStart();

    /** @brief Asks for a new passphrase, twice at a terminal, and wraps @p key under it in @p file. @return false after saying why. */
    bool askNewPassphrase(const std::string& file, const utils::SecretBuffer& key);

    /** @brief Removes the key file this start wrote, if any: over databases sealed under another key it would only hide that next start. */
    void discardIfCreatedThisStart();

    /**
     * @brief Whether the last unlockAtStart() ended because Second Apoptosis fired, not a wrong passphrase.
     * The key file is gone either way; this lets main() also drop the databases when SECOND_APOPTOSIS_DROP is on.
     */
    bool firedAtStart();

    /**
     * @brief The server's Ed25519 identity seed (32 bytes into @p seed), from its file sealed under the server key.
     * The file is made on the first start that needs it, from SERVER_IDENTITY_SEED_B64 if the .env sets it, else a
     * random seed; unreadable without the passphrase. Call between unlockAtStart() and FieldCipher::forgetDataKey().
     * @return false after saying why, when the server must not start.
     */
    bool identitySeedAtStart(utils::SecretBuffer& seed);


    /**
     * @brief Once the server is up, takes SERVER_IDENTITY_SEED_B64 out of the .env if its seed was sealed.
     * Not before, so a start that fails on the way still has the seed. @return false after saying why, when the server must not run on.
     */
    bool finishIdentityMove();

}
