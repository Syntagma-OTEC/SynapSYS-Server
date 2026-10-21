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

namespace synapsys::services::serverkey {

    /**
     * @brief Opens or creates the key file and installs the data key for FieldCipher.
     * @return false after saying why, when the server must not start.
     */
    bool unlockAtStart();

}
