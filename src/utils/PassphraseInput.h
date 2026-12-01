/**
 * @file PassphraseInput.h
 * @brief Reads the server passphrase at start, from the terminal or from standard input.
 * @author SashexSRB
 *
 * At a terminal the passphrase is typed with echo off and a dot drawn per
 * character. Without one (a service manager, a container, the tests) it is
 * read as the first line of standard input, and nothing is shown. Either way
 * it goes straight into a SecretBuffer and is never echoed, logged or copied.
 */

#pragma once

#include "src/utils/SecretBuffer.h"

namespace synapsys::utils::passphrase {

    /** @brief How reading a passphrase ended. */
    enum class Read {
        Ok,          ///< A passphrase was read; it may still be empty.
        Ended,       ///< Standard input ended before a line did, or Ctrl+D on an empty line.
        TooLong,     ///< More than fits; nothing is kept.
        Interrupted  ///< Ctrl+C at the prompt.
    };

    /** @brief Whether a person is there to type: standard input is a terminal. */
    bool interactive();

    /**
     * @brief Reads one passphrase.
     * @param prompt Shown before it at a terminal, never otherwise.
     * @param out Receives it, cleared first.
     */
    Read read(const char* prompt, SecretBuffer& out);

}
