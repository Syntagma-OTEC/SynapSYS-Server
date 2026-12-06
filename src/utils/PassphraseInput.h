/**
 * @file PassphraseInput.h
 * @brief Reads the server passphrase at start, from the terminal or from standard input.
 * @author SashexSRB
 *
 * At a terminal: echo off, a dot per character. Otherwise (a service manager, a container, the tests) the first line
 * of standard input, nothing shown. Either way straight into a SecretBuffer, never echoed, logged or copied.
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

    /** @brief Reads one passphrase into @p out, cleared first; @p prompt is shown only at a terminal. */
    Read read(const char* prompt, SecretBuffer& out);

}
