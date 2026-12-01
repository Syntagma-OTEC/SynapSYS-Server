#include "src/utils/PassphraseInput.h"

#include <cerrno>
#include <cstring>

#include <termios.h>
#include <unistd.h>

namespace synapsys::utils::passphrase {

namespace {
    void say(const char* text) {
        std::size_t left = std::strlen(text);
        while (left > 0) {
            const ssize_t n = ::write(STDOUT_FILENO, text, left);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return;
            text += n;
            left -= static_cast<std::size_t>(n);
        }
    }

    /** @brief One byte from standard input; false at its end or on an error. */
    bool nextByte(unsigned char& byte) {
        for (;;) {
            const ssize_t n = ::read(STDIN_FILENO, &byte, 1);
            if (n == 1) return true;
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
    }

    /** @brief The first line of a standard input that is not a terminal. */
    Read readLine(SecretBuffer& out) {
        unsigned char byte = 0;
        bool any = false;
        while (nextByte(byte)) {
            any = true;
            if (byte == '\n') break;
            if (byte == '\r') continue;
            if (!out.push(byte)) {
                // Read on to the line's end, so what follows is not taken for another line.
                while (nextByte(byte) && byte != '\n') {}
                out.clear();
                return Read::TooLong;
            }
        }
        return any ? Read::Ok : Read::Ended;
    }

    /** @brief Typed at a terminal: echo off, a dot per character, backspace and Ctrl+U working. */
    Read readTyped(const char* prompt, SecretBuffer& out) {
        termios saved{};
        if (::tcgetattr(STDIN_FILENO, &saved) != 0) return readLine(out);

        // Signals off as well: Ctrl+C is handled here, so the terminal is
        // never left without echo by a process that died in the middle.
        termios raw = saved;
        raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON | ISIG | IEXTEN));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);

        say(prompt);

        Read result = Read::Ok;
        bool overflowed = false;
        int escape = 0; // 0 none, 1 after ESC, 2 inside a CSI sequence
        unsigned char byte = 0;
        for (;;) {
            if (!nextByte(byte)) { result = Read::Ended; break; }

            // Arrow keys and the like arrive as ESC sequences: skipped whole.
            if (escape == 1) { escape = (byte == '[' || byte == 'O') ? 2 : 0; continue; }
            if (escape == 2) { if (byte >= 0x40 && byte <= 0x7E) escape = 0; continue; }
            if (byte == 0x1B) { escape = 1; continue; }

            if (byte == '\r' || byte == '\n') break;
            if (byte == 0x03) { result = Read::Interrupted; break; }
            if (byte == 0x04 && out.empty()) { result = Read::Ended; break; }

            if (byte == 0x7F || byte == 0x08) {
                if (!out.empty()) {
                    // A dot is three bytes in UTF-8 but one cell on screen.
                    out.popCharacter();
                    say("\b \b");
                }
                continue;
            }
            if (byte == 0x15) {
                for (std::size_t i = out.characters(); i > 0; --i) say("\b \b");
                out.clear();
                continue;
            }
            if (byte < 0x20) continue;

            if (!out.push(byte)) { overflowed = true; continue; }
            if ((byte & 0xC0) != 0x80) say("\xE2\x80\xA2");
        }

        ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        say("\n");

        if (result != Read::Ok) { out.clear(); return result; }
        if (overflowed) { out.clear(); return Read::TooLong; }
        return Read::Ok;
    }
}

bool interactive() {
    return ::isatty(STDIN_FILENO) == 1;
}

Read read(const char* prompt, SecretBuffer& out) {
    out.clear();
    return interactive() ? readTyped(prompt, out) : readLine(out);
}

}
