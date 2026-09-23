/**
 * @file LogStreamBuf.h
 * @brief Stream buffer that redirects std::cout and std::cerr into the console.
 * @author SashexSRB
 *
 * Installed over the standard streams at startup so output from code that
 * predates ConsoleController still reaches the same place as qWarning and the
 * log file, instead of being drawn over by the ncurses panes.
 */

#pragma once
#include <streambuf>
#include <string>
#include "../controller/ConsoleController.h"

namespace synapsys::controller {

    /**
     * @class LogStreamBuf
     * @brief Buffers characters into lines and hands each one to the console.
     */
    class LogStreamBuf : public std::streambuf {
    public:
        /**
         * @brief Binds the buffer to a console.
         * @param console Receives one call per completed line. Must outlive this.
         */
        explicit LogStreamBuf(ConsoleController& console) : console_(console) {}

    protected:
        /**
         * @brief Takes one character, emitting the line when it is a newline.
         * @param ch Character written to the stream.
         * @return @p ch, or EOF when given EOF.
         */
        int overflow(int ch) override {
            if (ch == EOF) return EOF;
            char c = static_cast<char>(ch);
            if (c == '\n') {
                flush();
            } else {
                buffer_ += c;
            }
            return ch;
        }

        /**
         * @brief Flushes a partial line, for an explicit std::flush.
         * @return Always 0.
         */
        int sync() override {
            flush();
            return 0;
        }

    private:
        /** @brief Sends the buffered line to the console and clears it. */
        void flush() {
            if (!buffer_.empty()) {
                console_.log(buffer_);
                buffer_.clear();
            }
        }

        /** @brief Where completed lines go. */
        ConsoleController& console_;

        /** @brief Characters seen since the last newline. */
        std::string buffer_;
    };

}