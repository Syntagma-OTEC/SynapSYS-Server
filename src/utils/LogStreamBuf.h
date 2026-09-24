/**
 * @file LogStreamBuf.h
 * @brief Stream buffer that redirects std::cout and std::cerr into the console.
 * @author SashexSRB
 *
 * Installed over the standard streams at startup so output from code that
 * predates ConsoleController still reaches the same place as qWarning and the
 * log file, instead of being drawn over by the ncurses panes.
 *
 * Every thread gets its own partial line. One buffer shared between them was a
 * data race on a std::string, which corrupted the heap when a worker appended
 * while the reactor thread cleared, and it also interleaved half-written lines
 * from different threads into each other.
 */

#pragma once
#include <mutex>
#include <streambuf>
#include <string>
#include <thread>
#include <unordered_map>
#include "../controller/ConsoleController.h"

namespace synapsys::controller {

    /**
     * @class LogStreamBuf
     * @brief Buffers characters into lines, per thread, and hands each one to the console.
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
            const char c = static_cast<char>(ch);

            std::string line;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                std::string& buffer = buffers_[std::this_thread::get_id()];
                if (c != '\n') {
                    buffer += c;
                    return ch;
                }
                line.swap(buffer);
            }

            // Outside the lock: console_.log takes its own, and writes to a
            // terminal and a file.
            if (!line.empty()) console_.log(line);
            return ch;
        }

        /**
         * @brief Does nothing, deliberately.
         *
         * std::cerr is unit-buffered, so this fires after every `<<`. Flushing
         * a partial line here split single log lines across several console
         * entries. Lines are emitted on their newline instead, and every
         * logging site in the server ends its line.
         *
         * @return Always 0.
         */
        int sync() override {
            return 0;
        }

    private:
        /** @brief Where completed lines go. */
        ConsoleController& console_;

        /** @brief Guards @ref buffers_. */
        std::mutex mutex_;

        /** @brief Characters seen since each thread's last newline. */
        std::unordered_map<std::thread::id, std::string> buffers_;
    };

}
