/**
 * @file LogStreamBuf.h
 * @brief Stream buffer that redirects std::cout and std::cerr into the console.
 * @author SashexSRB
 *
 * Stray prints reach the log and its file instead of drawing over the ncurses panes. Each thread
 * keeps its own partial line, so lines from different threads never mix.
 */

#pragma once
#include <mutex>
#include <streambuf>
#include <string>
#include <thread>
#include <unordered_map>
#include "src/console/ConsoleController.h"

namespace synapsys::controller {

    /** @brief Buffers characters into lines, per thread, and hands each one to the console. */
    class LogStreamBuf : public std::streambuf {
    public:
        /** @brief Binds the buffer to a console, which must outlive it. */
        explicit LogStreamBuf(ConsoleController& console) : console_(console) {}

    protected:
        /** @brief Takes one character, emitting the line at a newline. */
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

            // Outside the lock: console_.log takes its own and writes to a terminal and a file.
            if (!line.empty()) console_.log(line);
            return ch;
        }

        /**
         * @brief Does nothing, deliberately.
         * std::cerr syncs after every `<<`, so a flush here would split log lines.
         * Lines go out at their newline; every logging site ends its line.
         */
        int sync() override {
            return 0;
        }

    private:
        ConsoleController& console_;

        /** @brief Guards @ref buffers_. */
        std::mutex mutex_;

        /** @brief Characters seen since each thread's last newline. */
        std::unordered_map<std::thread::id, std::string> buffers_;
    };

}
