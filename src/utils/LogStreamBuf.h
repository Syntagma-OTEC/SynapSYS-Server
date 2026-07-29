// LogStreamBuf.h
#pragma once
#include <streambuf>
#include <string>
#include "../controller/ConsoleController.h"

namespace synapsys::controller {

    class LogStreamBuf : public std::streambuf {
    public:
        explicit LogStreamBuf(ConsoleController& console) : console_(console) {}

    protected:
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

        int sync() override {
            flush();
            return 0;
        }

    private:
        void flush() {
            if (!buffer_.empty()) {
                console_.log(buffer_);
                buffer_.clear();
            }
        }

        ConsoleController& console_;
        std::string buffer_;
    };

} // namespace nerv::controller