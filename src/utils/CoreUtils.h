/**
 * @file CoreUtils.h
 * @brief Utility functions for string trimming and generating unique 64-bit IDs (snowflakes).
 * @author SashexSRB
 */
#pragma once

#include <random>
#include <chrono>
#include <mutex>

/**
 * @brief Alias for the socket descriptor type.
 */
using SocketType = int;

/**
 * @brief Trims whitespace from the start of a string (in place).
 * @param str String to be trimmed.
 */
inline void ltrim(std::string &str) {
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}

/**
 * @brief Returns a copy of the string with leading whitespace removed.
 * @param str String to be trimmed.
 * @return Copy of the string with leading whitespace removed.
 */
inline std::string ltrim_copy(std::string str) {
    ltrim(str);

    return str;
}

/**
 * @brief Trims whitespace from the end of a string (in place).
 * @param str String to be trimmed.
 */
inline void rtrim(std::string &str) {
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}

/**
 * @brief Returns a copy of the string with trailing whitespace removed.
 * @param str String to be trimmed.
 * @return Copy of the string with trailing whitespace removed.
 */
inline std::string rtrim_copy(std::string str) {
    rtrim(str);

    return str;
}

/**
 * @brief Trims whitespace from both ends of a string (in place).
 * @param str String to be trimmed.
 */
inline void trim(std::string &str) {
    rtrim(str);
    ltrim(str);
}

/**
 * @brief Returns a copy of the string with whitespace removed from both ends.
 * @param str String to be trimmed.
 * @return Copy of the string with leading and trailing whitespace removed.
 */
inline std::string trim_copy(std::string str) {
    rtrim(str);
    ltrim(str);

    return str;
}

/**
 * @brief Generates a unique 64-bit snowflake ID.
 *
 * Combines the current timestamp (milliseconds), a counter, and random bits to ensure uniqueness.
 * @return A unique 64-bit unsigned integer ID.
 */
inline uint64_t generateSnowflake() {
    static std::mt19937_64 rng(std::random_device{}());
    static std::atomic<uint64_t> counter{0};
    static std::mutex rngMtx;

    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    uint64_t randBits;
    {
        std::lock_guard<std::mutex> lock(rngMtx);
        randBits = rng() & 0x3FF;
    }

    uint64_t cnt = counter.fetch_add(1, std::memory_order_relaxed);

    return (static_cast<uint64_t>(timestamp) << 22) | ((cnt & 0xFFF) << 10) | randBits;
}
