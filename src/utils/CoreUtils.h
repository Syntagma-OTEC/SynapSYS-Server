/**
 * @file CoreUtils.h
 * @brief Generates unique 64-bit IDs (snowflakes).
 * @author SashexSRB
 */
#pragma once

#include <random>
#include <chrono>
#include <mutex>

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
