/** @file Clock.h @brief The two clocks the server reads: wall time for what is stored and shown, steady time for intervals. */
#pragma once

#include <QDateTime>

#include <chrono>

namespace synapsys::utils {

    /** @brief Milliseconds since 1970 by the wall clock. */
    inline qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    /** @brief Milliseconds on the steady clock: only differences mean anything. */
    inline qint64 steadyMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

}
