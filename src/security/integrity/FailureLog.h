/** @file FailureLog.h @brief Rows or documents that fail their seal: each warned of once, counted, the first few kept for the console. */
#pragma once

#include <QSet>
#include <QString>
#include <QStringList>

#include <mutex>

namespace synapsys::security {

    class FailureLog {
    public:
        /** @brief Warns of @p name and counts it, the first time it fails. */
        void report(const QString& name);

        int count() const;

        /** @brief The first names reported, for the console. */
        QStringList first() const;

    private:
        mutable std::mutex mutex_;
        QSet<QString> reported_;
        QStringList first_;
    };

}
