/**
 * @file FileLogger.h
 * @brief Appends the server log to a file, with size-based rotation.
 * @author SashexSRB
 *
 * A copy of every line ConsoleController::log takes, with a full date; logSensitive lines never reach it. Off unless
 * LOG_FILE is set.
 */

#pragma once

#include <QFile>
#include <QString>

#include <mutex>
#include <string>

namespace synapsys::utils {

    /** @brief Appends log lines to a file, rotating it by size. */
    class FileLogger {
    public:
        /** @brief The process-wide logger. */
        static FileLogger& instance();

        /**
         * @brief Opens @p path for appending and sets the rotation policy.
         * An empty @p path, or one that cannot be opened (reported once), turns logging off: a server that cannot
         * write its log should still run. @p maxBytes: 0 never rotates. @p keep: 0 discards on rotation.
         */
        void configure(const QString& path, qint64 maxBytes, int keep);

        /**
         * @brief Appends one line, timestamped, and flushes it.
         * Takes its own lock, not the console's: the accept thread, client tasks, the Qt message handler and
         * LogStreamBuf all call it. Flushed per line so the last seconds before a crash are not lost.
         */
        void write(const std::string& line);

    private:
        FileLogger() = default;

        /** @brief Shifts foo.log to foo.log.1, .1 to .2, and so on. Call with the lock held. @return false if logging went off. */
        bool rotate();

        /** @brief Opens file_ for appending, created readable by the owner only. Call with the lock held. */
        bool openOwnerOnly();

        std::mutex mutex_;
        QFile      file_;
        QString    path_;
        qint64     maxBytes_ = 0;
        int        keep_     = 0;
        bool       enabled_  = false;
    };

}
