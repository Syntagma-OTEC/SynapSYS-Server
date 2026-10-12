/**
 * @file FileLogger.h
 * @brief Appends the server log to a file, with size-based rotation.
 * @author SashexSRB
 *
 * Everything the server logs already funnels through ConsoleController::log -
 * qDebug and friends via the installed message handler, std::cout and std::cerr
 * via LogStreamBuf, and direct calls. That made the console the only place it
 * existed: a 1000-line ring buffer in memory that goes with the process, so
 * anything a deployment wanted to keep had to be captured by whatever started
 * it, and a server run from a terminal kept nothing at all.
 *
 * This tees the same stream to disk. Off unless LOG_FILE is set, so an existing
 * deployment behaves exactly as before until it opts in.
 */

#pragma once

#include <QFile>
#include <QString>

#include <mutex>
#include <string>

namespace synapsys::utils {

    /**
     * @class FileLogger
     * @brief Appends log lines to a file, rotating it by size.
     */
    class FileLogger {
    public:
        /**
         * @brief The process-wide logger.
         * @return The single instance.
         */
        static FileLogger& instance();

        /**
         * @brief Opens @p path for appending and sets the rotation policy.
         *
         * An empty @p path disables logging, which is the default. A path that
         * cannot be opened is reported once and also disables it - a server
         * that cannot write its log should still run.
         *
         * @param maxBytes Rotate once the file reaches this size. 0 never rotates.
         * @param keep     How many rotated files to keep. 0 discards on rotation.
         */
        void configure(const QString& path, qint64 maxBytes, int keep);

        /**
         * @brief Appends one line, timestamped, and flushes it.
         *
         * Called from the accept thread, every client task, the Qt message
         * handler and LogStreamBuf, so it takes its own lock rather than
         * relying on the console's.
         *
         * Flushed per line on purpose: a log whose last seconds are missing is
         * a log that is useless for exactly the crash it was kept for.
         */
        void write(const std::string& line);

    private:
        FileLogger() = default;

        /** @brief Shifts foo.log to foo.log.1, .1 to .2, and so on. Call with the lock held. */
        void rotate();

        /** @brief Opens path_ (file_'s name) for appending, created readable by the owner only. Call with the lock held. */
        bool openOwnerOnly();

        std::mutex mutex_;
        QFile      file_;
        QString    path_;
        qint64     maxBytes_ = 0;
        int        keep_     = 0;
        bool       enabled_  = false;
    };

}
