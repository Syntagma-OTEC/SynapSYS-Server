/**
 * @file ConnectionPool.h
 * @brief A fixed pool of MariaDB connections: each thread borrows one through a guard that gives it back.
 * @author SashexSRB
 */
#pragma once

#include <QSqlDatabase>
#include <QString>

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace synapsys::services {

    /** @brief Thrown by acquire() when no connection comes free in time: the database stopped answering, not a busy server. */
    class PoolTimeout : public std::runtime_error {
    public:
        using std::runtime_error::runtime_error;
    };

    /** @brief The users database the .env names (USR_DB_*). */
    struct DbAccount {
        QString host, user, password, name, options;
        int port = 3306;

        /** @brief Reads it from the loaded .env. */
        static DbAccount fromEnv();
        /** @brief Points @p conn at it; the connect options are left to the caller. */
        void applyTo(QSqlDatabase& conn) const;
    };

    /** @brief Opens DB_POOL_SIZE connections from the .env; thread-safe, acquire() blocks while all are lent out. */
    class ConnectionPool {
    public:
        /** @throws std::runtime_error when the .env names no account or database, or a connection fails to open. */
        ConnectionPool();
        ~ConnectionPool();

        ConnectionPool(const ConnectionPool&) = delete;
        ConnectionPool& operator=(const ConnectionPool&) = delete;

        /** @brief A borrowed connection, given back on destruction with whatever its holder left open rolled back. */
        class ConnectionGuard {
        public:
            ConnectionGuard(ConnectionPool* pool, QSqlDatabase* conn) : pool_(pool), conn_(conn) {}

            ~ConnectionGuard() {
                if (!pool_ || !conn_) return;

                // Ends what the holder left open, which would lock rows for the next borrower; closed if that fails.
                if (conn_->isOpen() && !conn_->rollback()) conn_->close();
                pool_->release(conn_);
            }

            ConnectionGuard(const ConnectionGuard&) = delete;
            ConnectionGuard& operator=(const ConnectionGuard&) = delete;

            ConnectionGuard(ConnectionGuard&& o) noexcept : pool_(o.pool_), conn_(o.conn_) {
                o.pool_ = nullptr;
                o.conn_ = nullptr;
            }

            QSqlDatabase& db() { return *conn_; }
            const QSqlDatabase& db() const { return *conn_; }

        private:
            ConnectionPool* pool_ = nullptr;
            QSqlDatabase* conn_ = nullptr;
        };

        /** @brief Borrows a connection, waiting while none is free. @throws PoolTimeout after kAcquireTimeoutSeconds. */
        ConnectionGuard acquire();

        /** @brief Read and write timeouts on every idle connection, unless the operator's options set them; after the start's long work. */
        void armTimeouts();

    private:
        /** @brief Gives a connection back and wakes one waiter. */
        void release(QSqlDatabase* conn);

        /** @brief Pings a borrowed connection and opens it again if a restart or wait_timeout killed it. @return False if the database is down. */
        bool revive(QSqlDatabase& db);

        /** @brief When a connection was given back, and whether the last check on it failed. */
        struct Idle {
            std::chrono::steady_clock::time_point since{};
            bool suspect = false;
        };

        std::vector<std::unique_ptr<QSqlDatabase>> connections_;
        std::vector<QSqlDatabase*>                 available_;
        std::unordered_map<QSqlDatabase*, Idle>    idle_;
        std::mutex                                 mutex_;
        std::condition_variable                    cv_;
        std::vector<std::string>                   connectionNames_;

        int waiting_ = 0;   ///< Callers blocked in acquire().

        /** @brief The last "pool exhausted" warning: one for all waiters, so the reason is not buried. */
        std::chrono::steady_clock::time_point lastStallReport_{};

        static constexpr int kStallReportSeconds = 5;   ///< How long a wait goes unreported, and how often it repeats.
        static constexpr int kIdleCheckSeconds = 5;     ///< A connection idle this long is pinged before it is lent out.

        /** @brief Queries take milliseconds: half a minute with none free means the database stopped answering. */
        static constexpr int kAcquireTimeoutSeconds = 30;
    };

}
