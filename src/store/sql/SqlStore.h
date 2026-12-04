/**
 * @file SqlStore.h
 * @brief The base of the MariaDB stores: a borrowed connection per call, in or out of a transaction, logged one way.
 * @author SashexSRB
 */
#pragma once

#include "src/store/sql/Transaction.h"

#include <exception>
#include <utility>

namespace synapsys::services {

    /** @brief A store on the pool, logging under one prefix; inTransaction() and reading() never throw. */
    class SqlStore {
    protected:
        /** @param reportFailedBody Also logs "<what> failed" when a transaction's body says no. */
        SqlStore(ConnectionPool& pool, const char* log, bool reportFailedBody = false)
            : pool_(pool), log_(log), reportFailedBody_(reportFailedBody) {}

        /** @brief Runs @p body in a transaction on a borrowed connection; any failure or exception rolls back. */
        template <typename Body>
        bool inTransaction(const char* what, Body body) {
            try {
                Transaction t(pool_, log_, what);
                if (t && body(t.db()) && t.commit()) return true;
                if (t && reportFailedBody_) qWarning() << log_ << what << "failed";
                return false;
            } catch (const std::exception& e) {
                qWarning() << log_ << what << "failed:" << e.what();
                return false;
            }
        }

        /** @brief Runs @p body on a borrowed connection, without a transaction. */
        template <typename Body>
        bool reading(const char* what, Body body) {
            try {
                auto guard = pool_.acquire();
                return body(guard.db());
            } catch (const std::exception& e) {
                qWarning() << log_ << what << "failed:" << e.what();
                return false;
            }
        }

        bool exec(QSqlQuery& q, const char* what) const { return sql::exec(q, log_, what); }

        /** @brief Calls @p row for each row of @p table (@p rest after the FROM) that keeps its seal. @throws std::runtime_error */
        template <typename Row>
        void forEachSealed(QSqlDatabase& db, const QString& table, const QString& rest, Row row) const {
            QSqlQuery q(db);
            select(q, table, rest);
            while (nextSealed(q, table)) row(std::as_const(q));
        }

        /** @brief Prepares @p text, binds @p binds and runs it, logged as exec() is. */
        bool run(QSqlQuery& q, const QString& text, const QVariantMap& binds, const char* what) const {
            return sql::run(q, text, binds, log_, what);
        }

        /** @brief A transaction on its own connection. @throws PoolTimeout when none comes free. */
        Transaction transaction(const char* what) { return Transaction(pool_, log_, what); }
        /** @brief A transaction on @p db, a connection the store already holds. */
        Transaction transaction(QSqlDatabase& db, const char* what) { return Transaction(db, log_, what); }
        /** @brief A borrowed connection, outside any transaction. @throws PoolTimeout when none comes free. */
        ConnectionPool::ConnectionGuard acquire() { return pool_.acquire(); }

    private:
        void select(QSqlQuery& q, const QString& table, const QString& rest) const;
        static bool nextSealed(QSqlQuery& q, const QString& table);

        ConnectionPool& pool_;
        const char* log_;
        bool reportFailedBody_;
    };

}
