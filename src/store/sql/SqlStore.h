/**
 * @file SqlStore.h
 * @brief The base of the MariaDB stores: a borrowed connection per call, in or out of a transaction, logged one way.
 * @author SashexSRB
 */
#pragma once

#include "src/store/sql/ConnectionPool.h"

#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <exception>

namespace synapsys::services {

    namespace sql {
        /** @return @p v as a bind value. */
        inline QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

        /** @brief Runs @p q; when it fails, logs "<log> <what> failed:" with the error. */
        inline bool exec(QSqlQuery& q, const char* log, const char* what) {
            if (q.exec()) return true;
            qWarning() << log << what << "failed:" << q.lastError().text();
            return false;
        }
    }

    /** @brief A store on the pool; its calls never throw and log under one prefix. */
    class SqlStore {
    protected:
        /** @param reportFailedBody Also logs "<what> failed" when a transaction's body says no. */
        SqlStore(ConnectionPool& pool, const char* log, bool reportFailedBody = false)
            : pool_(pool), log_(log), reportFailedBody_(reportFailedBody) {}

        /** @brief Runs @p body in a transaction on a borrowed connection; any failure or exception rolls back. */
        template <typename Body>
        bool inTransaction(const char* what, Body body) {
            try {
                auto guard = pool_.acquire();
                QSqlDatabase& db = guard.db();
                if (!db.transaction()) {
                    qWarning() << log_ << what << "- no transaction:" << db.lastError().text();
                    return false;
                }
                if (!body(db) || !db.commit()) {
                    db.rollback();
                    if (reportFailedBody_) qWarning() << log_ << what << "failed";
                    return false;
                }
                return true;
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

    private:
        ConnectionPool& pool_;
        const char* log_;
        bool reportFailedBody_;
    };

}
