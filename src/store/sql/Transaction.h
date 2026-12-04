/**
 * @file Transaction.h
 * @brief One transaction on a pooled connection, rolled back unless committed, and the small SQL helpers beside it.
 * @author SashexSRB
 */
#pragma once

#include "src/store/sql/ConnectionPool.h"

#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <optional>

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

        /** @brief Prepares @p text, binds @p binds and runs it, logged as exec() is. */
        inline bool run(QSqlQuery& q, const QString& text, const QVariantMap& binds, const char* log, const char* what) {
            q.prepare(text);
            for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
            return exec(q, log, what);
        }
    }

    /** @brief Begun when made, rolled back when it ends uncommitted; no retry, and a pool timeout still throws. */
    class Transaction {
    public:
        /** @brief On its own connection from @p pool. @throws PoolTimeout as ConnectionPool::acquire() does. */
        Transaction(ConnectionPool& pool, const char* log, const char* what)
            : guard_(pool.acquire()), db_(guard_->db()), log_(log), what_(what) { begin(); }

        /** @brief On a connection the caller holds, as for one transaction per row. */
        Transaction(QSqlDatabase& db, const char* log, const char* what) : db_(db), log_(log), what_(what) { begin(); }

        ~Transaction() {
            if (open_) db_.rollback();
        }

        Transaction(const Transaction&) = delete;
        Transaction& operator=(const Transaction&) = delete;

        explicit operator bool() const { return open_; }
        QSqlDatabase& db() { return db_; }

        bool exec(QSqlQuery& q) const { return sql::exec(q, log_, what_); }

        /** @brief Commits; when that fails, logs and rolls back. */
        bool commit() {
            if (!open_) return false;
            open_ = false;
            if (db_.commit()) return true;
            qWarning() << log_ << what_ << "commit failed:" << db_.lastError().text();
            db_.rollback();
            return false;
        }

    private:
        void begin() {
            open_ = db_.transaction();
            if (!open_) qWarning() << log_ << what_ << "could not start a transaction:" << db_.lastError().text();
        }

        std::optional<ConnectionPool::ConnectionGuard> guard_;
        QSqlDatabase& db_;
        const char* log_;
        const char* what_;
        bool open_ = false;
    };

}
