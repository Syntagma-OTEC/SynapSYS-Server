#include "src/store/sql/ConnectionPool.h"
#include "src/store/DbTimeouts.h"
#include "src/utils/ThreadCounts.h"
#include "src/utils/dotenv.h"

#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>

#include <string>

using synapsys::services::ConnectionPool;
using synapsys::services::DbAccount;

DbAccount DbAccount::fromEnv() {
    const auto text = [](const char* key, const char* fallback) {
        return QString::fromStdString(dotenv::config.get<std::string>(key, fallback));
    };
    // The connect options go to the driver as they are: TLS to a database on another host, for one (.env.example).
    return { text("USR_DB_HOST", "localhost"), text("USR_DB_USER", ""), text("USR_DB_PASS", ""), text("USR_DB_NAME", ""),
             text("USR_DB_CONNECT_OPTIONS", ""), dotenv::config.get<int>("USR_DB_PORT", 3306) };
}

void DbAccount::applyTo(QSqlDatabase& conn) const {
    conn.setHostName(host);
    conn.setPort(port);
    conn.setUserName(user);
    conn.setPassword(password);
    conn.setDatabaseName(name);
}

ConnectionPool::ConnectionPool() {
    // One per handler thread and a few for the threads around them; more would sit unused.
    const int handlers = threads::workers() + threads::logins();
    const int poolSize = threads::sqlConnections();

    const DbAccount account = DbAccount::fromEnv();

    // No MYSQL_OPT_RECONNECT: a mid-transaction reconnect commits the rest alone; acquire() checks idle ones instead.

    // No made-up account or database: the server must not start against whatever answers to defaults.
    if (account.user.isEmpty() || account.name.isEmpty())
        throw std::runtime_error("UserDatabase: USR_DB_USER and USR_DB_NAME must be set in .env");

    if (poolSize <= 0)
        throw std::runtime_error("UserDatabase: DB_POOL_SIZE must be greater than zero");

    // Fewer connections than handler threads: some threads wait while the server sits idle.
    if (poolSize < handlers) {
        qWarning().nospace()
            << "UserDatabase: DB_POOL_SIZE is " << poolSize << " for " << handlers
            << " handler threads. Threads past the " << poolSize << "th wait for a connection; consider at least "
            << threads::databaseConnections() << ".";
    }

    for (int i = 0; i < poolSize; ++i) {
        std::string name =
                "synapsys_pool_" + std::to_string(i) + "_" +
                QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();

        connectionNames_.push_back(name);

        auto conn = std::make_unique<QSqlDatabase>(
            QSqlDatabase::addDatabase(
                "QMYSQL",
                QString::fromStdString(name)
            )
        );

        account.applyTo(*conn);
        if (!account.options.isEmpty()) conn->setConnectOptions(account.options);

        if (!conn->open()) {
            const std::string error =
                    "UserDatabase: failed to open connection " + name + ": " +
                    conn->lastError().text().toStdString();

            connections_.clear();
            available_.clear();

            for (const auto &connectionName: connectionNames_)
                QSqlDatabase::removeDatabase(
                    QString::fromStdString(connectionName)
                );

            connectionNames_.clear();
            throw std::runtime_error(error);
        }

        available_.push_back(conn.get());
        idle_[conn.get()] = Idle{std::chrono::steady_clock::now(), false};
        connections_.push_back(std::move(conn));
    }
}

ConnectionPool::~ConnectionPool() {
    for (auto &conn: connections_) {
        if (conn && conn->isOpen())
            conn->close();
    }

    // removeDatabase() is only safe once every handle to that name is gone.
    available_.clear();
    connections_.clear();

    for (const auto &name: connectionNames_)
        QSqlDatabase::removeDatabase(QString::fromStdString(name));

    connectionNames_.clear();
}

ConnectionPool::ConnectionGuard ConnectionPool::acquire() {
    using namespace std::chrono;

    std::unique_lock<std::mutex> lock(mutex_);

    // Throws rather than returning an empty guard, which callers would use unchecked.
    if (available_.empty()) {
        ++waiting_;
        const auto started = steady_clock::now();

        while (available_.empty()) {
            if (cv_.wait_for(lock, seconds(kStallReportSeconds),
                             [this] { return !available_.empty(); }))
                break;

            if (steady_clock::now() - started >= seconds(kAcquireTimeoutSeconds)) {
                --waiting_;
                throw PoolTimeout(
                    "UserDatabase: no pooled connection became free within "
                    + std::to_string(kAcquireTimeoutSeconds) + "s");
            }

            const auto now = steady_clock::now();
            if (now - lastStallReport_ < seconds(kStallReportSeconds)) continue;
            lastStallReport_ = now;

            const auto waited  = duration_cast<seconds>(now - started).count();
            const int  waiters = waiting_;
            const int  size    = static_cast<int>(connections_.size());

            // Unlocked to log: the mutex held across a redraw and a flush would make the stall worse.
            lock.unlock();
            qWarning().nospace()
                << "UserDatabase: all " << size << " pooled connections are busy; "
                << waiters << " request(s) queued, this one for " << waited
                << "s. Raise DB_POOL_SIZE, or the database has stopped answering.";
            lock.lock();
        }

        --waiting_;
    }

    QSqlDatabase *conn = available_.back();
    available_.pop_back();

    const Idle idle = idle_[conn];
    lock.unlock();

    // The guard first, so the connection goes back whatever the check does.
    ConnectionGuard guard(this, conn);

    const bool stale = steady_clock::now() - idle.since >= seconds(kIdleCheckSeconds);
    if (stale || idle.suspect) {
        const bool alive = revive(*conn);

        std::lock_guard<std::mutex> relock(mutex_);
        idle_[conn].suspect = !alive;
    }

    return guard;
}

bool ConnectionPool::revive(QSqlDatabase &db) {
    if (db.isOpen()) {
        QSqlQuery ping(db);
        if (ping.exec("SELECT 1")) return true;
    }

    qWarning() << "UserDatabase: a pooled connection stopped answering; opening it again.";

    db.close();
    if (db.open()) return true;

    qWarning() << "UserDatabase: could not open the connection again:" << db.lastError().text();
    return false;
}

void ConnectionPool::armTimeouts() {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString seconds = QString::number(dbtimeouts::kRuntimeSeconds);
    for (QSqlDatabase* conn : available_) {
        conn->close();
        conn->setConnectOptions(dbtimeouts::mysqlOptions(conn->connectOptions(), { QStringLiteral("MYSQL_OPT_READ_TIMEOUT=") + seconds,
                                                                                  QStringLiteral("MYSQL_OPT_WRITE_TIMEOUT=") + seconds,
                                                                                  QStringLiteral("MYSQL_OPT_CONNECT_TIMEOUT=") + seconds }));
        if (!conn->open()) idle_[conn].suspect = true;
    }
}

void ConnectionPool::release(QSqlDatabase *conn) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        available_.push_back(conn);
        idle_[conn].since = std::chrono::steady_clock::now();
        if (!conn->isOpen()) {
            idle_[conn].suspect = true;
            qWarning() << "UserDatabase: a connection was lost or timed out; it is opened again before its next use.";
        }
    }

    cv_.notify_one();
}
