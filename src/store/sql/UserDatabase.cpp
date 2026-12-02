#include "src/store/sql/UserDatabase.h"
#include "src/security/CredentialVerifier.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/KeyLog.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/sql/SchemaMigrations.h"
#include "src/utils/ThreadCounts.h"
#include "src/utils/AuthUtils.h"
#include "src/shared/LoginCredential.h"
#include "src/utils/CodeSet.h"
#include "src/shared/UsernamePolicy.h"
#include "src/utils/ImageUtils.h"

#include <QSqlQuery>
#include <QSqlError>
#include <QJsonDocument>
#include <QJsonArray>
#include <QDateTime>
#include <QTimeZone>
#include <QRegularExpression>
#include <QUuid>
#include <QVariant>
#include <QThread>
#include <sodium.h>

#include <cstring>
#include <iostream>
#include <stdexcept>
#include <limits>
#include <algorithm>
#include <optional>

using synapsys::services::UserDatabase;
namespace codeset = synapsys::auth::codeset;

namespace {
    /** @brief Whether @p hash is a kept secret: a keyed verifier, or an Argon2 hash from before protocol 53. */
    bool keepsSecret(const QString& hash) {
        return synapsys::auth::isKeyedVerifier(hash) || synapsys::auth::isLegacyHash(hash);
    }

    /** @brief Runs @p once up to three times while it gives @p failed: a lost deadlock rolls its transaction back whole. */
    template <typename Result, typename Once>
    Result triedThrice(Result failed, Once once) {
        Result result = failed;
        for (int attempt = 0; attempt < 3 && result == failed; ++attempt) {
            if (attempt > 0) QThread::msleep(static_cast<unsigned long>(10 + randombytes_uniform(40)));
            result = once();
        }
        return result;
    }
}

namespace {
    static QString qSqlError(const QSqlQuery &query) {
        return query.lastError().text();
    }

    static bool beginTransaction(QSqlDatabase &db, const char *operation) {
        if (db.transaction())
            return true;

        qWarning() << operation << ": failed to start transaction:"
                << db.lastError().text();
        return false;
    }

    static bool commitTransaction(QSqlDatabase &db, const char *operation) {
        if (db.commit())
            return true;

        qWarning() << operation << ": commit failed:"
                << db.lastError().text();
        db.rollback();
        return false;
    }

    namespace rowseal = synapsys::services::rowseal;
    namespace anchor = synapsys::services::anchor;

    /** @brief Seals a new account's row, in the insert's transaction. */
    bool resealUser(QSqlDatabase &db, quint64 userId) {
        return rowseal::reseal(db, QStringLiteral("users"), QStringLiteral("user_id = :seal_user"),
                               { { QStringLiteral(":seal_user"), QVariant::fromValue<quint64>(userId) } });
    }

    /**
     * @brief Locks one account's row before a write to some of its columns, noting whether its seal held.
     *
     * Only a row that held is sealed again after (Hold::reseal()): a column
     * changed behind the server's back is never sealed in with the write.
     */
    bool holdUser(rowseal::Hold &hold, QSqlDatabase &db, quint64 userId) {
        return hold.read(db, QStringLiteral("users"), QStringLiteral("user_id = :hold_user"),
                         { { QStringLiteral(":hold_user"), QVariant::fromValue<quint64>(userId) } });
    }

    /**
     * @brief After an upsert held by @p hold on the same condition: a row that
     *        was not there is sealed, one that was is sealed only if it held.
     */
    bool resealUpsert(QSqlDatabase &db, const rowseal::Hold &hold, const QString &table, const QString &where,
                      const QVariantMap &binds) {
        if (hold.held() == 0 && !hold.sawBroken()) return rowseal::reseal(db, table, where, binds);
        return hold.reseal(db);
    }

    /**
     * @brief Runs @p update, a prepared write to some columns of one account's row, in a transaction with its seal.
     * @return How many rows it changed, or -1 if it failed and was rolled back.
     */
    int writeUserRow(QSqlDatabase &db, QSqlQuery &update, quint64 userId, const char *operation) {
        if (!beginTransaction(db, operation)) return -1;

        rowseal::Hold hold;
        if (!holdUser(hold, db, userId)) {
            db.rollback();
            return -1;
        }

        if (!update.exec()) {
            qWarning() << operation << "failed:" << update.lastError().text();
            db.rollback();
            return -1;
        }

        // A row left as it was keeps its seal; only a changed one is sealed again.
        const int changed = update.numRowsAffected();
        if (changed > 0 && !hold.reseal(db)) {
            db.rollback();
            return -1;
        }
        return commitTransaction(db, operation) ? changed : -1;
    }

    /** @brief The sealed columns of the users row, then @p extra: what a read that decides something selects. */
    QString userColumns(const QString &extra = QString()) {
        const QString list = rowseal::selectList(QStringLiteral("users"));
        return extra.isEmpty() ? list : list + QStringLiteral(", ") + extra;
    }

    /**
     * @brief The account's picture if it is the one its sealed hash names, else none.
     *
     * Pictures are kept out of the seal; their hash columns are in it, so a
     * picture swapped in the database is caught here, read with userColumns().
     */
    QString intactPicture(const QSqlQuery &query) {
        const QString picture = query.value("profile_picture").toString();
        if (picture.isEmpty() || User::avatarHashOf(picture) == query.value("profile_picture_hash").toString())
            return picture;
        qWarning().noquote() << "[INTEGRITY] the picture of account" << query.value("user_id").toULongLong()
                             << "is not the one its sealed hash names; it is not shown";
        return {};
    }
} // namespace

// ---------------------------------------------------------------------------
// Construction / destruction
// ---------------------------------------------------------------------------

UserDatabase::UserDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file");

    cipher_.emplace(FieldCipher::fromServerKey());
    decoySealed_ = cipher_->seal(QStringLiteral("decoy"), "username", 0);

    // A connection for every handler thread, and a few for the threads around
    // them: only threads borrow connections, so more than that would sit unused.
    const int handlers = threads::workers() + threads::logins();
    const int poolSize = dotenv::config.get<int>("DB_POOL_SIZE", threads::databaseConnections());

    const auto host = dotenv::config.get<std::string>("USR_DB_HOST", "localhost");
    const auto user = dotenv::config.get<std::string>("USR_DB_USER", "");
    const auto pass = dotenv::config.get<std::string>("USR_DB_PASS", "");
    const auto dbName = dotenv::config.get<std::string>("USR_DB_NAME", "");
    const int dbPort = dotenv::config.get<int>("USR_DB_PORT", 3306);

    // Passed to the driver as they are: how a database on another host is
    // reached over TLS, for one. See .env.example.
    const auto connectOptions = dotenv::config.get<std::string>("USR_DB_CONNECT_OPTIONS", "");

    // No MYSQL_OPT_RECONNECT of our own: a connection that came back in the
    // middle of a transaction would run its remaining statements outside it,
    // each committed alone. acquire() checks an idle connection instead.

    // No account and no database made up for a .env that names none: a
    // server should not start against whatever happens to answer to defaults.
    if (user.empty() || dbName.empty())
        throw std::runtime_error("UserDatabase: USR_DB_USER and USR_DB_NAME must be set in .env");

    if (poolSize <= 0)
        throw std::runtime_error("UserDatabase: DB_POOL_SIZE must be greater than zero");

    resumeDays_ = std::clamp(dotenv::config.get<int>("RESUME_DAYS", 30), 0, kMaxResumeDays);

    // Warn when the handler threads outnumber the connections: some of them
    // would wait for one while the rest of the server sits idle.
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

        conn->setHostName(QString::fromStdString(host));
        conn->setPort(dbPort);
        conn->setUserName(QString::fromStdString(user));
        conn->setPassword(QString::fromStdString(pass));
        conn->setDatabaseName(QString::fromStdString(dbName));
        if (!connectOptions.empty()) conn->setConnectOptions(QString::fromStdString(connectOptions));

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

UserDatabase::~UserDatabase() {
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

// ---------------------------------------------------------------------------
// Pool mechanics
// ---------------------------------------------------------------------------

UserDatabase::ConnectionGuard UserDatabase::acquire() {
    using namespace std::chrono;

    std::unique_lock<std::mutex> lock(mutex_);

    // Throws rather than returning an empty guard: callers write
    // `auto guard = acquire(); guard.db();` with no failure path, so an empty
    // one would be used unchecked.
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

            // Unlocked to log: holding the pool mutex across a terminal
            // redraw and a file flush would make the stall worse.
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

    // The guard first, so the connection goes back to the pool whatever the
    // check does.
    ConnectionGuard guard(this, conn);

    const bool stale = steady_clock::now() - idle.since >= seconds(kIdleCheckSeconds);
    if (stale || idle.suspect) {
        const bool alive = revive(*conn);

        std::lock_guard<std::mutex> relock(mutex_);
        idle_[conn].suspect = !alive;
    }

    return guard;
}

bool UserDatabase::revive(QSqlDatabase &db) {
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

void UserDatabase::release(QSqlDatabase *conn) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        available_.push_back(conn);
        idle_[conn].since = std::chrono::steady_clock::now();
        if (!conn->isOpen()) idle_[conn].suspect = true;
    }

    cv_.notify_one();
}

QString UserDatabase::openColumn(const QSqlQuery& query, const char* column) const {
    const quint64 userId = query.value("user_id").toULongLong();
    const std::optional<QString> plain = cipher_->open(query.value(column).toString(), column, userId);
    if (plain) return *plain;

    qWarning() << "users." << column << "of" << userId
               << "does not open: the server key is not the one it was sealed with, or the value was altered";
    return {};
}

// ---------------------------------------------------------------------------
// Schema initialization
// ---------------------------------------------------------------------------

namespace {
    /** @brief The schema lock's name, as SQL: one per schema, at most 64 characters as GET_LOCK wants. */
    constexpr auto kSchemaLock = "CONCAT('synapsys_schema:', LEFT(SHA2(DATABASE(), 256), 40))";
}

bool UserDatabase::initializeDatabase() {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    // GET_LOCK is scoped to one connection, so the lock, the version read and
    // every migration must run on this one. Do not call acquire() again below.
    // Its name is the schema's own: servers on other schemas of the same
    // MariaDB do not wait for each other's migrations and seals.
    QSqlQuery lock(db);
    if (!lock.exec(QStringLiteral("SELECT GET_LOCK(%1, 30)").arg(kSchemaLock))
        || !lock.next()
        || lock.value(0).toInt() != 1) {
        std::cerr << "initializeDatabase: timed out waiting for the schema "
                     "lock; is another instance migrating?\n";
        return false;
        }

    // Before any migration writes: under another key it would seal new values
    // beside old ones nothing opens.
    if (!opensUnderThisKey(db)) {
        sealedUnderAnotherKey_ = true;
        QSqlQuery unlock(db);
        unlock.exec(QStringLiteral("SELECT RELEASE_LOCK(%1)").arg(kSchemaLock));
        std::cerr << "FATAL: the databases hold data sealed under a server key this server does not have.\n"
                     "       Put back the key file they were sealed with, or clear both databases (the MySQL\n"
                     "       schema and the MongoDB database) to start a new server.\n";
        return false;
    }

    bool ok = runMigrations(db);

    // Which columns each sealed table has now, and seals in line with them; see RowSeal::startSeals().
    if (ok) {
        QString why;
        if (!rowseal::loadColumns(db) || !rowseal::startSeals(db, freshSchema_, &why)) {
            std::cerr << "FATAL: the rows of the MySQL tables could not be sealed"
                      << (why.isEmpty() ? std::string(".") : ": " + why.toStdString()) << '\n';
            ok = false;
        }
    }
    if (ok) purgeExpiredResumeChains(db);

    QSqlQuery unlock(db);
    unlock.exec(QStringLiteral("SELECT RELEASE_LOCK(%1)").arg(kSchemaLock));

    // How the anchor reads the tables back, each time on a connection of its own.
    if (ok) {
        anchor::StoreAccess access;
        access.current = [this](const std::string& table, const std::string& id) {
            auto g = acquire();
            return rowseal::currentSeal(g.db(), table, id);
        };
        access.scan = [this](const std::string& table, const std::function<std::vector<std::string>()>& pending,
                             const std::function<void(const std::string&, const std::string&)>& addSeal,
                             std::vector<std::optional<std::string>>* status) {
            auto g = acquire();
            return rowseal::scanTable(g.db(), table, pending, addSeal, status);
        };
        access.collections = [] {
            std::vector<std::string> out;
            for (const QString& t : rowseal::sealedTables()) out.push_back(t.toStdString());
            return out;
        };
        anchor::registerStore(anchor::Store::Sql, std::move(access));
    }

    return ok;
}

bool UserDatabase::opensUnderThisKey(QSqlDatabase &db) {
    QSqlQuery tables(db);
    if (!tables.exec("SHOW TABLES LIKE 'users'")) return false;
    if (!tables.next()) return true;

    // Any error here is a no: the server does not start on data it cannot vouch for.
    QSqlQuery query(db);
    if (!query.exec("SELECT user_id, username FROM users WHERE username <> '' LIMIT 1")) return false;
    if (!query.next()) return true;

    return cipher_->open(query.value("username").toString(), "username", query.value("user_id").toULongLong())
               .has_value();
}

bool UserDatabase::runMigrations(QSqlDatabase &db) {
    // One row per migration, so the table records when each change landed.
    QSqlQuery createLedger(db);
    if (!createLedger.exec(R"SQL(
        CREATE TABLE IF NOT EXISTS schema_version (
            version    INT          NOT NULL,
            name       VARCHAR(128) NOT NULL,
            applied_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (version)
        ) ENGINE=InnoDB
          DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_general_ci
    )SQL")) {
        std::cerr << "migrations: cannot create schema_version: "
                << qSqlError(createLedger).toStdString() << '\n';
        return false;
    }

    QSqlQuery readVersion(db);
    if (!readVersion.exec("SELECT COALESCE(MAX(version), 0) FROM schema_version")
        || !readVersion.next()) {
        std::cerr << "migrations: cannot read current schema version: "
                << qSqlError(readVersion).toStdString() << '\n';
        return false;
    }

    const int currentVersion = readVersion.value(0).toInt();
    freshSchema_ = currentVersion == 0;

    // Below the baseline, a database misses changes the baseline folded in,
    // and nothing here brings it up to date.
    if (currentVersion > 0 && currentVersion < kBaselineVersion) {
        std::cerr << "migrations: this database is at schema version " << currentVersion
                  << ", older than this server can open (" << kBaselineVersion
                  << " or later). Start a server from before the version " << kBaselineVersion
                  << " baseline on it once, or create a new database.\n";
        return false;
    }

    int applied = 0;

    for (const Migration &migration: schemaMigrations()) {
        if (migration.version <= currentVersion)
            continue;

        std::cout << "[INFO] Applying schema migration " << migration.version
                << " (" << migration.name << ")\n";

        for (const char *statement: migration.statements) {
            QSqlQuery query(db);
            if (query.exec(statement))
                continue;

            // DDL commits implicitly, so a partial migration cannot be rolled
            // back. The version is deliberately not recorded, so a corrected
            // migration re-runs from its first statement.
            std::cerr << "migrations: migration " << migration.version << " ("
                    << migration.name << ") failed: "
                    << qSqlError(query).toStdString() << '\n'
                    << "migrations: the schema may be partially applied; "
                       "resolve this before starting the server again.\n";
            return false;
        }

        QSqlQuery record(db);
        record.prepare(
            "INSERT INTO schema_version (version, name) VALUES (:version, :name)"
        );
        record.bindValue(":version", migration.version);
        record.bindValue(":name", QString::fromUtf8(migration.name));

        if (!record.exec()) {
            std::cerr << "migrations: migration " << migration.version
                    << " applied but could not be recorded: "
                    << qSqlError(record).toStdString() << '\n';
            return false;
        }

        ++applied;
    }

    // A migration's own writes are not journaled: whatever it touched is added up afresh by the next scrub.
    if (applied > 0)
        for (const QString& table : rowseal::sealedTables()) anchor::repin(anchor::Store::Sql, table.toStdString());

    if (applied > 0) {
        std::cout << "[INFO] Schema migrated to version "
                << schemaMigrations().back().version
                << " (" << applied << " migration(s) applied)\n";
    } else {
        std::cout << "[INFO] Schema up to date (version " << currentVersion << ")\n";
    }

    return true;
}


// ---------------------------------------------------------------------------
// User operations
// ---------------------------------------------------------------------------

bool UserDatabase::insertUser(const User &user) {
    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, static_cast<uint64_t>(user.userId()) };

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QJsonArray codesArray;
    for (const QString &code: user.backupCodes())
        codesArray.append(code);

    const QString codesJson = QString::fromUtf8(
        QJsonDocument(codesArray).toJson(QJsonDocument::Compact)
    );

    // No preliminary SELECT: the UNIQUE constraints are the race-free check.
    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO users (
            user_id,
            account_id,
            username,
            username_index,
            username_skeleton,
            backup_codes,
            profile_picture,
            profile_picture_hash,
            hashed_password,
            login_salt,
            created_at,
            is_active
        )
        VALUES (
            :user_id,
            :account_id,
            :username,
            :username_index,
            :username_skeleton,
            :backup_codes,
            :profile_picture,
            :profile_picture_hash,
            :password,
            :login_salt,
            :created_at,
            :is_active
        )
    )SQL");

    query.bindValue(":user_id", user.userId());
    query.bindValue(":account_id", user.accountId());
    const quint64 userId = static_cast<quint64>(user.userId());
    query.bindValue(":username", cipher_->seal(user.username(), "username", userId));
    query.bindValue(":username_index", cipher_->usernameIndex(user.username()));
    query.bindValue(":username_skeleton", skeletonIndex(user.username()));
    query.bindValue(":backup_codes", codesJson);
    query.bindValue(":profile_picture", user.profilePicture());
    query.bindValue(":profile_picture_hash", user.profilePictureHash());
    query.bindValue(":password", user.hashedPassword());

    if (!synapsys::auth::isLoginSalt(user.loginSalt())) {
        qWarning() << "insertUser: refusing an account without a login salt";
        return false;
    }

    query.bindValue(":login_salt", user.loginSalt().toLower());
    query.bindValue(
        ":created_at",
        user.createdAt().toString(Qt::ISODate)
    );
    query.bindValue(":is_active", user.isActive());

    // The row and its seal land together, or neither does.
    if (!beginTransaction(db, "insertUser"))
        return false;

    if (!query.exec()) {
        qWarning() << "insertUser failed:"
                << query.lastError().text();
        db.rollback();
        return false;
    }

    if (query.numRowsAffected() != 1 || !resealUser(db, userId)) {
        db.rollback();
        return false;
    }

    return commitTransaction(db, "insertUser");
}

User UserDatabase::getUser(
    const qint64 &userId,
    const std::string &username) {
    return readUser(userId, username, true);
}

User UserDatabase::getUserWithoutAvatar(uint64_t userId) {
    return readUser(static_cast<qint64>(userId), {}, false);
}

User UserDatabase::readUser(
    qint64 userId,
    const std::string &username,
    bool withAvatar) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // The sealed columns, which carry the picture's hash, and the image itself
    // only when asked for: a megabyte and more for an animated picture,
    // which most readers have no use for.
    const QString columns = userColumns(withAvatar ? QStringLiteral("profile_picture") : QString());

    // Built per lookup rather than OR across three indexed columns.
    if (userId != 0) {
        query.prepare(QStringLiteral(R"SQL(
            SELECT %1
            FROM users
            WHERE user_id = :user_id
              AND is_active = 1
            LIMIT 1
        )SQL").arg(columns));

        query.bindValue(":user_id", userId);
    } else {
        const QString lookup = QString::fromStdString(username);

        // By name, through its index; see below.
        query.prepare(QStringLiteral(R"SQL(
            SELECT %1
            FROM users
            WHERE username_index = :idx
              AND is_active = 1
            LIMIT 1
        )SQL").arg(columns));

        // By name only: an account id is looked up by getUserByAccountId().
        // Matching either here gave a guesser a second name, and a column
        // whose collation folds case and accents gave them a thousand more.
        query.bindValue(":idx", cipher_->usernameIndex(lookup));
    }

    User user;

    if (!query.exec()) {
        qWarning() << "getUser failed:"
                << query.lastError().text();
        return user;
    }

    // A row without the seal this server gives it is no account.
    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return user;

    QStringList backupCodes;

    const QJsonDocument codesDoc = QJsonDocument::fromJson(
        query.value("backup_codes").toString().toUtf8()
    );

    if (codesDoc.isArray()) {
        for (const QJsonValue &value: codesDoc.array())
            backupCodes << value.toString();
    }

    user = User(
        query.value("user_id").toLongLong(),
        openColumn(query, "username"),
        query.value("account_id").toString(),
        withAvatar ? intactPicture(query) : QString(),
        query.value("hashed_password").toString(),
        QString(),
        QDateTime::fromString(
            query.value("created_at").toString(),
            Qt::ISODate
        ),
        query.value("is_active").toBool(),
        backupCodes,
        query.value("dm_mailbox_on").toBool()
    );
    user.setMustChangePassword(query.value("must_change_password").toBool());
    user.setLoginSalt(query.value("login_salt").toString());
    if (!withAvatar) user.setProfilePictureHash(query.value("profile_picture_hash").toString());

    user.setBio(openColumn(query, "bio"));
    user.setCustomStatus(openColumn(query, "custom_status"));
    user.setDisplayName(openColumn(query, "display_name"));

    user.setBannerHash(query.value("banner_hash").toString());

    return user;
}

User UserDatabase::getUser(uint64_t userId) {
    return getUser(static_cast<qint64>(userId), {});
}

User UserDatabase::getUserForLogin(qint64 userId, const std::string &username) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // The same columns whichever way the row is found: one prepared
    // statement each, the WHERE the only difference. No blobs: the sealed
    // columns hold only the pictures' hashes.
    if (userId != 0) {
        query.prepare(QStringLiteral(R"SQL(
            SELECT %1
            FROM users
            WHERE user_id = :user_id
              AND is_active = 1
            LIMIT 1
        )SQL").arg(userColumns()));
        query.bindValue(":user_id", userId);
    } else {
        query.prepare(QStringLiteral(R"SQL(
            SELECT %1
            FROM users
            WHERE username_index = :idx
              AND is_active = 1
            LIMIT 1
        )SQL").arg(userColumns()));
        query.bindValue(":idx", cipher_->usernameIndex(QString::fromStdString(username)));
    }

    User user;

    if (!query.exec()) {
        qWarning() << "getUserForLogin failed:" << query.lastError().text();
        return user;
    }

    // A row without its seal answers like a name nobody has.
    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) {
        // The open a known name pays, paid for a name nobody has.
        (void) cipher_->open(decoySealed_, "username", 0);
        return user;
    }

    user = User(
        query.value("user_id").toLongLong(),
        openColumn(query, "username"),
        query.value("account_id").toString(),
        QString(),
        query.value("hashed_password").toString(),
        QString(),
        QDateTime(),
        query.value("is_active").toBool(),
        QStringList(),
        false
    );

    return user;
}

bool UserDatabase::userExists(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id AND is_active = 1 LIMIT 1")
                      .arg(userColumns()));
    query.bindValue(":user_id", static_cast<qint64>(userId));

    if (!query.exec()) {
        qWarning() << "userExists failed:" << query.lastError().text();
        return false;
    }

    return query.next() && rowseal::verify(QStringLiteral("users"), query.record());
}

User UserDatabase::getUserByAccountId(const QString &accountId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
        LIMIT 1
    )SQL").arg(userColumns(QStringLiteral("profile_picture"))));
    query.bindValue(":account_id", accountId);

    User user;
    if (!query.exec()) {
        qWarning() << "getUserByAccountId failed:" << query.lastError().text();
        return user;
    }
    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return user;

    QStringList backupCodes;
    const QJsonDocument codesDoc = QJsonDocument::fromJson(
        query.value("backup_codes").toString().toUtf8()
    );
    if (codesDoc.isArray()) {
        for (const QJsonValue &value: codesDoc.array())
            backupCodes << value.toString();
    }

    user = User(
        query.value("user_id").toLongLong(),
        openColumn(query, "username"),
        query.value("account_id").toString(),
        intactPicture(query),
        query.value("hashed_password").toString(),
        QString(),
        QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
        query.value("is_active").toBool(),
        backupCodes,
        query.value("dm_mailbox_on").toBool()
    );
    user.setMustChangePassword(query.value("must_change_password").toBool());
    user.setLoginSalt(query.value("login_salt").toString());

    user.setBio(openColumn(query, "bio"));
    user.setCustomStatus(openColumn(query, "custom_status"));
    user.setDisplayName(openColumn(query, "display_name"));

    user.setBannerHash(query.value("banner_hash").toString());
    return user;
}

std::vector<User> UserDatabase::getUsers() {
    // Ordered by id, as the roster has always had them.
    const QHash<uint64_t, User> all = members();
    std::vector<uint64_t> ids;
    ids.reserve(static_cast<size_t>(all.size()));
    for (auto it = all.constBegin(); it != all.constEnd(); ++it) ids.push_back(it.key());
    std::sort(ids.begin(), ids.end());

    std::vector<User> users;
    users.reserve(ids.size());
    for (uint64_t id : ids) users.push_back(all.value(id));
    return users;
}

QHash<uint64_t, User> UserDatabase::getUsersByIds(const QSet<uint64_t>& userIds) {
    QHash<uint64_t, User> result;
    if (userIds.isEmpty()) return result;

    const QHash<uint64_t, User> all = members();
    for (uint64_t id : userIds)
        if (const auto it = all.constFind(id); it != all.constEnd()) result.insert(id, *it);
    return result;
}

QHash<uint64_t, User> UserDatabase::members() {
    // A few tries at a read nothing changed under; past that the database
    // answers directly, which is never wrong, only slower.
    for (int attempt = 0; attempt < 3; ++attempt) {
        uint64_t generation = 0;
        bool loaded = false;
        QSet<uint64_t> stale;
        {
            std::lock_guard<std::mutex> lock(membersMutex_);
            if (membersLoaded_ && membersStale_.isEmpty()) return members_;
            generation = membersGeneration_;
            loaded = membersLoaded_;
            stale = membersStale_;
        }

        // Whole the first time, then only what changed.
        const QHash<uint64_t, User> fresh = readMembers(loaded ? &stale : nullptr);

        std::lock_guard<std::mutex> lock(membersMutex_);
        if (generation != membersGeneration_) continue;

        if (!loaded) {
            members_ = fresh;
            membersLoaded_ = true;
            lookKeysOf_.clear();
            byUsernameLook_.clear();
            byDisplayLook_.clear();
            for (auto it = members_.constBegin(); it != members_.constEnd(); ++it) indexLookKeysLocked(it.key(), &*it);
        } else {
            // One not read back is gone.
            for (uint64_t id : stale) {
                if (const auto it = fresh.constFind(id); it != fresh.constEnd()) {
                    members_.insert(id, *it);
                    indexLookKeysLocked(id, &*it);
                } else {
                    members_.remove(id);
                    indexLookKeysLocked(id, nullptr);
                }
            }
        }
        membersStale_.clear();
        return members_;
    }

    return readMembers(nullptr);
}

void UserDatabase::indexLookKeysLocked(uint64_t userId, const User* user) {
    const auto drop = [userId](QHash<QString, QSet<uint64_t>>& index, const QString& key) {
        if (key.isEmpty()) return;
        auto it = index.find(key);
        if (it == index.end()) return;
        it->remove(userId);
        if (it->isEmpty()) index.erase(it);
    };

    if (const auto was = lookKeysOf_.constFind(userId); was != lookKeysOf_.constEnd()) {
        drop(byUsernameLook_, was->username);
        drop(byDisplayLook_, was->displayName);
        lookKeysOf_.erase(was);
    }
    if (!user) return;

    LookKeys keys;
    keys.username = utils::lookAlikeKey(user->username());
    if (!user->displayName().isEmpty()) keys.displayName = utils::lookAlikeKey(user->displayName());
    if (!keys.username.isEmpty()) byUsernameLook_[keys.username].insert(userId);
    if (!keys.displayName.isEmpty()) byDisplayLook_[keys.displayName].insert(userId);
    lookKeysOf_.insert(userId, keys);
}

bool UserDatabase::lookAlikeTaken(const QString& key, uint64_t exceptUserId, bool usernames, bool displayNames) {
    const auto someoneElse = [exceptUserId](const QHash<QString, QSet<uint64_t>>& index, const QString& k) {
        const auto it = index.constFind(k);
        return it != index.constEnd() && (it->size() > 1 || !it->contains(exceptUserId));
    };

    // Brought up to date first; answered from the index while it matches
    // what is known, and by going through every account when it could not be.
    const QHash<uint64_t, User> all = members();
    {
        std::lock_guard<std::mutex> lock(membersMutex_);
        if (membersLoaded_ && membersStale_.isEmpty())
            return (usernames && someoneElse(byUsernameLook_, key)) || (displayNames && someoneElse(byDisplayLook_, key));
    }

    for (auto it = all.constBegin(); it != all.constEnd(); ++it) {
        if (it.key() == exceptUserId) continue;
        if (usernames && utils::lookAlikeKey(it->username()) == key) return true;
        if (displayNames && !it->displayName().isEmpty() && utils::lookAlikeKey(it->displayName()) == key) return true;
    }
    return false;
}

bool UserDatabase::displayNameLooksLikeSomeone(const QString& displayName, uint64_t exceptUserId) {
    const QString key = utils::lookAlikeKey(displayName);
    if (key.isEmpty()) return false;

    // Every account, banned ones too: a name worn by nobody now may be back
    // tomorrow. Nor another member's display name: two people shown alike
    // are as confusing as a display name passing for a username.
    return lookAlikeTaken(key, exceptUserId, true, true);
}

uint64_t UserDatabase::membersGeneration() {
    std::lock_guard<std::mutex> lock(membersMutex_);
    return membersGeneration_;
}

std::vector<uint64_t> UserDatabase::memberIds() {
    const QHash<uint64_t, User> all = members();
    std::vector<uint64_t> ids;
    ids.reserve(static_cast<size_t>(all.size()));
    for (auto it = all.constBegin(); it != all.constEnd(); ++it) ids.push_back(it.key());
    return ids;
}

bool UserDatabase::usernameLooksLikeADisplayName(const QString& username, uint64_t exceptUserId) {
    const QString key = utils::lookAlikeKey(username);
    if (key.isEmpty()) return false;
    return lookAlikeTaken(key, exceptUserId, false, true);
}

void UserDatabase::memberChanged(uint64_t userId) {
    std::lock_guard<std::mutex> lock(membersMutex_);
    ++membersGeneration_;
    membersStale_.insert(userId);
}

QHash<uint64_t, User> UserDatabase::readMembers(const QSet<uint64_t>* only) {
    QHash<uint64_t, User> result;
    if (only && only->isEmpty()) return result;

    // Placeholders for the accounts asked for; none for every account.
    QStringList placeholders;
    if (only)
        for (int i = 0; i < only->size(); ++i) placeholders << QStringLiteral(":id%1").arg(i);

    auto guard = acquire();
    QSqlQuery query(guard.db());

    // The sealed columns, which hold the hash, not the image: the LONGTEXT is
    // what the hash exists to avoid reading.
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        %2
    )SQL").arg(userColumns(),
               only ? QStringLiteral("WHERE user_id IN (%1)").arg(placeholders.join(QStringLiteral(", "))) : QString()));

    if (only) {
        int index = 0;
        for (uint64_t id : *only)
            query.bindValue(QStringLiteral(":id%1").arg(index++), QVariant::fromValue<quint64>(id));
    }

    // A failed read throws rather than coming back empty: kept, an empty
    // answer would read as every account gone.
    if (!query.exec())
        throw std::runtime_error("reading accounts failed: " + query.lastError().text().toStdString());

    while (query.next()) {
        // A row without its seal is left out, as an account that is not there.
        if (!rowseal::verify(QStringLiteral("users"), query.record())) continue;

        User user(
            query.value("user_id").toLongLong(),
            openColumn(query, "username"),
            query.value("account_id").toString(),
            "",
            "",
            QString(),
            QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
            query.value("is_active").toBool()
        );

        user.setProfilePictureHash(query.value("profile_picture_hash").toString());
        user.setBio(openColumn(query, "bio"));
        user.setCustomStatus(openColumn(query, "custom_status"));
        user.setDisplayName(openColumn(query, "display_name"));
        user.setBannerHash(query.value("banner_hash").toString());

        result.insert(static_cast<uint64_t>(user.userId()), user);
    }

    return result;
}

QString UserDatabase::sealField(const QString& plain, const char* column, quint64 rowId) const {
    return cipher_->seal(plain, column, rowId);
}

std::optional<QString> UserDatabase::openField(const QString& sealed, const char* column, quint64 rowId) const {
    return cipher_->open(sealed, column, rowId);
}

QHash<QString, QString> UserDatabase::getAvatarsByHash(
    const QSet<QString> &hashes) {
    QHash<QString, QString> result;

    if (hashes.isEmpty())
        return result;

    auto guard = acquire();

    // One indexed lookup per hash, the first row only. A hash names one
    // image however many accounts hold it, and every account that kept the
    // default picture holds the same one: an IN list over the column read
    // that image once per such account.
    // Banners live in the same store: one hash names one image, whichever
    // column it sits in, so the client fetches both the same way.
    QSqlQuery avatar(guard.db());
    avatar.prepare(QStringLiteral("SELECT profile_picture FROM users WHERE profile_picture_hash = :h LIMIT 1"));
    QSqlQuery banner(guard.db());
    banner.prepare(QStringLiteral("SELECT banner FROM users WHERE banner_hash = :h LIMIT 1"));
    // And the server's emoji and stickers: pictures fetched by hash, like these.
    QSqlQuery expression(guard.db());
    expression.prepare(QStringLiteral("SELECT image FROM expressions WHERE image_hash = :h LIMIT 1"));

    for (const QString &hash : hashes) {
        QString image;
        for (QSqlQuery* query : { &avatar, &banner, &expression }) {
            query->bindValue(":h", hash);
            if (!query->exec()) {
                qWarning() << "getAvatarsByHash failed:" << query->lastError().text();
                return result;
            }
            // The pictures are outside the seal; the hash they were found by is in it.
            if (query->next() && User::avatarHashOf(query->value(0).toString()) == hash) image = query->value(0).toString();
            query->finish();
            if (!image.isEmpty()) break;
        }
        if (!image.isEmpty()) result.insert(hash, image);
    }

    return result;
}

bool UserDatabase::deactivateUser(const qint64 &userId) {
    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, static_cast<uint64_t>(userId) };

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET is_active = 0
        WHERE user_id = :user_id
          AND is_active = 1
    )SQL");

    query.bindValue(":user_id", userId);

    return writeUserRow(guard.db(), query, static_cast<quint64>(userId), "deactivateUser") > 0;
}

bool UserDatabase::deleteUser(const qint64 &userId, bool forgetInAudit) {
    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, static_cast<uint64_t>(userId) };

    // What the log's details say of it goes first, on a connection of its
    // own and in chunks (see forgetNamedInAuditDetails()): a failure leaves
    // the account in place, to be deleted again.
    if (forgetInAudit && !forgetNamedInAuditDetails(static_cast<uint64_t>(userId))) return false;

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "deleteUser")) return false;

    // In the same transaction as the row: an account gone but still named
    // as an actor or a target in the log would be the one outcome its holder
    // asked not to have.
    if (forgetInAudit && !forgetInAuditLog(db, static_cast<uint64_t>(userId))) {
        db.rollback();
        return false;
    }

    // Its name is held from everyone for a while, by its skeleton alone: no
    // longer anybody's to take back, and nothing in it names the account.
    // The skeleton comes from the row only if the row is sealed: one written
    // into the database would hold back a name the account never had.
    QSqlQuery account(db);
    account.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id FOR UPDATE").arg(userColumns()));
    account.bindValue(":user_id", userId);
    if (!account.exec()) {
        qWarning() << "deleteUser: could not read the account:" << account.lastError().text();
        db.rollback();
        return false;
    }
    const QString skeleton = account.next() && rowseal::verify(QStringLiteral("users"), account.record())
                                 ? account.value("username_skeleton").toString() : QString();

    if (!skeleton.isEmpty()) {
        QSqlQuery reserve(db);
        reserve.prepare(R"SQL(
            INSERT INTO released_usernames (username_skeleton, released_by, released_ms)
            VALUES (:skeleton, 0, :now)
            ON DUPLICATE KEY UPDATE released_ms = VALUES(released_ms)
        )SQL");
        reserve.bindValue(":skeleton", skeleton);
        reserve.bindValue(":now", QDateTime::currentMSecsSinceEpoch());
        if (!reserve.exec()) {
            qWarning() << "deleteUser: could not hold the name back:" << reserve.lastError().text();
            db.rollback();
            return false;
        }

        // Every sealed column is written, new row or old, so it is sealed whole.
        if (reserve.numRowsAffected() > 0
            && !rowseal::reseal(db, QStringLiteral("released_usernames"),
                                QStringLiteral("username_skeleton = :seal_skeleton AND released_by = 0"),
                                { { QStringLiteral(":seal_skeleton"), skeleton } })) {
            db.rollback();
            return false;
        }
    }

    // ON DELETE CASCADE takes the prekeys, both mailboxes and every sealed
    // row that names the account with it; deleteRows tells the anchor of
    // each of those first, in this transaction.
    int deleted = 0;
    if (!rowseal::deleteRows(db, QStringLiteral("users"), QStringLiteral("user_id = :user_id"),
                             { { QStringLiteral(":user_id"), userId } }, &deleted)
        || deleted <= 0) {
        qWarning() << "deleteUser failed";
        db.rollback();
        return false;
    }

    return commitTransaction(db, "deleteUser");
}

QString UserDatabase::skeletonIndex(const QString& username) const {
    // Domain-separated from the username index by a prefix no name can have.
    return cipher_->usernameIndex(QStringLiteral("skeleton:") + utils::usernameSkeleton(username));
}

bool UserDatabase::reserveReleasedUsername(QSqlDatabase& db, const QString& releasedSkeleton, const QString& takenSkeleton,
                                           uint64_t userId) {
    QSqlQuery release(db);
    release.prepare(R"SQL(
        INSERT INTO released_usernames (username_skeleton, released_by, released_ms)
        VALUES (:skeleton, :by, :now)
        ON DUPLICATE KEY UPDATE released_ms = VALUES(released_ms)
    )SQL");
    release.bindValue(":skeleton", releasedSkeleton);
    release.bindValue(":by", QVariant::fromValue<quint64>(userId));
    release.bindValue(":now", QDateTime::currentMSecsSinceEpoch());

    // Only a name that looks different is given up: "Alice" to "alice" keeps it.
    if (releasedSkeleton != takenSkeleton) {
        const QString row = QStringLiteral("username_skeleton = :seal_skeleton AND released_by = :seal_by");
        const QVariantMap binds{ { QStringLiteral(":seal_skeleton"), releasedSkeleton },
                                 { QStringLiteral(":seal_by"), QVariant::fromValue<quint64>(userId) } };
        if (!release.exec()) {
            qWarning() << "Holding back a released username failed:" << release.lastError().text();
            return false;
        }
        // Every sealed column is written, new row or old: sealed whole.
        if (release.numRowsAffected() > 0 && !rowseal::reseal(db, QStringLiteral("released_usernames"), row, binds))
            return false;
    }
    if (!rowseal::deleteRows(db, QStringLiteral("released_usernames"), QStringLiteral("username_skeleton = :skeleton AND released_by = :by"),
                             { { QStringLiteral(":skeleton"), takenSkeleton }, { QStringLiteral(":by"), QVariant::fromValue<quint64>(userId) } })) {
        qWarning() << "Clearing a username taken back failed";
        return false;
    }
    return true;
}

void UserDatabase::sweepExpired() {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    purgeExpiredResumeChains(db);

    const qint64 since = QDateTime::currentMSecsSinceEpoch() - qint64(kReleasedUsernameDays) * 24 * 3600 * 1000;
    if (!beginTransaction(db, "sweepExpired")) return;
    if (!rowseal::deleteRows(db, QStringLiteral("released_usernames"), QStringLiteral("released_ms <= :since"),
                             { { QStringLiteral(":since"), since } })) {
        qWarning() << "Clearing released usernames failed";
        db.rollback();
        return;
    }

    // Admit tokens nobody used in their time; a use or a new token clears an account's own sooner.
    if (!rowseal::deleteRows(db, QStringLiteral("dm_admit_tokens"), QStringLiteral("expires_at <= :now"),
                             { { QStringLiteral(":now"), QDateTime::currentMSecsSinceEpoch() } })) {
        qWarning() << "Clearing expired admit tokens failed";
        db.rollback();
        return;
    }
    commitTransaction(db, "sweepExpired");
}

bool UserDatabase::usernameLooksTaken(const QString& username, uint64_t exceptUserId) {
    auto guard = acquire();

    // Held now, or given up lately by somebody else: a name people know is
    // not free to the next taker the moment its holder lets it go. The
    // account that gave it up may take it back.
    const QString skeleton = skeletonIndex(username);

    // A held name counts whatever its row's seal says: refusing a name is the safe side.
    QSqlQuery held(guard.db());
    held.prepare(R"SQL(
        SELECT 1 FROM users
        WHERE username_skeleton = :skeleton AND user_id <> :except
        LIMIT 1
    )SQL");
    held.bindValue(":skeleton", skeleton);
    held.bindValue(":except", QVariant::fromValue<quint64>(exceptUserId));

    // A hold the server did not write holds nothing back.
    QSqlQuery released(guard.db());
    released.prepare(QStringLiteral(R"SQL(
        SELECT %1 FROM released_usernames
        WHERE username_skeleton = :released AND released_ms > :since
          AND (released_by = 0 OR released_by <> :exceptReleased)
    )SQL").arg(rowseal::selectList(QStringLiteral("released_usernames"))));
    released.bindValue(":released", skeleton);
    released.bindValue(":since", QDateTime::currentMSecsSinceEpoch() - qint64(kReleasedUsernameDays) * 24 * 3600 * 1000);
    released.bindValue(":exceptReleased", QVariant::fromValue<quint64>(exceptUserId));

    if (!held.exec() || !released.exec()) {
        qWarning() << "usernameLooksTaken failed:" << held.lastError().text() << released.lastError().text();
        // Refused rather than let through: a name that cannot be checked is not free.
        return true;
    }

    if (held.next()) return true;
    while (released.next())
        if (rowseal::verify(QStringLiteral("released_usernames"), released.record())) return true;
    return false;
}

UserDatabase::UpdateResult UserDatabase::updateUser(
    uint64_t userId,
    const std::string &checkedHash,
    const std::string &newUsername,
    const std::string &newPassword,
    const std::string &newProfilePic,
    const ProfileExtras &extras) {
    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, userId };

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "updateUser"))
        return UpdateResult::Failed;

    // Same connection and transaction as the UPDATE below, so the row stays
    // locked in between. The pictures are compared by their hashes and never
    // read: they are megabytes, and this holds the row.
    QSqlQuery select(db);
    select.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        FOR UPDATE
    )SQL").arg(userColumns(QStringLiteral("(banner IS NOT NULL AND banner <> '') AS has_banner"))));
    select.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // A row without its seal is not written on: the write would seal it anew.
    if (!select.exec() || !select.next() || !rowseal::verify(QStringLiteral("users"), select.record())) {
        qWarning() << "updateUser: user not found:" << userId;
        db.rollback();
        return UpdateResult::NotFound;
    }

    // Compared as plain text: the stored values are sealed, and a seal never
    // comes out the same twice.
    const quint64 rowId = static_cast<quint64>(userId);
    const QString existingUsername = openColumn(select, "username");

    const QString existingAvatarHash =
            select.value("profile_picture_hash").toString();

    const QString existingPassword =
            select.value("hashed_password").toString();

    const QString qNewUsername =
            QString::fromStdString(newUsername);

    const QString qNewPassword =
            QString::fromStdString(newPassword);

    const QString qNewProfilePic =
            QString::fromStdString(newProfilePic);

    const bool passwordChange = !qNewPassword.isEmpty();

    // The current password was checked against this hash before the row was
    // locked; changed since (another session's new password), it no longer
    // speaks for the account.
    if (passwordChange && (checkedHash.empty() || existingPassword.toStdString() != checkedHash)) {
        qWarning() << "updateUser: current password not checked against the stored one for userId:" << userId;
        db.rollback();
        return UpdateResult::WrongPassword;
    }

    QStringList fields;
    QList<QVariant> values;

    if (!qNewUsername.isEmpty() &&
        qNewUsername != existingUsername) {
        fields << "username = ?";
        values << cipher_->seal(qNewUsername, "username", rowId);
        fields << "username_index = ?";
        values << cipher_->usernameIndex(qNewUsername);
        fields << "username_skeleton = ?";
        values << skeletonIndex(qNewUsername);
    }

    if (passwordChange) {
        fields << "hashed_password = ?";
        values << qNewPassword;
        // Choosing a password is what a bootstrapped account was waiting for.
        fields << "must_change_password = 0";
    }

    // Written here, not by a trigger, so the one function both sides of
    // the wire agree on is the only thing producing this value.
    const QString newAvatarHash = User::avatarHashOf(qNewProfilePic);
    if (extras.clearAvatar) {
        if (!existingAvatarHash.isEmpty()) {
            fields << "profile_picture = NULL";
            fields << "profile_picture_hash = NULL";
        }
    } else if (!qNewProfilePic.isEmpty() && newAvatarHash != existingAvatarHash) {
        fields << "profile_picture = ?";
        values << qNewProfilePic;

        fields << "profile_picture_hash = ?";
        values << newAvatarHash;
    }

    if (extras.bio && *extras.bio != openColumn(select, "bio")) {
        if (extras.bio->isEmpty()) {
            fields << "bio = NULL";
        } else {
            fields << "bio = ?";
            values << cipher_->seal(*extras.bio, "bio", rowId);
        }
    }

    if (extras.customStatus && *extras.customStatus != openColumn(select, "custom_status")) {
        if (extras.customStatus->isEmpty()) {
            fields << "custom_status = NULL";
        } else {
            fields << "custom_status = ?";
            values << cipher_->seal(*extras.customStatus, "custom_status", rowId);
        }
    }

    if (extras.displayName && *extras.displayName != openColumn(select, "display_name")) {
        if (extras.displayName->isEmpty()) {
            fields << "display_name = NULL";
        } else {
            fields << "display_name = ?";
            values << cipher_->seal(*extras.displayName, "display_name", rowId);
        }
    }

    if (extras.clearBanner) {
        if (select.value("has_banner").toBool()) {
            fields << "banner = NULL";
            fields << "banner_hash = NULL";
        }
    } else if (!extras.banner.isEmpty()) {
        const QString newBannerHash = User::avatarHashOf(extras.banner);
        if (newBannerHash != select.value("banner_hash").toString()) {
            fields << "banner = ?";
            values << extras.banner;
            fields << "banner_hash = ?";
            values << newBannerHash;
        }
    }

    if (fields.isEmpty()) {
        // Distinct from Updated on purpose: callers reading both as success
        // is how a missing authorisation check became a privilege escalation.
        db.rollback();
        return UpdateResult::NoChange;
    }

    // Verified above under the same lock, so the hold keeps the row.
    rowseal::Hold hold;
    if (!holdUser(hold, db, rowId)) {
        db.rollback();
        return UpdateResult::Failed;
    }

    QSqlQuery update(db);
    update.prepare(
        "UPDATE users SET " +
        fields.join(", ") +
        " WHERE user_id = ?"
    );

    for (const QVariant &value: values)
        update.addBindValue(value);

    update.addBindValue(
        QVariant::fromValue<quint64>(userId)
    );

    if (!update.exec()) {
        // Catches a duplicate username through the UNIQUE username index.
        qWarning() << "updateUser: UPDATE failed:"
                << update.lastError().text();

        db.rollback();
        return UpdateResult::Failed;
    }

    if (update.numRowsAffected() > 0 && !hold.reseal(db)) {
        db.rollback();
        return UpdateResult::Failed;
    }

    // A name given up stays this account's to take back, and nobody else's,
    // for kReleasedUsernameDays; one taken back is no longer held for it.
    if (!qNewUsername.isEmpty() && qNewUsername != existingUsername
        && !reserveReleasedUsername(db, skeletonIndex(existingUsername), skeletonIndex(qNewUsername), userId)) {
        db.rollback();
        return UpdateResult::Failed;
    }

    return commitTransaction(db, "updateUser")
        ? UpdateResult::Updated
        : UpdateResult::Failed;
}

QString UserDatabase::loginSaltFor(const QString& username) {
    const QString index = cipher_->usernameIndex(username);

    // Keyed through the index, so nobody without the key can tell this
    // from a salt an account chose.
    static const QByteArray tag("SynapSYS-decoy-salt", 20);   // with its terminating zero
    unsigned char decoy[synapsys::auth::kLoginSaltBytes];
    crypto_generichash_state state;
    crypto_generichash_init(&state, nullptr, 0, sizeof(decoy));
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(tag.constData()), static_cast<unsigned long long>(tag.size()));
    const QByteArray indexBytes = index.toLatin1();
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(indexBytes.constData()), static_cast<unsigned long long>(indexBytes.size()));
    crypto_generichash_final(&state, decoy, sizeof(decoy));
    const QString answer = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(decoy), sizeof(decoy)).toHex());

    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE username_index = :idx
          AND is_active = 1
        LIMIT 1
    )SQL").arg(userColumns()));
    query.bindValue(":idx", index);

    if (!query.exec()) {
        qWarning() << "loginSaltFor failed:" << query.lastError().text();
        return answer;
    }

    // A row without its seal answers as a name nobody has.
    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) return answer;
    const QString stored = query.value("login_salt").toString();
    return synapsys::auth::isLoginSalt(stored) ? stored.toLower() : answer;
}

QString UserDatabase::backupCodeDigest(const QString& verifierHex) {
    if (verifierHex.size() != 2 * synapsys::auth::kCredentialBytes) return {};
    for (const QChar c : verifierHex)
        if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return {};

    const QByteArray raw = QByteArray::fromHex(verifierHex.toLatin1());
    unsigned char digest[32];
    crypto_generichash(digest, sizeof(digest), reinterpret_cast<const unsigned char*>(raw.constData()),
                       static_cast<unsigned long long>(raw.size()), nullptr, 0);
    return QStringLiteral("b2:") + QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(digest), sizeof(digest)).toHex());
}

namespace {
    /** @brief The stored entries as a JSON array, for a write. */
    QString codesJson(const QStringList& entries) {
        QJsonArray codes;
        for (const QString& entry : entries) codes.append(entry);
        return QString::fromUtf8(QJsonDocument(codes).toJson(QJsonDocument::Compact));
    }

    // --- Recovery on any device ---------------------------------------

    const QString kCodeWraps   = QStringLiteral("dm_code_wraps");
    const QString kKeyringWrap = QStringLiteral("dm_keyring_wrap");
    const QString kAdmitTokens = QStringLiteral("dm_admit_tokens");

    /** @brief The entries of a users.backup_codes value; none for a value that is not an array. */
    QStringList codeEntriesOf(const QString& json) {
        QStringList out;
        const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8());
        if (!doc.isArray()) return out;
        for (const QJsonValue& v : doc.array()) out << v.toString();
        return out;
    }

    /** @brief What the account's row says of its codes. */
    struct CodeRow {
        QStringList entries;        ///< users.backup_codes, in order.
        QString writer;             ///< users.codes_writer: the device that wrote the set; empty when unknown.
        bool hasRecoveryKey = true; ///< users.recovery_public_key is set.
    };

    /**
     * @brief The account's set of codes and who wrote it, its row locked to the commit.
     *
     * Every write of the codes, their wraps or the keyring wrap locks this
     * row first, so they are taken one after another for one account; so
     * does a device list that removes devices.
     *
     * @return nothing for no active account, a row without its seal, or a read error.
     */
    std::optional<CodeRow> lockedCodeRow(QSqlDatabase& db, quint64 userId) {
        QSqlQuery query(db);
        query.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id AND is_active = 1 FOR UPDATE").arg(userColumns()));
        query.bindValue(":user_id", QVariant::fromValue(userId));
        if (!query.exec()) {
            qWarning() << "The account's backup codes could not be read:" << query.lastError().text();
            return std::nullopt;
        }

        // A row without its seal holds no codes the server wrote.
        if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) return std::nullopt;

        CodeRow out;
        out.entries = codeEntriesOf(query.value("backup_codes").toString());
        out.writer = query.value("codes_writer").toString();
        out.hasRecoveryKey = !query.value("recovery_public_key").isNull();
        return out;
    }

    /** @brief The account's device list as the code writers read it, inside their transaction. */
    struct ListRow {
        bool exists = false;  ///< A row is on file, sealed or not: the safe side for asking wraps and a linked writer.
        bool found = false;   ///< It carries its seal.
        quint32 version = 0;  ///< Its version, when found.
        QStringList devices;  ///< Its devices, when found.

        /** @brief Whether a keyring wrap at @p keyringVersion is within the cap; a list without its seal counts as none. */
        bool allows(quint32 keyringVersion) const { return codeset::keyringWithinCap(keyringVersion, found, version); }

        /** @brief The highest version within it, for the answer. */
        quint32 cap() const { return found ? version + 1 : 1; }

        /** @brief Whether @p author is a device of it now; a list without its seal holds none. */
        bool holds(const UserDatabase::CodesAuthor& author) const {
            return found && author.linkedState && !author.deviceId.isEmpty() && devices.contains(author.deviceId);
        }
    };

    /**
     * @brief Reads the account's device list, unlocked: read after the account's row is locked, it is
     *        the one a removing publish (which locks that row first) committed, or will wait for.
     * @return Nothing on a read error.
     */
    std::optional<ListRow> listRowOf(QSqlDatabase& db, quint64 userId) {
        QSqlQuery query(db);
        query.prepare(QStringLiteral("SELECT %1 FROM dm_device_lists WHERE user_id = :user_id LIMIT 1")
                          .arg(rowseal::selectList(QStringLiteral("dm_device_lists"))));
        query.bindValue(":user_id", QVariant::fromValue(userId));
        if (!query.exec()) {
            qWarning() << "The account's device list could not be read:" << query.lastError().text();
            return std::nullopt;
        }

        ListRow out;
        out.exists = query.next();
        out.found = out.exists && rowseal::verify(QStringLiteral("dm_device_lists"), query.record());
        if (!out.found) return out;

        out.version = query.value("version").toUInt();
        const QJsonDocument doc = QJsonDocument::fromJson(query.value("devices").toString().toLatin1());
        for (const QJsonValue& v : doc.array()) out.devices << v.toString();
        return out;
    }

    /** @brief The author's device as users.codes_writer stores it: NULL for none. */
    QVariant writerValue(const UserDatabase::CodesAuthor& author) {
        return author.deviceId.size() == 32 ? QVariant(author.deviceId) : QVariant(QMetaType::fromType<QString>());
    }

    /** @brief The wrap of @p slot, if it is of the set @p setId and carries its seal. @return 1 found, 0 none, -1 a read error. */
    int readCodeWrap(QSqlDatabase& db, quint64 userId, int slot, const QByteArray& setId, UserDatabase::CodeWrap* out) {
        if (setId.isEmpty() || slot < 0 || slot >= codeset::kSlots) return 0;

        QSqlQuery query(db);
        query.prepare(QStringLiteral("SELECT %1 FROM dm_code_wraps WHERE user_id = :user_id AND slot = :slot")
                          .arg(rowseal::selectList(kCodeWraps)));
        query.bindValue(":user_id", QVariant::fromValue(userId));
        query.bindValue(":slot", slot);
        if (!query.exec()) {
            qWarning() << "A backup code's wrap could not be read:" << query.lastError().text();
            return -1;
        }

        // A wrap of an earlier set, or one the server did not write, opens nothing here.
        if (!query.next() || !rowseal::verify(kCodeWraps, query.record())) return 0;
        if (!codeset::sameBytes(query.value("set_id").toByteArray(), setId)) return 0;

        out->salt = query.value("salt").toByteArray();
        out->blob = query.value("sealed").toByteArray();
        return out->salt.size() == codeset::kSaltBytes && out->blob.size() == codeset::kWrapBlobBytes ? 1 : 0;
    }

    /** @brief How many wraps of the set @p setId are on file with their seal; -1 on a read error. */
    int countCodeWraps(QSqlDatabase& db, quint64 userId, const QByteArray& setId) {
        if (setId.isEmpty()) return 0;

        QSqlQuery query(db);
        query.prepare(QStringLiteral("SELECT %1 FROM dm_code_wraps WHERE user_id = :user_id").arg(rowseal::selectList(kCodeWraps)));
        query.bindValue(":user_id", QVariant::fromValue(userId));
        if (!query.exec()) {
            qWarning() << "The backup codes' wraps could not be counted:" << query.lastError().text();
            return -1;
        }

        int n = 0;
        while (query.next())
            if (rowseal::verify(kCodeWraps, query.record()) && codeset::sameBytes(query.value("set_id").toByteArray(), setId)) ++n;
        return n;
    }

    /** @brief The keyring wrap, if one is on file with its seal; locked to the commit when @p lock. false on a read error. */
    bool readKeyringWrap(QSqlDatabase& db, quint64 userId, bool lock, UserDatabase::KeyringWrap* out) {
        *out = UserDatabase::KeyringWrap();

        QSqlQuery query(db);
        query.prepare(QStringLiteral("SELECT %1 FROM dm_keyring_wrap WHERE user_id = :user_id%2")
                          .arg(rowseal::selectList(kKeyringWrap), lock ? QStringLiteral(" FOR UPDATE") : QString()));
        query.bindValue(":user_id", QVariant::fromValue(userId));
        if (!query.exec()) {
            qWarning() << "The keyring wrap could not be read:" << query.lastError().text();
            return false;
        }

        if (!query.next() || !rowseal::verify(kKeyringWrap, query.record())) return true;
        out->version = query.value("version").toUInt();
        out->blob = query.value("sealed").toByteArray();
        out->found = out->version != 0 && !out->blob.isEmpty();
        return true;
    }

    /** @brief Whether wraps and a keyring wrap given to a write have the shapes the rules let through. */
    bool wrapsFit(const QVector<UserDatabase::CodeWrap>* wraps, const UserDatabase::KeyringWrap* keyring) {
        if (!wraps && !keyring) return true;
        if (!wraps || !keyring || wraps->size() != codeset::kSlots) return false;
        for (const UserDatabase::CodeWrap& w : *wraps)
            if (w.salt.size() != codeset::kSaltBytes || w.blob.size() != codeset::kWrapBlobBytes) return false;
        return keyring->version != 0 && keyring->blob.size() >= codeset::kMinKeyringBlobBytes
            && keyring->blob.size() <= codeset::kMaxKeyringBlobBytes;
    }

    /** @brief Replaces every wrap of the account with @p wraps, of the set @p setId; none at all for nullptr. */
    bool writeCodeWraps(QSqlDatabase& db, quint64 userId, const QByteArray& setId, const QVector<UserDatabase::CodeWrap>* wraps) {
        const QVariant user = QVariant::fromValue(userId);
        if (!rowseal::deleteRows(db, kCodeWraps, QStringLiteral("user_id = :user_id"), { { QStringLiteral(":user_id"), user } }))
            return false;
        if (!wraps) return true;

        QSqlQuery add(db);
        add.prepare(QStringLiteral("INSERT INTO dm_code_wraps (user_id, slot, set_id, salt, sealed) VALUES (:user_id, :slot, :set_id, :salt, :sealed)"));
        for (int slot = 0; slot < wraps->size(); ++slot) {
            add.bindValue(":user_id", user);
            add.bindValue(":slot", slot);
            add.bindValue(":set_id", setId);
            add.bindValue(":salt", wraps->at(slot).salt);
            add.bindValue(":sealed", wraps->at(slot).blob);
            if (!add.exec()) {
                qWarning() << "A backup code's wrap could not be stored:" << add.lastError().text();
                return false;
            }
        }

        // Every row of the account was just written, whole.
        return rowseal::reseal(db, kCodeWraps, QStringLiteral("user_id = :seal_user"), { { QStringLiteral(":seal_user"), user } });
    }

    /** @brief Stores the keyring wrap over whatever was on file. */
    bool writeKeyringWrap(QSqlDatabase& db, quint64 userId, const UserDatabase::KeyringWrap& keyring) {
        const QVariant user = QVariant::fromValue(userId);

        QSqlQuery write(db);
        write.prepare(R"SQL(
            INSERT INTO dm_keyring_wrap (user_id, version, sealed)
            VALUES (:user_id, :version, :sealed)
            ON DUPLICATE KEY UPDATE version = VALUES(version), sealed = VALUES(sealed)
        )SQL");
        write.bindValue(":user_id", user);
        write.bindValue(":version", keyring.version);
        write.bindValue(":sealed", keyring.blob);
        if (!write.exec()) {
            qWarning() << "The keyring wrap could not be stored:" << write.lastError().text();
            return false;
        }

        // Every sealed column was written, new row or old: sealed whole.
        return rowseal::reseal(db, kKeyringWrap, QStringLiteral("user_id = :seal_user"), { { QStringLiteral(":seal_user"), user } });
    }

    /**
     * @brief A new admit token for the account, of which only the hash is kept, for kAdmitLifetimeMs.
     *
     * The account's expired tokens go first, and the oldest past
     * kMaxAdmitTokens, so what one account keeps here stays small.
     */
    bool issueAdmitToken(QSqlDatabase& db, quint64 userId, QByteArray* token) {
        const QVariant user = QVariant::fromValue(userId);
        const qint64 now = QDateTime::currentMSecsSinceEpoch();

        if (!rowseal::deleteRows(db, kAdmitTokens, QStringLiteral("user_id = :user_id AND expires_at <= :now"),
                                 { { QStringLiteral(":user_id"), user }, { QStringLiteral(":now"), now } }))
            return false;

        // Oldest first: those past the cap, with room for the new one, go.
        QSqlQuery held(db);
        held.prepare(QStringLiteral("SELECT token_hash FROM dm_admit_tokens WHERE user_id = :user_id ORDER BY expires_at ASC FOR UPDATE"));
        held.bindValue(":user_id", user);
        if (!held.exec()) {
            qWarning() << "The admit tokens could not be read:" << held.lastError().text();
            return false;
        }
        QList<QByteArray> hashes;
        while (held.next()) hashes << held.value(0).toByteArray();
        held.finish();

        for (qsizetype i = 0; i + codeset::kMaxAdmitTokens <= hashes.size(); ++i) {
            if (!rowseal::deleteRows(db, kAdmitTokens, QStringLiteral("user_id = :user_id AND token_hash = :hash"),
                                     { { QStringLiteral(":user_id"), user }, { QStringLiteral(":hash"), hashes[i] } }))
                return false;
        }

        QByteArray fresh(codeset::kAdmitBytes, Qt::Uninitialized);
        randombytes_buf(fresh.data(), static_cast<size_t>(fresh.size()));
        const QByteArray hash = codeset::admitHashOf(fresh);

        QSqlQuery add(db);
        add.prepare(QStringLiteral("INSERT INTO dm_admit_tokens (user_id, token_hash, expires_at) VALUES (:user_id, :hash, :until)"));
        add.bindValue(":user_id", user);
        add.bindValue(":hash", hash);
        add.bindValue(":until", now + codeset::kAdmitLifetimeMs);
        if (!add.exec()) {
            qWarning() << "An admit token could not be stored:" << add.lastError().text();
            return false;
        }
        if (!rowseal::reseal(db, kAdmitTokens, QStringLiteral("user_id = :seal_user AND token_hash = :seal_hash"),
                             { { QStringLiteral(":seal_user"), user }, { QStringLiteral(":seal_hash"), hash } }))
            return false;

        *token = fresh;
        return true;
    }

    /**
     * @brief Spends the admit token whose hash is @p hash, if one on file is unexpired and sealed.
     *
     * Every held token is compared, in constant time, the match or not.
     *
     * @return 1 spent, 0 no such token, -1 a read or write error.
     */
    int spendAdmitToken(QSqlDatabase& db, quint64 userId, const QByteArray& hash) {
        const QVariant user = QVariant::fromValue(userId);
        const qint64 now = QDateTime::currentMSecsSinceEpoch();

        QSqlQuery held(db);
        held.prepare(QStringLiteral("SELECT %1 FROM dm_admit_tokens WHERE user_id = :user_id FOR UPDATE").arg(rowseal::selectList(kAdmitTokens)));
        held.bindValue(":user_id", user);
        if (!held.exec()) {
            qWarning() << "The admit tokens could not be read:" << held.lastError().text();
            return -1;
        }

        QByteArray matched;
        while (held.next()) {
            if (!rowseal::verify(kAdmitTokens, held.record())) continue;
            const QByteArray stored = held.value("token_hash").toByteArray();
            const bool same = codeset::sameBytes(stored, hash);
            const bool live = held.value("expires_at").toLongLong() > now;
            if (same && live && matched.isEmpty()) matched = stored;
        }
        held.finish();
        if (matched.isEmpty()) return 0;

        // Used once: it goes with the write it admitted.
        int deleted = 0;
        if (!rowseal::deleteRows(db, kAdmitTokens, QStringLiteral("user_id = :user_id AND token_hash = :hash"),
                                 { { QStringLiteral(":user_id"), user }, { QStringLiteral(":hash"), matched } }, &deleted))
            return -1;
        return deleted == 1 ? 1 : 0;
    }

    /**
     * @brief What the code in @p slot opens: its wrap, the keyring wrap, and a new admit token.
     *
     * Nothing (opened false) unless both wraps are on file; the token is
     * made only then.
     *
     * @return false on a read or write error.
     */
    bool openSlot(QSqlDatabase& db, quint64 userId, const QStringList& entries, int slot, UserDatabase::CodeOpening* out) {
        *out = UserDatabase::CodeOpening();

        UserDatabase::CodeWrap wrap;
        const int found = readCodeWrap(db, userId, slot, codeset::setIdOf(entries), &wrap);
        if (found < 0) return false;
        if (found == 0) return true;

        UserDatabase::KeyringWrap keyring;
        if (!readKeyringWrap(db, userId, false, &keyring)) return false;
        if (!keyring.found) return true;

        QByteArray admit;
        if (!issueAdmitToken(db, userId, &admit)) return false;

        out->opened = true;
        out->slot = slot;
        out->wrap = wrap;
        out->keyring = keyring;
        out->admit = admit;
        return true;
    }

    /** @brief The credential reset itself and its seal, inside a transaction the caller holds. */
    bool resetCredentialRow(QSqlDatabase& db, quint64 userId, const QString& newHash, const QString& saltHex) {
        QSqlQuery update(db);
        update.prepare(R"SQL(
            UPDATE users
            SET hashed_password = :new_hash,
                login_salt = :salt,
                must_change_password = 0,
                recovery_public_key = NULL,
                recovery_salt = NULL,
                backup_codes = :no_codes,
                codes_writer = NULL,
                apoptosis = NULL
            WHERE user_id = :user_id
              AND is_active = 1
        )SQL");

        update.bindValue(":new_hash", newHash);
        update.bindValue(":salt", saltHex.toLower());
        update.bindValue(":no_codes", codesJson({}));
        update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

        rowseal::Hold hold;
        if (!holdUser(hold, db, userId)) return false;

        if (!update.exec()) {
            qWarning() << "resetCredential failed:" << update.lastError().text();
            return false;
        }

        // The set is cleared, and its wraps go with it: no code reaches them any more. So
        // does the keyring wrap, which a recovery read before this, in its own transaction.
        return update.numRowsAffected() == 1 && hold.reseal(db)
            && writeCodeWraps(db, userId, QByteArray(), nullptr)
            && rowseal::deleteRows(db, kKeyringWrap, QStringLiteral("user_id = :user_id"),
                                   { { QStringLiteral(":user_id"), QVariant::fromValue(userId) } });
    }

    /** @brief The stored form of each verifier, or nothing if one is malformed or repeated. */
    std::optional<QStringList> digestsOf(const QStringList& verifiers) {
        if (verifiers.size() != synapsys::auth::kBackupCodeCount) return std::nullopt;
        QStringList out;
        for (const QString& v : verifiers) {
            const QString d = UserDatabase::backupCodeDigest(v);
            if (d.isEmpty() || out.contains(d)) return std::nullopt;
            out << d;
        }
        return out;
    }

    /**
     * @brief Whether a new set may be written with what came with it, on the account's locked row.
     *
     * Who writes first (codeset::writerRefusal()), on the row locked here,
     * after which a list that removes the author is either committed and
     * read below, or waits for this write and then clears what it wrote.
     * An account with a device list gives wraps when @p requireWraps; a
     * keyring wrap never goes back to an older version, nor past the
     * device list version + 1.
     */
    UserDatabase::CodesWrite checkNewSet(QSqlDatabase& db, quint64 userId, codeset::Writer writer,
                                         const UserDatabase::CodesAuthor& author, const QVector<UserDatabase::CodeWrap>* wraps,
                                         const UserDatabase::KeyringWrap* keyring, bool requireWraps) {
        const std::optional<CodeRow> row = lockedCodeRow(db, userId);
        const std::optional<ListRow> list = row ? listRowOf(db, userId) : std::nullopt;
        if (!row || !list) return UserDatabase::CodesWrite::Failed;

        if (!codeset::writerRefusal(writer, list->exists, list->holds(author), row->hasRecoveryKey).isEmpty())
            return UserDatabase::CodesWrite::NotLinked;

        if (!wraps)
            return requireWraps && list->exists ? UserDatabase::CodesWrite::WrapsRequired : UserDatabase::CodesWrite::Stored;

        UserDatabase::KeyringWrap stored;
        if (!readKeyringWrap(db, userId, true, &stored)) return UserDatabase::CodesWrite::Failed;
        if (!codeset::keyringMayReplace(stored.found, stored.version, keyring->version, true))
            return UserDatabase::CodesWrite::StaleKeyring;
        return list->allows(keyring->version) ? UserDatabase::CodesWrite::Stored : UserDatabase::CodesWrite::KeyringTooNew;
    }

    /** @brief The new set's wraps in place of the old set's, and its keyring wrap, when they came. */
    bool storeNewSet(QSqlDatabase& db, quint64 userId, const QStringList& digests, const QVector<UserDatabase::CodeWrap>* wraps,
                     const UserDatabase::KeyringWrap* keyring) {
        if (!writeCodeWraps(db, userId, codeset::setIdOf(digests), wraps)) return false;
        return !keyring || writeKeyringWrap(db, userId, *keyring);
    }
}

UserDatabase::BackupReset UserDatabase::resetWithBackupCode(
    const QString& accountId, const QString& verifierHex, const QString& newHash, const QString& saltHex, uint64_t& userId,
    CodeOpening* opening) {
    const QString entry = backupCodeDigest(verifierHex);
    if (entry.isEmpty()) return BackupReset::InvalidCode;
    if (!synapsys::auth::isLoginSalt(saltHex) || newHash.isEmpty()) return BackupReset::Failed;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "resetWithBackupCode"))
        return BackupReset::Failed;

    QSqlQuery query(db);
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
        FOR UPDATE
    )SQL").arg(userColumns()));
    query.bindValue(":account_id", accountId);

    if (!query.exec()) {
        db.rollback();
        return BackupReset::Failed;
    }

    // An unknown account answers like a wrong code, and so does a row
    // without its seal: its codes are not ones the server wrote.
    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) {
        db.rollback();
        return BackupReset::InvalidCode;
    }

    const quint64 id = query.value("user_id").toULongLong();
    const QStringList entries = codeEntriesOf(query.value("backup_codes").toString());
    query.finish();

    // Every entry compared, the match or not: the time taken says nothing
    // of where in the set, or whether, the code was. A spent one matches nothing.
    const int slot = codeset::slotOf(entries, entry);
    if (slot < 0) {
        db.rollback();
        return BackupReset::InvalidCode;
    }

    // What the code opens, read before the reset clears the set and its wraps.
    CodeOpening opened;
    if (opening && !openSlot(db, id, entries, slot, &opened)) {
        db.rollback();
        return BackupReset::Failed;
    }

    // The code is spent by the reset (it clears every code), in this very
    // transaction: if anything fails, the code is still there to try again.
    if (!resetCredentialRow(db, id, newHash, saltHex)) {
        db.rollback();
        return BackupReset::Failed;
    }

    if (!commitTransaction(db, "resetWithBackupCode"))
        return BackupReset::Failed;

    userId = id;
    if (opening) *opening = opened;
    return BackupReset::Done;
}

UserDatabase::CodesWrite UserDatabase::replaceBackupCodes(uint64_t userId, const QStringList &verifiers,
                                                          const QVector<CodeWrap>* wraps, const KeyringWrap* keyring,
                                                          bool requireWraps, const CodesAuthor& author) {
    const std::optional<QStringList> digests = digestsOf(verifiers);
    if (!digests || !wrapsFit(wraps, keyring)) return CodesWrite::Failed;

    // Two accounts setting codes up at once can lose a deadlock on the wraps' gap; the whole write is tried again.
    return triedThrice(CodesWrite::Failed, [&] {
        auto guard = acquire();
        QSqlDatabase &db = guard.db();
        if (!beginTransaction(db, "replaceBackupCodes"))
            return CodesWrite::Failed;

        rowseal::Hold hold;
        if (!holdUser(hold, db, userId)) {
            db.rollback();
            return CodesWrite::Failed;
        }

        // Asked on the locked row: the set, its wraps and the keyring wrap change together or not at all.
        const CodesWrite verdict = checkNewSet(db, userId, codeset::Writer::Regenerate, author, wraps, keyring, requireWraps);
        if (verdict != CodesWrite::Stored) {
            db.rollback();
            return verdict;
        }

        QSqlQuery update(db);
        update.prepare(R"SQL(
            UPDATE users
            SET backup_codes = :codes,
                codes_writer = :writer
            WHERE user_id = :user_id
              AND is_active = 1
        )SQL");
        update.bindValue(":codes", codesJson(*digests));
        update.bindValue(":writer", writerValue(author));
        update.bindValue(":user_id", QVariant::fromValue(userId));

        if (!update.exec()) {
            qWarning() << "replaceBackupCodes: update failed:" << update.lastError().text();
            db.rollback();
            return CodesWrite::Failed;
        }

        // 0 means the user id matched nothing active: fresh codes are never the
        // same JSON as the stored ones.
        if (update.numRowsAffected() != 1) {
            qWarning() << "replaceBackupCodes: no active user with id" << userId;
            db.rollback();
            return CodesWrite::Failed;
        }

        if (!hold.reseal(db) || !storeNewSet(db, userId, *digests, wraps, keyring)) {
            db.rollback();
            return CodesWrite::Failed;
        }
        return commitTransaction(db, "replaceBackupCodes") ? CodesWrite::Stored : CodesWrite::Failed;
    });
}

UserDatabase::CodesWrite UserDatabase::provisionRecovery(uint64_t userId, const QString &publicKeyHex, const QString &saltHex,
                                                         const QStringList &verifiers, const QVector<CodeWrap>* wraps,
                                                         const KeyringWrap* keyring, const CodesAuthor& author) {
    const std::optional<QStringList> digests = digestsOf(verifiers);
    if (!digests || !wrapsFit(wraps, keyring)) return CodesWrite::Failed;

    // Two accounts setting codes up at once can lose a deadlock on the wraps' gap; the whole write is tried again.
    return triedThrice(CodesWrite::Failed, [&] {
        auto guard = acquire();
        QSqlDatabase &db = guard.db();
        if (!beginTransaction(db, "provisionRecovery"))
            return CodesWrite::Failed;

        QSqlQuery update(db);
        update.prepare(R"SQL(
            UPDATE users
            SET recovery_public_key = :pubkey,
                recovery_salt = :salt,
                backup_codes = :codes,
                codes_writer = :writer
            WHERE user_id = :user_id
              AND is_active = 1
        )SQL");
        update.bindValue(":pubkey", publicKeyHex);
        update.bindValue(":salt", cipher_->seal(saltHex, "recovery_salt", static_cast<quint64>(userId)));
        update.bindValue(":codes", codesJson(*digests));
        update.bindValue(":writer", writerValue(author));
        update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

        rowseal::Hold hold;
        if (!holdUser(hold, db, userId)) {
            db.rollback();
            return CodesWrite::Failed;
        }

        // Wraps are never required here: see the declaration. Its author may be a recovering device not linked yet.
        if (const CodesWrite verdict = checkNewSet(db, userId, codeset::Writer::Provision, author, wraps, keyring, false);
            verdict != CodesWrite::Stored) {
            db.rollback();
            return verdict;
        }

        if (!update.exec() || update.numRowsAffected() != 1 || !hold.reseal(db) || !storeNewSet(db, userId, *digests, wraps, keyring)) {
            qWarning() << "provisionRecovery: update failed:" << update.lastError().text();
            db.rollback();
            return CodesWrite::Failed;
        }

        return commitTransaction(db, "provisionRecovery") ? CodesWrite::Stored : CodesWrite::Failed;
    });
}

UserDatabase::WrapsWrite UserDatabase::setCodeWraps(uint64_t userId, const QByteArray& setId, const QVector<CodeWrap>& wraps,
                                                    const KeyringWrap& keyring, const CodesAuthor& author, quint32* storedVersion) {
    if (!wrapsFit(&wraps, &keyring)) return WrapsWrite::Failed;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "setCodeWraps")) return WrapsWrite::Failed;

    const std::optional<CodeRow> row = lockedCodeRow(db, userId);
    const std::optional<ListRow> list = row ? listRowOf(db, userId) : std::nullopt;
    if (!row || !list) {
        db.rollback();
        return WrapsWrite::Failed;
    }
    const QStringList* entries = &row->entries;

    // Only a device the list holds now, asked on the locked row.
    if (!codeset::writerRefusal(codeset::Writer::WrapsSet, list->exists, list->holds(author), row->hasRecoveryKey).isEmpty()) {
        db.rollback();
        return WrapsWrite::NotLinked;
    }

    // No set, or none of it left: nothing for wraps to belong to.
    if (codeset::unspentCount(*entries) == 0) {
        db.rollback();
        return WrapsWrite::NoCodes;
    }

    // Only the set the device made the codes of: one that took its place meanwhile is not its.
    if (!codeset::isSetOf(*entries, setId)) {
        db.rollback();
        return WrapsWrite::SetMismatch;
    }

    // Once per set: a set with wraps gets new ones only with new codes (BACKUP_REGENERATE).
    const int held = countCodeWraps(db, userId, setId);
    if (held != 0) {
        db.rollback();
        return held < 0 ? WrapsWrite::Failed : WrapsWrite::AlreadySet;
    }

    KeyringWrap stored;
    if (!readKeyringWrap(db, userId, true, &stored)) {
        db.rollback();
        return WrapsWrite::Failed;
    }
    if (!codeset::keyringMayReplace(stored.found, stored.version, keyring.version, true)) {
        if (storedVersion) *storedVersion = stored.version;
        db.rollback();
        return WrapsWrite::StaleKeyring;
    }

    if (!list->allows(keyring.version)) {
        if (storedVersion) *storedVersion = list->cap();
        db.rollback();
        return WrapsWrite::KeyringTooNew;
    }

    // The device that gave the wraps is the set's writer now: removing it takes the set.
    QSqlQuery writer(db);
    writer.prepare(QStringLiteral("UPDATE users SET codes_writer = :writer WHERE user_id = :user_id AND is_active = 1"));
    writer.bindValue(":writer", writerValue(author));
    writer.bindValue(":user_id", QVariant::fromValue(userId));

    rowseal::Hold hold;
    if (!holdUser(hold, db, userId) || !writer.exec() || !hold.reseal(db)
        || !writeCodeWraps(db, userId, setId, &wraps) || !writeKeyringWrap(db, userId, keyring)) {
        db.rollback();
        return WrapsWrite::Failed;
    }
    return commitTransaction(db, "setCodeWraps") ? WrapsWrite::Stored : WrapsWrite::Failed;
}

UserDatabase::KeyringWrite UserDatabase::setKeyringWrap(uint64_t userId, const KeyringWrap& keyring, const CodesAuthor& author,
                                                        quint32* storedVersion) {
    if (keyring.version == 0 || keyring.blob.size() < codeset::kMinKeyringBlobBytes
        || keyring.blob.size() > codeset::kMaxKeyringBlobBytes)
        return KeyringWrite::Failed;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "setKeyringWrap")) return KeyringWrite::Failed;

    // The account's row first, as every write of the codes and their wraps takes it; then who writes.
    const std::optional<CodeRow> row = lockedCodeRow(db, userId);
    const std::optional<ListRow> list = row ? listRowOf(db, userId) : std::nullopt;
    if (!row || !list) {
        db.rollback();
        return KeyringWrite::Failed;
    }
    if (!codeset::writerRefusal(codeset::Writer::KeyringSet, list->exists, list->holds(author), row->hasRecoveryKey).isEmpty()) {
        db.rollback();
        return KeyringWrite::NotLinked;
    }

    KeyringWrap stored;
    if (!readKeyringWrap(db, userId, true, &stored)) {
        db.rollback();
        return KeyringWrite::Failed;
    }
    if (!codeset::keyringMayReplace(stored.found, stored.version, keyring.version, false)) {
        if (storedVersion) *storedVersion = stored.version;
        db.rollback();
        return KeyringWrite::Stale;
    }

    if (!list->allows(keyring.version)) {
        if (storedVersion) *storedVersion = list->cap();
        db.rollback();
        return KeyringWrite::TooNew;
    }

    if (!writeKeyringWrap(db, userId, keyring)) {
        db.rollback();
        return KeyringWrite::Failed;
    }
    return commitTransaction(db, "setKeyringWrap") ? KeyringWrite::Stored : KeyringWrite::Failed;
}

UserDatabase::CodeOpen UserDatabase::openWithBackupCode(uint64_t userId, const QString& verifierHex, CodeOpening* opening,
                                                        int* unspentLeft) {
    const QString entry = backupCodeDigest(verifierHex);
    if (entry.isEmpty() || !opening) return CodeOpen::InvalidCode;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "openWithBackupCode")) return CodeOpen::Failed;

    const std::optional<CodeRow> row = lockedCodeRow(db, userId);
    std::optional<QStringList> entries = row ? std::optional<QStringList>(row->entries) : std::nullopt;
    if (!entries) {
        db.rollback();
        return CodeOpen::Failed;
    }

    // Compared as a reset compares: every entry, in constant time; a spent one matches nothing.
    const int slot = codeset::slotOf(*entries, entry);
    if (slot < 0) {
        db.rollback();
        return CodeOpen::InvalidCode;
    }

    // A code whose slot opens nothing is not spent for nothing: it still resets the password.
    CodeOpening opened;
    if (!openSlot(db, userId, *entries, slot, &opened)) {
        db.rollback();
        return CodeOpen::Failed;
    }
    if (!opened.opened) {
        db.rollback();
        return CodeOpen::NoWrap;
    }

    // Spent in its slot, which keeps its place so the set's id and the other slots stay; its wrap goes.
    (*entries)[slot] = codeset::spent(entries->at(slot));

    rowseal::Hold hold;
    if (!holdUser(hold, db, userId)) {
        db.rollback();
        return CodeOpen::Failed;
    }

    QSqlQuery update(db);
    update.prepare(R"SQL(
        UPDATE users
        SET backup_codes = :codes
        WHERE user_id = :user_id
          AND is_active = 1
    )SQL");
    update.bindValue(":codes", codesJson(*entries));
    update.bindValue(":user_id", QVariant::fromValue(userId));
    if (!update.exec() || update.numRowsAffected() != 1 || !hold.reseal(db)) {
        qWarning() << "openWithBackupCode: the code could not be spent:" << update.lastError().text();
        db.rollback();
        return CodeOpen::Failed;
    }

    if (!rowseal::deleteRows(db, kCodeWraps, QStringLiteral("user_id = :user_id AND slot = :slot"),
                             { { QStringLiteral(":user_id"), QVariant::fromValue(userId) }, { QStringLiteral(":slot"), slot } })) {
        db.rollback();
        return CodeOpen::Failed;
    }

    if (!commitTransaction(db, "openWithBackupCode")) return CodeOpen::Failed;

    *opening = opened;
    if (unspentLeft) *unspentLeft = codeset::unspentCount(*entries);
    return CodeOpen::Opened;
}

bool UserDatabase::hasCodeWraps(uint64_t userId) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QSqlQuery query(db);
    query.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id AND is_active = 1").arg(userColumns()));
    query.bindValue(":user_id", QVariant::fromValue(userId));
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) return false;

    const QStringList entries = codeEntriesOf(query.value("backup_codes").toString());
    query.finish();
    if (codeset::unspentCount(entries) == 0) return false;
    if (countCodeWraps(db, userId, codeset::setIdOf(entries)) <= 0) return false;

    // A wrap opens nothing without the keyring wrap: a code would answer NO_WRAP.
    KeyringWrap keyring;
    return readKeyringWrap(db, userId, false, &keyring) && keyring.found;
}

bool UserDatabase::resetCredential(uint64_t userId, const QString &newHash, const QString &saltHex) {
    if (!synapsys::auth::isLoginSalt(saltHex) || newHash.isEmpty()) return false;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "resetCredential"))
        return false;

    if (!resetCredentialRow(db, userId, newHash, saltHex)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "resetCredential");
}

bool UserDatabase::storeRecoveryKey(
    uint64_t userId,
    const QString &publicKeyHex,
    const QString &saltHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET recovery_public_key = :pubkey,
            recovery_salt = :salt
        WHERE user_id = :user_id
    )SQL");

    // Sealed like a name: it is personal.
    query.bindValue(":pubkey", publicKeyHex);
    query.bindValue(":salt", cipher_->seal(saltHex, "recovery_salt", static_cast<quint64>(userId)));
    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    return writeUserRow(guard.db(), query, userId, "storeRecoveryKey") > 0;
}

bool UserDatabase::hasRecoveryKey(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL").arg(userColumns()));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // Unread, or without its seal, it is taken as there: nothing is asked of
    // the client on a failed read.
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) return true;
    return !query.value("recovery_public_key").isNull();
}

namespace {
    /** @brief A random wipe mark: 16 bytes as 32 hex characters. */
    QString newWipeMark() {
        unsigned char raw[16];
        randombytes_buf(raw, sizeof(raw));
        const QString mark = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(raw), sizeof(raw)).toHex());
        sodium_memzero(raw, sizeof(raw));
        return mark;
    }

    bool isWipeMark(const QString& text) {
        static const QRegularExpression shape(QStringLiteral("\\A[0-9a-f]{32}\\z"));
        return shape.match(text).hasMatch();
    }

    /**
     * @brief The slot as it is sealed: "kind|own|used|hash".
     *
     * The same length for every slot of one kind of hash, used or not, so
     * what the column holds says nothing by its size.
     */
    QString slotText(char kind, bool own, qint64 usedMs, const QString& hash) {
        return QStringLiteral("%1|%2|%3|%4")
            .arg(QChar::fromLatin1(kind))
            .arg(own ? 1 : 0)
            .arg(std::clamp<qint64>(usedMs, 0, 9999999999999LL), 13, 10, QLatin1Char('0'))
            .arg(hash);
    }
}

UserDatabase::ApoptosisSlot UserDatabase::apoptosisOf(uint64_t userId, bool* ok) {
    if (ok) *ok = false;
    ApoptosisSlot slot;

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    QSqlQuery query(db);
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL").arg(userColumns()));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec() || !query.next()) {
        if (query.lastError().isValid()) qWarning() << "apoptosisOf failed:" << query.lastError().text();
        return slot;
    }

    // A row without its seal is unread: neither its code nor its mark is the server's.
    if (!rowseal::verify(QStringLiteral("users"), query.record())) return slot;

    // A value that does not open, or does not parse, reads as no code: the
    // client then sets one up again, rather than the account keeping one
    // nobody can check.
    const bool sealed = !query.value("apoptosis").isNull();
    const QString text = sealed ? openColumn(query, "apoptosis") : QString();
    const QStringList parts = text.split(QLatin1Char('|'));
    if (parts.size() == 4 && (parts[0] == QLatin1String("c") || parts[0] == QLatin1String("x"))
        && keepsSecret(parts[3])) {
        slot.kind   = parts[0] == QLatin1String("c") ? ApoptosisSlot::Kind::Code : ApoptosisSlot::Kind::Extra;
        slot.own    = parts[1] == QLatin1String("1");
        slot.usedMs = parts[2].toLongLong();
        slot.hash   = parts[3];
    } else if (sealed) {
        qWarning() << "users.apoptosis of" << userId << "is not a slot this server reads; it is taken as empty";
    }

    slot.wipeMark = query.value("wipe_mark").toString();
    query.finish();

    // Accounts from before the column are given their mark the first time it is asked for.
    if (!isWipeMark(slot.wipeMark)) {
        const QString mark = newWipeMark();
        // On a failure the code read above is still returned, unconfirmed:
        // a login that matched it is then refused as busy, not as wrong.
        if (!beginTransaction(db, "apoptosisOf")) {
            slot.wipeMark.clear();
            return slot;
        }
        QSqlQuery give(db);
        give.prepare(QStringLiteral("UPDATE users SET wipe_mark = :mark WHERE user_id = :user_id AND wipe_mark IS NULL"));
        give.bindValue(":mark", mark);
        give.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
        rowseal::Hold hold;
        if (!holdUser(hold, db, userId) || !give.exec() || (give.numRowsAffected() > 0 && !hold.reseal(db))) {
            qWarning() << "apoptosisOf: could not give a wipe mark:" << give.lastError().text();
            db.rollback();
            slot.wipeMark.clear();
            return slot;
        }
        if (!commitTransaction(db, "apoptosisOf")) {
            slot.wipeMark.clear();
            return slot;
        }

        // Another login may have given it one first.
        QSqlQuery again(db);
        again.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id").arg(userColumns()));
        again.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
        if (!again.exec() || !again.next() || !rowseal::verify(QStringLiteral("users"), again.record())
            || !isWipeMark(again.value("wipe_mark").toString())) {
            slot.wipeMark.clear();
            return slot;
        }
        slot.wipeMark = again.value("wipe_mark").toString();
    }

    if (ok) *ok = true;
    return slot;
}

bool UserDatabase::replaceHashedPassword(uint64_t userId, const QString& expected, const QString& replacement) {
    if (userId == 0 || expected.isEmpty() || !synapsys::auth::isKeyedVerifier(replacement)) return false;

    auto guard = acquire();
    QSqlQuery update(guard.db());
    update.prepare(QStringLiteral(
        "UPDATE users SET hashed_password = :replacement WHERE user_id = :user_id AND hashed_password = :expected"));
    update.bindValue(":replacement", replacement);
    update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    update.bindValue(":expected", expected);
    return writeUserRow(guard.db(), update, userId, "replaceHashedPassword") == 1;
}

bool UserDatabase::replaceApoptosisHash(uint64_t userId, const QString& expected, const QString& replacement) {
    if (userId == 0 || expected.isEmpty() || !synapsys::auth::isKeyedVerifier(replacement)) return false;

    bool ok = false;
    const ApoptosisSlot slot = apoptosisOf(userId, &ok);
    if (!ok || slot.kind == ApoptosisSlot::Kind::None || slot.hash != expected) return false;

    auto guard = acquire();
    QSqlQuery update(guard.db());
    update.prepare(QStringLiteral("UPDATE users SET apoptosis = :slot WHERE user_id = :user_id AND is_active = 1"));
    const char kind = slot.kind == ApoptosisSlot::Kind::Code ? 'c' : 'x';
    update.bindValue(":slot", cipher_->seal(slotText(kind, slot.own, slot.usedMs, replacement), "apoptosis", static_cast<quint64>(userId)));
    update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    return writeUserRow(guard.db(), update, userId, "replaceApoptosisHash") == 1;
}

bool UserDatabase::setApoptosisCode(uint64_t userId, const QString& hash, bool own) {
    if (!keepsSecret(hash)) return false;

    auto guard = acquire();
    QSqlQuery update(guard.db());
    update.prepare(QStringLiteral("UPDATE users SET apoptosis = :slot WHERE user_id = :user_id AND is_active = 1"));
    update.bindValue(":slot", cipher_->seal(slotText('c', own, 0, hash), "apoptosis", static_cast<quint64>(userId)));
    update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    return writeUserRow(guard.db(), update, userId, "setApoptosisCode") == 1;
}

bool UserDatabase::setFirstApoptosisCode(uint64_t userId, const QString& hash, bool own) {
    if (!keepsSecret(hash)) return false;

    auto guard = acquire();
    QSqlQuery update(guard.db());
    update.prepare(QStringLiteral(
        "UPDATE users SET apoptosis = :slot WHERE user_id = :user_id AND is_active = 1 AND apoptosis IS NULL"));
    update.bindValue(":slot", cipher_->seal(slotText('c', own, 0, hash), "apoptosis", static_cast<quint64>(userId)));
    update.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    return writeUserRow(guard.db(), update, userId, "setFirstApoptosisCode") == 1;
}

bool UserDatabase::removeApoptosisExtra(uint64_t userId) {
    // Read and cleared in one transaction, so a code set meanwhile is never the one removed.
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "removeApoptosisExtra")) return false;

    QSqlQuery query(db);
    query.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id FOR UPDATE").arg(userColumns()));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record())
        || query.value("apoptosis").isNull()
        || !openColumn(query, "apoptosis").startsWith(QLatin1String("x|"))) {
        db.rollback();
        return false;
    }
    query.finish();

    QSqlQuery clear(db);
    clear.prepare(QStringLiteral("UPDATE users SET apoptosis = NULL WHERE user_id = :user_id"));
    clear.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    rowseal::Hold hold;
    if (!holdUser(hold, db, userId) || !clear.exec() || (clear.numRowsAffected() > 0 && !hold.reseal(db))) {
        qWarning() << "removeApoptosisExtra failed:" << clear.lastError().text();
        db.rollback();
        return false;
    }
    return commitTransaction(db, "removeApoptosisExtra");
}

bool UserDatabase::eraseAccountData(uint64_t userId, const ErasedProfile& profile) {
    if (userId == 0 || !isWipeMark(profile.wipeMark) || !keepsSecret(profile.extraHash))
        return false;

    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, userId };

    // What the log's details say of it, before the transaction and apart from
    // it; see forgetNamedInAuditDetails(). Done again by a retry if the
    // rest fails.
    if (!forgetNamedInAuditDetails(userId)) return false;

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "eraseAccountData")) return false;

    const QVariant id = QVariant::fromValue<quint64>(userId);
    const auto run = [&db, &id](const char* sql) {
        QSqlQuery query(db);
        query.prepare(QString::fromLatin1(sql));
        query.bindValue(":user_id", id);
        if (query.exec()) return true;
        qWarning() << "eraseAccountData:" << query.lastError().text();
        return false;
    };

    // A sealed table's rows go through deleteRows, which tells the anchor of each first.
    const QVariantMap byUser{ { QStringLiteral(":user_id"), id } };
    const auto drop = [&db](const char* table, const char* where, const QVariantMap& binds) {
        if (rowseal::deleteRows(db, QString::fromLatin1(table), QString::fromLatin1(where), binds)) return true;
        qWarning() << "eraseAccountData: rows of" << table << "were not deleted";
        return false;
    };

    // The code that was typed must still be the account's: one set meanwhile
    // from another session stays, and only the data goes.
    bool replaceSlot = false;
    {
        QSqlQuery current(db);
        current.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id FOR UPDATE").arg(userColumns()));
        current.bindValue(":user_id", id);
        // A row without its seal is not wiped into a fresh one: that would seal what someone else wrote.
        if (!current.exec() || !current.next() || !rowseal::verify(QStringLiteral("users"), current.record())) {
            db.rollback();
            return false;
        }
        const QString text = current.value("apoptosis").isNull() ? QString() : openColumn(current, "apoptosis");
        replaceSlot = text.startsWith(QLatin1String("c|")) && text.endsWith(QLatin1Char('|') + profile.extraHash);
    }

    // Its DM keys, its device list and everything waiting to or from it, its
    // sync log, the codes' wraps, the keyring wrap and admit tokens, its
    // conversations (on linked servers' people too), its blocks of others and
    // every device's way back in without the password; its requests setting
    // back to the default. The files its log kept were let go of with its
    // others (AttachmentDatabase::purgeOwner()).
    const bool cleared =
           drop("dm_code_wraps", "user_id = :user_id", byUser)
        && drop("dm_keyring_wrap", "user_id = :user_id", byUser)
        && drop("dm_admit_tokens", "user_id = :user_id", byUser)
        && drop("sync_log_pins", "user_id = :user_id", byUser)
        && drop("sync_log", "user_id = :user_id", byUser)
        && drop("sync_log_state", "user_id = :user_id", byUser)
        && drop("dm_device_lists", "user_id = :user_id", byUser)
        && drop("dm_devices", "user_id = :user_id", byUser)
        && drop("dm_signed_prekeys", "user_id = :user_id", byUser)
        && run("DELETE FROM dm_one_time_prekeys WHERE user_id = :user_id")
        && run("DELETE FROM dm_control_mailbox WHERE to_user_id = :user_id OR from_user_id = :user_id")
        && run("DELETE FROM dm_message_mailbox WHERE to_user_id = :user_id OR from_user_id = :user_id")
        && drop("dm_sessions", "user_lo = :user_id OR user_hi = :user_id", byUser)
        && drop("user_blocks", "blocker_id = :user_id", byUser)
        // Its conversations with people on linked servers, its sends to them waiting for an answer, its blocks of them
        // and the profiles it sent there: as a deletion's cascade takes them.
        && drop("dm_remote_sessions", "local_user_id = :user_id", byUser)
        && drop("plexus_dm_sent", "from_user_id = :user_id", byUser)
        && drop("plexus_member_blocks", "local_user_id = :user_id", byUser)
        && drop("plexus_profile_sent", "user_id = :user_id", byUser)
        // The hubs on linked servers it joined.
        && drop("plexus_hub_members", "user_id = :user_id", byUser)
        && drop("resume_chains", "user_id = :user_id AND chain_id <> :keep",
                { { QStringLiteral(":user_id"), id }, { QStringLiteral(":keep"), profile.keepChain } });
    if (!cleared || !forgetInAuditLog(db, userId)) {
        db.rollback();
        return false;
    }

    // The profile a new account has, and the used code as an extra sign-in.
    QSqlQuery update(db);
    update.prepare(QStringLiteral(R"SQL(
        UPDATE users
        SET profile_picture = :picture,
            profile_picture_hash = :picture_hash,
            banner = NULL,
            banner_hash = NULL,
            bio = NULL,
            custom_status = NULL,
            display_name = NULL,
            presence = 0,
            dm_public_key = NULL,
            dm_sign_public_key = NULL,
            dm_mailbox_on = 1,
            plexus_requests = 'linked',
            plexus_profile = 'everyone',
            codes_writer = NULL,
            %1
            wipe_mark = :mark
        WHERE user_id = :user_id
    )SQL").arg(replaceSlot ? QStringLiteral("apoptosis = :slot,") : QString()));
    update.bindValue(":picture", profile.avatarBase64);
    update.bindValue(":picture_hash", User::avatarHashOf(profile.avatarBase64));
    if (replaceSlot)
        update.bindValue(":slot", cipher_->seal(slotText('x', profile.own, profile.usedMs, profile.extraHash), "apoptosis", userId));
    update.bindValue(":mark", profile.wipeMark);
    update.bindValue(":user_id", id);
    rowseal::Hold hold;
    if (!holdUser(hold, db, userId) || !update.exec() || update.numRowsAffected() != 1 || !hold.reseal(db)) {
        qWarning() << "eraseAccountData: the profile could not be reset:" << update.lastError().text();
        db.rollback();
        return false;
    }

    return commitTransaction(db, "eraseAccountData");
}

QString UserDatabase::getRecoveryKey(
    const QString &accountId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
        LIMIT 1
    )SQL").arg(userColumns()));

    query.bindValue(":account_id", accountId);

    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return {};

    return query.value("recovery_public_key").toString();
}

bool UserDatabase::reactivateUser(qint64 userId) {
    // Whatever happens below, the account is read again when next wanted.
    const MemberWrite touched{ *this, static_cast<uint64_t>(userId) };

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET is_active = 1
        WHERE user_id = :user_id
          AND is_active = 0
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<qint64>(userId)
    );

    return writeUserRow(guard.db(), query, static_cast<quint64>(userId), "reactivateUser") > 0;
}

User UserDatabase::getUserAnyStatus(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL").arg(userColumns(QStringLiteral("profile_picture"))));

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    User user;

    if (!query.exec()) {
        qWarning() << "getUserAnyStatus failed:"
                << query.lastError().text();
        return user;
    }

    if (!query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return user;

    QStringList backupCodes;

    const QJsonDocument codesDoc =
            QJsonDocument::fromJson(
                query.value("backup_codes").toString().toUtf8()
            );

    if (codesDoc.isArray()) {
        for (const QJsonValue &value: codesDoc.array())
            backupCodes << value.toString();
    }

    user = User(
        query.value("user_id").toLongLong(),
        openColumn(query, "username"),
        query.value("account_id").toString(),
        intactPicture(query),
        query.value("hashed_password").toString(),
        QString(),
        QDateTime::fromString(
            query.value("created_at").toString(),
            Qt::ISODate
        ),
        query.value("is_active").toBool(),
        backupCodes
    );

    user.setBio(openColumn(query, "bio"));
    user.setCustomStatus(openColumn(query, "custom_status"));
    user.setDisplayName(openColumn(query, "display_name"));
    user.setBannerHash(query.value("banner_hash").toString());
    user.setMustChangePassword(query.value("must_change_password").toBool());
    user.setLoginSalt(query.value("login_salt").toString());

    return user;
}

// ---------------------------------------------------------------------------
// DM identity / prekeys
// ---------------------------------------------------------------------------

bool UserDatabase::upsertSignedPrekey(
    uint64_t userId,
    const QString &deviceId,
    qint64 keyId,
    const QString &pubKeyHex,
    const QString &sigHex,
    qint64 createdAtMs) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    QSqlQuery query(db);

    // ON DUPLICATE KEY UPDATE is atomic at the row level.
    query.prepare(R"SQL(
        INSERT INTO dm_signed_prekeys (
            user_id,
            device_id,
            current_key_id,
            current_public_key,
            current_signature,
            current_created_at
        )
        VALUES (
            :user_id,
            :device_id,
            :key_id,
            :pubkey,
            :sig,
            :created_at
        )
        ON DUPLICATE KEY UPDATE
            previous_key_id = current_key_id,
            previous_public_key = current_public_key,
            previous_signature = current_signature,
            previous_created_at = current_created_at,

            current_key_id = :new_key_id,
            current_public_key = :new_pubkey,
            current_signature = :new_sig,
            current_created_at = :new_created_at
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    query.bindValue(":device_id", deviceId);
    query.bindValue(":key_id", keyId);
    query.bindValue(":pubkey", pubKeyHex);
    query.bindValue(":sig", sigHex);
    query.bindValue(":created_at", createdAtMs);

    query.bindValue(":new_key_id", keyId);
    query.bindValue(":new_pubkey", pubKeyHex);
    query.bindValue(":new_sig", sigHex);
    query.bindValue(":new_created_at", createdAtMs);

    // Read committed: the hold below finds no row on a first upload, and under
    // repeatable read its locking read of nothing would lock the gap, so two
    // first uploads at once would deadlock on their inserts.
    QSqlQuery isolation(db);
    if (!isolation.exec(QStringLiteral("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))) {
        qWarning() << "upsertSignedPrekey failed:" << isolation.lastError().text();
        return false;
    }
    if (!beginTransaction(db, "upsertSignedPrekey"))
        return false;

    // The row it replaces, if any: its previous_* columns are carried over unchecked.
    const QString row = QStringLiteral("user_id = :seal_user AND device_id = :seal_device");
    const QVariantMap binds{ { QStringLiteral(":seal_user"), QVariant::fromValue<quint64>(userId) },
                             { QStringLiteral(":seal_device"), deviceId } };
    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("dm_signed_prekeys"), row, binds)) {
        db.rollback();
        return false;
    }

    if (!query.exec()) {
        qWarning() << "upsertSignedPrekey failed:"
                << query.lastError().text();
        db.rollback();
        return false;
    }

    // 1 for a new row, 2 for one replaced, 0 for the same key sent again.
    if (query.numRowsAffected() > 0 && !resealUpsert(db, hold, QStringLiteral("dm_signed_prekeys"), row, binds)) {
        db.rollback();
        return false;
    }

    return commitTransaction(db, "upsertSignedPrekey");
}

bool UserDatabase::insertOneTimePrekeys(
    uint64_t userId,
    const QString &deviceId,
    const QVector<QPair<qint64, QString> > &keys) {
    if (keys.isEmpty())
        return true;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "insertOneTimePrekeys"))
        return false;

    QSqlQuery query(db);

    // INSERT IGNORE, so retrying the same batch succeeds without a SELECT.
    query.prepare(R"SQL(
        INSERT IGNORE INTO dm_one_time_prekeys (
            user_id,
            device_id,
            key_id,
            public_key
        )
        VALUES (
            :user_id,
            :device_id,
            :key_id,
            :pubkey
        )
    )SQL");

    for (const auto &[keyId, pubKeyHex]: keys) {
        query.bindValue(
            ":user_id",
            QVariant::fromValue<quint64>(userId)
        );
        query.bindValue(":device_id", deviceId);
        query.bindValue(":key_id", keyId);
        query.bindValue(":pubkey", pubKeyHex);

        if (!query.exec()) {
            qWarning()
                    << "insertOneTimePrekeys failed:"
                    << query.lastError().text();

            db.rollback();
            return false;
        }
    }

    return commitTransaction(db, "insertOneTimePrekeys");
}

bool UserDatabase::deleteOneTimePrekeys(uint64_t userId, const QString &deviceId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        DELETE FROM dm_one_time_prekeys
        WHERE user_id = :user_id
          AND device_id = :device_id
    )SQL");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    query.bindValue(":device_id", deviceId);

    if (!query.exec()) {
        qWarning() << "deleteOneTimePrekeys failed:" << query.lastError().text();
        return false;
    }
    return true;
}

int UserDatabase::countOneTimePrekeys(uint64_t userId, const QString &deviceId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT COUNT(*)
        FROM dm_one_time_prekeys
        WHERE user_id = :user_id
          AND device_id = :device_id
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );
    query.bindValue(":device_id", deviceId);

    if (!query.exec() || !query.next())
        return 0;

    return query.value(0).toInt();
}

UserDatabase::DmIdentityKeys UserDatabase::getDmIdentityKeys(
    uint64_t targetUserId) {
    DmIdentityKeys result;

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        LIMIT 1
    )SQL").arg(userColumns()));

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(targetUserId)
    );

    // Keys in a row without its seal are not ones the account gave.
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return result;

    result.dhPublicKey = query.value("dm_public_key").toString();
    result.signPublicKey = query.value("dm_sign_public_key").toString();

    result.found =
            !result.dhPublicKey.isEmpty() &&
            !result.signPublicKey.isEmpty();

    return result;
}

UserDatabase::DmBundles UserDatabase::fetchDmBundles(uint64_t targetUserId, const QStringList &deviceIds, bool withOpk) {
    DmBundles result;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "fetchDmBundles"))
        return result;

    // Read here rather than via getDmIdentityKeys(), which would take a
    // second connection and break the atomicity of the bundle.
    QSqlQuery idQuery(db);
    idQuery.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        LIMIT 1
    )SQL").arg(userColumns()));
    idQuery.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));

    // Keys in a row without its seal are not ones the account gave: no bundle.
    if (!idQuery.exec() || !idQuery.next() || !rowseal::verify(QStringLiteral("users"), idQuery.record())) {
        db.rollback();
        return result;
    }

    result.dhPublicKey = idQuery.value("dm_public_key").toString();
    result.signPublicKey = idQuery.value("dm_sign_public_key").toString();
    idQuery.finish();

    if (result.dhPublicKey.isEmpty() || result.signPublicKey.isEmpty()) {
        db.rollback();
        return result;
    }

    // Every device's signed prekey in one read: at most MAX_DEVICES rows.
    QSqlQuery spkQuery(db);
    spkQuery.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM dm_signed_prekeys
        WHERE user_id = :user_id
    )SQL").arg(rowseal::selectList(QStringLiteral("dm_signed_prekeys"))));
    spkQuery.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));

    if (!spkQuery.exec()) {
        qWarning() << "fetchDmBundles: signed prekey read failed:" << spkQuery.lastError().text();
        db.rollback();
        return result;
    }

    QHash<QString, DmDevicePrekeys> byDevice;
    while (spkQuery.next()) {
        // A row without its seal is a key the device never gave: as if there were none.
        if (!rowseal::verify(QStringLiteral("dm_signed_prekeys"), spkQuery.record())
            || spkQuery.value("current_public_key").isNull())
            continue;

        DmDevicePrekeys device;
        device.deviceId = spkQuery.value("device_id").toString();
        device.spkKeyId = spkQuery.value("current_key_id").toLongLong();
        device.spkPublicKey = spkQuery.value("current_public_key").toString();
        device.spkSignature = spkQuery.value("current_signature").toString();
        byDevice.insert(device.deviceId, device);
    }
    spkQuery.finish();

    // Picks one one-time prekey of a device and locks it until it is deleted.
    QSqlQuery opkSelect(db);
    opkSelect.prepare(R"SQL(
        SELECT key_id, public_key
        FROM dm_one_time_prekeys
        WHERE user_id = :user_id
          AND device_id = :device_id
        ORDER BY key_id ASC
        LIMIT 1
        FOR UPDATE
    )SQL");

    QSqlQuery opkDelete(db);
    opkDelete.prepare(R"SQL(
        DELETE FROM dm_one_time_prekeys
        WHERE user_id = :user_id
          AND device_id = :device_id
          AND key_id = :key_id
    )SQL");

    for (const QString &deviceId : deviceIds) {
        auto it = byDevice.find(deviceId);
        if (it == byDevice.end()) continue;
        DmDevicePrekeys device = *it;

        if (withOpk) {
            opkSelect.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
            opkSelect.bindValue(":device_id", deviceId);
            if (!opkSelect.exec()) {
                qWarning() << "fetchDmBundles: OPK select failed:" << opkSelect.lastError().text();
                db.rollback();
                return DmBundles{};
            }

            if (opkSelect.next()) {
                const qint64 keyId = opkSelect.value("key_id").toLongLong();
                const QString publicKey = opkSelect.value("public_key").toString();
                opkSelect.finish();

                opkDelete.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
                opkDelete.bindValue(":device_id", deviceId);
                opkDelete.bindValue(":key_id", keyId);
                if (!opkDelete.exec() || opkDelete.numRowsAffected() != 1) {
                    qWarning() << "fetchDmBundles: OPK delete failed:" << opkDelete.lastError().text();
                    db.rollback();
                    return DmBundles{};
                }

                device.hasOpk = true;
                device.opkKeyId = keyId;
                device.opkPublicKey = publicKey;
            } else {
                opkSelect.finish();
            }
        }

        result.devices.push_back(device);
    }

    if (!commitTransaction(db, "fetchDmBundles"))
        return DmBundles{};

    result.found = true;
    return result;
}

// ---------------------------------------------------------------------------
// Linked devices
// ---------------------------------------------------------------------------

namespace {
    /**
     * @brief "(:prefix0, :prefix1, ...)" for an IN over @p values, each bound into @p binds.
     *
     * The values are device ids, checked before they reach here; bound
     * anyway, never written into the statement.
     */
    QString inList(const QString &prefix, const QStringList &values, QVariantMap *binds) {
        QStringList names;
        for (qsizetype i = 0; i < values.size(); ++i) {
            const QString name = QStringLiteral(":%1%2").arg(prefix).arg(i);
            names << name;
            binds->insert(name, values[i]);
        }
        return QStringLiteral("(") + names.join(QStringLiteral(", ")) + QStringLiteral(")");
    }

    /** @brief Runs @p sql with @p binds on @p db, which is in a transaction. */
    bool runBound(QSqlDatabase &db, const QString &sql, const QVariantMap &binds, const char *operation) {
        QSqlQuery query(db);
        query.prepare(sql);
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) query.bindValue(it.key(), it.value());
        if (query.exec()) return true;
        qWarning() << operation << "failed:" << query.lastError().text();
        return false;
    }

    /** @brief The device ids a list row holds, or nothing if they are not a sorted array of ids. */
    std::optional<QStringList> devicesOfRow(const QString &json) {
        const QJsonDocument doc = QJsonDocument::fromJson(json.toLatin1());
        if (!doc.isArray()) return std::nullopt;

        QStringList out;
        for (const QJsonValue &v : doc.array()) {
            const QString id = v.toString();
            if (id.size() != 32) return std::nullopt;
            out << id;
        }
        return out;
    }
}

UserDatabase::DeviceList UserDatabase::deviceList(uint64_t userId, bool withReachable) {
    DeviceList result;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QSqlQuery query(db);
    query.prepare(QStringLiteral("SELECT %1 FROM dm_device_lists WHERE user_id = :user_id LIMIT 1")
                      .arg(rowseal::selectList(QStringLiteral("dm_device_lists"))));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // A list without its seal is not one the account published: none at all.
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("dm_device_lists"), query.record()))
        return result;

    const auto devices = devicesOfRow(query.value("devices").toString());
    if (!devices) return result;

    result.version = query.value("version").toUInt();
    result.devices = *devices;
    result.signature = query.value("signature").toString();
    result.found = true;
    query.finish();

    if (!withReachable) return result;

    // Which of them a message can reach: those with a signed prekey on file.
    QSqlQuery spk(db);
    spk.prepare(QStringLiteral("SELECT %1 FROM dm_signed_prekeys WHERE user_id = :user_id")
                    .arg(rowseal::selectList(QStringLiteral("dm_signed_prekeys"))));
    spk.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!spk.exec()) {
        qWarning() << "deviceList: signed prekeys could not be read:" << spk.lastError().text();
        return result;
    }

    while (spk.next()) {
        if (!rowseal::verify(QStringLiteral("dm_signed_prekeys"), spk.record()) || spk.value("current_public_key").isNull())
            continue;
        const QString id = spk.value("device_id").toString();
        if (result.devices.contains(id)) result.reachable << id;
    }
    result.reachable.sort();
    return result;
}

UserDatabase::ListWrite UserDatabase::storeDeviceList(uint64_t userId, quint32 expectedVersion, quint32 version,
                                                      const QStringList &devices, const QString &signatureB64,
                                                      const QStringList &removed, const QByteArray *admitHash,
                                                      bool *codesCleared) {
    // First lists of several accounts at once can lose a deadlock on the gap their locking reads take.
    return triedThrice(ListWrite::Failed, [&] {
        return storeDeviceListOnce(userId, expectedVersion, version, devices, signatureB64, removed, admitHash, codesCleared);
    });
}

UserDatabase::ListWrite UserDatabase::storeDeviceListOnce(uint64_t userId, quint32 expectedVersion, quint32 version,
                                                          const QStringList &devices, const QString &signatureB64,
                                                          const QStringList &removed, const QByteArray *admitHash,
                                                          bool *codesCleared) {
    if (codesCleared) *codesCleared = false;
    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "storeDeviceList")) return ListWrite::Failed;

    const QVariant user = QVariant::fromValue<quint64>(userId);

    // A list that removes devices takes the account's row first, as the writers of the codes do:
    // a set a removed device writes at the same moment is either here to be cleared, or written
    // after this, when that device is no longer on the list and is refused.
    std::optional<CodeRow> codes;
    if (!removed.isEmpty()) {
        codes = lockedCodeRow(db, userId);
        if (!codes) {
            db.rollback();
            return ListWrite::Failed;
        }
    }

    // What is on file, locked to the commit: two publishes at once are taken
    // one after the other, and the second finds the version moved on.
    QSqlQuery current(db);
    current.prepare(QStringLiteral("SELECT %1 FROM dm_device_lists WHERE user_id = :user_id FOR UPDATE")
                        .arg(rowseal::selectList(QStringLiteral("dm_device_lists"))));
    current.bindValue(":user_id", user);
    if (!current.exec()) {
        qWarning() << "storeDeviceList: the list could not be read:" << current.lastError().text();
        db.rollback();
        return ListWrite::Failed;
    }

    if (current.next()) {
        // A list without its seal is not replaced by one sealed over it.
        if (!rowseal::verify(QStringLiteral("dm_device_lists"), current.record())) {
            db.rollback();
            return ListWrite::Failed;
        }
        if (current.value("version").toUInt() != expectedVersion) {
            db.rollback();
            return ListWrite::Stale;
        }
    } else if (expectedVersion != 0) {
        db.rollback();
        return ListWrite::Stale;
    }
    current.finish();

    // A publish a backup code admitted spends its token with the list it
    // writes: a list that is not stored leaves the token to be used again.
    if (admitHash) {
        const int spent = spendAdmitToken(db, userId, *admitHash);
        if (spent <= 0) {
            db.rollback();
            return spent < 0 ? ListWrite::Failed : ListWrite::NotAdmitted;
        }
    }

    QJsonArray ids;
    for (const QString &id : devices) ids.append(id);

    QSqlQuery write(db);
    write.prepare(R"SQL(
        INSERT INTO dm_device_lists (user_id, version, devices, signature)
        VALUES (:user_id, :version, :devices, :signature)
        ON DUPLICATE KEY UPDATE version = VALUES(version), devices = VALUES(devices), signature = VALUES(signature)
    )SQL");
    write.bindValue(":user_id", user);
    write.bindValue(":version", version);
    write.bindValue(":devices", QString::fromLatin1(QJsonDocument(ids).toJson(QJsonDocument::Compact)));
    write.bindValue(":signature", signatureB64);
    if (!write.exec()) {
        qWarning() << "storeDeviceList failed:" << write.lastError().text();
        db.rollback();
        return ListWrite::Failed;
    }

    // Every sealed column was written, new row or old: sealed whole.
    const QVariantMap byUser{ { QStringLiteral(":seal_user"), user } };
    if (!rowseal::reseal(db, QStringLiteral("dm_device_lists"), QStringLiteral("user_id = :seal_user"), byUser)) {
        db.rollback();
        return ListWrite::Failed;
    }

    // The bookkeeping rows follow the list: those no longer in it go, new ones come.
    QVariantMap keep{ { QStringLiteral(":seal_user"), user } };
    const QString kept = inList(QStringLiteral("keep"), devices, &keep);
    if (!rowseal::deleteRows(db, QStringLiteral("dm_devices"),
                             QStringLiteral("user_id = :seal_user AND device_id NOT IN ") + kept, keep)) {
        db.rollback();
        return ListWrite::Failed;
    }

    QSqlQuery add(db);
    add.prepare(QStringLiteral("INSERT IGNORE INTO dm_devices (user_id, device_id) VALUES (:user_id, :device_id)"));
    for (const QString &id : devices) {
        add.bindValue(":user_id", user);
        add.bindValue(":device_id", id);
        if (!add.exec()) {
            qWarning() << "storeDeviceList: a device row could not be added:" << add.lastError().text();
            db.rollback();
            return ListWrite::Failed;
        }

        // Only a row this wrote is sealed: one there already keeps the seal it had.
        if (add.numRowsAffected() == 1
            && !rowseal::reseal(db, QStringLiteral("dm_devices"), QStringLiteral("user_id = :seal_user AND device_id = :seal_device"),
                                { { QStringLiteral(":seal_user"), user }, { QStringLiteral(":seal_device"), id } })) {
            db.rollback();
            return ListWrite::Failed;
        }
    }

    // Whatever a removed device had here goes with it: its prekeys, what waits
    // for it, and its ways back in without the password.
    if (!removed.isEmpty()) {
        QVariantMap gone{ { QStringLiteral(":user_id"), user } };
        const QString set = inList(QStringLiteral("gone"), removed, &gone);
        const bool cleared =
               rowseal::deleteRows(db, QStringLiteral("dm_signed_prekeys"), QStringLiteral("user_id = :user_id AND device_id IN ") + set, gone)
            && runBound(db, QStringLiteral("DELETE FROM dm_one_time_prekeys WHERE user_id = :user_id AND device_id IN ") + set, gone,
                        "storeDeviceList: one-time prekeys")
            && runBound(db, QStringLiteral("DELETE FROM dm_message_mailbox WHERE to_user_id = :user_id AND to_device_id IN ") + set, gone,
                        "storeDeviceList: messages")
            && runBound(db, QStringLiteral("DELETE FROM dm_control_mailbox WHERE to_user_id = :user_id AND to_device_id IN ") + set, gone,
                        "storeDeviceList: controls")
            && rowseal::deleteRows(db, QStringLiteral("resume_chains"), QStringLiteral("user_id = :user_id AND device_id IN ") + set, gone);
        if (!cleared) {
            db.rollback();
            return ListWrite::Failed;
        }
    }

    // A removed device that wrote the codes may hold them: the set and its wraps go. The keyring
    // wrap stays, for the codes the remaining devices make next.
    const bool clearCodes = codes && codeset::removalClearsCodes(codes->writer, removed);
    if (clearCodes) {
        QSqlQuery clear(db);
        clear.prepare(QStringLiteral("UPDATE users SET backup_codes = :no_codes, codes_writer = NULL WHERE user_id = :user_id"));
        clear.bindValue(":no_codes", codesJson({}));
        clear.bindValue(":user_id", user);

        rowseal::Hold hold;
        if (!holdUser(hold, db, userId) || !clear.exec() || !hold.reseal(db) || !writeCodeWraps(db, userId, QByteArray(), nullptr)) {
            qWarning() << "storeDeviceList: the removed device's codes could not be cleared:" << clear.lastError().text();
            db.rollback();
            return ListWrite::Failed;
        }
    }

    // Its leaf in the key log, last: the log's lock is held to the end of the commit.
    if (!keyLog_) {
        db.rollback();
        return ListWrite::Failed;
    }
    KeyLog::Append leaf(*keyLog_);
    if (!leaf.addDeviceList(db, userId, version, devices, QByteArray::fromBase64(signatureB64.toLatin1())) || !leaf.sealed(db)) {
        db.rollback();
        return ListWrite::Failed;
    }

    if (!commitTransaction(db, "storeDeviceList")) return ListWrite::Failed;
    leaf.committed();
    if (codesCleared) *codesCleared = clearCodes;
    return ListWrite::Stored;
}

bool UserDatabase::resetDevices(uint64_t userId, const QString &dhPubKeyHex, const QString &signPubKeyB64, QStringList *syncPins) {
    if (syncPins) syncPins->clear();
    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "resetDevices")) return false;

    const QVariant user = QVariant::fromValue<quint64>(userId);

    rowseal::Hold hold;
    if (!holdUser(hold, db, userId)) {
        db.rollback();
        return false;
    }

    // The backup codes go with the old keys: whoever had them reaches nothing of the new ones.
    QSqlQuery keys(db);
    keys.prepare(R"SQL(
        UPDATE users
        SET dm_public_key = :dh, dm_sign_public_key = :sign, backup_codes = :no_codes, codes_writer = NULL
        WHERE user_id = :user_id
    )SQL");
    keys.bindValue(":dh", dhPubKeyHex);
    keys.bindValue(":sign", signPubKeyB64);
    keys.bindValue(":no_codes", codesJson({}));
    keys.bindValue(":user_id", user);
    if (!keys.exec() || (keys.numRowsAffected() > 0 && !hold.reseal(db))) {
        qWarning() << "resetDevices: the keys could not be written:" << keys.lastError().text();
        db.rollback();
        return false;
    }

    // The files its sync log kept, for the caller to let go of once this is done: read under the log's
    // state lock, which every write of the log takes first, so no append adds one after this list.
    QStringList pinned;
    {
        QSqlQuery state(db);
        state.prepare(QStringLiteral("SELECT user_id FROM sync_log_state WHERE user_id = :user_id FOR UPDATE"));
        state.bindValue(":user_id", user);
        if (!state.exec()) {
            qWarning() << "resetDevices: the sync log's state could not be locked:" << state.lastError().text();
            db.rollback();
            return false;
        }

        QSqlQuery pins(db);
        pins.prepare(QStringLiteral("SELECT attachment_id FROM sync_log_pins WHERE user_id = :user_id FOR UPDATE"));
        pins.bindValue(":user_id", user);
        if (!pins.exec()) {
            qWarning() << "resetDevices: the sync log's pins could not be read:" << pins.lastError().text();
            db.rollback();
            return false;
        }
        while (pins.next()) pinned << pins.value(0).toString();
    }

    // Everything made under the old keys, for any of its devices, its sync log among it, and
    // the codes' wraps of the old code key with its keyring wrap and any admit token. The list
    // first, then the admit tokens and what follows the list, in storeDeviceList()'s order, so
    // an admitted publish at the same moment waits on this rather than locking it the other way.
    const QVariantMap byUser{ { QStringLiteral(":user_id"), user } };
    const bool cleared =
           rowseal::deleteRows(db, QStringLiteral("dm_device_lists"), QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, kAdmitTokens, QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, QStringLiteral("dm_devices"), QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, QStringLiteral("dm_signed_prekeys"), QStringLiteral("user_id = :user_id"), byUser)
        && runBound(db, QStringLiteral("DELETE FROM dm_one_time_prekeys WHERE user_id = :user_id"), byUser, "resetDevices: one-time prekeys")
        && runBound(db, QStringLiteral("DELETE FROM dm_message_mailbox WHERE to_user_id = :user_id"), byUser, "resetDevices: messages")
        && runBound(db, QStringLiteral("DELETE FROM dm_control_mailbox WHERE to_user_id = :user_id"), byUser, "resetDevices: controls")
        && rowseal::deleteRows(db, kCodeWraps, QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, kKeyringWrap, QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, QStringLiteral("sync_log_pins"), QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, QStringLiteral("sync_log"), QStringLiteral("user_id = :user_id"), byUser)
        && rowseal::deleteRows(db, QStringLiteral("sync_log_state"), QStringLiteral("user_id = :user_id"), byUser);
    if (!cleared) {
        db.rollback();
        return false;
    }

    // The new keys' leaf in the key log, last: the log's lock is held to the end of the commit.
    if (!keyLog_) {
        db.rollback();
        return false;
    }
    KeyLog::Append leaf(*keyLog_);
    if (!leaf.addIdentity(db, userId, QByteArray::fromHex(dhPubKeyHex.toLatin1()), QByteArray::fromBase64(signPubKeyB64.toLatin1()))
        || !leaf.sealed(db)) {
        db.rollback();
        return false;
    }

    if (!commitTransaction(db, "resetDevices")) return false;
    leaf.committed();
    if (syncPins) *syncPins = pinned;
    return true;
}

UserDatabase::KeyWrite UserDatabase::setFirstDmIdentityKeys(uint64_t userId, const QString &dhPubKeyHex,
                                                            const QString &signPubKeyB64) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "setFirstDmIdentityKeys")) return KeyWrite::Failed;

    const QVariant user = QVariant::fromValue<quint64>(userId);

    // The row locked first: what it holds now is what decides.
    rowseal::Hold hold;
    if (!holdUser(hold, db, userId) || hold.held() == 0) {
        qWarning() << "setFirstDmIdentityKeys: the account's row could not be held:" << db.lastError().text();
        db.rollback();
        return KeyWrite::Failed;
    }

    QSqlQuery current(db);
    current.prepare(R"SQL(
        SELECT dm_public_key, dm_sign_public_key
        FROM users
        WHERE user_id = :user_id
    )SQL");
    current.bindValue(":user_id", user);
    if (!current.exec() || !current.next()) {
        qWarning() << "setFirstDmIdentityKeys: the account's keys could not be read:" << current.lastError().text();
        db.rollback();
        return KeyWrite::Failed;
    }

    const QString dh = current.value(0).toString();
    const QString sign = current.value(1).toString();
    if (!dh.isEmpty() || !sign.isEmpty()) {
        db.rollback();
        return dh.toLower() == dhPubKeyHex && sign == signPubKeyB64 ? KeyWrite::Same : KeyWrite::Exists;
    }

    QSqlQuery keys(db);
    keys.prepare(R"SQL(
        UPDATE users
        SET dm_public_key = :dh, dm_sign_public_key = :sign
        WHERE user_id = :user_id
    )SQL");
    keys.bindValue(":dh", dhPubKeyHex);
    keys.bindValue(":sign", signPubKeyB64);
    keys.bindValue(":user_id", user);
    if (!keys.exec() || !hold.reseal(db)) {
        qWarning() << "setFirstDmIdentityKeys: the keys could not be written:" << keys.lastError().text();
        db.rollback();
        return KeyWrite::Failed;
    }

    // Their leaf in the key log, last: the log's lock is held to the end of the commit.
    if (!keyLog_) {
        db.rollback();
        return KeyWrite::Failed;
    }
    KeyLog::Append leaf(*keyLog_);
    if (!leaf.addIdentity(db, userId, QByteArray::fromHex(dhPubKeyHex.toLatin1()), QByteArray::fromBase64(signPubKeyB64.toLatin1()))
        || !leaf.sealed(db)) {
        qWarning() << "setFirstDmIdentityKeys: the key log's leaf could not be added";
        db.rollback();
        return KeyWrite::Failed;
    }

    if (!commitTransaction(db, "setFirstDmIdentityKeys")) return KeyWrite::Failed;
    leaf.committed();
    return KeyWrite::Stored;
}

void UserDatabase::touchDevice(uint64_t userId, const QString &deviceId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // last_seen is outside the row's seal: nothing to seal again.
    query.prepare(R"SQL(
        UPDATE dm_devices
        SET last_seen = UTC_TIMESTAMP()
        WHERE user_id = :user_id
          AND device_id = :device_id
    )SQL");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    query.bindValue(":device_id", deviceId);
    if (!query.exec()) qWarning() << "touchDevice failed:" << query.lastError().text();
}

QHash<QString, qint64> UserDatabase::deviceLastSeen(uint64_t userId) {
    QHash<QString, qint64> out;

    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1, TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', last_seen) AS seen_s
        FROM dm_devices
        WHERE user_id = :user_id
          AND last_seen IS NOT NULL
    )SQL").arg(rowseal::selectList(QStringLiteral("dm_devices"))));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "deviceLastSeen failed:" << query.lastError().text();
        return out;
    }

    while (query.next())
        if (rowseal::verify(QStringLiteral("dm_devices"), query.record()))
            out.insert(query.value("device_id").toString(), query.value("seen_s").toLongLong() * 1000);
    return out;
}

bool UserDatabase::bindResumeChainDevice(const QString &chain, uint64_t userId, const QString &deviceId) {
    if (chain.isEmpty()) return true;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "bindResumeChainDevice")) return false;

    const QString row = QStringLiteral("chain_id = :seal_chain AND user_id = :seal_user");
    const QVariantMap binds{ { QStringLiteral(":seal_chain"), chain },
                             { QStringLiteral(":seal_user"), QVariant::fromValue<quint64>(userId) } };
    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("resume_chains"), row, binds)) {
        db.rollback();
        return false;
    }

    QSqlQuery update(db);
    update.prepare(QStringLiteral("UPDATE resume_chains SET device_id = :device_id WHERE ") + row);
    update.bindValue(":device_id", deviceId);
    for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) update.bindValue(it.key(), it.value());
    if (!update.exec()) {
        qWarning() << "bindResumeChainDevice failed:" << update.lastError().text();
        db.rollback();
        return false;
    }

    // A chain whose seal did not hold is not sealed with the device in it.
    if (update.numRowsAffected() > 0 && !hold.reseal(db)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "bindResumeChainDevice");
}

QVector<uint64_t> UserDatabase::acceptedDmPeers(uint64_t userId) {
    QVector<uint64_t> out;

    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM dm_sessions
        WHERE (user_lo = :user_id OR user_hi = :user_id)
          AND state = 'accepted'
    )SQL").arg(rowseal::selectList(QStringLiteral("dm_sessions"))));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "acceptedDmPeers failed:" << query.lastError().text();
        return out;
    }

    // A pair without its seal was never accepted here.
    while (query.next()) {
        if (!rowseal::verify(QStringLiteral("dm_sessions"), query.record())) continue;
        const uint64_t lo = query.value("user_lo").toULongLong();
        const uint64_t hi = query.value("user_hi").toULongLong();
        out.push_back(lo == userId ? hi : lo);
    }
    return out;
}

// ---------------------------------------------------------------------------
// DM control mailbox
// ---------------------------------------------------------------------------

quint64 UserDatabase::queueDmControl(
    uint64_t toUserId,
    const QString &toDeviceId,
    uint64_t fromUserId,
    const QString &fromDeviceId,
    const QString &kind,
    const QJsonObject &payload) {
    // What is held is a request, an answer or a small edit; anything larger
    // is not one, and is not stored to be replayed at the recipient later.
    const QString payloadJson = QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact));
    if (payloadJson.size() > kMaxDmControlPayloadBytes) return 0;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "queueDmControl"))
        return 0;

    // A new request from the same device replaces the one before it: the
    // recipient device answers the latest, and the table does not grow by one
    // row per click. An ending likewise: there is one conversation to end;
    // but not one told to the account's own devices, each about another
    // conversation.
    const bool ownEnding = kind == QLatin1String("END") && toUserId == fromUserId;
    if (kind == QLatin1String("REQUEST") || (kind == QLatin1String("END") && !ownEnding)) {
        QSqlQuery supersede(db);
        supersede.prepare(R"SQL(
            DELETE FROM dm_control_mailbox
            WHERE to_user_id = :to
              AND to_device_id = :to_device
              AND from_user_id = :from
              AND from_device_id = :from_device
              AND kind = :kind
        )SQL");
        supersede.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
        supersede.bindValue(":to_device", toDeviceId);
        supersede.bindValue(":from", QVariant::fromValue<quint64>(fromUserId));
        supersede.bindValue(":from_device", fromDeviceId);
        supersede.bindValue(":kind", kind);
        if (!supersede.exec()) {
            db.rollback();
            return 0;
        }
    }

    // Edits are the one kind a single sender can pile up: bounded per sender
    // too, so one partner cannot crowd out everyone else's requests.
    if (kind == QLatin1String("EDIT")) {
        QSqlQuery mine(db);
        mine.prepare(R"SQL(
            SELECT COUNT(*)
            FROM dm_control_mailbox
            WHERE to_user_id = :to
              AND to_device_id = :to_device
              AND from_user_id = :from
              AND kind = :kind
        )SQL");
        mine.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
        mine.bindValue(":to_device", toDeviceId);
        mine.bindValue(":from", QVariant::fromValue<quint64>(fromUserId));
        mine.bindValue(":kind", kind);
        if (!mine.exec() || !mine.next() || mine.value(0).toInt() >= kMaxDmEditsPerSender) {
            db.rollback();
            return 0;
        }
    }

    // Bounded per recipient device, like the message mailbox, in rows and in
    // bytes: everything held is read in one go at its next login.
    QSqlQuery count(db);
    count.prepare(R"SQL(
        SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0)
        FROM dm_control_mailbox
        WHERE to_user_id = :to
          AND to_device_id = :to_device
    )SQL");

    count.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
    count.bindValue(":to_device", toDeviceId);

    if (!count.exec() || !count.next() || count.value(0).toInt() >= kMaxDmControlPerUser
        || count.value(1).toLongLong() + payloadJson.toUtf8().size() > kMaxDmControlBytesPerUser) {
        db.rollback();
        return 0;
    }

    QSqlQuery query(db);

    query.prepare(R"SQL(
        INSERT INTO dm_control_mailbox (
            to_user_id,
            to_device_id,
            from_user_id,
            from_device_id,
            kind,
            payload
        )
        VALUES (
            :to,
            :to_device,
            :from,
            :from_device,
            :kind,
            :payload
        )
    )SQL");

    query.bindValue(":to_device", toDeviceId);
    query.bindValue(":from_device", fromDeviceId);

    query.bindValue(
        ":to",
        QVariant::fromValue<quint64>(toUserId)
    );
    query.bindValue(
        ":from",
        QVariant::fromValue<quint64>(fromUserId)
    );
    query.bindValue(":kind", kind);
    query.bindValue(":payload", payloadJson);

    if (!query.exec()) {
        qWarning() << "queueDmControl failed:"
                << query.lastError().text();
        db.rollback();
        return 0;
    }

    // Read before the commit ends the transaction's hold on the connection.
    const quint64 rowId = query.lastInsertId().toULongLong();

    return commitTransaction(db, "queueDmControl") ? rowId : 0;
}

QVector<UserDatabase::DmControlMessage>
UserDatabase::dmControlPage(uint64_t toUserId, const QString &toDeviceId, quint64 afterId, int maxRows, qint64 maxBytes) {
    QVector<DmControlMessage> result;

    auto guard = acquire();
    QSqlQuery query(guard.db());

    // The (to_user_id, to_device_id, id) index covers the filter and the
    // ordering. The limit is a clamped number written into the statement, as
    // elsewhere here.
    query.prepare(QStringLiteral(R"SQL(
        SELECT id, from_user_id, from_device_id, kind, payload
        FROM dm_control_mailbox
        WHERE to_user_id = :to_user_id
          AND to_device_id = :to_device_id
          AND id > :after
        ORDER BY id ASC
        LIMIT %1
    )SQL").arg(std::clamp(maxRows, 1, 1000)));

    query.bindValue(":to_user_id", QVariant::fromValue<quint64>(toUserId));
    query.bindValue(":to_device_id", toDeviceId);
    query.bindValue(":after", QVariant::fromValue<quint64>(afterId));

    if (!query.exec()) {
        qWarning() << "dmControlPage failed:" << query.lastError().text();
        return result;
    }

    qint64 bytes = 0;
    while (query.next()) {
        const QString payload = query.value("payload").toString();

        // Always one row, so a row bigger than the page still goes out.
        if (!result.isEmpty() && bytes + payload.size() > maxBytes) break;
        bytes += payload.size();

        DmControlMessage message;
        message.id = query.value("id").toULongLong();
        message.fromUserId = query.value("from_user_id").toULongLong();
        message.fromDeviceId = query.value("from_device_id").toString();
        message.kind = query.value("kind").toString();
        message.payload = QJsonDocument::fromJson(payload.toUtf8()).object();

        result.push_back(std::move(message));
    }

    return result;
}

bool UserDatabase::acknowledgeDmMailbox(uint64_t userId, const QString &deviceId, quint64 messagesUpTo, quint64 controlsUpTo) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    // Only this device's own rows, whatever number it names.
    const auto remove = [&](const char *sql, quint64 upTo) {
        if (upTo == 0) return true;

        QSqlQuery query(db);
        query.prepare(sql);
        query.bindValue(":to_user_id", QVariant::fromValue<quint64>(userId));
        query.bindValue(":to_device_id", deviceId);
        query.bindValue(":up_to", QVariant::fromValue<quint64>(upTo));
        if (query.exec()) return true;

        qWarning() << "acknowledgeDmMailbox failed:" << query.lastError().text();
        return false;
    };

    const bool messagesDone = remove("DELETE FROM dm_message_mailbox WHERE to_user_id = :to_user_id "
                                     "AND to_device_id = :to_device_id AND id <= :up_to", messagesUpTo);
    const bool controlsDone = remove("DELETE FROM dm_control_mailbox WHERE to_user_id = :to_user_id "
                                     "AND to_device_id = :to_device_id AND id <= :up_to", controlsUpTo);
    return messagesDone && controlsDone;
}

// ---------------------------------------------------------------------------
// DM mailbox preference
// ---------------------------------------------------------------------------

QHash<QString, QString> UserDatabase::serverSettings() {
    QHash<QString, QString> out;
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral("SELECT %1 FROM server_settings").arg(rowseal::selectList(QStringLiteral("server_settings"))));
    if (!query.exec()) {
        qWarning() << "serverSettings failed:" << query.lastError().text();
        return out;
    }

    // A setting without its seal is not one the server stored: the default stands in for it.
    while (query.next())
        if (rowseal::verify(QStringLiteral("server_settings"), query.record()))
            out.insert(query.value("name").toString(), query.value("value").toString());
    return out;
}

namespace {
    /** @brief Seals the setting @p name again after a write to it, in the write's transaction. */
    bool resealSetting(QSqlDatabase& db, const QString& name) {
        return rowseal::reseal(db, QStringLiteral("server_settings"), QStringLiteral("name = :seal_name"),
                               { { QStringLiteral(":seal_name"), name } });
    }
}

bool UserDatabase::storeServerSetting(const QString& name, const QString& value) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "storeServerSetting")) return false;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO server_settings (name, value) VALUES (:name, :value)
        ON DUPLICATE KEY UPDATE value = VALUES(value)
    )SQL");

    query.bindValue(":name", name);
    query.bindValue(":value", value);

    if (!query.exec()) {
        qWarning() << "storeServerSetting failed:" << query.lastError().text();
        db.rollback();
        return false;
    }

    // The value is the row's one sealed column besides its key: sealed whole.
    if (query.numRowsAffected() > 0 && !resealSetting(db, name)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "storeServerSetting");
}

std::optional<UserDatabase::ServerProfileRow> UserDatabase::serverProfile() {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    // The icons are in the seal with the rest: there is no hash column to stand in for them.
    query.prepare(QStringLiteral("SELECT %1 FROM server_profile WHERE id = 1")
                      .arg(rowseal::selectList(QStringLiteral("server_profile"))));
    if (!query.exec()) {
        qWarning() << "serverProfile failed:" << query.lastError().text();
        return std::nullopt;
    }
    // A row without its seal reads as none: the server's defaults stand in for it.
    if (!query.next() || !rowseal::verify(QStringLiteral("server_profile"), query.record())) return std::nullopt;

    ServerProfileRow row;
    row.name = query.value("name").toString();
    row.motd = query.value("motd").toString();
    row.icon = query.value("icon").toByteArray();
    row.iconAnimated = query.value("icon_animated").toByteArray();
    return row;
}

bool UserDatabase::storeServerProfile(const ServerProfileRow& profile) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "storeServerProfile")) return false;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO server_profile (id, name, motd, icon, icon_animated) VALUES (1, :name, :motd, :icon, :animated)
        ON DUPLICATE KEY UPDATE name = VALUES(name), motd = VALUES(motd), icon = VALUES(icon), icon_animated = VALUES(icon_animated)
    )SQL");

    query.bindValue(":name", profile.name);
    query.bindValue(":motd", profile.motd);
    query.bindValue(":icon", profile.icon.isEmpty() ? QVariant(QMetaType(QMetaType::QByteArray)) : QVariant(profile.icon));
    query.bindValue(":animated", profile.iconAnimated.isEmpty() ? QVariant(QMetaType(QMetaType::QByteArray)) : QVariant(profile.iconAnimated));

    if (!query.exec()) {
        qWarning() << "storeServerProfile failed:" << query.lastError().text();
        db.rollback();
        return false;
    }

    // Name and message are every sealed column besides the key: sealed whole.
    if (query.numRowsAffected() > 0 && !rowseal::reseal(db, QStringLiteral("server_profile"), QStringLiteral("id = 1"))) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "storeServerProfile");
}

bool UserDatabase::addServerSetting(const QString& name, const QString& value) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "addServerSetting")) return false;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT IGNORE INTO server_settings (name, value) VALUES (:name, :value)
    )SQL");

    query.bindValue(":name", name);
    query.bindValue(":value", value);

    if (!query.exec()) {
        qWarning() << "addServerSetting failed:" << query.lastError().text();
        db.rollback();
        return false;
    }

    // One row when it was not there; none when it was, which is left as it is.
    const bool added = query.numRowsAffected() == 1;
    if (added && !resealSetting(db, name)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "addServerSetting") && added;
}

int UserDatabase::replaceFormerDefaultAvatars(uint64_t ownerId, const QString& ownerPicture) {
    static const QString kDone = QStringLiteral("pass.formerDefaultAvatars");
    if (serverSettings().contains(kDone)) return -1;

    QList<qint64> changed;
    {
        auto guard = acquire();

        // Every account a server gave the default holds the same bytes: one picture read per hash.
        QSqlQuery distinct(guard.db());
        if (!distinct.exec(QStringLiteral(R"SQL(
                SELECT profile_picture_hash, MIN(user_id) FROM users
                WHERE profile_picture_hash IS NOT NULL AND profile_picture_hash <> ''
                GROUP BY profile_picture_hash
            )SQL"))) {
            qWarning() << "replaceFormerDefaultAvatars failed:" << distinct.lastError().text();
            return -1;
        }

        QList<QPair<QString, qint64>> held;
        while (distinct.next()) held.append({ distinct.value(0).toString(), distinct.value(1).toLongLong() });

        QStringList former;
        QSqlQuery one(guard.db());
        one.prepare(QStringLiteral("SELECT profile_picture FROM users WHERE user_id = :id"));
        for (const auto& [hash, userId] : std::as_const(held)) {
            one.bindValue(":id", userId);
            if (one.exec() && one.next() && isFormerDefaultAvatar(one.value(0).toString())) former << hash;
        }

        // Whose they are, so the roster reads them again; the owner's becomes the crown, the rest none.
        const QString ownerHash = User::avatarHashOf(ownerPicture);
        for (const QString& hash : std::as_const(former)) {
            // One hash at a time in a transaction: the accounts that hold it
            // are read, and held, before the writes clear the very hash that
            // finds them; only rows whose seal held are sealed again.
            QSqlDatabase& db = guard.db();
            if (!beginTransaction(db, "replaceFormerDefaultAvatars")) continue;

            rowseal::Hold hold;
            if (!hold.read(db, QStringLiteral("users"), QStringLiteral("profile_picture_hash = :hold_hash"),
                           { { QStringLiteral(":hold_hash"), hash } })) {
                db.rollback();
                continue;
            }

            QSqlQuery who(db);
            who.prepare(QStringLiteral("SELECT user_id FROM users WHERE profile_picture_hash = :hash"));
            who.bindValue(":hash", hash);
            if (!who.exec()) {
                db.rollback();
                continue;
            }
            while (who.next()) changed << who.value(0).toLongLong();
            who.finish();

            const bool crowning = ownerId != 0 && !ownerPicture.isEmpty();

            QSqlQuery clear(db);
            clear.prepare(QStringLiteral(R"SQL(
                UPDATE users SET profile_picture = NULL, profile_picture_hash = NULL
                WHERE profile_picture_hash = :hash AND user_id <> :owner
            )SQL"));
            clear.bindValue(":hash", hash);
            clear.bindValue(":owner", static_cast<qint64>(ownerId));
            bool written = clear.exec();
            if (!written) qWarning() << "replaceFormerDefaultAvatars failed:" << clear.lastError().text();

            if (written && crowning) {
                QSqlQuery crown(db);
                crown.prepare(QStringLiteral(R"SQL(
                    UPDATE users SET profile_picture = :picture, profile_picture_hash = :picture_hash
                    WHERE profile_picture_hash = :hash AND user_id = :owner
                )SQL"));
                crown.bindValue(":picture", ownerPicture);
                crown.bindValue(":picture_hash", ownerHash);
                crown.bindValue(":hash", hash);
                crown.bindValue(":owner", static_cast<qint64>(ownerId));
                written = crown.exec();
                if (!written) qWarning() << "replaceFormerDefaultAvatars failed:" << crown.lastError().text();
            }

            if (!written || !hold.reseal(db)) {
                db.rollback();
                continue;
            }
            commitTransaction(db, "replaceFormerDefaultAvatars");
        }
    }

    for (qint64 userId : std::as_const(changed)) memberChanged(static_cast<uint64_t>(userId));
    addServerSetting(kDone, QStringLiteral("1"));
    return static_cast<int>(changed.size());
}

namespace {
    using synapsys::model::expressions::Expression;
    using synapsys::model::expressions::Kind;

    Expression expressionFrom(const QSqlQuery& q) {
        Expression e;
        e.id = q.value("expression_id").toULongLong();
        e.kind = q.value("kind").toInt() == 1 ? Kind::Sticker : Kind::Emoji;
        e.animated = q.value("animated").toBool();
        e.name = q.value("name").toString();
        e.hash = q.value("image_hash").toString();
        e.createdBy = q.value("created_by").isNull() ? 0 : q.value("created_by").toULongLong();
        return e;
    }

    /** @brief Seals one expression again after a write to it, in the write's transaction. */
    bool resealExpression(QSqlDatabase& db, quint64 id) {
        return rowseal::reseal(db, QStringLiteral("expressions"), QStringLiteral("expression_id = :seal_id"),
                               { { QStringLiteral(":seal_id"), QVariant::fromValue<quint64>(id) } });
    }

    /** @brief An expression's sealed columns and created_by, which the database clears by itself. */
    QString expressionColumns() {
        return rowseal::selectList(QStringLiteral("expressions")) + QStringLiteral(", created_by");
    }

    /** @brief Reads expression @p id into @p read; false if it is not there or not sealed. */
    bool readExpression(QSqlQuery& read, quint64 id, bool* failed) {
        read.prepare(QStringLiteral("SELECT %1 FROM expressions WHERE expression_id = :id").arg(expressionColumns()));
        read.bindValue(":id", QVariant::fromValue<quint64>(id));
        *failed = !read.exec();
        return !*failed && read.next() && rowseal::verify(QStringLiteral("expressions"), read.record());
    }

    /** @brief A write refused by a unique key: here, a name already taken. */
    bool duplicate(const QSqlQuery& q) { return q.lastError().nativeErrorCode() == QLatin1String("1062"); }
}

std::vector<Expression> UserDatabase::expressions() {
    std::vector<Expression> out;
    auto guard = acquire();
    QSqlQuery query(guard.db());
    // created_by is not sealed (the database clears it when its account
    // goes), so it is read beside the sealed columns.
    query.prepare(QStringLiteral("SELECT %1, created_by FROM expressions ORDER BY expression_id")
                      .arg(rowseal::selectList(QStringLiteral("expressions"))));
    if (!query.exec()) {
        qWarning() << "expressions failed:" << query.lastError().text();
        return out;
    }

    // One without its seal is not the server's: it is left out.
    while (query.next())
        if (rowseal::verify(QStringLiteral("expressions"), query.record())) out.push_back(expressionFrom(query));
    return out;
}

UserDatabase::ExpressionWrite UserDatabase::addExpression(const Expression& e, const QString& image) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "addExpression")) return ExpressionWrite::Failed;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO expressions (expression_id, kind, animated, name, image, image_hash, created_by)
        VALUES (:id, :kind, :animated, :name, :image, :hash, :by)
    )SQL");

    query.bindValue(":id", QVariant::fromValue<quint64>(e.id));
    query.bindValue(":kind", static_cast<int>(e.kind));
    query.bindValue(":animated", e.animated ? 1 : 0);
    query.bindValue(":name", e.name);
    query.bindValue(":image", image);
    query.bindValue(":hash", e.hash);
    query.bindValue(":by", e.createdBy ? QVariant::fromValue<quint64>(e.createdBy) : QVariant(QMetaType(QMetaType::ULongLong)));

    if (query.exec()) {
        if (!resealExpression(db, e.id)) {
            db.rollback();
            return ExpressionWrite::Failed;
        }
        return commitTransaction(db, "addExpression") ? ExpressionWrite::Done : ExpressionWrite::Failed;
    }
    db.rollback();
    if (duplicate(query)) return ExpressionWrite::NameTaken;
    qWarning() << "addExpression failed:" << query.lastError().text();
    return ExpressionWrite::Failed;
}

UserDatabase::ExpressionWrite UserDatabase::renameExpression(quint64 id, const QString& name, Expression* out) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "renameExpression")) return ExpressionWrite::Failed;

    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("expressions"), QStringLiteral("expression_id = :seal_id"),
                   { { QStringLiteral(":seal_id"), QVariant::fromValue<quint64>(id) } })) {
        db.rollback();
        return ExpressionWrite::Failed;
    }
    // Not there, or not sealed: nothing to rename.
    if (hold.held() == 0) {
        db.rollback();
        return ExpressionWrite::NotFound;
    }

    QSqlQuery update(db);
    update.prepare(QStringLiteral("UPDATE expressions SET name = :name WHERE expression_id = :id"));
    update.bindValue(":name", name);
    update.bindValue(":id", QVariant::fromValue<quint64>(id));

    if (!update.exec()) {
        db.rollback();
        if (duplicate(update)) return ExpressionWrite::NameTaken;
        qWarning() << "renameExpression failed:" << update.lastError().text();
        return ExpressionWrite::Failed;
    }

    if (update.numRowsAffected() > 0 && !hold.reseal(db)) {
        db.rollback();
        return ExpressionWrite::Failed;
    }
    if (!commitTransaction(db, "renameExpression")) return ExpressionWrite::Failed;

    QSqlQuery read(guard.db());
    bool failed = false;
    if (!readExpression(read, id, &failed)) return ExpressionWrite::NotFound;
    if (out) *out = expressionFrom(read);
    return ExpressionWrite::Done;
}

UserDatabase::ExpressionWrite UserDatabase::removeExpression(quint64 id, Expression* out) {
    auto guard = acquire();
    // A row without its seal is not one to report as removed.
    QSqlQuery read(guard.db());
    bool failed = false;
    if (!readExpression(read, id, &failed)) return failed ? ExpressionWrite::Failed : ExpressionWrite::NotFound;
    if (out) *out = expressionFrom(read);

    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "removeExpression")) return ExpressionWrite::Failed;
    int deleted = 0;
    if (!rowseal::deleteRows(db, QStringLiteral("expressions"), QStringLiteral("expression_id = :id"),
                             { { QStringLiteral(":id"), QVariant::fromValue<quint64>(id) } }, &deleted)) {
        qWarning() << "removeExpression failed";
        db.rollback();
        return ExpressionWrite::Failed;
    }
    if (!commitTransaction(db, "removeExpression")) return ExpressionWrite::Failed;

    return deleted > 0 ? ExpressionWrite::Done : ExpressionWrite::NotFound;
}

std::optional<Kind> UserDatabase::expressionKind(quint64 id) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    bool failed = false;
    if (!readExpression(query, id, &failed)) return std::nullopt;
    return query.value("kind").toInt() == 1 ? Kind::Sticker : Kind::Emoji;
}

synapsys::model::Presence UserDatabase::presenceOf(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL").arg(userColumns()));

    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // Unread, or without its seal, it is the one that shows nothing: an
    // invisible account must not come online because a read failed.
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return model::Presence::Invisible;
    return model::presenceFromStored(query.value("presence").toInt());
}

bool UserDatabase::setPresence(uint64_t userId, model::Presence presence) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(R"SQL(
        UPDATE users
        SET presence = :val
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(":val", static_cast<int>(presence));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    return writeUserRow(guard.db(), query, userId, "setPresence") >= 0;
}

bool UserDatabase::setDmMailboxPreference(uint64_t userId, bool enabled) {
    return setUserColumn(userId, "dm_mailbox_on", enabled ? 1 : 0, "setDmMailboxPreference") > 0;
}

bool UserDatabase::getDmMailboxPreference(uint64_t userId) {
    const QVariant on = userColumn(userId, "dm_mailbox_on");
    return !on.isValid() || on.toInt() != 0;
}

bool UserDatabase::plexusRequestsOn(uint64_t userId) {
    // A row without its seal takes no requests: never more open than it was written.
    return userColumn(userId, "plexus_requests").toString() == QLatin1String("linked");
}

bool UserDatabase::setPlexusRequests(uint64_t userId, bool on) {
    // The same value again changes no row, and is no failure.
    return setUserColumn(userId, "plexus_requests", on ? QStringLiteral("linked") : QStringLiteral("off"), "setPlexusRequests") >= 0;
}

bool UserDatabase::plexusProfileShared(uint64_t userId) {
    // A row without its seal shows nothing more than name and picture.
    return userColumn(userId, "plexus_profile").toString() == QLatin1String("everyone");
}

bool UserDatabase::setPlexusProfile(uint64_t userId, bool everyone) {
    return setUserColumn(userId, "plexus_profile", everyone ? QStringLiteral("everyone") : QStringLiteral("nobody"), "setPlexusProfile") >= 0;
}

QVariant UserDatabase::userColumn(uint64_t userId, const char* column) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral("SELECT %1 FROM users WHERE user_id = :user_id LIMIT 1").arg(userColumns()));
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // A row without its seal answers as a missing one.
    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record())) return {};
    return query.value(QLatin1String(column));
}

int UserDatabase::setUserColumn(uint64_t userId, const char* column, const QVariant& value, const char* operation) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral("UPDATE users SET %1 = :val WHERE user_id = :user_id").arg(QLatin1String(column)));
    query.bindValue(":val", value);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    return writeUserRow(guard.db(), query, userId, operation);
}

// ---------------------------------------------------------------------------
// Resume tokens
// ---------------------------------------------------------------------------

namespace {
    using synapsys::auth::kResumeChainBytes;
    using synapsys::auth::kResumeSecretBytes;

    /**
     * What the database keeps of a resume token's secret: a digest under its
     * own domain, so the column is worth nothing as anything else. The secret
     * is random and as long as a key, so no salt and no slow hash are needed.
     */
    QByteArray resumeDigest(const QByteArray& secret) {
        static const QByteArray domain("SynapSYS-resume-v1", 19);   // with its terminating zero

        unsigned char digest[32];
        crypto_generichash_state state;
        crypto_generichash_init(&state, nullptr, 0, sizeof(digest));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(domain.constData()),
                                  static_cast<unsigned long long>(domain.size()));
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(secret.constData()),
                                  static_cast<unsigned long long>(secret.size()));
        crypto_generichash_final(&state, digest, sizeof(digest));

        return QByteArray(reinterpret_cast<const char*>(digest), sizeof(digest)).toHex();
    }

    /** Random bytes, as many as asked for. */
    QByteArray randomBytes(int count) {
        QByteArray bytes(count, Qt::Uninitialized);
        randombytes_buf(bytes.data(), static_cast<size_t>(bytes.size()));
        return bytes;
    }

    /** Whether a stored digest is the presented one, in time that does not depend on where they differ. */
    bool sameDigest(const QByteArray& stored, const QByteArray& presented) {
        return stored.size() == presented.size()
            && sodium_memcmp(stored.constData(), presented.constData(), static_cast<size_t>(presented.size())) == 0;
    }

    /** Seals one chain again after a write to it, in the write's transaction. */
    bool resealResumeChain(QSqlDatabase& db, const QString& chain) {
        return rowseal::reseal(db, QStringLiteral("resume_chains"), QStringLiteral("chain_id = :seal_chain"),
                               { { QStringLiteral(":seal_chain"), chain } });
    }

    /** Ends one chain on a connection that is in a transaction, telling the anchor first. */
    bool deleteResumeChain(QSqlDatabase& db, const QString& chain) {
        if (rowseal::deleteRows(db, QStringLiteral("resume_chains"), QStringLiteral("chain_id = :chain"),
                                { { QStringLiteral(":chain"), chain } }))
            return true;

        qWarning() << "Ending a resume chain failed";
        return false;
    }

    /**
     * Ends the chains @p where matches in a short transaction of its own, for
     * a connection that is in none: the anchor's locking read and the delete
     * together, and the locks gone again at once.
     */
    bool deleteResumeChainsAlone(QSqlDatabase& db, const QString& where, const QVariantMap& binds, const char* operation) {
        if (!beginTransaction(db, operation)) return false;
        if (!rowseal::deleteRows(db, QStringLiteral("resume_chains"), where, binds)) {
            qWarning() << operation << "failed";
            db.rollback();
            return false;
        }
        return commitTransaction(db, operation);
    }
} // namespace

QString UserDatabase::startResumeChain(uint64_t userId, QString& chain, bool viaCode) {
    chain.clear();
    if (!resumesEnabled() || userId == 0) return {};

    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    // Each step in a short transaction of its own, never one around them all.
    // A locking read of the account's chains would hold a gap of the index
    // until commit, and many logins at once would then deadlock on each
    // other's inserts. The cap is kept the next time if two logins of one
    // account cross here.

    // The account's chains past their time go first.
    deleteResumeChainsAlone(db, QStringLiteral("user_id = :user_id AND (used_at <= UTC_TIMESTAMP() - INTERVAL :idle DAY "
                                               "OR created_at <= UTC_TIMESTAMP() - INTERVAL :lifetime DAY)"),
                            { { QStringLiteral(":user_id"), QVariant::fromValue<quint64>(userId) },
                              { QStringLiteral(":idle"), resumeDays_ }, { QStringLiteral(":lifetime"), kMaxResumeDays } },
                            "Clearing an account's expired resume chains");

    // Then the least recently used, until the new one fits under the cap.
    QSqlQuery standing(db);
    standing.prepare(R"SQL(
        SELECT chain_id
        FROM resume_chains
        WHERE user_id = :user_id
        ORDER BY used_at DESC, chain_id
    )SQL");
    standing.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    QStringList surplus;
    if (standing.exec()) {
        for (int kept = 0; standing.next(); ++kept)
            if (kept >= kMaxResumeChains - 1) surplus << standing.value(0).toString();
    } else {
        qWarning() << "Listing an account's resume chains failed:" << standing.lastError().text();
    }
    standing.finish();

    for (const QString& old : surplus)
        deleteResumeChainsAlone(db, QStringLiteral("chain_id = :chain"), { { QStringLiteral(":chain"), old } }, "Ending a surplus resume chain");

    // Tried twice: an insert can still lose a deadlock to another account's
    // housekeeping, and a login is not worth failing over that.
    for (int attempt = 0; attempt < 2; ++attempt) {
        const QString chainId = QString::fromLatin1(randomBytes(kResumeChainBytes).toHex());
        QByteArray secret = randomBytes(kResumeSecretBytes);

        QSqlQuery insert(db);
        insert.prepare(R"SQL(
            INSERT INTO resume_chains (chain_id, user_id, current_hash, created_at, used_at, via_code)
            VALUES (:chain, :user_id, :digest, UTC_TIMESTAMP(), UTC_TIMESTAMP(), :via_code)
        )SQL");
        insert.bindValue(":chain", chainId);
        insert.bindValue(":via_code", viaCode ? 1 : 0);
        insert.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
        insert.bindValue(":digest", QString::fromLatin1(resumeDigest(secret)));

        // The new row and its seal in a transaction of their own: it locks
        // only the row it adds, so none of the deadlocks above come back.
        const bool started = beginTransaction(db, "startResumeChain");
        if (started && insert.exec()) {
            if (!resealResumeChain(db, chainId) || !commitTransaction(db, "startResumeChain")) {
                db.rollback();
                synapsys::auth::detail::wipe(secret);
                continue;
            }
            chain = chainId;
            const QString token = chainId + QString::fromLatin1(secret.toHex());
            synapsys::auth::detail::wipe(secret);
            return token;
        }

        if (started) {
            qWarning() << "Starting a resume chain failed:" << insert.lastError().text();
            db.rollback();
        }
        synapsys::auth::detail::wipe(secret);
    }
    return {};
}

UserDatabase::Resumption UserDatabase::resume(const QString& token) {
    Resumption result;
    if (!resumesEnabled() || !synapsys::auth::isResumeToken(token)) return result;

    const QString chain = token.left(2 * kResumeChainBytes);
    QByteArray secret = QByteArray::fromHex(token.mid(2 * kResumeChainBytes).toLatin1());
    const QByteArray presented = resumeDigest(secret);
    synapsys::auth::detail::wipe(secret);

    // Until a verdict is reached, a failure is the database's, not the token's.
    result.outcome = Resumption::Outcome::Unavailable;

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "resume")) return result;

    // Locked to the end of the transaction: two uses of one chain at once
    // are taken one after the other, and the second sees what the first did.
    QSqlQuery query(db);
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1,
               used_at > UTC_TIMESTAMP() - INTERVAL :idle DAY
                   AND created_at > UTC_TIMESTAMP() - INTERVAL :lifetime DAY AS live
        FROM resume_chains
        WHERE chain_id = :chain
        FOR UPDATE
    )SQL").arg(rowseal::selectList(QStringLiteral("resume_chains"))));
    query.bindValue(":idle", resumeDays_);
    query.bindValue(":lifetime", kMaxResumeDays);
    query.bindValue(":chain", chain);

    if (!query.exec()) {
        qWarning() << "resume failed:" << query.lastError().text();
        db.rollback();
        return result;
    }
    // A chain without its seal is one the server never handed out: refused,
    // and left in place for whoever looks into it.
    if (!query.next() || !rowseal::verify(QStringLiteral("resume_chains"), query.record())) {
        db.rollback();
        result.outcome = Resumption::Outcome::Refused;
        return result;
    }

    const uint64_t userId   = query.value("user_id").toULongLong();
    const QByteArray current = query.value("current_hash").toString().toLatin1();
    const QByteArray next    = query.value("next_hash").toString().toLatin1();
    const bool live          = query.value("live").toInt() == 1;
    const bool viaCode       = query.value("via_code").toInt() == 1;
    query.finish();

    const bool isNext    = !next.isEmpty() && sameDigest(next, presented);
    const bool isCurrent = sameDigest(current, presented);

    // The chain's id with a secret it does not hold. Nobody has the id
    // without having had one of its tokens, so this is an old token used
    // again: by the device, or by someone holding a copy, and which one
    // cannot be told. The chain ends, for both.
    if (!isNext && !isCurrent) {
        if (deleteResumeChain(db, chain) && commitTransaction(db, "resume")) {
            result.outcome = Resumption::Outcome::Replayed;
            result.userId  = userId;
            result.chain   = chain;
        } else {
            db.rollback();
        }
        return result;
    }

    if (!live) {
        if (deleteResumeChain(db, chain) && commitTransaction(db, "resume")) result.outcome = Resumption::Outcome::Refused;
        else db.rollback();
        return result;
    }

    // Verified above under the same lock, so the hold keeps the row.
    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("resume_chains"), QStringLiteral("chain_id = :seal_chain"),
                   { { QStringLiteral(":seal_chain"), chain } })) {
        db.rollback();
        return result;
    }

    QByteArray fresh = randomBytes(kResumeSecretBytes);
    QSqlQuery update(db);
    if (isNext) {
        // The device has the last one handed out: it becomes the chain's
        // own, and the one before it is good for nothing from now on.
        update.prepare(R"SQL(
            UPDATE resume_chains
            SET current_hash = next_hash, next_hash = :fresh, used_at = UTC_TIMESTAMP()
            WHERE chain_id = :chain
        )SQL");
    } else {
        // The device never got the last one handed out, or never kept it:
        // that one is replaced, and good for nothing from now on.
        update.prepare(R"SQL(
            UPDATE resume_chains
            SET next_hash = :fresh, used_at = UTC_TIMESTAMP()
            WHERE chain_id = :chain
        )SQL");
    }
    update.bindValue(":fresh", QString::fromLatin1(resumeDigest(fresh)));
    update.bindValue(":chain", chain);

    if (!update.exec() || !hold.reseal(db)) {
        qWarning() << "resume failed:" << update.lastError().text();
        db.rollback();
        synapsys::auth::detail::wipe(fresh);
        return result;
    }
    if (!commitTransaction(db, "resume")) {
        synapsys::auth::detail::wipe(fresh);
        return result;
    }

    result.outcome   = Resumption::Outcome::Resumed;
    result.userId    = userId;
    result.chain     = chain;
    result.nextToken = chain + QString::fromLatin1(fresh.toHex());
    result.viaCode   = viaCode;
    synapsys::auth::detail::wipe(fresh);
    return result;
}

bool UserDatabase::resumeChainStands(const QString& chain, uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM resume_chains
        WHERE chain_id = :chain
          AND user_id = :user_id
        LIMIT 1
    )SQL").arg(rowseal::selectList(QStringLiteral("resume_chains"))));
    query.bindValue(":chain", chain);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    // An error, or a row without its seal, reads as ended: a login that
    // cannot be confirmed does not stand.
    return query.exec() && query.next() && rowseal::verify(QStringLiteral("resume_chains"), query.record());
}

void UserDatabase::endResumeChains(uint64_t userId, const QString& keep) {
    auto guard = acquire();
    deleteResumeChainsAlone(guard.db(), QStringLiteral("user_id = :user_id AND chain_id <> :keep"),
                            { { QStringLiteral(":user_id"), QVariant::fromValue<quint64>(userId) }, { QStringLiteral(":keep"), keep } },
                            "endResumeChains");
}

void UserDatabase::endResumeChain(const QString& chain) {
    auto guard = acquire();
    deleteResumeChainsAlone(guard.db(), QStringLiteral("chain_id = :chain"), { { QStringLiteral(":chain"), chain } }, "endResumeChain");
}

void UserDatabase::purgeExpiredResumeChains(QSqlDatabase& db) {
    // Off means no token works, so none is kept.
    if (!resumesEnabled()) {
        deleteResumeChainsAlone(db, QString(), {}, "Clearing resume chains");
        return;
    }

    deleteResumeChainsAlone(db, QStringLiteral("used_at <= UTC_TIMESTAMP() - INTERVAL :idle DAY "
                                               "OR created_at <= UTC_TIMESTAMP() - INTERVAL :lifetime DAY"),
                            { { QStringLiteral(":idle"), resumeDays_ }, { QStringLiteral(":lifetime"), kMaxResumeDays } },
                            "Clearing expired resume chains");
}

// ---------------------------------------------------------------------------
// DM encrypted message mailbox
// ---------------------------------------------------------------------------

UserDatabase::MailboxResult UserDatabase::queueDmMessageMailbox(
    uint64_t toUserId,
    const QString &toDeviceId,
    const MailboxedDmMessage &message,
    int maxTotal,
    int maxPerSender,
    quint64 *rowId)
{
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "queueDmMessageMailbox"))
        return MailboxResult::Failed;

    // Counted and inserted as one, so two senders arriving together cannot
    // both squeeze past the cap; and bounded per sender within the whole, so
    // one device away cannot have its mailbox filled by one other person.
    QSqlQuery count(db);
    count.prepare(R"SQL(
        SELECT COUNT(*), COALESCE(SUM(from_user_id = :from), 0)
        FROM dm_message_mailbox
        WHERE to_user_id = :to
          AND to_device_id = :to_device
        FOR UPDATE
    )SQL");

    count.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
    count.bindValue(":to_device", toDeviceId);
    count.bindValue(":from", QVariant::fromValue<quint64>(message.fromUserId));

    if (!count.exec() || !count.next()) {
        db.rollback();
        return MailboxResult::Failed;
    }

    if (count.value(0).toInt() >= maxTotal || (maxPerSender > 0 && count.value(1).toInt() >= maxPerSender)) {
        db.rollback();
        return MailboxResult::Full;
    }

    QSqlQuery query(db);

    query.prepare(R"SQL(
        INSERT INTO dm_message_mailbox (
            to_user_id,
            to_device_id,
            from_user_id,
            from_device_id,
            ciphertext,
            nonce,
            timestamp,
            ratchet_pub,
            prev_chain_len,
            msg_num,
            key_nonce,
            key_ciphertext,
            copy_to,
            copy_to_link_id,
            send_id
        )
        VALUES (
            :to,
            :to_device,
            :from,
            :from_device,
            :ct,
            :nonce,
            :ts,
            :ratchet,
            :prev,
            :num,
            :key_nonce,
            :key_ct,
            :copy_to,
            :copy_link,
            :send_id
        )
    )SQL");

    query.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
    query.bindValue(":to_device", toDeviceId);
    query.bindValue(":from", QVariant::fromValue<quint64>(message.fromUserId));
    query.bindValue(":from_device", message.fromDeviceId);
    query.bindValue(":ct", message.ciphertext);
    query.bindValue(":nonce", message.nonce);
    query.bindValue(":ts", message.timestampMs);
    query.bindValue(":ratchet", message.ratchetKey);
    query.bindValue(":prev", message.previousChainLength);
    query.bindValue(":num", message.messageNumber);
    query.bindValue(":key_nonce", message.keyNonce);
    query.bindValue(":key_ct", message.keyCiphertext);
    query.bindValue(":copy_to", message.copyTo != 0 ? QVariant::fromValue<quint64>(message.copyTo)
                                                    : QVariant(QMetaType::fromType<quint64>()));
    // A copy of one's own message to someone on a linked server: the link, and the send it was.
    query.bindValue(":copy_link", message.copyToLinkId != 0 ? QVariant::fromValue<quint64>(message.copyToLinkId)
                                                            : QVariant(QMetaType::fromType<quint64>()));
    query.bindValue(":send_id", message.sendId.isEmpty() ? QVariant(QMetaType::fromType<QString>()) : QVariant(message.sendId));

    if (!query.exec()) {
        qWarning() << "queueDmMessageMailbox failed:" << query.lastError().text();
        db.rollback();
        return MailboxResult::Failed;
    }

    const quint64 id = query.lastInsertId().toULongLong();
    if (!commitTransaction(db, "queueDmMessageMailbox")) return MailboxResult::Failed;

    if (rowId) *rowId = id;
    return MailboxResult::Queued;
}

QVector<UserDatabase::MailboxedDmMessage>
UserDatabase::dmMessagePage(uint64_t toUserId, const QString &toDeviceId, quint64 afterId, int maxRows, qint64 maxBytes) {
    QVector<MailboxedDmMessage> result;

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT id, from_user_id, from_device_id, ciphertext, nonce, timestamp, ratchet_pub, prev_chain_len, msg_num,
               key_nonce, key_ciphertext, copy_to, copy_to_link_id, from_link_id, from_remote_user, send_id
        FROM dm_message_mailbox
        WHERE to_user_id = :to_user_id
          AND to_device_id = :to_device_id
          AND id > :after
        ORDER BY id ASC
        LIMIT %1
    )SQL").arg(std::clamp(maxRows, 1, 1000)));

    query.bindValue(":to_user_id", QVariant::fromValue<quint64>(toUserId));
    query.bindValue(":to_device_id", toDeviceId);
    query.bindValue(":after", QVariant::fromValue<quint64>(afterId));

    if (!query.exec()) {
        qWarning() << "dmMessagePage failed:" << query.lastError().text();
        return result;
    }

    qint64 bytes = 0;
    while (query.next()) {
        MailboxedDmMessage message;
        message.ciphertext = query.value("ciphertext").toString();

        // Always one row, so a row bigger than the page still goes out.
        if (!result.isEmpty() && bytes + message.ciphertext.size() > maxBytes) break;
        bytes += message.ciphertext.size();

        message.id = query.value("id").toULongLong();
        message.fromUserId = query.value("from_user_id").toULongLong();
        message.fromDeviceId = query.value("from_device_id").toString();
        message.nonce = query.value("nonce").toString();
        message.timestampMs = query.value("timestamp").toLongLong();
        message.ratchetKey = query.value("ratchet_pub").toString();
        message.previousChainLength = query.value("prev_chain_len").toUInt();
        message.messageNumber = query.value("msg_num").toUInt();
        message.keyNonce = query.value("key_nonce").toString();
        message.keyCiphertext = query.value("key_ciphertext").toString();
        message.copyTo = query.value("copy_to").isNull() ? 0 : query.value("copy_to").toULongLong();
        message.copyToLinkId = query.value("copy_to_link_id").isNull() ? 0 : query.value("copy_to_link_id").toULongLong();
        message.fromLinkId = query.value("from_link_id").isNull() ? 0 : query.value("from_link_id").toULongLong();
        message.fromRemoteUser = query.value("from_remote_user").isNull() ? 0 : query.value("from_remote_user").toULongLong();
        message.sendId = query.value("send_id").toString();

        result.push_back(std::move(message));
    }

    return result;
}

QString UserDatabase::getRecoverySalt(const QString &accountId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
          AND recovery_public_key IS NOT NULL
        LIMIT 1
    )SQL").arg(userColumns()));
    query.bindValue(":account_id", accountId);

    if (!query.exec() || !query.next() || !rowseal::verify(QStringLiteral("users"), query.record()))
        return {};
    return openColumn(query, "recovery_salt");
}

QString UserDatabase::decoyRecoverySalt(const QString& accountId) {
    return QString::fromLatin1(cipher_->tag(QByteArrayLiteral("recovery-salt-decoy|") + accountId.toUtf8(), 16).toHex());
}

int UserDatabase::countUsers() {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    if (!query.exec(QStringLiteral("SELECT COUNT(*) FROM users")) || !query.next())
        return -1;
    return query.value(0).toInt();
}

bool UserDatabase::revokePassword(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // Neither a keyed verifier nor an Argon2 hash: nothing a client sends opens it.
    query.prepare(R"SQL(
        UPDATE users
        SET hashed_password = 'revoked', must_change_password = 0
        WHERE user_id = :user_id
    )SQL");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    return writeUserRow(guard.db(), query, userId, "revokePassword") == 1;
}

bool UserDatabase::setMustChangePassword(uint64_t userId, bool value) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET must_change_password = :value
        WHERE user_id = :user_id
    )SQL");
    query.bindValue(":value", value ? 1 : 0);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    return writeUserRow(guard.db(), query, userId, "setMustChangePassword") == 1;
}

// ---------------------------------------------------------------------------
// DM sessions. One row per pair, lower id first; the server relays direct
// message traffic only for a pair whose request was accepted.
// ---------------------------------------------------------------------------

namespace {
    void orderPair(uint64_t a, uint64_t b, quint64 &lo, quint64 &hi) {
        lo = static_cast<quint64>(a < b ? a : b);
        hi = static_cast<quint64>(a < b ? b : a);
    }

    /** @brief The condition that finds one pair's row, for its hold and its seal. */
    const QString kDmSessionRow = QStringLiteral("user_lo = :seal_lo AND user_hi = :seal_hi");

    QVariantMap dmSessionBinds(quint64 lo, quint64 hi) {
        return { { QStringLiteral(":seal_lo"), QVariant::fromValue<quint64>(lo) },
                 { QStringLiteral(":seal_hi"), QVariant::fromValue<quint64>(hi) } };
    }
}

bool UserDatabase::upsertDmSessionRequest(uint64_t fromUserId, uint64_t toUserId) {
    quint64 lo, hi;
    orderPair(fromUserId, toUserId, lo, hi);

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "upsertDmSessionRequest"))
        return false;

    QSqlQuery query(db);

    // A new request over an accepted session is a re-key, and starts over.
    query.prepare(R"SQL(
        INSERT INTO dm_sessions (user_lo, user_hi, state, requested_by)
        VALUES (:lo, :hi, 'requested', :by)
        ON DUPLICATE KEY UPDATE state = 'requested', requested_by = :by2
    )SQL");
    query.bindValue(":lo", QVariant::fromValue<quint64>(lo));
    query.bindValue(":hi", QVariant::fromValue<quint64>(hi));
    query.bindValue(":by", QVariant::fromValue<quint64>(fromUserId));
    query.bindValue(":by2", QVariant::fromValue<quint64>(fromUserId));

    if (!query.exec()) {
        qWarning() << "upsertDmSessionRequest failed:" << query.lastError().text();
        db.rollback();
        return false;
    }
    // State and requester are every sealed column besides the pair: sealed whole.
    if (query.numRowsAffected() > 0
        && !rowseal::reseal(db, QStringLiteral("dm_sessions"), kDmSessionRow, dmSessionBinds(lo, hi))) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "upsertDmSessionRequest");
}

bool UserDatabase::acceptDmSession(uint64_t accepterId, uint64_t requesterId) {
    quint64 lo, hi;
    orderPair(accepterId, requesterId, lo, hi);

    auto guard = acquire();
    QSqlDatabase &db = guard.db();
    if (!beginTransaction(db, "acceptDmSession"))
        return false;

    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("dm_sessions"), kDmSessionRow, dmSessionBinds(lo, hi))) {
        db.rollback();
        return false;
    }

    QSqlQuery query(db);

    query.prepare(R"SQL(
        UPDATE dm_sessions
        SET state = 'accepted'
        WHERE user_lo = :lo AND user_hi = :hi
          AND state = 'requested'
          AND requested_by = :requester
    )SQL");
    query.bindValue(":lo", QVariant::fromValue<quint64>(lo));
    query.bindValue(":hi", QVariant::fromValue<quint64>(hi));
    query.bindValue(":requester", QVariant::fromValue<quint64>(requesterId));

    if (!query.exec() || query.numRowsAffected() != 1 || !hold.reseal(db)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "acceptDmSession");
}

bool UserDatabase::rejectDmSession(uint64_t rejecterId, uint64_t requesterId) {
    quint64 lo, hi;
    orderPair(rejecterId, requesterId, lo, hi);

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "rejectDmSession")) return false;

    int deleted = 0;
    if (!rowseal::deleteRows(db, QStringLiteral("dm_sessions"),
                             QStringLiteral("user_lo = :lo AND user_hi = :hi AND state = 'requested' AND requested_by = :requester"),
                             { { QStringLiteral(":lo"), QVariant::fromValue<quint64>(lo) },
                               { QStringLiteral(":hi"), QVariant::fromValue<quint64>(hi) },
                               { QStringLiteral(":requester"), QVariant::fromValue<quint64>(requesterId) } }, &deleted)
        || deleted != 1) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "rejectDmSession");
}

bool UserDatabase::endDmSession(uint64_t a, uint64_t b) {
    quint64 lo, hi;
    orderPair(a, b, lo, hi);

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "endDmSession")) return false;

    int deleted = 0;
    if (!rowseal::deleteRows(db, QStringLiteral("dm_sessions"), QStringLiteral("user_lo = :lo AND user_hi = :hi"),
                             { { QStringLiteral(":lo"), QVariant::fromValue<quint64>(lo) },
                               { QStringLiteral(":hi"), QVariant::fromValue<quint64>(hi) } }, &deleted)) {
        qWarning() << "endDmSession failed";
        db.rollback();
        return false;
    }
    return commitTransaction(db, "endDmSession") && deleted > 0;
}

bool UserDatabase::dmSessionAccepted(uint64_t a, uint64_t b) {
    quint64 lo, hi;
    orderPair(a, b, lo, hi);

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QStringLiteral(R"SQL(
        SELECT %1
        FROM dm_sessions
        WHERE user_lo = :lo AND user_hi = :hi
          AND state = 'accepted'
        LIMIT 1
    )SQL").arg(rowseal::selectList(QStringLiteral("dm_sessions"))));
    query.bindValue(":lo", QVariant::fromValue<quint64>(lo));
    query.bindValue(":hi", QVariant::fromValue<quint64>(hi));

    // A pair without its seal was never accepted here: nothing is relayed for it.
    return query.exec() && query.next() && rowseal::verify(QStringLiteral("dm_sessions"), query.record());
}

// --- Audit log ---------------------------------------------------------------

namespace {
    /** @brief Largest details text kept for one entry; what the server writes is far smaller. */
    constexpr int kMaxAuditDetailsBytes = 8 * 1024;

    /** @brief The millisecond a snowflake was made in, as generateSnowflake() lays it out. */
    QDateTime snowflakeTime(uint64_t id) {
        return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(id >> 22), QTimeZone::UTC);
    }

    /** @brief Seals one entry again after a write to it, in the write's transaction. */
    bool resealAuditEntry(QSqlDatabase& db, quint64 entryId) {
        return rowseal::reseal(db, QStringLiteral("audit_log"), QStringLiteral("entry_id = :seal_entry"),
                               { { QStringLiteral(":seal_entry"), QVariant::fromValue<quint64>(entryId) } });
    }
}

bool UserDatabase::appendAuditEntry(const synapsys::model::AuditEntry& entry) {
    if (entry.id == 0 || entry.action.isEmpty()) return false;

    QByteArray details = QJsonDocument(entry.details).toJson(QJsonDocument::Compact);
    if (details.size() > kMaxAuditDetailsBytes) details = QByteArrayLiteral("{\"truncated\":true}");

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "appendAuditEntry")) return false;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO audit_log (entry_id, created_at, actor_id, action, target_kind, target_id, details)
        VALUES (:entry_id, UTC_TIMESTAMP(), :actor_id, :action, :target_kind, :target_id, :details)
    )SQL");

    query.bindValue(":entry_id", QVariant::fromValue<quint64>(entry.id));
    query.bindValue(":actor_id", QVariant::fromValue<quint64>(entry.actorId));
    query.bindValue(":action", entry.action);
    query.bindValue(":target_kind", static_cast<int>(entry.targetKind));
    query.bindValue(":target_id", QVariant::fromValue<quint64>(entry.targetId));
    query.bindValue(":details", QString::fromUtf8(details));

    if (!query.exec()) {
        qWarning() << "appendAuditEntry failed:" << query.lastError().text();
        db.rollback();
        return false;
    }
    if (!resealAuditEntry(db, entry.id)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "appendAuditEntry");
}

bool UserDatabase::updateAuditEntry(uint64_t entryId, const QString& action, const QJsonObject& details) {
    if (entryId == 0 || action.isEmpty()) return false;

    QByteArray text = QJsonDocument(details).toJson(QJsonDocument::Compact);
    if (text.size() > kMaxAuditDetailsBytes) text = QByteArrayLiteral("{\"truncated\":true}");

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "updateAuditEntry")) return false;

    rowseal::Hold hold;
    if (!hold.read(db, QStringLiteral("audit_log"), QStringLiteral("entry_id = :seal_entry"),
                   { { QStringLiteral(":seal_entry"), QVariant::fromValue<quint64>(entryId) } })) {
        db.rollback();
        return false;
    }

    QSqlQuery query(db);
    query.prepare(QStringLiteral("UPDATE audit_log SET action = :action, details = :details WHERE entry_id = :entry_id"));
    query.bindValue(":action", action);
    query.bindValue(":details", QString::fromUtf8(text));
    query.bindValue(":entry_id", QVariant::fromValue<quint64>(entryId));

    if (!query.exec()) {
        qWarning() << "updateAuditEntry failed:" << query.lastError().text();
        db.rollback();
        return false;
    }
    const bool changed = query.numRowsAffected() > 0;
    if (changed && !hold.reseal(db)) {
        db.rollback();
        return false;
    }
    return commitTransaction(db, "updateAuditEntry") && changed;
}

std::vector<synapsys::model::AuditEntry> UserDatabase::auditEntries(const synapsys::model::AuditQuery& q, bool* more) {
    std::vector<synapsys::model::AuditEntry> out;
    if (more) *more = false;
    const int limit = std::clamp(q.limit, 1, 100);

    // Only fixed text goes into the statement; every value the reader chose
    // is bound. The limit is a number clamped above, one past it to tell
    // whether there is more.
    QString sql = QStringLiteral("SELECT %1 FROM audit_log WHERE 1 = 1").arg(rowseal::selectList(QStringLiteral("audit_log")));
    if (q.before != 0) sql += QStringLiteral(" AND entry_id < :before");
    if (q.actorId != 0) sql += QStringLiteral(" AND actor_id = :actor_id");

    QStringList placeholders;
    for (int i = 0; i < q.actions.size(); ++i) placeholders << QStringLiteral(":action%1").arg(i);
    if (!placeholders.isEmpty()) sql += QStringLiteral(" AND action IN (%1)").arg(placeholders.join(QStringLiteral(", ")));
    sql += QStringLiteral(" ORDER BY entry_id DESC LIMIT %1").arg(limit + 1);

    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(sql);

    if (q.before != 0) query.bindValue(":before", QVariant::fromValue<quint64>(q.before));
    if (q.actorId != 0) query.bindValue(":actor_id", QVariant::fromValue<quint64>(q.actorId));
    for (int i = 0; i < q.actions.size(); ++i) query.bindValue(placeholders[i], q.actions[i]);

    if (!query.exec()) {
        qWarning() << "auditEntries failed:" << query.lastError().text();
        return out;
    }

    // Counted as read, sealed or not, so a skipped entry does not hide that more follow.
    for (int read = 0; query.next(); ++read) {
        if (read == limit) {
            if (more) *more = true;
            break;
        }

        // An entry without its seal is not one the server wrote: left out.
        if (!rowseal::verify(QStringLiteral("audit_log"), query.record())) continue;

        synapsys::model::AuditEntry e;
        e.id = query.value("entry_id").toULongLong();
        e.at = snowflakeTime(e.id);
        e.actorId = query.value("actor_id").toULongLong();
        e.action = query.value("action").toString();
        e.targetKind = static_cast<synapsys::model::AuditTarget>(query.value("target_kind").toInt());
        e.targetId = query.value("target_id").toULongLong();
        const QJsonDocument details = QJsonDocument::fromJson(query.value("details").toString().toUtf8());
        if (details.isObject()) e.details = details.object();
        e.actorAlias = query.value("actor_alias").toULongLong();
        out.push_back(std::move(e));
    }
    return out;
}

int UserDatabase::pruneAuditLog(uint64_t beforeId) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    if (!beginTransaction(db, "pruneAuditLog")) return 0;

    int deleted = 0;
    if (!rowseal::deleteRows(db, QStringLiteral("audit_log"), QStringLiteral("entry_id < :before"),
                             { { QStringLiteral(":before"), QVariant::fromValue<quint64>(beforeId) } }, &deleted)) {
        qWarning() << "pruneAuditLog failed";
        db.rollback();
        return 0;
    }
    return commitTransaction(db, "pruneAuditLog") ? deleted : 0;
}

bool UserDatabase::forgetInAuditLog(QSqlDatabase& db, uint64_t userId) {
    if (userId == 0) return true;

    // One random alias for all of this account's entries: they still read
    // as one actor, a moderator's record stays one record, and nothing in
    // them leads back to who it was.
    quint64 alias = 0;
    while (alias == 0) randombytes_buf(&alias, sizeof(alias));

    // The entries it wrote or is the target of, held first: once written
    // they read as anybody's, and only those whose seal held are sealed
    // again. Two holds, each along its own index; an entry in both is
    // simply sealed twice.
    rowseal::Hold acted;
    rowseal::Hold targeted;
    if (!acted.read(db, QStringLiteral("audit_log"), QStringLiteral("actor_id = :seal_user"),
                    { { QStringLiteral(":seal_user"), QVariant::fromValue<quint64>(userId) } })
        || !targeted.read(db, QStringLiteral("audit_log"), QStringLiteral("target_kind = :seal_kind AND target_id = :seal_user"),
                          { { QStringLiteral(":seal_kind"), static_cast<int>(synapsys::model::AuditTarget::User) },
                            { QStringLiteral(":seal_user"), QVariant::fromValue<quint64>(userId) } }))
        return false;

    QSqlQuery actor(db);
    actor.prepare(R"SQL(
        UPDATE audit_log SET actor_id = 0, actor_alias = :alias WHERE actor_id = :user_id
    )SQL");
    actor.bindValue(":alias", QVariant::fromValue<quint64>(alias));
    actor.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    QSqlQuery target(db);
    target.prepare(R"SQL(
        UPDATE audit_log SET target_id = 0 WHERE target_kind = :kind AND target_id = :user_id
    )SQL");
    target.bindValue(":kind", static_cast<int>(synapsys::model::AuditTarget::User));
    target.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    if (!actor.exec() || !target.exec()) {
        qWarning() << "forgetInAuditLog failed:" << actor.lastError().text() << target.lastError().text();
        return false;
    }
    return acted.reseal(db) && targeted.reseal(db);
}

bool UserDatabase::forgetNamedInAuditDetails(uint64_t userId) {
    if (userId == 0) return true;

    // Their own connection and transactions, not the caller's: the details
    // are an unindexed text column, so these read every entry. Taken in
    // chunks of entries by id, each in READ COMMITTED and committed alone,
    // they lock only the rows they pass and only for a moment, and nobody
    // writing an audit entry waits on a scan of the whole log.
    constexpr int kChunk = 2000;
    const QString id = QString::number(userId);
    // An entry that names the account holds its id as text: the rest are
    // passed over without being parsed.
    const QString pattern = QStringLiteral("%") + id + QStringLiteral("%");

    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    quint64 last = 0;
    for (;;) {
        // The last entry of the next chunk, by the key.
        QSqlQuery edge(db);
        edge.prepare(QStringLiteral("SELECT MAX(entry_id) FROM (SELECT entry_id FROM audit_log WHERE entry_id > :last "
                                    "ORDER BY entry_id LIMIT %1) AS chunk").arg(kChunk));
        edge.bindValue(":last", QVariant::fromValue<quint64>(last));
        if (!edge.exec()) {
            qWarning() << "forgetNamedInAuditDetails failed:" << edge.lastError().text();
            return false;
        }
        if (!edge.next() || edge.value(0).isNull()) return true;
        const quint64 upper = edge.value(0).toULongLong();
        edge.finish();

        // For the next transaction only, so the pooled connection keeps its level.
        QSqlQuery level(db);
        if (!level.exec(QStringLiteral("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")) || !beginTransaction(db, "forgetNamedInAuditDetails")) {
            qWarning() << "forgetNamedInAuditDetails: no transaction:" << level.lastError().text();
            return false;
        }

        // What a category or channel said about them as a member names them in its details.
        QSqlQuery member(db);
        member.prepare(R"SQL(
            UPDATE audit_log SET details = JSON_REPLACE(details, '$.member', JSON_OBJECT('forgotten', true))
            WHERE entry_id > :last AND entry_id <= :upper AND details LIKE :pattern
              AND action LIKE 'overwrite.%' AND JSON_VALUE(details, '$.member.id') = :user_id
        )SQL");

        // Entries of any kind that name them by id alone: a member as plain text
        // (a reflex's saved value, as older entries wrote it), or a value among
        // a step's arguments (a reflex paused over what it did to them).
        QSqlQuery memberId(db);
        memberId.prepare(R"SQL(
            UPDATE audit_log SET details = JSON_REPLACE(details, '$.member', JSON_OBJECT('forgotten', true))
            WHERE entry_id > :last AND entry_id <= :upper AND details LIKE :pattern
              AND JSON_VALUE(details, '$.member') = :user_id
        )SQL");

        QSqlQuery args(db);
        args.prepare(R"SQL(
            UPDATE audit_log SET details = JSON_REPLACE(details, '$.args', JSON_OBJECT('forgotten', true))
            WHERE entry_id > :last AND entry_id <= :upper AND details LIKE :pattern
              AND JSON_SEARCH(details, 'one', :user_id, NULL, '$.args') IS NOT NULL
        )SQL");

        for (QSqlQuery* q : { &member, &memberId, &args }) {
            q->bindValue(":last", QVariant::fromValue<quint64>(last));
            q->bindValue(":upper", QVariant::fromValue<quint64>(upper));
            q->bindValue(":pattern", pattern);
            q->bindValue(":user_id", id);
        }

        // The entries the three will write, held first: once written they no
        // longer match, and only those whose seal held are sealed again. The
        // conditions are those of the three above, on the entries as they are
        // now; the first two never meet in one entry, and the third looks at
        // a part the others leave alone.
        rowseal::Hold hold;
        const QString named = QStringLiteral(
            "entry_id > :seal_last AND entry_id <= :seal_upper AND details LIKE :seal_pattern "
            "AND ((action LIKE 'overwrite.%' AND JSON_VALUE(details, '$.member.id') = :seal_user1) "
            "OR JSON_VALUE(details, '$.member') = :seal_user2 "
            "OR JSON_SEARCH(details, 'one', :seal_user3, NULL, '$.args') IS NOT NULL)");
        if (!hold.read(db, QStringLiteral("audit_log"), named,
                       { { QStringLiteral(":seal_last"), QVariant::fromValue<quint64>(last) },
                         { QStringLiteral(":seal_upper"), QVariant::fromValue<quint64>(upper) },
                         { QStringLiteral(":seal_pattern"), pattern },
                         { QStringLiteral(":seal_user1"), id },
                         { QStringLiteral(":seal_user2"), id },
                         { QStringLiteral(":seal_user3"), id } })) {
            db.rollback();
            return false;
        }

        if (!member.exec() || !memberId.exec() || !args.exec()) {
            qWarning() << "forgetNamedInAuditDetails failed:" << member.lastError().text() << memberId.lastError().text()
                       << args.lastError().text();
            db.rollback();
            return false;
        }
        if (!hold.reseal(db)) {
            db.rollback();
            return false;
        }
        if (!commitTransaction(db, "forgetNamedInAuditDetails")) return false;

        last = upper;
    }
}
