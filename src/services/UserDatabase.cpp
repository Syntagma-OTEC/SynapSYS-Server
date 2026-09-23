#include "UserDatabase.h"
#include "SchemaMigrations.h"
#include "../utils/AuthUtils.h"

#include <QSqlQuery>
#include <QSqlError>
#include <QJsonDocument>
#include <QJsonArray>
#include <QDateTime>
#include <QUuid>
#include <QVariant>
#include <sodium.h>

#include <iostream>
#include <stdexcept>
#include <limits>

using synapsys::services::UserDatabase;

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
} // namespace

// ---------------------------------------------------------------------------
// Construction / destruction
// ---------------------------------------------------------------------------

UserDatabase::UserDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file");

    const int poolSize = dotenv::config.get<int>("DB_POOL_SIZE", 16);

    const auto host = dotenv::config.get<std::string>("USR_DB_HOST", "localhost");
    const auto user = dotenv::config.get<std::string>("USR_DB_USER", "localuser");
    const auto pass = dotenv::config.get<std::string>("USR_DB_PASS", "localpass");
    const auto dbName = dotenv::config.get<std::string>("USR_DB_NAME", "localdb");
    const int dbPort = dotenv::config.get<int>("USR_DB_PORT", 3306);

    if (poolSize <= 0)
        throw std::runtime_error("UserDatabase: DB_POOL_SIZE must be greater than zero");

    /*
     * A connection is held only for the length of one query, so the pool does
     * not need one per client - but it does need to survive everybody querying
     * at once, and since the client gained reconnect-with-backoff, a server
     * restart means exactly that. One connection per sixteen admitted clients
     * is the point below which that stops being survivable.
     */
    const int maxClients = dotenv::config.get<int>("MAX_CLIENTS", 200);
    if (poolSize * 16 < maxClients) {
        qWarning().nospace()
            << "UserDatabase: DB_POOL_SIZE is " << poolSize << " for MAX_CLIENTS "
            << maxClients << ". Every request past the " << poolSize
            << "th waits; consider at least " << (maxClients + 15) / 16 << ".";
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
        connections_.push_back(std::move(conn));
    }
}

UserDatabase::~UserDatabase() {
    for (auto &conn: connections_) {
        if (conn && conn->isOpen())
            conn->close();
    }

    /*
     * QSqlDatabase::removeDatabase() must only be called after every
     * QSqlDatabase handle for that connection name has been destroyed.
     */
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

    /*
     * Bounded, and it throws when the bound is reached. Callers all write
     * `auto guard = acquire(); guard.db();` with no failure path of their own,
     * which is exactly why this has to be an exception rather than an empty
     * return - an empty guard would be used without checking.
     *
     * A pool that runs dry because the database stopped answering used to park
     * every client thread here forever, and the server appeared to hang with
     * nothing in the log to say why.
     */
    if (available_.empty()) {
        ++waiting_;
        const auto started = steady_clock::now();

        while (available_.empty()) {
            if (cv_.wait_for(lock, seconds(kStallReportSeconds),
                             [this] { return !available_.empty(); }))
                break;


            if (steady_clock::now() - started >= seconds(kAcquireTimeoutSeconds)) {
                --waiting_;
                throw std::runtime_error(
                    "UserDatabase: no pooled connection became free within "
                    + std::to_string(kAcquireTimeoutSeconds) + "s");
            }

            const auto now = steady_clock::now();
            if (now - lastStallReport_ < seconds(kStallReportSeconds)) continue;
            lastStallReport_ = now;

            const auto waited  = duration_cast<seconds>(now - started).count();
            const int  waiters = waiting_;
            const int  size    = static_cast<int>(connections_.size());

            // Released to log. The warning goes to the console and the log
            // file, and holding the pool mutex across a terminal redraw and a
            // file flush would make the stall worse than the report is worth.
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

    return ConnectionGuard(this, conn);
}

void UserDatabase::release(QSqlDatabase *conn) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        available_.push_back(conn);
    }

    cv_.notify_one();
}

// ---------------------------------------------------------------------------
// Schema initialization
//
// IMPORTANT:
// This schema intentionally uses user_id as the relational primary key.
//
// This is a DEVELOPMENT schema. If an old schema exists, recreate the
// database/tables before testing this version.
// ---------------------------------------------------------------------------

bool UserDatabase::initializeDatabase() {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    /*
     * GET_LOCK is scoped to one connection, so the lock, the version read and
     * every migration have to run on this same one - do not call acquire()
     * again below. Without it two instances starting together would both read
     * the same version and both try to apply it.
     */
    QSqlQuery lock(db);
    if (!lock.exec("SELECT GET_LOCK('synapsys_schema', 30)")
        || !lock.next()
        || lock.value(0).toInt() != 1) {
        std::cerr << "initializeDatabase: timed out waiting for the schema "
                     "lock; is another instance migrating?\n";
        return false;
        }

    const bool ok = runMigrations(db);

    QSqlQuery unlock(db);
    unlock.exec("SELECT RELEASE_LOCK('synapsys_schema')");

    return ok;
}

bool UserDatabase::runMigrations(QSqlDatabase &db) {
    /*
     * One row per applied migration rather than a single "current version"
     * value, so the table doubles as a record of when each change landed.
     */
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

            /*
             * DDL implicitly commits, so anything that ran before this
             * statement has already landed and cannot be rolled back. Refuse
             * to start rather than serve requests against a half-migrated
             * schema.
             *
             * The version is deliberately NOT recorded here, so once the
             * migration is corrected it re-runs from its first statement -
             * which is why every statement has to be idempotent.
             */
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
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QJsonArray codesArray;
    for (const QString &code: user.backupCodes())
        codesArray.append(code);

    const QString codesJson = QString::fromUtf8(
        QJsonDocument(codesArray).toJson(QJsonDocument::Compact)
    );

    /*
     * Do not SELECT first to check for duplicates.
     *
     * The UNIQUE constraints are the authoritative concurrency-safe check.
     */
    QSqlQuery query(db);
    query.prepare(R"SQL(
        INSERT INTO users (
            user_id,
            account_id,
            username,
            backup_codes,
            profile_picture,
            profile_picture_hash,
            hashed_password,
            role,
            created_at,
            is_active
        )
        VALUES (
            :user_id,
            :account_id,
            :username,
            :backup_codes,
            :profile_picture,
            :profile_picture_hash,
            :password,
            :role,
            :created_at,
            :is_active
        )
    )SQL");

    query.bindValue(":user_id", user.userId());
    query.bindValue(":account_id", user.accountId());
    query.bindValue(":username", user.username());
    query.bindValue(":backup_codes", codesJson);
    query.bindValue(":profile_picture", user.profilePicture());
    query.bindValue(":profile_picture_hash", user.profilePictureHash());
    query.bindValue(":password", user.hashedPassword());
    query.bindValue(":role", user.role());
    query.bindValue(
        ":created_at",
        user.createdAt().toString(Qt::ISODate)
    );
    query.bindValue(":is_active", user.isActive());

    if (!query.exec()) {
        qWarning() << "insertUser failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() == 1;
}

User UserDatabase::getUser(
    const qint64 &userId,
    const std::string &username) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    /*
     * Preserve the existing API semantics, but build the WHERE clause
     * dynamically instead of using OR across three different indexed
     * columns.
     */
    if (userId != 0) {
        query.prepare(R"SQL(
            SELECT
                user_id,
                account_id,
                username,
                backup_codes,
                profile_picture,
                hashed_password,
                role,
                created_at,
                is_active,
                dm_mailbox_on
            FROM users
            WHERE user_id = :user_id
              AND is_active = 1
            LIMIT 1
        )SQL");

        query.bindValue(":user_id", userId);
    } else {
        const QString lookup = QString::fromStdString(username);

        /*
         * Account IDs are also accepted through this existing overload.
         * Username is attempted first because that is the historical
         * behavior of this method.
         */
        query.prepare(R"SQL(
            SELECT
                user_id,
                account_id,
                username,
                backup_codes,
                profile_picture,
                hashed_password,
                role,
                created_at,
                is_active,
                dm_mailbox_on
            FROM users
            WHERE (username = :lookup OR account_id = :lookup)
              AND is_active = 1
            LIMIT 1
        )SQL");

        query.bindValue(":lookup", lookup);
    }

    User user;

    if (!query.exec()) {
        qWarning() << "getUser failed:"
                << query.lastError().text();
        return user;
    }

    if (!query.next())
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
        query.value("username").toString(),
        query.value("account_id").toString(),
        query.value("profile_picture").toString(),
        query.value("hashed_password").toString(),
        query.value("role").toString(),
        QDateTime::fromString(
            query.value("created_at").toString(),
            Qt::ISODate
        ),
        query.value("is_active").toBool(),
        backupCodes,
        query.value("dm_mailbox_on").toBool()
    );

    return user;
}

User UserDatabase::getUser(uint64_t userId) {
    return getUser(static_cast<qint64>(userId), {});
}

std::vector<User> UserDatabase::getUsers() {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // profile_picture_hash, not profile_picture. This runs on every presence
    // change, for every user on the server; selecting the LONGTEXT here is the
    // database half of the problem the hash exists to solve.
    query.prepare(R"SQL(
        SELECT
            user_id,
            account_id,
            username,
            profile_picture_hash,
            role,
            created_at,
            is_active
        FROM users
        ORDER BY user_id ASC
    )SQL");

    std::vector<User> users;

    if (!query.exec()) {
        qWarning() << "getUsers failed:"
                << query.lastError().text();
        return users;
    }

    while (query.next()) {
        User user(
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            "",
            "",
            query.value("role").toString(),
            QDateTime::fromString(
                query.value("created_at").toString(),
                Qt::ISODate
            ),
            query.value("is_active").toBool()
        );

        user.setProfilePictureHash(
            query.value("profile_picture_hash").toString()
        );

        users.push_back(user);
    }

    return users;
}

QHash<QString, QString> UserDatabase::getAvatarsByHash(
    const QSet<QString> &hashes) {
    QHash<QString, QString> result;

    if (hashes.isEmpty())
        return result;

    QStringList placeholders;
    placeholders.reserve(hashes.size());

    int index = 0;

    for (const QString &hash: hashes) {
        Q_UNUSED(hash)
        placeholders << QString(":h%1").arg(index++);
    }

    auto guard = acquire();
    QSqlQuery query(guard.db());

    /*
     * No DISTINCT and no GROUP BY: deduplication on a LONGTEXT would cost the
     * server a temporary table, and the QHash below does it for free. Two
     * users sharing a picture simply overwrite each other with the same bytes.
     */
    query.prepare(QString(R"SQL(
        SELECT
            profile_picture_hash,
            profile_picture
        FROM users
        WHERE profile_picture_hash IN (%1)
    )SQL").arg(placeholders.join(", ")));

    index = 0;

    for (const QString &hash: hashes)
        query.bindValue(QString(":h%1").arg(index++), hash);

    if (!query.exec()) {
        qWarning() << "getAvatarsByHash failed:"
                << query.lastError().text();
        return result;
    }

    while (query.next()) {
        const QString hash = query.value("profile_picture_hash").toString();
        const QString image = query.value("profile_picture").toString();

        if (!hash.isEmpty() && !image.isEmpty())
            result.insert(hash, image);
    }

    return result;
}

bool UserDatabase::deactivateUser(const qint64 &userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET is_active = 0
        WHERE user_id = :user_id
          AND is_active = 1
    )SQL");

    query.bindValue(":user_id", userId);

    if (!query.exec()) {
        qWarning() << "deactivateUser failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

bool UserDatabase::deleteUser(const qint64 &userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    /*
     * ON DELETE CASCADE now removes:
     *   - signed prekeys
     *   - one-time prekeys
     *   - control mailbox entries
     *   - message mailbox entries
     */
    query.prepare(
        "DELETE FROM users WHERE user_id = :user_id"
    );

    query.bindValue(":user_id", userId);

    if (!query.exec()) {
        qWarning() << "deleteUser failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

UserDatabase::UpdateResult UserDatabase::updateUser(
    uint64_t userId,
    const std::string &oldPassword,
    const std::string &newUsername,
    const std::string &newPassword,
    const std::string &newProfilePic,
    bool skipPasswordVerification) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "updateUser"))
        return UpdateResult::Failed;

    /*
     * Lock and read the current row using the SAME connection and
     * transaction that performs the eventual UPDATE.
     */
    QSqlQuery select(db);
    select.prepare(R"SQL(
        SELECT username, profile_picture, hashed_password
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        FOR UPDATE
    )SQL");
    select.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    if (!select.exec() || !select.next()) {
        qWarning() << "updateUser: user not found:" << userId;
        db.rollback();
        return UpdateResult::NotFound;
    }

    const QString existingUsername =
            select.value("username").toString();

    const QString existingProfile =
            select.value("profile_picture").toString();

    const QString existingPassword =
            select.value("hashed_password").toString();

    const QString qNewUsername =
            QString::fromStdString(newUsername);

    const QString qNewPassword =
            QString::fromStdString(newPassword);

    const QString qNewProfilePic =
            QString::fromStdString(newProfilePic);

    const bool passwordChange = !qNewPassword.isEmpty();

    if (passwordChange && !skipPasswordVerification) {
        if (oldPassword.empty()) {
            qWarning() << "updateUser: old password required";
            db.rollback();
            return UpdateResult::WrongPassword;
        }

        if (!validateUser(
            oldPassword,
            existingPassword.toStdString())) {
            qWarning()
                    << "updateUser: invalid current password for userId:"
                    << userId;
            db.rollback();
            return UpdateResult::WrongPassword;
        }
    }

    QStringList fields;
    QList<QVariant> values;

    if (!qNewUsername.isEmpty() &&
        qNewUsername != existingUsername) {
        fields << "username = ?";
        values << qNewUsername;
    }

    if (passwordChange) {
        fields << "hashed_password = ?";
        values << qNewPassword;
    }

    if (!qNewProfilePic.isEmpty() &&
        qNewProfilePic != existingProfile) {
        fields << "profile_picture = ?";
        values << qNewProfilePic;

        // Written here rather than left to a trigger or a computed column so
        // that the one function both sides of the wire agree on is the only
        // thing that ever produces this value.
        fields << "profile_picture_hash = ?";
        values << User::avatarHashOf(qNewProfilePic);
    }

    if (fields.isEmpty()) {
        /*
         * Valid request, nothing to persist. Reported distinctly from
         * Updated: callers used to see a plain `true` here and treat it as
         * "the update happened", which is how a missing authorization check
         * in handleUpdate turned into a privilege escalation.
         */
        db.rollback();
        return UpdateResult::NoChange;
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
        /*
         * In particular, this catches duplicate username attempts through
         * the UNIQUE(username) constraint without a racy preliminary SELECT.
         */
        qWarning() << "updateUser: UPDATE failed:"
                << update.lastError().text();

        db.rollback();
        return UpdateResult::Failed;
    }

    return commitTransaction(db, "updateUser")
        ? UpdateResult::Updated
        : UpdateResult::Failed;
}

bool UserDatabase::verifyAndConsumeBackupCode(
    const QString &accountId,
    const QString &code) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "verifyAndConsumeBackupCode"))
        return false;

    QSqlQuery query(db);
    query.prepare(R"SQL(
        SELECT user_id, backup_codes
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
        FOR UPDATE
    )SQL");

    query.bindValue(":account_id", accountId);

    if (!query.exec() || !query.next()) {
        db.rollback();
        return false;
    }

    const qint64 userId =
            query.value("user_id").toLongLong();

    const QJsonDocument codesDoc =
            QJsonDocument::fromJson(
                query.value("backup_codes").toString().toUtf8()
            );

    if (!codesDoc.isArray()) {
        db.rollback();
        return false;
    }

    QJsonArray remaining;
    bool found = false;

    const QByteArray codeBytes = code.toUtf8();

    for (const QJsonValue &value: codesDoc.array()) {
        const QString stored = value.toString();

        if (!found &&
            crypto_pwhash_str_verify(
                stored.toUtf8().constData(),
                codeBytes.constData(),
                static_cast<unsigned long long>(codeBytes.size())
            ) == 0) {
            found = true;
        } else {
            remaining.append(stored);
        }
    }

    if (!found) {
        db.rollback();
        return false;
    }

    QSqlQuery update(db);
    update.prepare(R"SQL(
        UPDATE users
        SET backup_codes = :codes
        WHERE user_id = :user_id
    )SQL");

    update.bindValue(
        ":codes",
        QString::fromUtf8(
            QJsonDocument(remaining)
            .toJson(QJsonDocument::Compact)
        )
    );
    update.bindValue(":user_id", userId);

    if (!update.exec() || update.numRowsAffected() != 1) {
        qWarning()
                << "verifyAndConsumeBackupCode: update failed:"
                << update.lastError().text();

        db.rollback();
        return false;
    }

    return commitTransaction(
        db,
        "verifyAndConsumeBackupCode"
    );
}

bool UserDatabase::replaceBackupCodes(
    uint64_t userId,
    const QStringList &hashedCodes) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QJsonArray codes;
    for (const QString &hash: hashedCodes)
        codes.append(hash);

    QSqlQuery update(db);
    update.prepare(R"SQL(
        UPDATE users
        SET backup_codes = :codes
        WHERE user_id = :user_id
          AND is_active = 1
    )SQL");

    update.bindValue(
        ":codes",
        QString::fromUtf8(
            QJsonDocument(codes)
            .toJson(QJsonDocument::Compact)
        )
    );
    update.bindValue(":user_id", QVariant::fromValue(userId));

    if (!update.exec()) {
        qWarning()
                << "replaceBackupCodes: update failed:"
                << update.lastError().text();
        return false;
    }

    // numRowsAffected() is 0 when the stored JSON happens to be identical,
    // which cannot occur here - the codes are freshly random - so 0 means the
    // user id matched nothing active.
    if (update.numRowsAffected() != 1) {
        qWarning()
                << "replaceBackupCodes: no active user with id"
                << userId;
        return false;
    }

    return true;
}

bool UserDatabase::storeRecoveryKey(
    uint64_t userId,
    const QString &publicKeyHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET recovery_public_key = :pubkey
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(":pubkey", publicKeyHex);
    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec()) {
        qWarning() << "storeRecoveryKey failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

QString UserDatabase::getRecoveryKey(
    const QString &accountId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT recovery_public_key
        FROM users
        WHERE account_id = :account_id
          AND is_active = 1
        LIMIT 1
    )SQL");

    query.bindValue(":account_id", accountId);

    if (!query.exec() || !query.next())
        return {};

    return query.value("recovery_public_key").toString();
}

QString UserDatabase::getUserRole(uint64_t userId) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QSqlQuery query(db);
    query.prepare(R"SQL(
        SELECT role
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
    )SQL");
    query.bindValue(":user_id", QVariant::fromValue(userId));

    if (!query.exec()) {
        qWarning()
                << "getUserRole: query failed:"
                << query.lastError().text();
        return QString();
    }
    if (!query.next()) return QString();

    return query.value("role").toString();
}

QString UserDatabase::getUserRoleAnyStatus(uint64_t userId) {
    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    QSqlQuery query(db);
    query.prepare(R"SQL(
        SELECT role
        FROM users
        WHERE user_id = :user_id
    )SQL");
    query.bindValue(":user_id", QVariant::fromValue(userId));

    if (!query.exec()) {
        qWarning()
                << "getUserRoleAnyStatus: query failed:"
                << query.lastError().text();
        return QString();
    }
    if (!query.next()) return QString();

    return query.value("role").toString();
}

bool UserDatabase::setUserRole(
    uint64_t userId,
    const QString &newRole) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET role = :role
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(":role", newRole);
    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec()) {
        qWarning() << "setUserRole failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

bool UserDatabase::reactivateUser(qint64 userId) {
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

    if (!query.exec()) {
        qWarning() << "reactivateUser failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

User UserDatabase::getUserAnyStatus(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT
            user_id,
            account_id,
            username,
            backup_codes,
            profile_picture,
            hashed_password,
            role,
            created_at,
            is_active
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL");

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

    if (!query.next())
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
        query.value("username").toString(),
        query.value("account_id").toString(),
        query.value("profile_picture").toString(),
        query.value("hashed_password").toString(),
        query.value("role").toString(),
        QDateTime::fromString(
            query.value("created_at").toString(),
            Qt::ISODate
        ),
        query.value("is_active").toBool(),
        backupCodes
    );

    return user;
}

QHash<uint64_t, User> UserDatabase::getUsersByIds(
    const QSet<uint64_t> &userIds) {
    QHash<uint64_t, User> result;

    if (userIds.isEmpty())
        return result;

    QStringList placeholders;
    placeholders.reserve(userIds.size());

    int index = 0;

    for (uint64_t id: userIds) {
        Q_UNUSED(id)
        placeholders << QString(":id%1").arg(index++);
    }

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(QString(R"SQL(
        SELECT
            user_id,
            account_id,
            username,
            profile_picture_hash,
            role,
            created_at,
            is_active
        FROM users
        WHERE user_id IN (%1)
    )SQL").arg(placeholders.join(", ")));

    index = 0;

    for (uint64_t id: userIds) {
        query.bindValue(
            QString(":id%1").arg(index++),
            QVariant::fromValue<quint64>(id)
        );
    }

    if (!query.exec()) {
        qWarning() << "getUsersByIds failed:"
                << query.lastError().text();
        return result;
    }

    while (query.next()) {
        User user(
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            "",
            "",
            query.value("role").toString(),
            QDateTime::fromString(
                query.value("created_at").toString(),
                Qt::ISODate
            ),
            query.value("is_active").toBool()
        );

        user.setProfilePictureHash(
            query.value("profile_picture_hash").toString()
        );

        result.insert(
            static_cast<uint64_t>(user.userId()),
            user
        );
    }

    return result;
}

// ---------------------------------------------------------------------------
// DM identity / prekeys
// ---------------------------------------------------------------------------

bool UserDatabase::setDmIdentityKeys(
    uint64_t userId,
    const QString &dhPubKeyHex,
    const QString &signPubKeyHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET
            dm_public_key = :dh,
            dm_sign_public_key = :sign
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(":dh", dhPubKeyHex);
    query.bindValue(":sign", signPubKeyHex);
    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec()) {
        qWarning() << "setDmIdentityKeys failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

bool UserDatabase::upsertSignedPrekey(
    uint64_t userId,
    qint64 keyId,
    const QString &pubKeyHex,
    const QString &sigHex,
    qint64 createdAtMs) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    /*
     * Keep the two-slot model used by the protocol and preserve the
     * existing string representation of the cryptographic material.
     *
     * ON DUPLICATE KEY UPDATE is atomic at the row level.
     */
    query.prepare(R"SQL(
        INSERT INTO dm_signed_prekeys (
            user_id,
            current_key_id,
            current_public_key,
            current_signature,
            current_created_at
        )
        VALUES (
            :user_id,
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

    query.bindValue(":key_id", keyId);
    query.bindValue(":pubkey", pubKeyHex);
    query.bindValue(":sig", sigHex);
    query.bindValue(":created_at", createdAtMs);

    query.bindValue(":new_key_id", keyId);
    query.bindValue(":new_pubkey", pubKeyHex);
    query.bindValue(":new_sig", sigHex);
    query.bindValue(":new_created_at", createdAtMs);

    if (!query.exec()) {
        qWarning() << "upsertSignedPrekey failed:"
                << query.lastError().text();
        return false;
    }

    return true;
}

bool UserDatabase::insertOneTimePrekeys(
    uint64_t userId,
    const QVector<QPair<qint64, QString> > &keys) {
    if (keys.isEmpty())
        return true;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "insertOneTimePrekeys"))
        return false;

    QSqlQuery query(db);

    /*
     * The primary key prevents duplicates. INSERT IGNORE lets a retry of
     * the same OPK batch safely succeed without an application-side SELECT.
     */
    query.prepare(R"SQL(
        INSERT IGNORE INTO dm_one_time_prekeys (
            user_id,
            key_id,
            public_key
        )
        VALUES (
            :user_id,
            :key_id,
            :pubkey
        )
    )SQL");

    for (const auto &[keyId, pubKeyHex]: keys) {
        query.bindValue(
            ":user_id",
            QVariant::fromValue<quint64>(userId)
        );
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

int UserDatabase::countOneTimePrekeys(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT COUNT(*)
        FROM dm_one_time_prekeys
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec() || !query.next())
        return 0;

    return query.value(0).toInt();
}

UserDatabase::DmIdentityKeys UserDatabase::getDmIdentityKeys(
    uint64_t targetUserId) {
    DmIdentityKeys result;

    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT dm_public_key, dm_sign_public_key
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        LIMIT 1
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(targetUserId)
    );

    if (!query.exec() || !query.next())
        return result;

    result.dhPublicKey = query.value("dm_public_key").toString();
    result.signPublicKey = query.value("dm_sign_public_key").toString();

    result.found =
            !result.dhPublicKey.isEmpty() &&
            !result.signPublicKey.isEmpty();

    return result;
}

UserDatabase::DmBundle
UserDatabase::fetchDmBundleAndConsumeOpk(
    uint64_t targetUserId) {
    DmBundle result;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "fetchDmBundleAndConsumeOpk"))
        return result;

    /*
     * Identity keys.
     *
     * No need to separately call getDmIdentityKeys() because that would
     * acquire a second connection and break the atomicity of the whole
     * bundle operation.
     */
    QSqlQuery idQuery(db);

    idQuery.prepare(R"SQL(
        SELECT dm_public_key, dm_sign_public_key
        FROM users
        WHERE user_id = :user_id
          AND is_active = 1
        LIMIT 1
    )SQL");

    idQuery.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(targetUserId)
    );

    if (!idQuery.exec() || !idQuery.next()) {
        db.rollback();
        return result;
    }

    result.dhPublicKey = idQuery.value("dm_public_key").toString();
    result.signPublicKey = idQuery.value("dm_sign_public_key").toString();

    if (result.dhPublicKey.isEmpty() ||
        result.signPublicKey.isEmpty()) {
        db.rollback();
        return result;
    }

    /*
     * The signed-prekey row is one row per user, so this is a single
     * indexed lookup.
     */
    QSqlQuery spkQuery(db);

    spkQuery.prepare(R"SQL(
        SELECT
            current_key_id,
            current_public_key,
            current_signature,
            current_created_at
        FROM dm_signed_prekeys
        WHERE user_id = :user_id
        LIMIT 1
    )SQL");

    spkQuery.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(targetUserId)
    );

    if (!spkQuery.exec() ||
        !spkQuery.next() ||
        spkQuery.value("current_public_key").isNull()) {
        db.rollback();
        return result;
    }

    result.spkKeyId =
            spkQuery.value("current_key_id").toLongLong();

    result.spkPublicKey = spkQuery.value("current_public_key").toString();
    result.spkSignature = spkQuery.value("current_signature").toString();

    /*
     * Pick exactly one OPK and lock it until deletion.
     *
     * The composite PK starts with user_id, so this lookup is efficient.
     */
    QSqlQuery opkSelect(db);

    opkSelect.prepare(R"SQL(
        SELECT key_id, public_key
        FROM dm_one_time_prekeys
        WHERE user_id = :user_id
        ORDER BY key_id ASC
        LIMIT 1
        FOR UPDATE
    )SQL");

    opkSelect.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(targetUserId)
    );

    if (!opkSelect.exec()) {
        qWarning()
                << "fetchDmBundleAndConsumeOpk: OPK select failed:"
                << opkSelect.lastError().text();

        db.rollback();
        return result;
    }

    if (opkSelect.next()) {
        const qint64 keyId =
                opkSelect.value("key_id").toLongLong();

        QSqlQuery opkDelete(db);

        opkDelete.prepare(R"SQL(
            DELETE FROM dm_one_time_prekeys
            WHERE user_id = :user_id
              AND key_id = :key_id
        )SQL");

        opkDelete.bindValue(
            ":user_id",
            QVariant::fromValue<quint64>(targetUserId)
        );
        opkDelete.bindValue(":key_id", keyId);

        if (!opkDelete.exec() ||
            opkDelete.numRowsAffected() != 1) {
            qWarning()
                    << "fetchDmBundleAndConsumeOpk: OPK delete failed:"
                    << opkDelete.lastError().text();

            db.rollback();
            return result;
        }

        result.hasOpk = true;
        result.opkKeyId = keyId;
        result.opkPublicKey = opkSelect.value("public_key").toString();
    }

    if (!commitTransaction(
        db,
        "fetchDmBundleAndConsumeOpk")) {
        return DmBundle{};
    }

    result.found = true;
    return result;
}

// ---------------------------------------------------------------------------
// DM control mailbox
// ---------------------------------------------------------------------------

bool UserDatabase::queueDmControl(
    uint64_t toUserId,
    uint64_t fromUserId,
    const QString &kind,
    const QJsonObject &payload) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        INSERT INTO dm_control_mailbox (
            to_user_id,
            from_user_id,
            kind,
            payload
        )
        VALUES (
            :to,
            :from,
            :kind,
            :payload
        )
    )SQL");

    query.bindValue(
        ":to",
        QVariant::fromValue<quint64>(toUserId)
    );
    query.bindValue(
        ":from",
        QVariant::fromValue<quint64>(fromUserId)
    );
    query.bindValue(":kind", kind);
    query.bindValue(
        ":payload",
        QString::fromUtf8(
            QJsonDocument(payload)
            .toJson(QJsonDocument::Compact)
        )
    );

    if (!query.exec()) {
        qWarning() << "queueDmControl failed:"
                << query.lastError().text();
        return false;
    }

    return true;
}

QVector<UserDatabase::DmControlMessage>
UserDatabase::drainDmControlMailbox(uint64_t toUserId) {
    QVector<DmControlMessage> result;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "drainDmControlMailbox"))
        return result;

    /*
     * Establish a fixed mailbox boundary.
     *
     * Messages inserted while we are draining remain in the mailbox for
     * the next drain instead of potentially being deleted by this drain.
     */
    QSqlQuery boundaryQuery(db);

    boundaryQuery.prepare(R"SQL(
        SELECT COALESCE(MAX(id), 0)
        FROM dm_control_mailbox
        WHERE to_user_id = :to_user_id
    )SQL");

    boundaryQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );

    if (!boundaryQuery.exec() ||
        !boundaryQuery.next()) {
        db.rollback();
        return result;
    }

    const quint64 maxId =
            boundaryQuery.value(0).toULongLong();

    if (maxId == 0) {
        db.rollback();
        return result;
    }

    /*
     * Fetch only the rows belonging to this drain.
     *
     * The (to_user_id, id) index supports both the filter and ordering.
     */
    QSqlQuery selectQuery(db);

    selectQuery.prepare(R"SQL(
        SELECT id, from_user_id, kind, payload
        FROM dm_control_mailbox
        WHERE to_user_id = :to_user_id
          AND id <= :max_id
        ORDER BY id ASC
    )SQL");

    selectQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );
    selectQuery.bindValue(
        ":max_id",
        QVariant::fromValue<quint64>(maxId)
    );

    if (!selectQuery.exec()) {
        qWarning()
                << "drainDmControlMailbox select failed:"
                << selectQuery.lastError().text();

        db.rollback();
        return result;
    }

    while (selectQuery.next()) {
        DmControlMessage message;

        message.fromUserId =
                selectQuery.value("from_user_id").toULongLong();

        message.kind =
                selectQuery.value("kind").toString();

        message.payload =
                QJsonDocument::fromJson(
                    selectQuery.value("payload")
                    .toString()
                    .toUtf8()
                ).object();

        result.push_back(std::move(message));
    }

    /*
     * No giant IN(id0,id1,...) query is necessary.
     *
     * The mailbox recipient + boundary uniquely defines this drain.
     */
    QSqlQuery deleteQuery(db);

    deleteQuery.prepare(R"SQL(
        DELETE FROM dm_control_mailbox
        WHERE to_user_id = :to_user_id
          AND id <= :max_id
    )SQL");

    deleteQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );
    deleteQuery.bindValue(
        ":max_id",
        QVariant::fromValue<quint64>(maxId)
    );

    if (!deleteQuery.exec()) {
        qWarning()
                << "drainDmControlMailbox delete failed:"
                << deleteQuery.lastError().text();

        db.rollback();
        result.clear();
        return result;
    }

    if (!commitTransaction(db, "drainDmControlMailbox")) {
        result.clear();
        return result;
    }

    return result;
}

// ---------------------------------------------------------------------------
// DM mailbox preference
// ---------------------------------------------------------------------------

bool UserDatabase::setDmMailboxPreference(
    uint64_t userId,
    bool enabled) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        UPDATE users
        SET dm_mailbox_on = :val
        WHERE user_id = :user_id
    )SQL");

    query.bindValue(":val", enabled ? 1 : 0);
    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec()) {
        qWarning()
                << "setDmMailboxPreference failed:"
                << query.lastError().text();
        return false;
    }

    return query.numRowsAffected() > 0;
}

bool UserDatabase::getDmMailboxPreference(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        SELECT dm_mailbox_on
        FROM users
        WHERE user_id = :user_id
        LIMIT 1
    )SQL");

    query.bindValue(
        ":user_id",
        QVariant::fromValue<quint64>(userId)
    );

    if (!query.exec() || !query.next())
        return true;

    return query.value(0).toInt() != 0;
}

// ---------------------------------------------------------------------------
// DM encrypted message mailbox
// ---------------------------------------------------------------------------

bool UserDatabase::queueDmMessageMailbox(
    uint64_t toUserId,
    uint64_t fromUserId,
    const QString &ciphertextB64,
    const QString &nonceB64,
    qint64 timestampMs,
    const QString &ratchetKeyB64,
    quint32 previousChainLength,
    quint32 messageNumber)
{
    auto guard = acquire();
    QSqlQuery query(guard.db());

    query.prepare(R"SQL(
        INSERT INTO dm_message_mailbox (
            to_user_id,
            from_user_id,
            ciphertext,
            nonce,
            timestamp,
            ratchet_pub,
            prev_chain_len,
            msg_num
        )
        VALUES (
            :to,
            :from,
            :ct,
            :nonce,
            :ts,
            :ratchet,
            :prev,
            :num
        )
    )SQL");

    query.bindValue(
        ":to",
        QVariant::fromValue<quint64>(toUserId)
    );
    query.bindValue(
        ":from",
        QVariant::fromValue<quint64>(fromUserId)
    );
    query.bindValue(":ct", ciphertextB64);
    query.bindValue(":nonce", nonceB64);
    query.bindValue(":ts", timestampMs);
    query.bindValue(":ratchet", ratchetKeyB64);
    query.bindValue(":prev", previousChainLength);
    query.bindValue(":num", messageNumber);

    if (!query.exec()) {
        qWarning()
                << "queueDmMessageMailbox failed:"
                << query.lastError().text();
        return false;
    }

    return true;
}

QVector<UserDatabase::MailboxedDmMessage>
UserDatabase::drainDmMessageMailbox(uint64_t toUserId) {
    QVector<MailboxedDmMessage> result;

    auto guard = acquire();
    QSqlDatabase &db = guard.db();

    if (!beginTransaction(db, "drainDmMessageMailbox"))
        return result;

    /*
     * Fixed boundary prevents messages arriving during this operation
     * from being consumed by the current drain.
     */
    QSqlQuery boundaryQuery(db);

    boundaryQuery.prepare(R"SQL(
        SELECT COALESCE(MAX(id), 0)
        FROM dm_message_mailbox
        WHERE to_user_id = :to_user_id
    )SQL");

    boundaryQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );

    if (!boundaryQuery.exec() ||
        !boundaryQuery.next()) {
        db.rollback();
        return result;
    }

    const quint64 maxId =
            boundaryQuery.value(0).toULongLong();

    if (maxId == 0) {
        db.rollback();
        return result;
    }

    QSqlQuery selectQuery(db);

    selectQuery.prepare(R"SQL(
        SELECT
            id,
            from_user_id,
            ciphertext,
            nonce,
            timestamp,
            ratchet_pub,
            prev_chain_len,
            msg_num
        FROM dm_message_mailbox
        WHERE to_user_id = :to_user_id
          AND id <= :max_id
        ORDER BY id ASC
    )SQL");

    selectQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );
    selectQuery.bindValue(
        ":max_id",
        QVariant::fromValue<quint64>(maxId)
    );

    if (!selectQuery.exec()) {
        qWarning()
                << "drainDmMessageMailbox select failed:"
                << selectQuery.lastError().text();

        db.rollback();
        return result;
    }

    while (selectQuery.next()) {
        MailboxedDmMessage message;

        message.fromUserId =
                selectQuery.value("from_user_id").toULongLong();

        message.ciphertext =
                selectQuery.value("ciphertext").toString();

        message.nonce =
                selectQuery.value("nonce").toString();

        message.timestampMs =
                selectQuery.value("timestamp").toLongLong();

        message.ratchetKey =
                selectQuery.value("ratchet_pub").toString();

        message.previousChainLength =
                selectQuery.value("prev_chain_len").toUInt();

        message.messageNumber =
                selectQuery.value("msg_num").toUInt();

        result.push_back(std::move(message));
    }

    /*
     * Delete exactly the rows represented by this drain.
     * No dynamic IN (...) list is required.
     */
    QSqlQuery deleteQuery(db);

    deleteQuery.prepare(R"SQL(
        DELETE FROM dm_message_mailbox
        WHERE to_user_id = :to_user_id
          AND id <= :max_id
    )SQL");

    deleteQuery.bindValue(
        ":to_user_id",
        QVariant::fromValue<quint64>(toUserId)
    );
    deleteQuery.bindValue(
        ":max_id",
        QVariant::fromValue<quint64>(maxId)
    );

    if (!deleteQuery.exec()) {
        qWarning()
                << "drainDmMessageMailbox delete failed:"
                << deleteQuery.lastError().text();

        db.rollback();
        result.clear();
        return result;
    }

    if (!commitTransaction(db, "drainDmMessageMailbox")) {
        result.clear();
        return result;
    }

    return result;
}
