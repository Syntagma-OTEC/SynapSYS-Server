#include "UserDatabase.h"
#include "../utils/AuthUtils.h"
#include <QSqlQuery>
#include <QSqlError>
#include <QJsonDocument>
#include <QJsonArray>
#include <QDateTime>
#include <QUuid>
#include <sodium.h>
#include <iostream>
#include <stdexcept>

using synapsys::services::UserDatabase;

// ---------------------------------------------------------------------------
// Construction / destruction
// ---------------------------------------------------------------------------

UserDatabase::UserDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file");

    const int poolSize = dotenv::config.get<int>("DB_POOL_SIZE", 4);

    const auto host   = dotenv::config.get<std::string>("USR_DB_HOST", "localhost");
    const auto user   = dotenv::config.get<std::string>("USR_DB_USER", "localuser");
    const auto pass   = dotenv::config.get<std::string>("USR_DB_PASS",  "localpass");
    const auto dbName = dotenv::config.get<std::string>("USR_DB_NAME",  "localdb");

    for (int i = 0; i < poolSize; ++i) {
        std::string name = "nerv_pool_" + std::to_string(i) + "_"
                         + QUuid::createUuid().toString().toStdString();
        connectionNames_.push_back(name);

        auto conn = std::make_unique<QSqlDatabase>(
            QSqlDatabase::addDatabase("QMYSQL", QString::fromStdString(name))
        );
        conn->setHostName(QString::fromStdString(host));
        conn->setUserName(QString::fromStdString(user));
        conn->setPassword(QString::fromStdString(pass));
        conn->setDatabaseName(QString::fromStdString(dbName));

        if (!conn->open())
            throw std::runtime_error("UserDatabase: failed to open connection "
                                     + name + ": "
                                     + conn->lastError().text().toStdString());

        available_.push_back(conn.get());
        connections_.push_back(std::move(conn));
    }
}

UserDatabase::~UserDatabase() {
    for (auto& conn : connections_)
        if (conn->isOpen()) conn->close();

    // QSqlDatabase::removeDatabase(name) warns "still in use" if ANY
    // QSqlDatabase object referencing that connection name is still alive,
    // and that includes the QSqlDatabase objects we ourselves are holding
    // in connections_ (they're the very handles addDatabase() returned in
    // the constructor). Drop own handles first, clearing the vectors
    // destroys the unique_ptr<QSqlDatabase> objects, so the only reference
    // left by the time it calls removeDatabase() is the one being removed.
    available_.clear();
    connections_.clear();

    for (const auto& name : connectionNames_)
        QSqlDatabase::removeDatabase(QString::fromStdString(name));
}

// ---------------------------------------------------------------------------
// Pool mechanics
// ---------------------------------------------------------------------------

UserDatabase::ConnectionGuard UserDatabase::acquire() {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait(lock, [this] { return !available_.empty(); });
    QSqlDatabase* conn = available_.back();
    available_.pop_back();
    return ConnectionGuard(this, conn);
}

void UserDatabase::release(QSqlDatabase* conn) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        available_.push_back(conn);
    }
    cv_.notify_one();
}

// ---------------------------------------------------------------------------
// Schema initialisation
// ---------------------------------------------------------------------------

bool UserDatabase::initializeDatabase() {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    bool success = query.exec(R"(
        CREATE TABLE IF NOT EXISTS `users` (
          `id`                  BIGINT       AUTO_INCREMENT,
          `user_id`             BIGINT       NOT NULL UNIQUE,
          `account_id`          VARCHAR(32)  NOT NULL UNIQUE,
          `username`            VARCHAR(255) NOT NULL,
          `backup_codes`        TEXT,
          `profile_picture`     LONGTEXT,
          `hashed_password`     VARCHAR(255) NOT NULL,
          `recovery_public_key` VARCHAR(64)  DEFAULT NULL,
          `dm_public_key`       VARCHAR(64)  DEFAULT NULL,
          `role`                VARCHAR(128) NOT NULL DEFAULT 'member',
          `created_at`          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
          `is_active`           TINYINT(1)   NOT NULL DEFAULT 1,
          PRIMARY KEY (`id`),
          KEY `IDX_USER_ID`   (`user_id`),
          KEY `IDX_ACCOUNT_ID`(`account_id`),
          KEY `IDX_USERNAME`  (`username`),
          KEY `IDX_IS_ACTIVE` (`is_active`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
    )");
    if (!success)
        std::cerr << "initializeDatabase failed: "
                  << query.lastError().text().toStdString() << "\n";
    return success;
}

// ---------------------------------------------------------------------------
// User operations — each acquires its own connection from the pool
// ---------------------------------------------------------------------------

bool UserDatabase::insertUser(const User& user) {
    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    QJsonArray codesArray;
    for (const QString& code : user.backupCodes())
        codesArray.append(code);
    QString codesJson = QString::fromUtf8(
        QJsonDocument(codesArray).toJson(QJsonDocument::Compact)
    );

    QSqlQuery query(db);
    query.prepare(R"(
        INSERT INTO users
            (user_id, account_id, username, backup_codes,
             profile_picture, hashed_password, role, created_at, is_active)
        SELECT :user_id, :account_id, :username, :backup_codes,
               :profile_picture, :password, :role, :created_at, :is_active
        WHERE NOT EXISTS (
            SELECT 1 FROM users
            WHERE username = :username OR user_id = :user_id OR account_id = :account_id
        );
    )");
    query.bindValue(":user_id",         QString::number(user.userId()));
    query.bindValue(":account_id",      user.accountId());
    query.bindValue(":username",        user.username());
    query.bindValue(":backup_codes",    codesJson);
    query.bindValue(":profile_picture", user.profilePicture());
    query.bindValue(":password",        user.hashedPassword());
    query.bindValue(":role",            user.role());
    query.bindValue(":created_at",      user.createdAt().toString(Qt::ISODate));
    query.bindValue(":is_active",       user.isActive());

    if (!query.exec()) {
        std::cerr << "insertUser failed: "
                  << query.lastError().text().toStdString() << "\n";
        return false;
    }
    if (query.numRowsAffected() == 0) {
        std::cerr << "insertUser skipped: duplicate username/user_id/account_id\n";
        return false;
    }
    return true;
}

User UserDatabase::getUser(const qint64& userId, const std::string& username) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(R"(
        SELECT id, user_id, account_id, username, backup_codes,
               profile_picture, hashed_password, role, created_at, is_active
        FROM users
        WHERE (user_id = :user_id OR username = :username OR account_id = :account_id)
          AND is_active = 1
    )");
    query.bindValue(":user_id",    QVariant::fromValue(userId));
    query.bindValue(":username",   QString::fromStdString(username));
    query.bindValue(":account_id", QString::fromStdString(username));

    User user;
    if (!query.exec()) {
        std::cerr << "getUser failed: "
                  << query.lastError().text().toStdString() << "\n";
        return user;
    }
    if (query.next()) {
        QStringList backupCodes;
        QJsonDocument codesDoc = QJsonDocument::fromJson(
            query.value("backup_codes").toString().toUtf8()
        );
        if (codesDoc.isArray())
            for (const auto& v : codesDoc.array())
                backupCodes << v.toString();

        user = User(
            query.value("id").toLongLong(),
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            query.value("profile_picture").toString(),
            query.value("hashed_password").toString(),
            query.value("role").toString(),
            QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
            query.value("is_active").toBool(),
            backupCodes
        );
    }
    return user;
}

User UserDatabase::getUser(uint64_t userId) {
    return getUser(static_cast<qint64>(userId), {});
}

std::vector<User> UserDatabase::getUsers() {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "SELECT id, user_id, account_id, username, profile_picture, "
        "role, created_at, is_active FROM users"
    );

    std::vector<User> users;
    if (!query.exec()) {
        std::cerr << "getUsers failed: "
                  << query.lastError().text().toStdString() << "\n";
        return users;
    }
    while (query.next()) {
        users.emplace_back(
            query.value("id").toLongLong(),
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            query.value("profile_picture").toString(),
            "",
            query.value("role").toString(),
            QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
            query.value("is_active").toBool()
        );
    }
    return users;
}

bool UserDatabase::deactivateUser(const qint64& userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "UPDATE users SET is_active = 0 WHERE id = :user_id AND is_active = 1"
    );
    query.bindValue(":user_id", QVariant::fromValue(userId));
    if (!query.exec()) {
        std::cerr << "deactivateUser failed: "
                  << query.lastError().text().toStdString() << "\n";
        return false;
    }
    return query.numRowsAffected() > 0;
}

bool UserDatabase::deleteUser(const qint64& userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("DELETE FROM users WHERE id = :user_id");
    query.bindValue(":user_id", QVariant::fromValue(userId));
    if (!query.exec()) {
        std::cerr << "deleteUser failed: "
                  << query.lastError().text().toStdString() << "\n";
        return false;
    }
    return query.numRowsAffected() > 0;
}

bool UserDatabase::updateUser(
    uint64_t userId,
    const std::string& oldPassword,
    const std::string& newUsername,
    const std::string& newPassword,
    const std::string& newProfilePic,
    bool skipPasswordVerification)
{
    // Read current user first — uses one connection
    User existing = getUser(userId);
    if (existing.userId() == 0) {
        qWarning() << "updateUser: user not found for userId:" << userId;
        return false;
    }

    const QString qNewUsername   = QString::fromStdString(newUsername);
    const QString qNewPassword   = QString::fromStdString(newPassword);
    const QString qNewProfilePic = QString::fromStdString(newProfilePic);
    const bool passwordChange    = !qNewPassword.isEmpty();

    if (passwordChange && !skipPasswordVerification) {
        if (oldPassword.empty()) {
            qWarning() << "updateUser: old password required";
            return false;
        }
        if (!validateUser(oldPassword, existing.hashedPassword().toStdString())) {
            qWarning() << "updateUser: invalid current password for userId:" << userId;
            return false;
        }
    }

    // Check username uniqueness — uses another connection
    if (!qNewUsername.isEmpty() && qNewUsername != existing.username()) {
        auto guard = acquire();
        QSqlQuery check(guard.db());
        check.prepare(
            "SELECT COUNT(*) FROM users WHERE username = :u AND user_id != :id"
        );
        check.bindValue(":u",  qNewUsername);
        check.bindValue(":id", QVariant::fromValue<quint64>(userId));
        if (check.exec() && check.next() && check.value(0).toInt() > 0) {
            qWarning() << "updateUser: username taken:" << qNewUsername;
            return false;
        }
    }

    // Build SET clause
    QStringList fields;
    QList<QVariant> values;
    if (!qNewUsername.isEmpty() && qNewUsername != existing.username()) {
        fields << "username = ?"; values << qNewUsername;
    }
    if (passwordChange) {
        fields << "hashed_password = ?"; values << qNewPassword;
    }
    if (!qNewProfilePic.isEmpty() && qNewProfilePic != existing.profilePicture()) {
        fields << "profile_picture = ?"; values << qNewProfilePic;
    }
    if (fields.isEmpty()) return true; // nothing to do

    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    if (!db.transaction()) {
        qWarning() << "updateUser: failed to start transaction";
        return false;
    }

    QSqlQuery query(db);
    query.prepare("UPDATE users SET " + fields.join(", ") + " WHERE user_id = ?");
    for (const QVariant& v : values) query.addBindValue(v);
    query.addBindValue(QVariant::fromValue<quint64>(userId));

    if (!query.exec() || query.numRowsAffected() == 0) {
        qWarning() << "updateUser: UPDATE failed:" << query.lastError().text();
        db.rollback();
        return false;
    }

    if (!db.commit()) {
        qWarning() << "updateUser: commit failed";
        return false;
    }
    return true;
}

bool UserDatabase::verifyAndConsumeBackupCode(
    const QString& accountId, const QString& code)
{
    auto guard = acquire();
    QSqlDatabase& db = guard.db();

    QSqlQuery query(db);
    query.prepare(
        "SELECT id, backup_codes FROM users "
        "WHERE account_id = :account_id AND is_active = 1"
    );
    query.bindValue(":account_id", accountId);
    if (!query.exec() || !query.next()) return false;

    qint64 dbId = query.value("id").toLongLong();
    QJsonDocument codesDoc = QJsonDocument::fromJson(
        query.value("backup_codes").toString().toUtf8()
    );
    if (!codesDoc.isArray()) return false;

    QJsonArray remaining;
    bool found = false;
    for (const auto& val : codesDoc.array()) {
        QString stored = val.toString();
        if (!found && crypto_pwhash_str_verify(
                stored.toStdString().c_str(),
                code.toStdString().c_str(),
                code.size()) == 0) {
            found = true;
        } else {
            remaining.append(stored);
        }
    }
    if (!found) return false;

    QSqlQuery update(db);
    update.prepare("UPDATE users SET backup_codes = :codes WHERE id = :id");
    update.bindValue(":codes", QString::fromUtf8(
        QJsonDocument(remaining).toJson(QJsonDocument::Compact)));
    update.bindValue(":id", dbId);
    update.exec();
    return true;
}

bool UserDatabase::storeRecoveryKey(uint64_t userId, const QString& publicKeyHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "UPDATE users SET recovery_public_key = :pubkey WHERE user_id = :user_id"
    );
    query.bindValue(":pubkey",   publicKeyHex);
    query.bindValue(":user_id",  QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "storeRecoveryKey failed:" << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

QString UserDatabase::getRecoveryKey(const QString& accountId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "SELECT recovery_public_key FROM users "
        "WHERE account_id = :account_id AND is_active = 1"
    );
    query.bindValue(":account_id", accountId);
    if (!query.exec() || !query.next()) return {};
    return query.value("recovery_public_key").toString();
}

bool UserDatabase::setUserRole(uint64_t userId, const QString &newRole) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("UPDATE users SET role = :role WHERE user_id = :user_id");
    query.bindValue(":role", newRole);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "setUserRole failed: " << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

bool UserDatabase::reactivateUser(qint64 userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("UPDATE users SET is_active = 1 WHERE id = :user_id AND is_active = 0");
    query.bindValue(":user_id", QVariant::fromValue(userId));
    if (!query.exec()) {
        qWarning() << "reactivateUser failed: " << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

User UserDatabase::getUserAnyStatus(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(R"(
        SELECT id, user_id, account_id, username, backup_codes,
               profile_picture, hashed_password, role, created_at, is_active
        FROM users
        WHERE user_id = :user_id
    )");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));

    User user;
    if (!query.exec()) {
        std::cerr << "getUserAnyStatus failed: " << query.lastError().text().toStdString() << "\n";
        return user;
    }
    if (query.next()) {
        user = User(
            query.value("id").toLongLong(),
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            query.value("profile_picture").toString(),
            query.value("hashed_password").toString(),
            query.value("role").toString(),
            QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
            query.value("is_active").toBool()
        );
    }
    return user;
}

QHash<uint64_t, User> UserDatabase::getUsersByIds(const QSet<uint64_t>& userIds) {
    QHash<uint64_t, User> result;
    if (userIds.isEmpty()) return result;

    QStringList placeholders;
    placeholders.reserve(userIds.size());
    int i = 0;
    for (uint64_t id : userIds) {
        Q_UNUSED(id)
        placeholders << QString(":id%1").arg(i++);
    }

    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(QString(R"(
        SELECT id, user_id, account_id, username, backup_codes, profile_picture, hashed_password, role, created_at, is_active
        FROM users
        WHERE user_id IN (%1)
    )").arg(placeholders.join(", ")));

    i = 0;
    for (uint64_t id : userIds) {
        query.bindValue(QString(":id%1").arg(i++), QVariant::fromValue<quint64>(id));
    }

    if (!query.exec()) {
        std::cerr << "getUsersByIds failed: " << query.lastError().text().toStdString() << "\n";
        return result;
    }

    while (query.next()) {
        User user(
            query.value("id").toLongLong(),
            query.value("user_id").toLongLong(),
            query.value("username").toString(),
            query.value("account_id").toString(),
            query.value("profile_picture").toString(),
            query.value("hashed_password").toString(),
            query.value("role").toString(),
            QDateTime::fromString(query.value("created_at").toString(), Qt::ISODate),
            query.value("is_active").toBool()
        );
        result.insert(static_cast<uint64_t>(user.userId()), user);
    }
    return result;
}

bool UserDatabase::setDmPublicKey(uint64_t userId, const QString& pubKeyHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "UPDATE users SET dm_public_key = :pubkey WHERE user_id = :user_id"
    );
    query.bindValue(":pubkey",  pubKeyHex);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "setDmPublicKey failed:" << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

QString UserDatabase::getDmPublicKeyByUsername(const QString& username) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "SELECT dm_public_key FROM users WHERE username = :username AND is_active = 1"
    );
    query.bindValue(":username", username);
    if (!query.exec() || !query.next()) return {};
    return query.value("dm_public_key").toString();
}