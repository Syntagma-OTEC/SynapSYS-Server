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

    struct TableDef {const char* name; const char* sql;};
    const TableDef tables[] = {
        {
            "users",
            R"(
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
                  `dm_sign_public_key`  VARCHAR(64)  DEFAULT NULL,
                  `role`                VARCHAR(128) NOT NULL DEFAULT 'member',
                  `created_at`          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
                  `is_active`           TINYINT(1)   NOT NULL DEFAULT 1,
                  `dm_mailbox_on`       TINYINT(1)   NOT NULL DEFAULT 1,
                  PRIMARY KEY (`id`),
                  KEY `IDX_USER_ID`   (`user_id`),
                  KEY `IDX_ACCOUNT_ID`(`account_id`),
                  KEY `IDX_USERNAME`  (`username`),
                  KEY `IDX_IS_ACTIVE` (`is_active`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
            )"
        },
        {
            "dm_signed_prekeys",
            R"(
                CREATE TABLE IF NOT EXISTS `dm_signed_prekeys` (
                  `user_id`               BIGINT          NOT NULL,
                  `current_key_id`        BIGINT          DEFAULT NULL,
                  `current_public_key`    VARCHAR(64)     DEFAULT NULL,
                  `current_signature`     VARCHAR(128)    DEFAULT NULL,
                  `current_created_at`    BIGINT          DEFAULT NULL,
                  `previous_key_id`       BIGINT          DEFAULT NULL,
                  `previous_public_key`   VARCHAR(64)     DEFAULT NULL,
                  `previous_signature`    VARCHAR(128)    DEFAULT NULL,
                  PRIMARY KEY (`user_id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
            )"
        },
        {
            "dm_one_time_prekeys",
            R"(
                CREATE TABLE IF NOT EXISTS `dm_one_time_prekeys` (
                  `id`          BIGINT      AUTO_INCREMENT,
                  `user_id`     BIGINT      NOT NULL,
                  `key_id`      BIGINT      NOT NULL,
                  `public_key`  VARCHAR(64) NOT NULL,
                  PRIMARY KEY (`id`),
                  UNIQUE KEY `UNIQ_USER_KEY` (`user_id`, `key_id`),
                  KEY `IDX_USER_ID` (`user_id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
            )"
        },
        {
            "dm_handshake_mailbox",
            R"(
                CREATE TABLE IF NOT EXISTS `dm_handshake_mailbox` (
                  `id`                      BIGINT      AUTO_INCREMENT,
                  `to_user_id`              BIGINT      NOT NULL,
                  `from_user_id`            BIGINT      NOT NULL,
                  `ephemeral_public_key`    VARCHAR(64) NOT NULL,
                  `spk_key_id`              BIGINT      NOT NULL,
                  `opk_key_id`              BIGINT      DEFAULT NULL,
                  `created_at`              DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
                  `history_hint`            TINYINT(1)  NOT NULL DEFAULT 1,
                  PRIMARY KEY (`id`),
                  KEY `IDX_TO_USER_ID` (`to_user_id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
            )"
        },
        {
            "dm_message_mailbox",
            R"(
                CREATE TABLE IF NOT EXISTS `dm_message_mailbox` (
                  `id`            BIGINT      AUTO_INCREMENT,
                  `to_user_id`    BIGINT      NOT NULL,
                  `from_user_id`  BIGINT      NOT NULL,
                  `ciphertext`    TEXT        NOT NULL,
                  `nonce`         VARCHAR(64) NOT NULL,
                  `timestamp`     BIGINT      NOT NULL,
                  `created_at`    DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
                  PRIMARY KEY (`id`),
                  KEY `IDX_TO_USER_ID` (`to_user_id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
            )"
        }
    };

    for (const auto& t : tables) {
        if (!query.exec(t.sql)) {
            std::cerr << "initializeDatabase failed on `" << t.name << "`: "
                      << query.lastError().text().toStdString() << "\n";
            return false;
        }
    }

    return true;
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
               profile_picture, hashed_password, role, created_at,
               is_active, dm_mailbox_on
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
            backupCodes,
            query.value("dm_mailbox_on").toBool()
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

bool UserDatabase::setDmIdentityKeys(uint64_t userId, const QString& dhPubKeyHex, const QString& signPubKeyHex) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "UPDATE users SET dm_public_key = :dh, dm_sign_public_key = :sign WHERE user_id = :user_id"
    );
    query.bindValue(":dh",      dhPubKeyHex);
    query.bindValue(":sign",    signPubKeyHex);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "setDmIdentityKeys failed:" << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

bool UserDatabase::upsertSignedPrekey(uint64_t userId, qint64 keyId, const QString& pubKeyHex, const QString& sigHex, qint64 createdAtMs) {
    auto guard = acquire();
    QSqlQuery query(guard.db());

    // Roll current -> previous, set new current, in one statement.
    // MySQL upsert: if a row exists, shift; if not, insert fresh with no previous.
    query.prepare(
        "INSERT INTO dm_signed_prekeys "
        "  (user_id, current_key_id, current_public_key, current_signature, current_created_at) "
        "VALUES (:user_id, :key_id, :pubkey, :sig, :created_at) "
        "ON DUPLICATE KEY UPDATE "
        "  previous_key_id = current_key_id, "
        "  previous_public_key = current_public_key, "
        "  previous_signature = current_signature, "
        "  current_key_id = VALUES(current_key_id), "
        "  current_public_key = VALUES(current_public_key), "
        "  current_signature = VALUES(current_signature), "
        "  current_created_at = VALUES(current_created_at)"
    );
    query.bindValue(":user_id",    QVariant::fromValue<quint64>(userId));
    query.bindValue(":key_id",     keyId);
    query.bindValue(":pubkey",     pubKeyHex);
    query.bindValue(":sig",        sigHex);
    query.bindValue(":created_at", createdAtMs);

    if (!query.exec()) {
        qWarning() << "upsertSignedPrekey failed:" << query.lastError().text();
        return false;
    }
    return true;
}

bool UserDatabase::insertOneTimePrekeys(uint64_t userId, const QVector<QPair<qint64, QString>>& keys) {
    if (keys.isEmpty()) return true;
    auto guard = acquire();

    guard.db().transaction();
    QSqlQuery query(guard.db());
    query.prepare("INSERT IGNORE INTO dm_one_time_prekeys (user_id, key_id, public_key) VALUES (:user_id, :key_id, :pubkey)");

    for (const auto& [keyId, pubKeyHex] : keys) {
        query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
        query.bindValue(":key_id",  keyId);
        query.bindValue(":pubkey",  pubKeyHex);
        if (!query.exec()) {
            qWarning() << "insertOneTimePrekeys failed:" << query.lastError().text();
            guard.db().rollback();
            return false;
        }
    }
    guard.db().commit();
    return true;
}

int UserDatabase::countOneTimePrekeys(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("SELECT COUNT(*) FROM dm_one_time_prekeys WHERE user_id = :user_id");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec() || !query.next()) return 0;
    return query.value(0).toInt();
}

UserDatabase::DmIdentityKeys UserDatabase::getDmIdentityKeys(uint64_t targetUserId) {
    DmIdentityKeys result;
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "SELECT dm_public_key, dm_sign_public_key FROM users WHERE user_id = :user_id AND is_active = 1"
    );
    query.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
    if (!query.exec() || !query.next()) return result;

    result.dhPublicKey   = query.value("dm_public_key").toString();
    result.signPublicKey = query.value("dm_sign_public_key").toString();
    result.found = !result.dhPublicKey.isEmpty() && !result.signPublicKey.isEmpty();
    return result;
}

// This is the one that has to be atomic: identity + SPK lookup, plus popping
// exactly one OPK row, all inside a single transaction so two simultaneous
// bundle requests for the same target can never walk away with the same OPK.
UserDatabase::DmBundle UserDatabase::fetchDmBundleAndConsumeOpk(uint64_t targetUserId) {
    DmBundle result;
    auto guard = acquire();

    guard.db().transaction();

    QSqlQuery idQuery(guard.db());
    idQuery.prepare(
        "SELECT dm_public_key, dm_sign_public_key FROM users WHERE user_id = :user_id AND is_active = 1"
    );
    idQuery.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
    if (!idQuery.exec() || !idQuery.next()) {
        guard.db().rollback();
        return result;
    }
    result.dhPublicKey   = idQuery.value("dm_public_key").toString();
    result.signPublicKey = idQuery.value("dm_sign_public_key").toString();
    if (result.dhPublicKey.isEmpty() || result.signPublicKey.isEmpty()) {
        guard.db().rollback();
        return result;
    }

    QSqlQuery spkQuery(guard.db());
    spkQuery.prepare(
        "SELECT current_key_id, current_public_key, current_signature "
        "FROM dm_signed_prekeys WHERE user_id = :user_id"
    );
    spkQuery.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
    if (!spkQuery.exec() || !spkQuery.next() || spkQuery.value("current_public_key").toString().isEmpty()) {
        guard.db().rollback();
        return result;   // target hasn't uploaded a signed prekey yet
    }
    result.spkKeyId      = spkQuery.value("current_key_id").toLongLong();
    result.spkPublicKey  = spkQuery.value("current_public_key").toString();
    result.spkSignature  = spkQuery.value("current_signature").toString();

    // SELECT ... FOR UPDATE locks the row so a concurrent transaction can't
    // pick the same one before we DELETE it below.
    QSqlQuery opkSelect(guard.db());
    opkSelect.prepare(
        "SELECT id, key_id, public_key FROM dm_one_time_prekeys "
        "WHERE user_id = :user_id ORDER BY id ASC LIMIT 1 FOR UPDATE"
    );
    opkSelect.bindValue(":user_id", QVariant::fromValue<quint64>(targetUserId));
    if (opkSelect.exec() && opkSelect.next()) {
        qint64 rowId = opkSelect.value("id").toLongLong();

        QSqlQuery opkDelete(guard.db());
        opkDelete.prepare("DELETE FROM dm_one_time_prekeys WHERE id = :id");
        opkDelete.bindValue(":id", rowId);
        if (opkDelete.exec()) {
            result.hasOpk      = true;
            result.opkKeyId    = opkSelect.value("key_id").toLongLong();
            result.opkPublicKey = opkSelect.value("public_key").toString();
        }
    }
    // No OPK available: hasOpk stays false, bundle still valid, handshake just
    // degrades gracefully without DH4.

    guard.db().commit();
    result.found = true;
    return result;
}

bool UserDatabase::queueHandshakeMailbox(uint64_t toUserId, uint64_t fromUserId, const QString& ephemeralPubKeyHex,
                                          qint64 spkKeyId, bool hasOpk, qint64 opkKeyId, bool historyHint) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "INSERT INTO dm_handshake_mailbox (to_user_id, from_user_id, ephemeral_public_key, spk_key_id, opk_key_id, history_hint) "
        "VALUES (:to, :from, :ek, :spk, :opk, :hint)"
    );
    query.bindValue(":to",   QVariant::fromValue<quint64>(toUserId));
    query.bindValue(":from", QVariant::fromValue<quint64>(fromUserId));
    query.bindValue(":ek",   ephemeralPubKeyHex);
    query.bindValue(":spk",  spkKeyId);
    query.bindValue(":opk",  hasOpk ? QVariant(opkKeyId) : QVariant(QMetaType(QMetaType::LongLong)));
    query.bindValue(":hint", historyHint ? 1 : 0);
    if (!query.exec()) {
        qWarning() << "queueHandshakeMailbox failed:" << query.lastError().text();
        return false;
    }
    return true;
}

QVector<UserDatabase::MailboxedHandshake> UserDatabase::drainHandshakeMailbox(uint64_t toUserId) {
    QVector<MailboxedHandshake> result;
    auto guard = acquire();

    guard.db().transaction();
    QSqlQuery selectQuery(guard.db());
    selectQuery.prepare(
        "SELECT id, from_user_id, ephemeral_public_key, spk_key_id, opk_key_id, history_hint"
        "FROM dm_handshake_mailbox WHERE to_user_id = :to ORDER BY id ASC"
    );
    selectQuery.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
    if (!selectQuery.exec()) {
        guard.db().rollback();
        return result;
    }

    QVector<qint64> ids;
    while (selectQuery.next()) {
        MailboxedHandshake h;
        h.fromUserId          = selectQuery.value("from_user_id").toULongLong();
        h.ephemeralPublicKey  = selectQuery.value("ephemeral_public_key").toString();
        h.spkKeyId            = selectQuery.value("spk_key_id").toLongLong();
        h.hasOpk              = !selectQuery.value("opk_key_id").isNull();
        h.opkKeyId            = h.hasOpk ? selectQuery.value("opk_key_id").toLongLong() : 0;
        h.historyHint         = selectQuery.value("history_hint").toInt() != 0;
        result.push_back(h);
        ids.push_back(selectQuery.value("id").toLongLong());
    }

    if (!ids.isEmpty()) {
        QStringList placeholders;
        for (int i = 0; i < ids.size(); ++i) placeholders << QString(":id%1").arg(i);
        QSqlQuery deleteQuery(guard.db());
        deleteQuery.prepare(QString("DELETE FROM dm_handshake_mailbox WHERE id IN (%1)").arg(placeholders.join(",")));
        for (int i = 0; i < ids.size(); ++i) deleteQuery.bindValue(QString(":id%1").arg(i), ids[i]);
        deleteQuery.exec();
    }

    guard.db().commit();
    return result;
}

bool UserDatabase::setDmMailboxPreference(uint64_t userId, bool enabled) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("UPDATE users SET dm_mailbox_on = :val WHERE user_id = :user_id");
    query.bindValue(":val",     enabled ? 1 : 0);
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec()) {
        qWarning() << "setDmMailboxPreference failed:" << query.lastError().text();
        return false;
    }
    return query.numRowsAffected() > 0;
}

bool UserDatabase::getDmMailboxPreference(uint64_t userId) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare("SELECT dm_mailbox_on FROM users WHERE user_id = :user_id");
    query.bindValue(":user_id", QVariant::fromValue<quint64>(userId));
    if (!query.exec() || !query.next()) return true;
    return query.value(0).toInt() != 0;
}

bool UserDatabase::queueDmMessageMailbox(uint64_t toUserId, uint64_t fromUserId, const QString& ciphertextB64,
                                          const QString& nonceB64, qint64 timestampMs) {
    auto guard = acquire();
    QSqlQuery query(guard.db());
    query.prepare(
        "INSERT INTO dm_message_mailbox (to_user_id, from_user_id, ciphertext, nonce, timestamp) "
        "VALUES (:to, :from, :ct, :nonce, :ts)"
    );
    query.bindValue(":to",    QVariant::fromValue<quint64>(toUserId));
    query.bindValue(":from",  QVariant::fromValue<quint64>(fromUserId));
    query.bindValue(":ct",    ciphertextB64);
    query.bindValue(":nonce", nonceB64);
    query.bindValue(":ts",    timestampMs);
    if (!query.exec()) {
        qWarning() << "queueDmMessageMailbox failed:" << query.lastError().text();
        return false;
    }
    return true;
}

QVector<UserDatabase::MailboxedDmMessage> UserDatabase::drainDmMessageMailbox(uint64_t toUserId) {
    QVector<MailboxedDmMessage> result;
    auto guard = acquire();

    guard.db().transaction();
    QSqlQuery selectQuery(guard.db());
    selectQuery.prepare(
        "SELECT id, from_user_id, ciphertext, nonce, timestamp "
        "FROM dm_message_mailbox WHERE to_user_id = :to ORDER BY id ASC"
    );
    selectQuery.bindValue(":to", QVariant::fromValue<quint64>(toUserId));
    if (!selectQuery.exec()) {
        guard.db().rollback();
        return result;
    }

    QVector<qint64> ids;
    while (selectQuery.next()) {
        MailboxedDmMessage m;
        m.fromUserId  = selectQuery.value("from_user_id").toULongLong();
        m.ciphertext  = selectQuery.value("ciphertext").toString();
        m.nonce       = selectQuery.value("nonce").toString();
        m.timestampMs = selectQuery.value("timestamp").toLongLong();
        result.push_back(m);
        ids.push_back(selectQuery.value("id").toLongLong());
    }

    if (!ids.isEmpty()) {
        QStringList placeholders;
        for (int i = 0; i < ids.size(); ++i) placeholders << QString(":id%1").arg(i);
        QSqlQuery deleteQuery(guard.db());
        deleteQuery.prepare(QString("DELETE FROM dm_message_mailbox WHERE id IN (%1)").arg(placeholders.join(",")));
        for (int i = 0; i < ids.size(); ++i) deleteQuery.bindValue(QString(":id%1").arg(i), ids[i]);
        deleteQuery.exec();
    }

    guard.db().commit();
    return result;
}