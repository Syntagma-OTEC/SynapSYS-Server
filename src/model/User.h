/**
 * @file User.h
 * @author SashexSRB
 */

#pragma once

#include <QJsonObject>
#include <QJsonDocument>
#include <QJsonArray>
#include <QDateTime>
#include <QString>

namespace synapsys::model {
    class User {
    public:
        User() = default;

        User(
            qint64 id, qint64 userId,
            const QString& username,
            const QString& accountId = "",
            const QString& profilePicture = "",
            const QString& hashedPassword = "",
            const QString& role = "",
            const QDateTime& createdAt = QDateTime::currentDateTime(),
            bool isActive = true,
            const QStringList& backupCodes = {},
            bool dmMailboxOn = true
        ) :
            id_(id), userId_(userId), username_(username),
            accountId_(accountId), profilePicture_(profilePicture),
            hashedPassword_(hashedPassword), role_(role),
            createdAt_(createdAt), isActive_(isActive),
            backupCodes_(backupCodes), dmMailboxOn_(dmMailboxOn)
        {}

        qint64      id()             const { return id_; }
        qint64      userId()         const { return userId_; }
        QString     username()       const { return username_; }
        QString     accountId()      const { return accountId_; }
        QString     profilePicture() const { return profilePicture_; }
        QString     hashedPassword() const { return hashedPassword_; }
        QString     role()           const { return role_; }
        QDateTime   createdAt()      const { return createdAt_; }
        bool        isActive()       const { return isActive_; }
        QStringList backupCodes()    const { return backupCodes_; }
        bool   dmMailboxEnabled()    const { return dmMailboxOn_; }

        void setUsername(const QString& v)       { username_ = v; }
        void setAccountId(const QString& v)      { accountId_ = v; }
        void setProfilePicture(const QString& v) { profilePicture_ = v; }
        void setHashedPassword(const QString& v) { hashedPassword_ = v; }
        void setRole(const QString& v)           { role_ = v; }
        void setCreatedAt(const QDateTime& v)    { createdAt_ = v; }
        void setIsActive(bool v)                 { isActive_ = v; }
        void setBackupCodes(const QStringList& v){ backupCodes_ = v; }
        void setDmMailboxEnabled(bool v)         { dmMailboxOn_ = v; }

        QJsonObject toJsonObject() const {
            QJsonObject obj;
            obj["id"]         = QString::number(id_);
            obj["userId"]     = QString::number(userId_);
            obj["username"]   = username_;
            obj["accountId"]  = accountId_;
            obj["profilePicture"] = profilePicture_;
            obj["role"]       = role_;
            obj["createdAt"]  = createdAt_.toString(Qt::ISODate);
            obj["isActive"]   = isActive_;
            obj["dmMailboxOn"]= dmMailboxOn_;
            // backup codes and password are excluded from transport
            return obj;
        }

        static User fromJsonObject(const QJsonObject& obj) {
            User u;
            u.id_             = obj["id"].toString().toULongLong();
            u.userId_         = obj["userId"].toString().toULongLong();
            u.username_       = obj["username"].toString();
            u.accountId_      = obj["accountId"].toString();
            u.profilePicture_ = obj["profilePicture"].toString();
            u.role_           = obj["role"].toString();
            u.createdAt_      = QDateTime::fromString(obj["createdAt"].toString(), Qt::ISODate);
            u.isActive_       = obj["isActive"].toBool();
            u.dmMailboxOn_    = obj["dmMailboxOn"].toBool(true);
            return u;
        }

        QByteArray toJson() const {
            return QJsonDocument(toJsonObject()).toJson(QJsonDocument::Compact);
        }

        static User fromJson(const QByteArray& json) {
            QJsonDocument doc = QJsonDocument::fromJson(json);
            if (!doc.isNull() && doc.isObject()) {
                return fromJsonObject(doc.object());
            }
            return User();
        }

    private:
        qint64      id_             = 0;
        qint64      userId_         = 0;
        QString     username_;
        QString     accountId_;
        QString     profilePicture_;
        QString     hashedPassword_;
        QString     role_;
        QDateTime   createdAt_;
        bool        isActive_       = false;
        QStringList backupCodes_;
        bool dmMailboxOn_           = true;
    };
}