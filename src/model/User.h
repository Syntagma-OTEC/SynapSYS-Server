/**
 * @file User.h
 * @author SashexSRB
 */

#pragma once

#include <QJsonObject>
#include <QJsonDocument>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QDateTime>
#include <QString>

namespace synapsys::model {
    /**
     * @class User
     * @brief One account, as the database holds it and as it crosses the wire.
     *
     * There is one identifier, userId. The table is keyed on it and nothing
     * else; an account_id exists but is a separate, user-facing string. A
     * second id() used to sit alongside userId() holding - depending on where
     * the record came from - either the same number or zero, which is the kind
     * of thing that works right up until someone passes the wrong one to a
     * DELETE.
     */
    class User {
    public:
        /**
         * @brief Whether a serialised record carries the avatar image itself.
         *
         * The roster names every user's avatar by content hash instead of
         * carrying it, because the image would otherwise be copied to every
         * client on every presence change. Only a record a user is being sent
         * about themselves - login, registration, the reply to their own
         * profile update - ships the image inline, and there is exactly one of
         * those per request.
         */
        enum class AvatarField {
            HashOnly,
            Inline
        };

        /**
         * @brief SHA-256, lowercase hex, of the base64 avatar text.
         *
         * The name every layer uses for one image: the roster, the
         * profile_picture_hash column, and the client's on-disk store. Hashing
         * the base64 rather than the decoded bytes is deliberate - it is what
         * MariaDB's SHA2(profile_picture, 256) computes over the same column,
         * so the backfill in migration 2 and this function agree without the
         * server having to decode anything.
         */
        static QString avatarHashOf(const QString& base64) {
            if (base64.isEmpty()) return {};
            return QString::fromLatin1(
                QCryptographicHash::hash(base64.toUtf8(), QCryptographicHash::Sha256).toHex());
        }

        User() = default;

        User(
            qint64 userId,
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
            userId_(userId), username_(username),
            accountId_(accountId), profilePicture_(profilePicture),
            profilePictureHash_(avatarHashOf(profilePicture)),
            hashedPassword_(hashedPassword), role_(role),
            createdAt_(createdAt), isActive_(isActive),
            backupCodes_(backupCodes), dmMailboxOn_(dmMailboxOn)
        {}

        qint64      userId()         const { return userId_; }
        QString     username()       const { return username_; }
        QString     accountId()      const { return accountId_; }
        QString     profilePicture() const { return profilePicture_; }
        QString     profilePictureHash() const { return profilePictureHash_; }
        QString     hashedPassword() const { return hashedPassword_; }
        QString     role()           const { return role_; }
        QDateTime   createdAt()      const { return createdAt_; }
        bool        isActive()       const { return isActive_; }
        QStringList backupCodes()    const { return backupCodes_; }
        bool   dmMailboxEnabled()    const { return dmMailboxOn_; }

        void setUsername(const QString& v)       { username_ = v; }
        void setAccountId(const QString& v)      { accountId_ = v; }
        void setProfilePicture(const QString& v) {
            profilePicture_ = v;
            profilePictureHash_ = avatarHashOf(v);
        }

        /**
         * @brief Names the avatar of a record that does not carry the image.
         *
         * Roster records are built this way on both sides: the server reads the
         * hash column and leaves profile_picture unselected, and the client
         * reads the hash off the wire with no image behind it yet.
         */
        void setProfilePictureHash(const QString& v) { profilePictureHash_ = v; }
        void setHashedPassword(const QString& v) { hashedPassword_ = v; }
        void setRole(const QString& v)           { role_ = v; }
        void setCreatedAt(const QDateTime& v)    { createdAt_ = v; }
        void setIsActive(bool v)                 { isActive_ = v; }
        void setBackupCodes(const QStringList& v){ backupCodes_ = v; }
        void setDmMailboxEnabled(bool v)         { dmMailboxOn_ = v; }

        QJsonObject toJsonObject(AvatarField avatar = AvatarField::HashOnly) const {
            QJsonObject obj;
            obj["userId"]     = QString::number(userId_);
            obj["username"]   = username_;
            obj["accountId"]  = accountId_;
            obj["avatarHash"] = profilePictureHash_;
            if (avatar == AvatarField::Inline)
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
            u.userId_         = obj["userId"].toString().toULongLong();
            u.username_       = obj["username"].toString();
            u.accountId_      = obj["accountId"].toString();
            u.profilePicture_ = obj["profilePicture"].toString();
            u.profilePictureHash_ = obj.contains("avatarHash")
                ? obj["avatarHash"].toString()
                : avatarHashOf(u.profilePicture_);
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
        qint64      userId_         = 0;
        QString     username_;
        QString     accountId_;
        QString     profilePicture_;
        QString     profilePictureHash_;
        QString     hashedPassword_;
        QString     role_;
        QDateTime   createdAt_;
        bool        isActive_       = false;
        QStringList backupCodes_;
        bool dmMailboxOn_           = true;
    };
}