/**
 * @file User.h
 * @brief One account, as the database holds it and as it crosses the wire.
 * @author SashexSRB
 */

#pragma once

#include "src/model/Presence.h"
#include <QJsonObject>
#include <QJsonDocument>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QDateTime>
#include <QRegularExpression>
#include <QString>
#include <QVector>

namespace synapsys::model {

    /** @brief Removes the format characters and blank fillers that make text read as what it is not; line breaks stay. */
    inline QString stripFormatChars(const QString& text) {
        QString out;
        out.reserve(text.size());
        for (const char32_t c : text.toUcs4()) {
            if (QChar::category(c) == QChar::Other_Format) continue;
            // Blank on screen though not format characters: the Hangul and Mongolian fillers and the combining grapheme joiner.
            if (c == 0x115F || c == 0x1160 || c == 0x3164 || c == 0xFFA0 || c == 0x034F || c == 0x180E) continue;
            out += QString::fromUcs4(&c, 1);
        }
        return out;
    }

    /** @brief One account, as the database holds it and as it crosses the wire; keyed on userId alone (accountId is a separate user-facing string). */
    class User {
    public:
        /**
         * @brief Whether a serialised record carries the avatar image itself.
         * The roster names avatars by hash so an image is not copied to every client on each presence change;
         * only a record about the user themselves (login, registration, own profile update) ships it inline.
         */
        enum class AvatarField {
            HashOnly,
            Inline
        };

        /**
         * @brief SHA-256, lowercase hex, of the base64 avatar text.
         * One name per image for the roster, the profile_picture_hash column and the client's store. Hashed over the
         * base64, not the bytes, so naming an image never needs a decode.
         */
        static QString avatarHashOf(const QString& base64) {
            if (base64.isEmpty()) return {};
            return QString::fromLatin1(
                QCryptographicHash::hash(base64.toUtf8(), QCryptographicHash::Sha256).toHex());
        }

        /** @brief Longest bio accepted, in characters. */
        static constexpr int kBioMaxLength = 190;

        /** @brief Longest custom status accepted, in characters. */
        static constexpr int kStatusMaxLength = 128;

        /** @return A bio as it is kept: no control characters but line breaks, nothing invisible, trimmed (the length is the caller's). */
        static QString cleanBio(QString bio) {
            static const QRegularExpression control(QStringLiteral("[\\x00-\\x09\\x0B-\\x1F\\x7F]"));
            return stripFormatChars(bio.remove(control)).trimmed();
        }

        /** @return A custom status as it is kept: one line, nothing invisible, spaces simplified (the length is the caller's). */
        static QString cleanStatus(QString status) {
            static const QRegularExpression control(QStringLiteral("[\\x00-\\x1F\\x7F]"));
            return stripFormatChars(status.replace(control, QStringLiteral(" "))).simplified();
        }

        /** @brief Longest display name accepted, in characters. */
        static constexpr int kDisplayNameMaxLength = 32;

        /**
         * @brief Author of messages kept from an account deleted without its metadata.
         * No account has it (ids are snowflakes). Not 0, which means "no author" to every lookup, and a message
         * nobody wrote could not be moderated.
         */
        static constexpr qint64 kDeletedUserId = 1;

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

        /** @return The account's only identifier. */
        qint64      userId()         const { return userId_; }

        /** @return The username, which the user may change; others see shownName(). */
        QString     username()       const { return username_; }

        /** @return The user-facing account id used for recovery. */
        QString     accountId()      const { return accountId_; }

        /** @return The avatar as base64, empty on records loaded without it. */
        QString     profilePicture() const { return profilePicture_; }

        /** @return The avatar's content hash, empty if there is no avatar. */
        QString     profilePictureHash() const { return profilePictureHash_; }

        /** @return The stored Argon2 hash. Never sent to a client. */
        QString     hashedPassword() const { return hashedPassword_; }

        /** @return The salt the login credential is derived with, as hex. */
        QString     loginSalt()      const { return loginSalt_; }

        /** @return The name of the highest role held, for display only: it goes stale, so permissions come from roles(). */
        QString     role()           const { return role_; }

        /** @return Ids of the roles held; the owner role appears here for the owner. */
        QVector<quint64> roles()     const { return roles_; }

        QDateTime   createdAt()      const { return createdAt_; }

        /** @return false if the account is banned or deactivated. */
        bool        isActive()       const { return isActive_; }

        /** @return Whether the operator restricted the account: its data is kept as it is and it cannot sign in. */
        bool        isRestricted()   const { return restricted_; }

        /** @return Whether the account may sign in: active and not restricted. */
        bool        maySignIn()      const { return isActive_ && !restricted_; }

        /** @return The stored backup-code hashes. Never sent to a client. */
        QStringList backupCodes()    const { return backupCodes_; }

        /** @return Whether direct messages are held while the user is offline. */
        bool   dmMailboxEnabled()    const { return dmMailboxOn_; }

        /** @return Whether the account must choose a password before doing anything else. */
        bool   mustChangePassword()  const { return mustChangePassword_; }

        /** @return The short text shown on the member card; empty for none. */
        QString bio()                const { return bio_; }

        /** @return The one line shown under the name in the members list; empty for none. */
        QString customStatus()       const { return customStatus_; }

        /** @return The name chosen to be shown instead of the username; empty for none. */
        QString displayName()        const { return displayName_; }

        /** @return What others see this account called: its display name, or its username without one. */
        QString shownName()          const { return displayName_.isEmpty() ? username_ : displayName_; }

        /** @brief The presence the account chose; see Presence.h. Never in toJsonObject(): choosing invisible is its own business. */
        Presence presence()          const { return presence_; }

        /** @return The hash naming the banner image, fetched like an avatar; empty for none. */
        QString bannerHash()         const { return bannerHash_; }

        /** @brief At most kBioMaxLength characters. */
        void setBio(const QString& v)            { bio_ = v; }

        /** @brief At most kStatusMaxLength characters. */
        void setCustomStatus(const QString& v)   { customStatus_ = v; }
        /** @brief At most kDisplayNameMaxLength characters; empty for none. */
        void setDisplayName(const QString& v)    { displayName_ = v; }
        void setPresence(Presence v)             { presence_ = v; }

        void setBannerHash(const QString& v)     { bannerHash_ = v; }

        void setUsername(const QString& v)       { username_ = v; }

        void setAccountId(const QString& v)      { accountId_ = v; }
        /** @brief Sets the avatar and recomputes its hash; @p v empty clears it. */
        void setProfilePicture(const QString& v) {
            profilePicture_ = v;
            profilePictureHash_ = avatarHashOf(v);
        }

        /** @brief Names the avatar of a record without the image: roster records on both sides carry only the hash. */
        void setProfilePictureHash(const QString& v) { profilePictureHash_ = v; }
        void setHashedPassword(const QString& v) { hashedPassword_ = v; }

        void setLoginSalt(const QString& v)      { loginSalt_ = v; }

        void setRole(const QString& v)           { role_ = v; }

        void setRoles(const QVector<quint64>& v) { roles_ = v; }

        void setCreatedAt(const QDateTime& v)    { createdAt_ = v; }

        /** @brief false marks the account banned or deactivated. */
        void setIsActive(bool v)                 { isActive_ = v; }

        void setRestricted(bool v)               { restricted_ = v; }

        void setBackupCodes(const QStringList& v){ backupCodes_ = v; }

        void setDmMailboxEnabled(bool v)         { dmMailboxOn_ = v; }

        void setMustChangePassword(bool v)       { mustChangePassword_ = v; }

        /** @brief Serialises the record for transport; never the password or backup codes. */
        QJsonObject toJsonObject(AvatarField avatar = AvatarField::HashOnly) const {
            QJsonObject obj;
            obj["userId"]     = QString::number(userId_);
            obj["username"]   = username_;
            obj["accountId"]  = accountId_;
            obj["avatarHash"] = profilePictureHash_;
            if (avatar == AvatarField::Inline)
                obj["profilePicture"] = profilePicture_;
            obj["role"]       = role_;
            QJsonArray roles;
            for (quint64 id : roles_) roles.append(QString::number(id));
            obj["roles"]      = roles;
            obj["createdAt"]  = createdAt_.toUTC().toString(Qt::ISODateWithMs);
            obj["isActive"]   = isActive_;
            obj["dmMailboxOn"]= dmMailboxOn_;
            obj["mustChangePassword"] = mustChangePassword_;
            obj["bio"]        = bio_;
            obj["customStatus"] = customStatus_;
            obj["displayName"] = displayName_;
            obj["bannerHash"] = bannerHash_;
            return obj;
        }

        /** @brief Rebuilds a record from a received JSON object; missing fields yield defaults. */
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
            for (const QJsonValue& v : obj["roles"].toArray()) {
                const quint64 id = v.toString().toULongLong();
                if (id != 0) u.roles_.append(id);
            }
            u.createdAt_      = QDateTime::fromString(obj["createdAt"].toString(), Qt::ISODate);
            u.isActive_       = obj["isActive"].toBool();
            u.dmMailboxOn_    = obj["dmMailboxOn"].toBool(true);
            u.mustChangePassword_ = obj["mustChangePassword"].toBool(false);
            u.bio_            = obj["bio"].toString();
            u.customStatus_   = obj["customStatus"].toString();
            u.displayName_    = obj["displayName"].toString();
            u.bannerHash_     = obj["bannerHash"].toString();
            return u;
        }

        /** @brief Serialises the record without the avatar image, as compact JSON. */
        QByteArray toJson() const {
            return QJsonDocument(toJsonObject()).toJson(QJsonDocument::Compact);
        }

        /** @return The user from JSON text, or a default-constructed one if parsing fails. */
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

        /** @brief The avatar as base64, empty when loaded by hash alone. */
        QString     profilePicture_;

        QString     profilePictureHash_;

        QString     hashedPassword_;

        QString     loginSalt_;

        QString     role_;

        QVector<quint64> roles_;

        QDateTime   createdAt_;

        bool        isActive_       = false;

        bool        restricted_     = false;

        QStringList backupCodes_;

        bool dmMailboxOn_           = true;
        /** @brief Set on a bootstrapped account until it sets its own password. */
        bool mustChangePassword_ = false;

        QString bio_;

        QString customStatus_;

        QString displayName_;

        Presence presence_ = Presence::Online;

        QString bannerHash_;
    };
}