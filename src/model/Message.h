/**
 * @file Message.h
 * @author SashexSRB
 */

#pragma once

#include <QJsonObject>
#include <QJsonDocument>
#include <QDateTime>

namespace synapsys::model {
    /**
     * @class Message
     * @brief Represents a chat message with user, content, timestamp and optional channel ID.
     *
     * The Message class encapsulates all information about a single message in the chat system.
     * It provides constructors for creating messages, getters and setters for accessing fields,
     * and functions to convert to/from JSON or format as a human-readable string.
     */
    class Message {
    public:
        Message() {}

        /**
         * @brief Constructs a Message with the given username and content. ID assigned later by server.
         * @param username The name of the user who sent the message.
         * @param content The text content of the message.
         * @param channelId Optional channel ID where the message was sent.
         *
         * The timestamp is set to the current date and time.
         */
        Message(const QString& username, const QString& content, QString channelId = "")
            : username_(username), content_(content), timestamp_(QDateTime::currentDateTime()), channelId_(channelId){}

        /**
         * @brief Constructs a Message with a specific timestamp.
         * @param username The name of the user who sent the message.
         * @param content The text content of the message.
         * @param timestamp The timestamp of the message.
         * @param channelId Optional channel ID where the message was sent.
         */
        Message(const QString& username, const QString& content, const QDateTime& timestamp, QString channelId = "")
            : username_(username), content_(content), timestamp_(timestamp), channelId_(channelId) {}

        // Getters
        QString id() const { return id_; }
        uint64_t userId() const { return userId_; }
        QString username() const { return username_; }
        QString content() const { return content_; }
        QDateTime timestamp() const { return timestamp_; }
        QString channelId() const { return channelId_; }
        QString authorRole() const { return authorRole_; }
        bool edited() const { return edited_; }
        QDateTime editedAt() const { return editedAt_; }
        bool deleted() const { return deleted_; }

        // Setters
        void setId(const QString& id)           { id_ = id; }
        void setUserId(const uint64_t id)       { userId_ = id; }
        void setUsername(const QString& username) { username_ = username; }
        void setChannelId(const QString& id)    { channelId_ = id; }
        void setContent(const QString& content) { content_ = content; }
        void setAuthorRole(const QString& role) { authorRole_ = role; }
        void setEdited(bool edited)             { edited_ = edited; }
        void setEditedAt(const QDateTime& dt)   { editedAt_ = dt; }
        void setDeleted(bool deleted)           { deleted_ = deleted; }

        QJsonObject toJsonObject() const {
            QJsonObject obj;
            obj["id"] = id_;
            obj["userId"] = QString::number(userId_);
            obj["username"] = username_;
            obj["content"] = content_;
            obj["timestamp"] = timestamp_.toString(Qt::ISODate);
            obj["authorRole"] = authorRole_;
            obj["edited"] = edited_;
            obj["deleted"] = deleted_;
            if (!channelId_.isEmpty()) obj["channelId"] = channelId_;
            if (edited_ && editedAt_.isValid()) obj["editedAt"] = editedAt_.toString(Qt::ISODate);
            return obj;
        }

        /**
         * @brief Converts the message to a JSON-formatted QByteArray
         * @return A compact JSON representation of the message, suitable for sending or storing.
         *
         * The JSON contains "username", "content", "timestamp", and optionally "channelId"
         */
        QByteArray toJson() const {
            return QJsonDocument(toJsonObject()).toJson(QJsonDocument::Compact);
        }

        /**
         * @brief Creates a Message object from a JSON-formatted QByteArray
         * @param json The JSON data representing a message.
         * @return A Message object populated from the JSON data.
         *
         * If the JSON is invalid, or missing fields, defaults are used.
         */
        static Message fromJson(const QByteArray& json) {
            QJsonDocument doc = QJsonDocument::fromJson(json);
            if (!doc.isNull() && doc.isObject()) {
                return fromJsonObject(doc.object());
            }
            return Message();
        }

        /**
         * @brief Creates a Message object directly from an already-parsed QJsonObject.
         * @param obj The JSON object representing a message.
         * @return A Message object populated from the JSON data.
         *
         * Use this instead of fromJson() whenever you already have a QJsonObject
         * (e.g. from a QJsonArray element) — it avoids an unnecessary
         * serialize-then-reparse round trip.
         */
        static Message fromJsonObject(const QJsonObject& obj) {
            Message msg;
            msg.id_ = obj["id"].toString();
            msg.userId_ = obj["userId"].toString().toULongLong();
            msg.username_ = obj["username"].toString();
            msg.content_ = obj["content"].toString();
            msg.timestamp_ = QDateTime::fromString(obj["timestamp"].toString(), Qt::ISODate);
            msg.authorRole_ = obj["authorRole"].toString();
            msg.channelId_  = obj["channelId"].toString();
            msg.edited_ = obj["edited"].toBool(false);
            msg.deleted_ = obj["deleted"].toBool(false);
            if (obj.contains("editedAt"))
                msg.editedAt_ = QDateTime::fromString(obj["editedAt"].toString(), Qt::ISODate);
            return msg;
        }

        /**
         * @brief Formats the message as a human-readable string.
         * @return A string in the format "username - dd.MM.yyyy at HH:mm: content"
         */
        QString toFormattedString() const {
            return QString("%1 - %2: %3")
                    .arg(username_)
                    .arg(timestamp_.toString("dd.MM.yyyy 'at' HH:mm"))
                    .arg(content_);
        }

    private:
        QString id_;
        uint64_t userId_ = 0;
        QString username_;
        QString content_;
        QDateTime timestamp_;
        QString channelId_;
        QString authorRole_;
        bool edited_ = false;
        QDateTime editedAt_;
        bool deleted_ = false;
    };
}