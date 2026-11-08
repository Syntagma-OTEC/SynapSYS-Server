/**
 * @file Message.h
 * @brief One chat message, as stored and as it crosses the wire.
 * @author SashexSRB
 */

#pragma once

#include "Forward.h"

#include <algorithm>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonDocument>
#include <QDateTime>
#include <QVector>

namespace synapsys::model {
    /**
     * @struct Reaction
     * @brief One kind of reaction to a message, and everyone who chose it.
     *
     * The key is an emoji as text, or "c:" and a server emoji's id; see
     * expressions::isReactionKey().
     */
    struct Reaction {
        QString          key;   ///< What was reacted with.
        QVector<quint64> users; ///< Who, in the order they did.
        bool operator==(const Reaction& o) const { return key == o.key && users == o.users; }
    };

    /**
     * @class Message
     * @brief A chat message: who sent it, what it says, when, and where.
     *
     * Carries its own edited and deleted flags, so a client can render a
     * message that has been changed or withdrawn without a second lookup,
     * whether and by whom it is pinned, and who reacted to it with what.
     *
     * A message of kind "pin" is a notice the server wrote, not anybody's
     * text: it says its author pinned target(). One of kind "poll" or "form"
     * is somebody's card, its words sealed in the content like any text and
     * its state, the votes or how many answered, sent beside it as card();
     * see model/Card.h.
     */
    class Message {
    public:
        /**
         * @brief Author of every message a reflex posts.
         *
         * No account has it: real ids are snowflakes, 1 is a deleted account's
         * messages and 2 the console in the audit log. Who posted it is the
         * reflex(), whose name and picture the server sends with the message.
         */
        static constexpr quint64 kReflexAuthorId = 3;

        /** @brief Constructs an empty message. */
        Message() {}

        /**
         * @brief Constructs a Message with the given username and content. ID assigned later by server.
         * @param username The name of the user who sent the message.
         * @param content The text content of the message.
         * @param channelId Channel the message belongs to, empty for none.
         *
         * The timestamp is set to now.
         */
        Message(const QString& username, const QString& content, QString channelId = "")
            : username_(username), content_(content), timestamp_(QDateTime::currentDateTimeUtc()), channelId_(channelId){}

        /**
         * @brief Constructs a Message with a specific timestamp.
         * @param username The name of the user who sent the message.
         * @param content The text content of the message.
         * @param timestamp The timestamp of the message.
         * @param channelId Optional channel ID where the message was sent.
         */
        Message(const QString& username, const QString& content, const QDateTime& timestamp, QString channelId = "")
            : username_(username), content_(content), timestamp_(timestamp), channelId_(channelId) {}

        /** @return The message id, empty until the server assigns one. */
        QString id() const { return id_; }

        /** @return The author's user id. */
        uint64_t userId() const { return userId_; }

        /** @return The author's name as it was when the message was sent. */
        QString username() const { return username_; }

        /** @return The message text. */
        QString content() const { return content_; }

        /** @return When the message was sent. */
        QDateTime timestamp() const { return timestamp_; }

        /**
         * @brief When this device had the message, in milliseconds; 0 if it was not noted.
         *
         * What a direct conversation is kept in order by. timestamp() is the
         * sender's clock, sealed with the message, which says when it was
         * written but can be off by any amount; the order things reached
         * this device in is the order they were seen in. Never sent.
         */
        qint64 arrivedAtMs() const { return arrivedAtMs_; }

        /** @return The channel it belongs to, empty for none. */
        QString channelId() const { return channelId_; }

        /** @return The author's role, used for display only. */
        QString authorRole() const { return authorRole_; }

        /** @return Whether the message has been edited since it was sent. */
        bool edited() const { return edited_; }

        /** @return When it was last edited. Only meaningful if edited(). */
        QDateTime editedAt() const { return editedAt_; }

        /** @return Whether the message has been withdrawn. */
        bool deleted() const { return deleted_; }

        /**
         * @return Whether the author could ping @everyone and @here when it was sent.
         *
         * Stamped by the server from the author's permissions in the channel,
         * since the text itself is opaque to it. Without it every "@everyone"
         * in the text is a plain word.
         */
        bool mentionEveryone() const { return mentionEveryone_; }

        /**
         * @return The roles this message may ping, out of the ones it mentions.
         *
         * Stamped by the server like mentionEveryone(): a role counts when it
         * is mentionable, or when the author could ping everyone in the
         * channel. A role the text mentions that is missing here is shown,
         * and pings nobody.
         */
        QVector<quint64> mentionRoles() const { return mentionRoles_; }

        /** @return When it was pinned; invalid while it is not. */
        QDateTime pinnedAt() const { return pinnedAt_; }

        /** @return Who pinned it; 0 while it is not pinned. */
        quint64 pinnedBy() const { return pinnedBy_; }

        /** @return Whether it is pinned. */
        bool pinned() const { return pinnedAt_.isValid(); }

        /** @return Its reactions, in the order each was first chosen. */
        const QVector<Reaction>& reactions() const { return reactions_; }

        /** @return The thread started from it; empty for none. */
        QString threadId() const { return threadId_; }

        /** @param id The thread started from it; empty for none. */
        void setThreadId(const QString& id) { threadId_ = id; }

        /**
         * @return Empty for a message; "pin" for the notice of a pin; "poll" or "form" for a card;
         *         "post", "forum" or "media" for an announcement, a forum post or a media item.
         */
        QString kind() const { return kind_; }

        /** @return The reflex that posted it; empty for anything a person wrote. */
        QString reflexId() const { return reflexId_; }

        /** @return The reflex's name as it posted: always shown with the REFLEX badge, never as a member's. */
        QString personaName() const { return personaName_; }

        /** @return The hash of the reflex's picture; empty for the standard one. */
        QString personaPicture() const { return personaPicture_; }

        /**
         * @brief Marks the message as a reflex's, under its name and picture.
         * @param id The reflex.
         * @param name Its name.
         * @param picture Its picture's hash; empty for the standard one.
         */
        void setReflex(const QString& id, const QString& name, const QString& picture) {
            reflexId_ = id;
            personaName_ = name;
            personaPicture_ = picture;
        }

        /** @return Who used the command or action this answers; 0 for anything else. */
        quint64 invokerId() const { return invokerId_; }

        /** @return "command" or "action", for what invokerId() used. */
        QString invocationKind() const { return invocationKind_; }

        /** @return The command's name or the action's label. */
        QString invocationName() const { return invocationName_; }

        /** @return What they gave it, "option: value · …", sealed like the content. */
        QString invocationArgs() const { return invocationArgs_; }

        /** @brief Marks it as the answer to a command or an action someone used. */
        void setInvocation(quint64 invoker, const QString& kind, const QString& name, const QString& sealedArgs) {
            invokerId_ = invoker;
            invocationKind_ = kind;
            invocationName_ = name;
            invocationArgs_ = sealedArgs;
        }

        /** @return Whether it is a notice the server wrote, with no text of its own. */
        bool isNotice() const { return kind_ == QLatin1String("pin"); }

        /**
         * @brief Where a forward came from, as the server checked it (model/Forward.h).
         * @return The stamp; empty for a message that is not a forward.
         */
        const QJsonObject& forward() const { return forward_; }

        /** @brief Stamps it as a forward; see forward(). */
        void setForward(const QJsonObject& stamp) { forward_ = stamp; }

        /**
         * @brief What a copy made when a thread became a forum post says about it: {files} it left in the
         *        thread, and on the post {channelId, threadId, by} it came from. Empty for anything else.
         */
        const QJsonObject& moved() const { return moved_; }
        void setMoved(const QJsonObject& moved) { moved_ = moved; }

        /** @return A card's state as the server sent it for whoever asked; empty for anything else. */
        const QJsonObject& card() const { return card_; }

        /** @param card A card's state; see card(). */
        void setCard(const QJsonObject& card) { card_ = card; }

        /** @return A reply of a question and answer post: {votes, voted} as the server sent it for whoever asked; empty otherwise. */
        const QJsonObject& answer() const { return answer_; }

        /** @param answer A reply's votes; see answer(). */
        void setAnswer(const QJsonObject& answer) { answer_ = answer; }

        /** @return For a notice, the message it is about; for a media item, what it is (model/Media.h); empty otherwise. */
        QString target() const { return target_; }

        /** @param id The server-assigned message id. */
        void setId(const QString& id)           { id_ = id; }

        /** @brief See arrivedAtMs(). */
        void setArrivedAtMs(qint64 ms)          { arrivedAtMs_ = ms; }

        /** @param id The author's user id. */
        void setUserId(const uint64_t id)       { userId_ = id; }

        /** @param username The author's name. */
        void setUsername(const QString& username) { username_ = username; }

        /** @param id The channel the message belongs to. */
        void setChannelId(const QString& id)    { channelId_ = id; }

        /** @param content The message text. */
        void setContent(const QString& content) { content_ = content; }

        /** @param role The author's role, for display. */
        void setAuthorRole(const QString& role) { authorRole_ = role; }

        /** @param edited Whether the message has been edited. */
        void setEdited(bool edited)             { edited_ = edited; }

        /** @param dt When it was last edited. */
        void setEditedAt(const QDateTime& dt)   { editedAt_ = dt; }

        /** @param deleted Whether the message has been withdrawn. */
        void setDeleted(bool deleted)           { deleted_ = deleted; }

        /** @param allowed Whether the author could ping everyone when it was sent. */
        void setMentionEveryone(bool allowed)   { mentionEveryone_ = allowed; }

        /** @param roles The roles the message may ping; see mentionRoles(). */
        void setMentionRoles(const QVector<quint64>& roles) { mentionRoles_ = roles; }

        /**
         * @brief Pins or unpins it.
         * @param at When it was pinned; invalid to unpin.
         * @param by Who pinned it.
         */
        void setPinned(const QDateTime& at, quint64 by) { pinnedAt_ = at; pinnedBy_ = at.isValid() ? by : 0; }

        /** @param reactions Its reactions; see reactions(). */
        void setReactions(const QVector<Reaction>& reactions) { reactions_ = reactions; }

        /**
         * @brief Adds or takes back one person's reaction.
         * @return Whether anything changed.
         */
        bool setReaction(const QString& key, quint64 user, bool on) {
            for (int i = 0; i < reactions_.size(); ++i) {
                Reaction& r = reactions_[i];
                if (r.key != key) continue;
                if (on == r.users.contains(user)) return false;
                if (on) r.users.append(user);
                else r.users.removeAll(user);
                if (r.users.isEmpty()) reactions_.removeAt(i);
                return true;
            }

            if (!on) return false;
            reactions_.append(Reaction{ key, { user } });
            return true;
        }

        /**
         * @brief Makes it a notice, a card, a post or an item; see kind().
         * @param kind See kind(); empty for a message.
         * @param target See target().
         */
        void setKind(const QString& kind, const QString& target) { kind_ = kind; target_ = target; }

        /**
         * @brief Serialises the message for transport.
         * @return The message as a JSON object.
         */
        QJsonObject toJsonObject() const {
            QJsonObject obj;
            obj["id"] = id_;
            obj["userId"] = QString::number(userId_);
            obj["username"] = username_;
            obj["content"] = content_;

            // An instant, in UTC with its "Z", never a wall-clock time: without
            // a zone every reader took it as their own local time, and saw the
            // server's clock instead of theirs.
            obj["timestamp"] = timestamp_.toUTC().toString(Qt::ISODateWithMs);
            obj["authorRole"] = authorRole_;
            obj["edited"] = edited_;
            obj["deleted"] = deleted_;
            obj["mentionEveryone"] = mentionEveryone_;

            if (!mentionRoles_.isEmpty()) {
                QJsonArray roles;
                for (quint64 id : mentionRoles_) roles.append(QString::number(id));
                obj["mentionRoles"] = roles;
            }
            if (!channelId_.isEmpty()) obj["channelId"] = channelId_;
            if (!threadId_.isEmpty()) obj["threadId"] = threadId_;
            if (edited_ && editedAt_.isValid()) obj["editedAt"] = editedAt_.toUTC().toString(Qt::ISODateWithMs);
            if (pinnedAt_.isValid()) {
                obj["pinnedAt"] = pinnedAt_.toUTC().toString(Qt::ISODateWithMs);
                obj["pinnedBy"] = QString::number(pinnedBy_);
            }
            if (!kind_.isEmpty()) {
                obj["kind"] = kind_;
                obj["target"] = target_;
            }
            if (!card_.isEmpty()) obj["card"] = card_;
            if (!answer_.isEmpty()) obj["answer"] = answer_;
            if (!forward_.isEmpty()) obj["forward"] = forward_;
            if (!moved_.isEmpty()) obj["moved"] = moved_;
            if (!reflexId_.isEmpty())
                obj["reflex"] = QJsonObject{ {"id", reflexId_}, {"name", personaName_}, {"picture", personaPicture_} };
            if (invokerId_ != 0)
                obj["invocation"] = QJsonObject{ {"userId", QString::number(invokerId_)}, {"kind", invocationKind_},
                                                 {"name", invocationName_}, {"args", invocationArgs_} };

            if (!reactions_.isEmpty()) {
                QJsonArray reactions;
                for (const Reaction& r : reactions_) {
                    QJsonArray users;
                    for (quint64 id : r.users) users.append(QString::number(id));
                    reactions.append(QJsonObject{ {"key", r.key}, {"users", users} });
                }
                obj["reactions"] = reactions;
            }
            return obj;
        }

        /**
         * @brief Converts the message to a JSON-formatted QByteArray
         * @return Compact JSON, suitable for sending or storing.
         */
        QByteArray toJson() const {
            return QJsonDocument(toJsonObject()).toJson(QJsonDocument::Compact);
        }

        /**
         * @brief Creates a Message object from a JSON-formatted QByteArray
         * @param json The JSON data representing a message.
         * @return The message. Invalid or incomplete JSON yields defaults.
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
         * @return The message. Missing fields yield defaults.
         *
         * Preferred over fromJson() when the object is already parsed, such as
         * an element of a QJsonArray: it avoids a serialise and reparse.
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
            msg.mentionEveryone_ = obj["mentionEveryone"].toBool(false);

            for (const QJsonValue& v : obj["mentionRoles"].toArray()) {
                const quint64 id = v.toString().toULongLong();
                if (id != 0 && !msg.mentionRoles_.contains(id)) msg.mentionRoles_.append(id);
            }

            if (obj.contains("editedAt"))
                msg.editedAt_ = QDateTime::fromString(obj["editedAt"].toString(), Qt::ISODate);
            if (obj.contains("pinnedAt")) {
                msg.pinnedAt_ = QDateTime::fromString(obj["pinnedAt"].toString(), Qt::ISODate);
                msg.pinnedBy_ = msg.pinnedAt_.isValid() ? obj["pinnedBy"].toString().toULongLong() : 0;
            }

            msg.kind_ = obj["kind"].toString();
            msg.target_ = msg.kind_.isEmpty() ? QString() : obj["target"].toString();

            // A poll's or a form's state; a forum post's (model/Forum.h).
            if (obj["card"].isObject() && (msg.kind_ == QLatin1String("poll") || msg.kind_ == QLatin1String("form")
                                           || msg.kind_ == QLatin1String("forum")))
                msg.card_ = obj["card"].toObject();
            // A reply's votes, kept to what they say.
            if (obj["answer"].isObject() && msg.kind_.isEmpty()) {
                const QJsonObject a = obj["answer"].toObject();
                msg.answer_ = QJsonObject{ {"votes", std::max(0, a["votes"].toInt())}, {"voted", a["voted"].toBool()} };
            }
            if (const quint64 thread = obj["threadId"].toString().toULongLong(); thread != 0)
                msg.threadId_ = QString::number(thread);
            if (const auto from = forward::fromStamp(obj["forward"])) msg.forward_ = forward::stamp(*from);
            if (obj["moved"].isObject()) {
                // Only what a copy carries: how many files it left behind, and where the post came from.
                const QJsonObject m = obj["moved"].toObject();
                QJsonObject kept;
                if (const int files = m["files"].toInt(); files > 0) kept["files"] = std::min(files, 1000);
                for (const char* key : { "channelId", "threadId", "by" })
                    if (const quint64 id = m[key].toString().toULongLong(); id != 0) kept[QLatin1String(key)] = QString::number(id);
                msg.moved_ = kept;
            }

            // Only on the author no account has: a person's message never passes for a reflex's.
            if (msg.userId_ == kReflexAuthorId && obj["reflex"].isObject()) {
                const QJsonObject reflex = obj["reflex"].toObject();
                if (const quint64 id = reflex["id"].toString().toULongLong(); id != 0) {
                    msg.reflexId_ = QString::number(id);
                    msg.personaName_ = reflex["name"].toString();
                    msg.personaPicture_ = reflex["picture"].toString();
                }
                const QJsonObject invocation = obj["invocation"].toObject();
                if (const quint64 invoker = invocation["userId"].toString().toULongLong(); invoker != 0) {
                    msg.invokerId_ = invoker;
                    msg.invocationKind_ = invocation["kind"].toString() == QLatin1String("action") ? QStringLiteral("action")
                                                                                                    : QStringLiteral("command");
                    msg.invocationName_ = invocation["name"].toString();
                    msg.invocationArgs_ = invocation["args"].toString();
                }
            }

            for (const QJsonValue& v : obj["reactions"].toArray()) {
                Reaction r;
                r.key = v.toObject()["key"].toString();
                for (const QJsonValue& u : v.toObject()["users"].toArray()) {
                    const quint64 id = u.toString().toULongLong();
                    if (id != 0 && !r.users.contains(id)) r.users.append(id);
                }
                if (!r.key.isEmpty() && !r.users.isEmpty()) msg.reactions_.append(r);
            }
            return msg;
        }

        /**
         * @brief Formats the message as a human-readable string.
         * @return A string in the format "username - dd.MM.yyyy at HH:mm: content"
         */
        QString toFormattedString() const {
            // One call: a name holding "%3" must not pull the content into its place.
            return QString("%1 - %2: %3")
                    .arg(username_, timestamp_.toLocalTime().toString("dd.MM.yyyy 'at' HH:mm"), content_);
        }

    private:
        /** @brief Server-assigned id, empty until then. */
        QString id_;

        /** @brief The author's user id. */
        uint64_t userId_ = 0;

        /** @brief The author's name at the time of sending. */
        QString username_;

        /** @brief The message text. */
        QString content_;

        /** @brief When the message was sent. */
        QDateTime timestamp_;

        /** @brief See arrivedAtMs(). */
        qint64 arrivedAtMs_ = 0;

        /** @brief Channel it belongs to, empty for none. */
        QString channelId_;

        /** @brief The author's role, for display only. */
        QString authorRole_;

        /** @brief Whether the text has been changed since sending. */
        bool edited_ = false;

        /** @brief When it was last edited. */
        QDateTime editedAt_;

        /** @brief Whether the message has been withdrawn. */
        bool deleted_ = false;

        /** @brief Whether the author could ping everyone when it was sent. */
        bool mentionEveryone_ = false;

        /** @brief The roles the message may ping; see mentionRoles(). */
        QVector<quint64> mentionRoles_;

        /** @brief See pinnedAt(). */
        QDateTime pinnedAt_;

        /** @brief See pinnedBy(). */
        quint64 pinnedBy_ = 0;

        /** @brief See kind(). */
        QString kind_;

        /** @brief See target(). */
        QString target_;

        /** @brief See card(). Never stored with the message: the server adds it as it sends. */
        QJsonObject card_;
        QJsonObject answer_;

        /** @brief See reactions(). */
        QVector<Reaction> reactions_;

        /** @brief See forward(). */
        QJsonObject forward_;
        QJsonObject moved_;

        /** @brief See threadId(). */
        QString threadId_;

        /** @brief See reflexId(). */
        QString reflexId_;

        /** @brief See personaName(). */
        QString personaName_;

        /** @brief See personaPicture(). */
        QString personaPicture_;

        /** @brief See invokerId() and the rest. */
        quint64 invokerId_ = 0;
        QString invocationKind_;
        QString invocationName_;
        QString invocationArgs_;
    };
}