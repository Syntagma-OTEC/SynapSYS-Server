/**
 * @file HandlerSupport.h
 * @brief What the handlers share: who is on a socket, permissions, live delivery and ending sessions, refusals, limits.
 * @author SashexSRB
 */

#pragma once

#include "src/app/ServerContext.h"
#include "src/handlers/base/AuditLog.h"
#include "src/handlers/base/ErrorCode.h"
#include "src/model/Role.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <string>
#include <utility>
#include <vector>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    /** @brief The account logged in on a socket. @return Its user id; 0 if nobody is. */
    uint64_t userIdOn(ServerContext& ctx, SocketType clientSocket);

    /**
     * @brief A user's server-wide permissions, live from the role service.
     * Client::user is a snapshot from login: a role changed mid-session must count at once.
     */
    quint64 serverPermissions(ServerContext& ctx, uint64_t userId);

    /** @brief Whether a user holds one server-wide permission; an administrator or the owner holds all. */
    bool hasServerPermission(ServerContext& ctx, uint64_t userId, model::Permission wanted);

    /** @brief A user's permissions in one channel, overwrites applied; none for a channel that does not exist. */
    quint64 channelPermissions(ServerContext& ctx, uint64_t userId, const QString& channelId);

    /** @brief Whether a user holds one permission, a channel-scoped one as a rule, in a channel. */
    bool hasChannelPermission(ServerContext& ctx, uint64_t userId, const QString& channelId, model::Permission wanted);

    /** @brief Fills a User's roles and top role name, display only, wherever a User is about to go out. */
    void decorateWithRoles(ServerContext& ctx, model::User& user);

    /**
     * @brief Refreshes the role fields on every live Client record for @p userId.
     * ServerState::clients holds copies made at login that drive the roster. @return How many; 0 when offline.
     */
    int syncRolesToLiveClients(ServerContext& ctx, uint64_t userId);


    /** @brief As syncRolesToLiveClients(), but replaces the whole User with a fresh one the caller holds. @return How many. */
    int syncUserToLiveClients(ServerContext& ctx, uint64_t userId, const model::User& user);

    /**
     * @brief Ends every session @p userId holds. @p exceptSocket: -1 for none. @p keepHash: sessions on it stay; empty for none.
     * Entries leave ServerState::clients under the lock first, so the login check fails before any is told;
     * each then gets @p reasonCode on MAGIC_ERROR and shuts after its flush, not waited for. @return How many.
     */
    int disconnectUserSessions(ServerContext& ctx, uint64_t userId, const QString& reasonCode, SocketType exceptSocket = -1,
                               const QString& keepHash = {});

    /** @brief Ends the sessions one resume chain opened, as a revocation; the caller ends the chain first. @return How many. */
    int disconnectResumeChain(ServerContext& ctx, const QString& chain, const QString& reasonCode);

    /** @brief Most devices one account may have: MAX_DEVICES, 5 by default, held to 1..5. */
    int maxDevices();

    /** @brief Bytes one account's sync log may hold, attachments included: MAX_SYNC_LOG_MB, 1024 by default, held to 16..65536. */
    qint64 maxSyncLogBytes();

    /**
     * @brief Binds a connection to the device it named, checked by the caller; @p client and its clients entry, one lock.
     * A linked or first device runs one connection: any other on it ends with DEVICE_ELSEWHERE in the same lock,
     * so two binding at once leave the later one. @return How many ended.
     */
    int bindDevice(ServerContext& ctx, model::Client& client, const QString& deviceId, model::DeviceState state);

    /** @brief Bytes of the nonce a connection's MAGIC_DEVICE_HELLO signs. */
    inline constexpr int kDeviceNonceBytes = 32;

    /**
     * @brief Replaces the nonce the next MAGIC_DEVICE_HELLO signs. Spent by each hello, so a signature is good once on
     * one connection. Login and resume answers carry the first, each hello answer the next. Only the connection's own
     * record holds it: no other thread reads it. @return It, standard base64.
     */
    QString issueDeviceNonce(model::Client& client);

    /**
     * @brief As disconnectUserSessions(), for an account's connections on @p deviceIds. @p endChains: their resume
     * chains end too. @p notice: sent with the reason (a removed device: the list without it). @return How many.
     */
    int disconnectDeviceSessions(ServerContext& ctx, uint64_t userId, const QStringList& deviceIds, const QString& reasonCode,
                                 bool endChains, const QJsonObject& notice = {});

    /** @brief Sends a frame to a linked device's connection, looked up under the lock and sent outside it. @return Whether it took it. */
    bool deliverToDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId, quint32 magic, const QJsonObject& payload,
                         quint8 status = 0);

    /** @brief Sends a frame to every connection of every account in @p userIds. @return How many took it. */
    int deliverToAccounts(ServerContext& ctx, const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload);

    /**
     * @brief Sessions revoked since start; every ban, password change, recovery and deletion moves it. Only under ctx.state.mutex.
     * A login reads it before the account lookup and compares it on registering, so a revocation landing while the
     * password was checked is caught before it counts.
     */
    uint64_t revocationEpochLocked();

    /** @brief Whether @p s is a transport hash: 64 lower-case hex digits. */
    inline bool isTransportHash(const QString& s) { return synapsys::json::hexIn(s, 64); }

    using model::stripFormatChars;

    /**
     * @brief A role, channel or category name as stored: format characters gone, control characters and line breaks as spaces, white space simplified.
     * So a name can never pose as two lines of something else, in a list or in the audit log.
     */
    inline QString cleanName(const QString& text) {
        QString out;
        out.reserve(text.size());
        for (const char32_t c : stripFormatChars(text).toUcs4()) {
            const auto category = QChar::category(c);
            const bool breaking = category == QChar::Other_Control || category == QChar::Separator_Line
                                  || category == QChar::Separator_Paragraph;
            if (breaking) out += QLatin1Char(' ');
            else out += QString::fromUcs4(&c, 1);
        }
        return out.simplified();
    }

    /** @brief The request this thread handles, set by dispatch while its handler runs, for refusals that name it. */
    class RequestScope {
    public:
        explicit RequestScope(const std::string& body) : previous_(current()) { current() = &body; }
        ~RequestScope() { current() = previous_; }
        RequestScope(const RequestScope&) = delete;
        RequestScope& operator=(const RequestScope&) = delete;

        /** @return The body of the request being handled, or nullptr outside a handler. */
        static const std::string*& current() {
            thread_local const std::string* body = nullptr;
            return body;
        }

    private:
        const std::string* previous_;
    };

    /** @brief Echoes the request's naming fields, short text or numbers only, so the client knows which one to retry. */
    inline void nameTheRequest(QJsonObject& refusal) {
        const std::string* body = RequestScope::current();
        if (!body || body->empty()) return;

        static const char* const kNaming[] = { "channelId", "threadId", "pageId", "itemId", "postId", "messageId",
                                               "eventId", "pollId", "requestId", "before", "after", "around" };
        const QJsonObject request = QJsonDocument::fromJson(QByteArray::fromStdString(*body)).object();
        for (const char* key : kNaming) {
            const QJsonValue v = request.value(QLatin1String(key));
            if ((v.isString() && v.toString().size() <= 64) || v.isDouble()) refusal.insert(QLatin1String(key), v);
        }
    }

    inline constexpr int kMaxChatContentLength = 8192;

    /** @brief Longest DM ciphertext accepted, base64. */
    inline constexpr int kMaxDmCiphertextLength = 96 * 1024;

    /** @brief Most undelivered messages held for one offline recipient. */
    inline constexpr int kMaxDmMailboxPerUser = 1000;

    /** @brief Most held messages one sender may have waiting for one recipient. */
    inline constexpr int kMaxDmMailboxPerSender = 200;

    /**
     * @brief Whether channel content every client can decode; @p maxLength: a forward's header may pass the usual.
     * The client's channel transform throws on fewer than two code points: one such message would take every client down.
     */
    bool isAcceptableChatContent(const QString& content, int maxLength = kMaxChatContentLength);

    /** @brief Messages as clients get them: author name and top role as now, cards and forum posts with their state for @p viewer. */
    QJsonArray messagesToJson(ServerContext& ctx, std::vector<model::Message>& messages, uint64_t viewer);

    /**
     * @brief The ids of the roles let do @p wanted in a channel, each as held alone.
     * Folds in overwrites only managers see: roles are no secret, nor what a role may do where all of them read.
     */
    QJsonArray rolesAllowedIn(ServerContext& ctx, uint64_t channel, model::Permission wanted);

    /**
     * @brief Whether an actor may give a role's overwrites (@p giving: allow bits) or lift them (deny bits).
     * Either is setting them by hand, so each is bounded by what the actor holds where it lands.
     */
    bool mayApplyOverwritesOf(ServerContext& ctx, uint64_t actorId, quint64 roleId, bool giving);

    /**
     * @brief The rules for a role changing hands, for people and reflexes: Manage Roles, outrank the member unless self,
     * be above the role, hand on only what one holds, overwrites included. @p lockedIn (may be null): set when
     * CANNOT_GRANT is only for a lock, which lifts by itself, so a reflex fails that run rather than pausing. @return Empty, or the refusal.
     */
    QString roleChangeRefusal(ServerContext& ctx, uint64_t actorId, uint64_t targetId, quint64 roleId, bool giving,
                              uint64_t* lockedIn = nullptr);

    /** @brief Whether a moderator may act on an author's item: their own, a gone account's, or one they outrank. */
    bool mayModerateAuthor(ServerContext& ctx, uint64_t actorId, uint64_t authorId);

    /** @brief Threads going with a post or media item when others wrote in them, which an author needs Manage to delete; else empty. */
    std::vector<model::Thread> othersThreadsOf(ServerContext& ctx, const QString& messageId, uint64_t channel, uint64_t author);

    /**
     * @brief The threads deleting an item takes: othersThreadsOf() for its author, all for a moderator.
     * Every word in them goes, so @p allowed is false unless the actor outranks every author there.
     */
    std::vector<model::Thread> threadsTakenBy(ServerContext& ctx, uint64_t actor, const QString& messageId, uint64_t channel,
                                              uint64_t author, bool& allowed);

    /**
     * @brief "TIMED_OUT", "CHANNEL_LOCKED" or empty, for what needs only ViewChannel yet reaches others (reactions,
     * renames); other writes lose their bit to a time-out or lock in the permission check.
     */
    QString interactionRefusal(ServerContext& ctx, uint64_t userId, const QString& channelId);

    /**
     * @brief The one gate for every message into a thread, so none lands where a moderator closed it. A locked (or
     * duplicate) forum post takes replies only from its managers; an archived thread none; a locked one only from whoever
     * manages its kind. @p perms: as channelPermissions() gives them. @return The refusal; nullptr if open.
     */
    const char* threadWriteRefusal(ServerContext& ctx, uint64_t channel, quint64 perms);

    /** @return BLOCKED_BY_YOU when @p from blocked @p to, BLOCKED when @p to blocked @p from; nothing between strangers. */
    std::optional<ErrorCode> blockRefusal(ServerContext& ctx, uint64_t from, uint64_t to);

    /** @return "TIMED_OUT" while the account is timed out, else empty. For what is not in a channel. */
    QString timeoutRefusal(ServerContext& ctx, uint64_t userId);

    /**
     * @brief Takes a turn under the channel's slow mode (a thread's is its channel's); managers are not slowed.
     * Call it last, once all else passed: the turn is used up. @return 0, or the seconds left to wait.
     */
    int takeSlowModeTurn(ServerContext& ctx, uint64_t userId, const QString& channelId, quint64 perms);

    /** @brief Sends one frame to every session of an account. @return How many. */
    int sendToUser(ServerContext& ctx, uint64_t userId, quint32 magic, const QJsonObject& body);

    /**
     * @brief Sends each account in @p bodies its own frame, to every session; one named twice gets the last.
     * One pass under the global lock for the whole set; the frames go after it is let go. @return How many.
     */
    int sendToUsers(ServerContext& ctx, quint32 magic, const std::vector<std::pair<uint64_t, QJsonObject>>& bodies);

    /** @return What deleting someone else's message of @p kind takes: its kind's Manage permission, else Manage Messages. */
    inline model::Permission moderationFor(const QString& kind) {
        if (kind == QLatin1String("post"))  return model::ManageAnnouncements;
        if (kind == QLatin1String("forum")) return model::ManageForumPosts;
        if (kind == QLatin1String("media")) return model::ManageMedia;
        return model::ManageMessages;
    }
}
