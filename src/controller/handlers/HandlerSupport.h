/**
* @file HandlerSupport.h
 * @brief Guards shared by every command handler.
 * @author SashexSRB
 *
 * These were private members of CommandController. As its request clusters
 * move out into handlers/, the ones they all share become free functions
 * taking ServerContext explicitly, rather than a base class nobody would
 * otherwise need to inherit.
 */

#pragma once

#include "../../services/RateLimiter.h"

#include <QRegularExpression>

#include "../../model/ServerContext.h"
#include "src/model/Role.h"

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

    using SocketType = int;

    /**
     * @brief Rejects the request unless this socket belongs to a logged-in,
     *        active client.
     *
     * Answers the caller when it fails, so handlers can simply
     * `if (!requireLogin(...)) return;`. A request that has a response the
     * client waits on is answered on that response, so the wait ends; one that
     * has none falls back to MAGIC_ERROR, because a refusal the client never
     * sees would make the request look like it succeeded.
     *
     * Named requireLogin rather than loginCheck, the name it had as a
     * CommandController member: during the decomposition an unqualified
     * loginCheck inside that class would have found the member and hidden
     * this function, so the forwarder would have recursed into itself. The
     * class is gone now, but the name is the clearer of the two and stays.
     *
     * @param ctx The server's shared state and services.
     * @param clientSocket The connection the request arrived on.
     * @param secureLayer That connection's session crypto.
     * @param responseMagic The response this request expects, or 0 for a
     *        request the client does not wait on.
     * @return true if the request may proceed.
     */
    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic = 0);


    /**
     * @brief The account logged in on a socket.
     * @param ctx The server's shared state and services.
     * @param clientSocket The connection.
     * @return Its user id, or 0 if nobody is logged in on it.
     */
    uint64_t userIdOn(ServerContext& ctx, SocketType clientSocket);

    /**
     * @brief A user's server-wide permissions, live.
     *
     * Every authorisation check goes through the role service rather than
     * reading Client::user, which is a snapshot taken at login: a user whose
     * roles changed mid-session must feel it at once, not at the next login.
     *
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @return The permission set; see model::serverPermissions.
     */
    quint64 serverPermissions(ServerContext& ctx, uint64_t userId);

    /**
     * @brief Whether a user holds one server-wide permission.
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @param wanted The permission.
     * @return true if held, or if the user is an administrator or the owner.
     */
    bool hasServerPermission(ServerContext& ctx, uint64_t userId, model::Permission wanted);

    /**
     * @brief A user's permissions in one channel, overwrites applied.
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @param channelId The channel, as the client names it.
     * @return The permission set there; nothing at all for a channel that does not exist.
     */
    quint64 channelPermissions(ServerContext& ctx, uint64_t userId, const QString& channelId);

    /**
     * @brief Whether a user holds one permission in a channel.
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @param channelId The channel.
     * @param wanted The permission, a channel-scoped one as a rule.
     * @return true if held there.
     */
    bool hasChannelPermission(ServerContext& ctx, uint64_t userId, const QString& channelId, model::Permission wanted);

    /**
     * @brief Fills a user record's role fields from the role service.
     *
     * The record carries the roles held and the name of the highest one;
     * both are display, and both are what the roster and the login answer
     * send. Called wherever a User is about to go out.
     *
     * @param ctx The server's shared state and services.
     * @param user The record to fill in place.
     */
    void decorateWithRoles(ServerContext& ctx, model::User& user);

    /**
     * @brief Refreshes the role fields on every live Client record for @p userId.
     *
     * ServerState::clients holds copies made at login, and they drive the
     * roster broadcast. A role given or taken has to reach them.
     *
     * @return How many live connections were updated. Zero is normal - the
     *         target may simply be offline.
     */
    int syncRolesToLiveClients(ServerContext& ctx, uint64_t userId);


    /**
     * @brief Replaces the whole cached User record for every live connection
     *        belonging to @p userId.
     *
     * Same problem as syncRoleToLiveClients and the same reason - the copies in
     * ServerState::clients are what the roster is built from - but for a change
     * the caller already holds a fresh record for. Use this when you have the
     * updated User in hand; use syncRoleToLiveClients when only the role moved
     * and re-reading the row would be wasted work.
     *
     * @return How many live connections were updated.
     */
    int syncUserToLiveClients(ServerContext& ctx, uint64_t userId, const model::User& user);

    /**
     * @brief Ends every session @p userId holds, except @p exceptSocket.
     *
     * The entries leave ServerState::clients under the lock first, so
     * requireLogin fails for those sockets before any of them is told; then
     * each is sent @p reasonCode on MAGIC_ERROR and shut down once it has
     * left (OutboundQueue::endAfterFlush()), without waiting here. A ban, a
     * deletion and a password reset all need every session gone, not the
     * first one found.
     *
     * @param ctx The server's shared state and services.
     * @param userId Whose sessions to end.
     * @param reasonCode What each client is told.
     * @param exceptSocket A socket to leave alone, or -1 for none.
     * @return How many connections were ended.
     */
    int disconnectUserSessions(ServerContext& ctx, uint64_t userId, const QString& reasonCode, SocketType exceptSocket = -1);

    /**
     * @brief Ends the sessions one chain of resume tokens opened, telling each why.
     *
     * Counts as a revocation, as disconnectUserSessions() does. The chain
     * itself is ended by whoever calls this, before calling it.
     *
     * @param ctx The server's shared state and services.
     * @param chain The chain's id.
     * @param reasonCode What each session is told.
     * @return How many connections were ended.
     */
    int disconnectResumeChain(ServerContext& ctx, const QString& chain, const QString& reasonCode);

    /**
     * @brief Most devices one account may have: MAX_DEVICES, 5 by default, held to 1..5.
     */
    int maxDevices();

    /**
     * @brief The most one account's sync log may hold, entries and kept attachments together, in bytes:
     *        MAX_SYNC_LOG_MB, 1024 by default, held to 16..65536.
     */
    qint64 maxSyncLogBytes();

    /**
     * @brief Binds a connection to the device it named, and ends any other connection of that device.
     *
     * Both @p client (the connection's own record) and its entry in
     * ServerState::clients get the device, under one lock. A device runs
     * one connection at a time: for a linked or first device, any other
     * connection the account has open on it is ended with DEVICE_ELSEWHERE,
     * in the same lock, so two binding at once leave the later one.
     *
     * @param ctx The server's shared state and services.
     * @param client The connection's record.
     * @param deviceId The device, checked by the caller.
     * @param state Its standing in the account's list.
     * @return How many other connections were ended.
     */
    int bindDevice(ServerContext& ctx, model::Client& client, const QString& deviceId, model::DeviceState state);

    /** @brief Bytes of the nonce a connection's MAGIC_DEVICE_HELLO signs. */
    inline constexpr int kDeviceNonceBytes = 32;

    /**
     * @brief Hands the connection the nonce its next MAGIC_DEVICE_HELLO is to sign, in place of any it had.
     *
     * Fresh per connection and spent by each hello, so a hello's signature is
     * good for one hello on one connection. The login and resume answers carry
     * the first, each hello answer the next. Only the connection's own record
     * holds it: no other thread reads it.
     *
     * @param client The connection's record.
     * @return The nonce, standard base64, for the answer that hands it out.
     */
    QString issueDeviceNonce(model::Client& client);

    /**
     * @brief Ends every connection of an account that runs on one of @p deviceIds, telling each why.
     *
     * As disconnectUserSessions(), but by device: for a device removed from
     * its account's list, or a list started over.
     *
     * @param ctx The server's shared state and services.
     * @param userId The account.
     * @param deviceIds The devices.
     * @param reasonCode What each is told.
     * @param endChains Whether the chains of resume tokens those connections logged in on end too.
     * @param notice More for each to be told with the reason (a removed device: the list that left it out).
     * @return How many connections were ended.
     */
    int disconnectDeviceSessions(ServerContext& ctx, uint64_t userId, const QStringList& deviceIds, const QString& reasonCode,
                                 bool endChains, const QJsonObject& notice = {});

    /**
     * @brief Sends a frame to the connection one linked device has open, if it has one.
     *
     * Looked up under the lock, sent outside it, as every fan-out here.
     *
     * @return Whether it took the frame.
     */
    bool deliverToDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId, quint32 magic, const QJsonObject& payload);

    /**
     * @brief Sends a frame to every connection of every account in @p userIds, whatever device it is on.
     * @return How many connections took it.
     */
    int deliverToAccounts(ServerContext& ctx, const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload);

    /**
     * @struct AccountDeletion
     * @brief What goes with an account besides the account itself.
     *
     * The account row always goes, and with it everything the users database
     * holds about it: keys, roles, conversation pairs and both mailboxes. These
     * choose what happens to what it left elsewhere.
     */
    struct AccountDeletion {
        bool removeMessages = false; ///< Its channel messages and their files go.
        bool removeMetadata = false; ///< Nothing is left that names it: no tombstones, no author on kept messages.
    };

    /**
     * @brief Deletes an account and whatever of its traces @p options say.
     *
     * What it wrote is dealt with first, then the account row: a failure
     * part-way leaves an account to delete again, never messages nobody can
     * remove any more. Every other session of the account ends with
     * ACCOUNT_DELETED; @p requesterSocket, if given, is only logged out,
     * so it can still be answered. Channels that lost messages are told to
     * reload. The caller refreshes the roster.
     *
     * @param ctx The server's shared state and services.
     * @param user The account, as loaded.
     * @param options What goes with it.
     * @param requesterSocket The account's own connection when it asked, or -1.
     * @return false if the account could not be deleted.
     */
    bool deleteAccount(ServerContext& ctx, const model::User& user, const AccountDeletion& options,
                       SocketType requesterSocket = -1);

    /**
     * @brief How many times sessions have been revoked since the server started.
     *
     * Moved on by disconnectUserSessions(), which every ban, password change,
     * recovery, forced password change and account deletion goes through. A
     * login reads it before it looks the account up, and compares it when the
     * connection becomes the account: a revocation that landed in between,
     * while the password was being checked, is then caught before it counts.
     * Read and moved only under ctx.state.mutex.
     *
     * @return The count.
     */
    uint64_t revocationEpochLocked();

    /**
     * @brief Records something done to the server in the audit log.
     *
     * Called once it has taken effect. Never stands in the way of it: a
     * write that fails is reported in the server log and the action stands.
     * Entries older than AUDIT_LOG_DAYS (90 by default) are cleared out now
     * and then on the way.
     *
     * @param ctx The server's shared state and services.
     * @param actorId Who did it; model::kAuditConsole for the console.
     * @param action One of model::auditActions().
     * @param kind What it was done to.
     * @param targetId Its id, or 0.
     * @param details What changed. Ids and names of channels, categories and
     *        roles only: never a username, which is sealed where this is not.
     */
    void recordAudit(ServerContext& ctx, uint64_t actorId, const QString& action, model::AuditTarget kind,
               uint64_t targetId, const QJsonObject& details = {});

    /**
     * @return @p details naming @p thread for the audit log: its name, or for a private one only that it was
     *         private, whose name is for those let in, not for every reader of the log.
     */
    QJsonObject withThread(QJsonObject details, const model::Thread& thread);

    /** @brief Longest channel message content accepted, in UTF-16 units. */
    /**
     * @brief Whether a string is a login credential as the client makes them.
     *
     * 32 bytes as lowercase hex, and nothing else: the credential of
     * LoginCredential.h. What is stored was hashed over exactly that shape, so
     * anything else could never match, and a ten-megabyte "password" is
     * refused before it is looked at.
     */
    inline bool isTransportHash(const QString& s) {
        if (s.size() != 64) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /**
     * @brief Removes the characters that change how text reads without showing.
     *
     * Every format character (bidirectional marks and overrides, zero-width
     * joiners, tag characters, the Arabic letter mark), and the fillers that
     * draw nothing, let a name or a status display as something it is not;
     * none of them belongs in one. Line breaks are left: a bio may have them.
     */
    inline QString stripFormatChars(const QString& text) {
        QString out;
        out.reserve(text.size());
        for (const char32_t c : text.toUcs4()) {
            if (QChar::category(c) == QChar::Other_Format) continue;
            // Blank on screen though not format characters: the Hangul and
            // Mongolian fillers and the combining grapheme joiner.
            if (c == 0x115F || c == 0x1160 || c == 0x3164 || c == 0xFFA0 || c == 0x034F || c == 0x180E) continue;
            out += QString::fromUcs4(&c, 1);
        }
        return out;
    }

    /**
     * @brief A name as it may be stored: one line, nothing invisible in it.
     *
     * For role, channel and category names. Format characters go, control
     * characters and line and paragraph separators become spaces, and runs
     * of white space become one, so a name can never pose as two lines of
     * something else, in a list or in the audit log.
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

    /**
     * @brief The request being handled on this thread, for refusals that name it.
     *
     * Set by whoever dispatches a request, for as long as its handler runs;
     * see requestBudget().
     */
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

    /**
     * @brief Copies onto a refusal what names the request it refuses.
     *
     * Only these fields, and only short text or numbers: what the client
     * sent, handed back so it knows which of its requests to try again. Read
     * from the request being handled; nothing when there is none.
     */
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

    /**
     * @brief Whether one account may make another request of a kind now.
     *
     * Counts the request and, past the budget, answers with how long to wait,
     * naming the request it refuses (see nameTheRequest()) so the client can
     * ask again then.
     *
     * @param limiter Which budget.
     * @param key Whose: the user id, or the user id under a prefix.
     * @param responseMagic Where to answer a refusal; MAGIC_ERROR if the request has no answer of its own.
     * @return true when the request may go ahead.
     */
    inline bool requestBudget(RateLimiter& limiter, const QString& key, SocketType clientSocket,
                              SecureLayer* secureLayer, quint32 responseMagic) {
        if (!limiter.isAllowed(key)) {
            QJsonObject refusal{ {"error", "RATE_LIMITED"}, {"retryAfterSeconds", limiter.secondsUntilUnlocked(key)} };
            nameTheRequest(refusal);
            secureLayer->sendSecure(clientSocket, responseMagic, 1, refusal);
            return false;
        }
        limiter.recordFailure(key);
        return true;
    }

    inline constexpr int kMaxChatContentLength = 8192;

    /** @brief Longest DM ciphertext accepted, base64. */
    inline constexpr int kMaxDmCiphertextLength = 96 * 1024;

    /** @brief Most undelivered messages held for one offline recipient. */
    inline constexpr int kMaxDmMailboxPerUser = 1000;

    /** @brief Most held messages one sender may have waiting for one recipient. */
    inline constexpr int kMaxDmMailboxPerSender = 200;

    /**
     * @brief Whether channel content is something every client can decode.
     *
     * The client's channel transform needs at least two code points, and
     * throws on fewer, so the server refuses to store or relay anything shorter
     * rather than let one message take every client down.
     *
     * @param content The content as sent.
     * @param maxLength The longest it may be; a forward's header may take it past the usual.
     * @return true if it is within bounds.
     */
    bool isAcceptableChatContent(const QString& content, int maxLength = kMaxChatContentLength);

    /**
     * @brief Messages as clients get them: each named by its author's name and top role as they are
     *        now, and a card or a forum post with its state.
     * @param viewer Who reads them, for what they answered on a card.
     */
    QJsonArray messagesToJson(ServerContext& ctx, std::vector<model::Message>& messages, uint64_t viewer);

    /**
     * @brief The roles let do @p wanted in a channel, each as someone holding it and nothing else would be.
     *
     * The overwrites only managers see are folded in. A role's members hold
     * at least that; the server's roles are no secret, nor what a role may do
     * where all of them read.
     *
     * @return Their ids.
     */
    QJsonArray rolesAllowedIn(ServerContext& ctx, uint64_t channel, model::Permission wanted);

    /**
     * @brief Whether an actor may make a role's overwrites take effect, or stop taking it, for someone.
     *
     * Giving a role hands on what its overwrites allow; taking it away, or
     * deleting it, lifts what they deny. Either is the change setting those
     * overwrites by hand would be, so each is bounded the same way: by what
     * the actor holds where the overwrite lands.
     *
     * @param ctx The server.
     * @param actorId Who gives, takes or deletes the role.
     * @param roleId The role.
     * @param giving true to check the allowed bits, false the denied ones.
     * @return Whether every overwrite of the role passes.
     */
    bool mayApplyOverwritesOf(ServerContext& ctx, uint64_t actorId, quint64 roleId, bool giving);

    /**
     * @brief Whether one account may give a role to another, or take it away, as the Members page does it.
     *
     * The one set of rules for every way a role changes hands: a person on
     * the Members page, and a reflex acting with its saver's permissions.
     * The actor needs Manage Roles, must outrank the member unless it is
     * themselves, must be above the role, may hand on only permissions they
     * hold, and only overwrites they could set by hand.
     *
     * @param ctx The server.
     * @param actorId Who gives or takes it.
     * @param targetId Whose role it is.
     * @param roleId The role.
     * @param giving true to give it, false to take it away.
     * @param lockedIn Set to the channel when CANNOT_GRANT is only for a lock that leaves it open to the role and
     *                 keeps the actor out: it lifts by itself, so a reflex fails that run rather than pausing. May be null.
     * @return Empty when it may; else the refusal: FORBIDDEN, INSUFFICIENT_RANK, ROLE_NOT_FOUND, BUILTIN or CANNOT_GRANT.
     */
    QString roleChangeRefusal(ServerContext& ctx, uint64_t actorId, uint64_t targetId, quint64 roleId, bool giving,
                              uint64_t* lockedIn = nullptr);

    /**
     * @brief Whether a moderator may act on something by its author.
     *
     * Their own always. Someone else's only when they outrank its author,
     * the rule every other moderation action follows; an author whose
     * account is gone has nobody left to outrank.
     */
    bool mayModerateAuthor(ServerContext& ctx, uint64_t actorId, uint64_t authorId);

    /**
     * @brief The threads of a forum post or media item that somebody other than its author wrote in.
     *
     * Deleting the item takes these along, so this is what an author needs
     * the channel's Manage permission for; empty when every word is theirs.
     * One rule for the single and the bulk delete.
     */
    std::vector<model::Thread> othersThreadsOf(ServerContext& ctx, const QString& messageId, uint64_t channel, uint64_t author);

    /**
     * @brief The threads that go with an item for whoever deletes it, as far as that person may take them.
     *
     * The item's author takes it alone only while all of those are theirs
     * too, so for them this is othersThreadsOf(); a moderator takes
     * them all. Either way every word in them goes, so the actor has to
     * outrank each starter and each author, the rule deleting the
     * thread itself follows. Sets @p allowed to false when one outranks them.
     */
    std::vector<model::Thread> threadsTakenBy(ServerContext& ctx, uint64_t actor, const QString& messageId, uint64_t channel,
                                              uint64_t author, bool& allowed);

    /**
     * @return The channel a thread belongs to, or @p channelId itself for a channel.
     *
     * What the audit log records: a thread's id would outlive the thread, and
     * a reader could no longer be told whether its channel is one they see.
     */
    uint64_t auditPlaceOf(ServerContext& ctx, uint64_t channelId);

    // --- Time-outs, locks, slow mode and the invite pause ---------------------

    /**
     * @brief Why someone may not add to a channel now, though they may see it.
     *
     * Most writes need a bit a time-out or a lock takes away, and are refused
     * by the permission check. This is for what only needs ViewChannel and
     * still reaches others: reactions, retagging or renaming one's own post or
     * thread.
     *
     * @return "TIMED_OUT", "CHANNEL_LOCKED", or empty when nothing stands in the way.
     */
    QString interactionRefusal(ServerContext& ctx, uint64_t userId, const QString& channelId);

    /**
     * @brief Why a member may not add a message of any kind to @p channel, a thread: the one gate every creator of
     *        messages in a thread goes through, so none can write where a moderator closed it.
     *
     * A forum post locked, or closed as a duplicate, takes no replies but from whoever manages its posts. Any other
     * thread archived takes none from anybody; locked, none but from whoever manages that kind of thread (a private
     * one's own permission).
     *
     * @param perms What the member holds in the thread, as channelPermissions() gives it.
     * @return "POST_LOCKED", "THREAD_ARCHIVED" or "THREAD_LOCKED"; nullptr for a channel that is not a thread, or open.
     */
    const char* threadWriteRefusal(ServerContext& ctx, uint64_t channel, quint64 perms);

    /** @return "TIMED_OUT" while the account is timed out, else empty. For what is not in a channel. */
    QString timeoutRefusal(ServerContext& ctx, uint64_t userId);

    /**
     * @brief Takes someone's turn to write under a channel's slow mode.
     *
     * A thread writes under its channel's. Manage Messages and Manage Channels
     * there are not slowed. Call it once everything else about the write has
     * passed: the turn is used up.
     *
     * @param perms Their permissions in the channel, as checked.
     * @return 0 if they may write now, else the seconds left to wait.
     */
    int takeSlowModeTurn(ServerContext& ctx, uint64_t userId, const QString& channelId, quint64 perms);

    /**
     * @brief Sends one frame to every session of an account.
     * @return How many sessions it went to; 0 when the account is not connected.
     */
    int sendToUser(ServerContext& ctx, uint64_t userId, quint32 magic, const QJsonObject& body);

    /**
     * @brief Sends each account in @p bodies its own frame, to every session it has.
     *
     * One pass over the connections under the global lock for the whole set; the frames go after it is let go.
     * An account named twice gets the last body.
     * @return How many sessions it went to.
     */
    int sendToUsers(ServerContext& ctx, quint32 magic, const std::vector<std::pair<uint64_t, QJsonObject>>& bodies);

    /** @brief Tells the clients a time-out began, changed or ended: the account's tree, and everyone's roster. */
    void announceTimeoutChange(ServerContext& ctx, uint64_t userId);

    /** @brief Ends a time-out at its time, if it is still the same one then. */
    void scheduleTimeoutEnd(ServerContext& ctx, uint64_t userId, qint64 untilMs);

    /** @brief Lifts a channel's lock at its time, if it is still the same one then. */
    void scheduleLockEnd(ServerContext& ctx, uint64_t channelId, qint64 untilMs);

    /** @brief Ends the invite pause at its time, if it is still the same one then. */
    void scheduleInvitePauseEnd(ServerContext& ctx, qint64 untilMs);

    /** @brief Sends the invite pause to everyone who may see the Invites page: Create Invites or Ban Members. */
    void broadcastInvitePause(ServerContext& ctx);

    /** @return The codes that still register an account, oldest first: {code, createdAt, expiresAt, by}. */
    QJsonArray liveInvitesJson(ServerContext& ctx);

    /** @brief Sends the codes still waiting to everyone with Create Invites; after any is made, used or revoked. */
    void broadcastInvites(ServerContext& ctx);

    /**
     * @brief At start: a timer for every time-out, lock and pause in force, the slow-mode sweep,
     *        and the hourly retention sweep (audit log, resume chains, released usernames, invite codes).
     */
    void scheduleModerationTimers(ServerContext& ctx);

    /** @brief At shutdown, once the Scheduler is stopped: no retention sweep starts, and one under way is waited for. */
    void stopRetentionSweeps();

    /**
     * @brief Removes audit log entries older than AUDIT_LOG_DAYS.
     * @return How many went.
     */
    int pruneAuditLog(ServerContext& ctx);

    /**
     * @return What deleting someone else's message of @p kind takes: an announcement's,
     *         a forum post's or a media item's kind's Manage permission; Manage Messages for any other.
     */
    inline model::Permission moderationFor(const QString& kind) {
        if (kind == QLatin1String("post"))  return model::ManageAnnouncements;
        if (kind == QLatin1String("forum")) return model::ManageForumPosts;
        if (kind == QLatin1String("media")) return model::ManageMedia;
        return model::ManageMessages;
    }
}
