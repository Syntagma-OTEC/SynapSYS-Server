#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Forum.h"
#include "src/network/OutboundQueue.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/rules/DeviceRules.h"
#include "src/rules/SyncRules.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/dotenv.h"

#include <QDateTime>
#include <QHash>

#include <sodium.h>

#include <mutex>
#include <unordered_set>
#include <vector>

#include <sys/socket.h>

namespace synapsys::controller {

    uint64_t userIdOn(ServerContext& ctx, SocketType clientSocket) {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.userOnSocket.find(clientSocket);
        return it == ctx.state.userOnSocket.end() ? 0 : it->second;
    }

    quint64 serverPermissions(ServerContext& ctx, uint64_t userId) {
        return ctx.roles.serverPermissions(userId);
    }

    bool hasServerPermission(ServerContext& ctx, uint64_t userId, model::Permission wanted) {
        return model::hasPermission(ctx.roles.serverPermissions(userId), wanted);
    }

    quint64 channelPermissions(ServerContext& ctx, uint64_t userId, const QString& channelId) {
        bool ok = false;
        const uint64_t id = channelId.toULongLong(&ok);
        if (!ok || id == 0 || !ctx.messageController.channelExists(id)) return 0;

        // A private thread holds nothing for whoever is not let in: it is not there for them.
        if (!ctx.messageController.letsIn(userId, id)) return 0;

        // Nobody sends, pins or moves messages where a channel holds none. A
        // thread has no permissions of its own: its channel's hold there.
        // And nobody writes before agreeing to the rules.
        return ctx.messageController.gatedByRules(userId,
            model::permissionsIn(ctx.messageController.channelType(id),
                                 ctx.roles.channelPermissions(userId, ctx.messageController.permissionsFrom(id),
                                                              ctx.messageController.categoryOf(id))));
    }

    bool hasChannelPermission(ServerContext& ctx, uint64_t userId, const QString& channelId, model::Permission wanted) {
        return model::hasPermission(channelPermissions(ctx, userId, channelId), wanted);
    }

    void decorateWithRoles(ServerContext& ctx, model::User& user) {
        const uint64_t id = static_cast<uint64_t>(user.userId());
        user.setRoles(ctx.roles.rolesOf(id));
        user.setRole(ctx.roles.topRole(id).name);
    }

    int syncRolesToLiveClients(ServerContext& ctx, uint64_t userId) {
        int updated = 0;
        const QVector<quint64> held = ctx.roles.rolesOf(userId);
        const QString top = ctx.roles.topRole(userId).name;

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == userId) {
                c.user.setRoles(held);
                c.user.setRole(top);
                ++updated;
            }
        }
        return updated;
    }

    int syncUserToLiveClients(ServerContext& ctx, uint64_t userId, const model::User& user) {
        int updated = 0;

        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == userId) {
                // The presence chosen is not in a record read from the
                // database; kept, or an invisible account would show online.
                const model::Presence presence = c.user.presence();
                c.user = user;
                c.user.setPresence(presence);
                ++updated;
            }
        }
        return updated;
    }

    namespace {
        /** @brief See revocationEpochLocked(); guarded by the state mutex. */
        uint64_t revocations = 0;
    }

    uint64_t revocationEpochLocked() {
        return revocations;
    }

    namespace {
        /**
         * Tells each connection why it ends, and ends it once that has left.
         *
         * Queued, not waited for: whoever ends them (a moderator's worker,
         * the console, a reflex) goes on at once. Each connection's queue
         * shuts its socket once the notice has left, or after kFinalFlushMs,
         * and takes no more requests meanwhile.
         */
        void endChannels(const std::vector<std::shared_ptr<model::ClientChannel>>& targets, const QString& reasonCode,
                         QJsonObject notice = {}) {
            notice["error"] = reasonCode;
            for (const auto& target : targets) {
                if (!target || target->socket() < 0) continue;
                if (target->layer)
                    target->layer->sendSecure(target->socket(), MAGIC_ERROR, 1, notice);

                if (target->outbound)
                    target->outbound->endAfterFlush(std::chrono::milliseconds(network::OutboundQueue::kFinalFlushMs));
                else
                    ::shutdown(target->socket(), SHUT_RDWR);
            }
        }

        /**
         * Ends every session @p ends picks out, telling each why. Collected
         * under the lock, told and shut outside it: sendSecure blocks on a
         * blocking socket, and the accept thread needs this mutex.
         */
        template <typename Pick>
        int endSessions(ServerContext& ctx, const QString& reasonCode, Pick ends) {
            std::vector<std::shared_ptr<model::ClientChannel>> targets;
            {
                std::lock_guard<std::mutex> lock(ctx.state.mutex);
                // Before anything else, so a login checking its password right
                // now finds out when it comes to register.
                ++revocations;

                ctx.state.eraseClientsIf([&](const model::Client& c) {
                    if (!ends(c)) return false;

                    auto ch = ctx.state.channels.find(c.socket);
                    if (ch != ctx.state.channels.end()) targets.push_back(ch->second);
                    return true;
                });
            }

            endChannels(targets, reasonCode);
            return static_cast<int>(targets.size());
        }
    }

    int disconnectUserSessions(ServerContext& ctx, uint64_t userId, const QString& reasonCode, SocketType exceptSocket,
                               const QString& keepHash) {
        // The session left alone keeps its chain of resume tokens too.
        QString keptChain;
        if (exceptSocket >= 0) {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& c : ctx.state.clients)
                if (c.socket == exceptSocket) keptChain = c.resumeChain;
        }

        // The account's chains end before the revocation is counted. A resume
        // that checked its token before this finds its chain gone when it
        // comes to register; one that registered before it is ended below.
        ctx.userDatabase.endResumeChains(userId, keptChain);

        return endSessions(ctx, reasonCode, [userId, exceptSocket, &keepHash](const model::Client& c) {
            return static_cast<uint64_t>(c.user.userId()) == userId && c.socket != exceptSocket
                   && (keepHash.isEmpty() || c.user.hashedPassword() != keepHash);
        });
    }

    int disconnectResumeChain(ServerContext& ctx, const QString& chain, const QString& reasonCode) {
        if (chain.isEmpty()) return 0;
        return endSessions(ctx, reasonCode, [&chain](const model::Client& c) { return c.resumeChain == chain; });
    }

    int maxDevices() {
        static const int cap = devices::maxDevicesFrom(dotenv::config.get<int>("MAX_DEVICES", devices::kDeviceCeiling));
        return cap;
    }

    qint64 maxSyncLogBytes() {
        static const qint64 cap = sync::capBytesFromMb(dotenv::config.get<int>("MAX_SYNC_LOG_MB", sync::kDefaultLogMb));
        return cap;
    }

    int bindDevice(ServerContext& ctx, model::Client& client, const QString& deviceId, model::DeviceState state) {
        client.deviceId = deviceId;
        client.deviceState = state;

        const uint64_t userId = static_cast<uint64_t>(client.user.userId());
        const bool runs = state == model::DeviceState::Linked || state == model::DeviceState::First;

        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (auto& c : ctx.state.clients) {
                if (c.socket != client.socket) continue;
                c.deviceId = deviceId;
                c.deviceState = state;
            }

            // The connection this device had before: the one that named it last is the one that stays.
            if (runs) {
                ctx.state.eraseClientsIf([&](const model::Client& c) {
                    const bool other = c.socket != client.socket && static_cast<uint64_t>(c.user.userId()) == userId
                                    && c.deviceId == deviceId
                                    && (c.deviceState == model::DeviceState::Linked || c.deviceState == model::DeviceState::First);
                    if (!other) return false;

                    auto ch = ctx.state.channels.find(c.socket);
                    if (ch != ctx.state.channels.end()) targets.push_back(ch->second);
                    return true;
                });
            }
        }

        endChannels(targets, QStringLiteral("DEVICE_ELSEWHERE"));
        return static_cast<int>(targets.size());
    }

    QString issueDeviceNonce(model::Client& client) {
        client.deviceNonce = QByteArray(kDeviceNonceBytes, '\0');
        randombytes_buf(client.deviceNonce.data(), static_cast<size_t>(client.deviceNonce.size()));
        return QString::fromLatin1(client.deviceNonce.toBase64());
    }

    int disconnectDeviceSessions(ServerContext& ctx, uint64_t userId, const QStringList& deviceIds, const QString& reasonCode,
                                 bool endChains, const QJsonObject& notice) {
        if (deviceIds.isEmpty()) return 0;

        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        QStringList chains;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            // As every ending of sessions: a login checking its account right now finds out when it comes to register.
            ++revocations;

            ctx.state.eraseClientsIf([&](const model::Client& c) {
                if (static_cast<uint64_t>(c.user.userId()) != userId || !deviceIds.contains(c.deviceId)) return false;

                if (!c.resumeChain.isEmpty()) chains << c.resumeChain;
                auto ch = ctx.state.channels.find(c.socket);
                if (ch != ctx.state.channels.end()) targets.push_back(ch->second);
                return true;
            });
        }

        // Their way back in without the password goes before they are told.
        if (endChains)
            for (const QString& chain : chains) ctx.userDatabase.endResumeChain(chain);

        endChannels(targets, reasonCode, notice);
        return static_cast<int>(targets.size());
    }

    bool deliverToDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId, quint32 magic, const QJsonObject& payload,
                         quint8 status) {
        const auto targets = ctx.state.signedInSessions([&](const model::Client& c) {
            return static_cast<uint64_t>(c.user.userId()) == userId && c.deviceId == deviceId && c.deviceState == model::DeviceState::Linked;
        });

        bool delivered = false;
        for (const auto& target : targets)
            delivered = target.channel->layer->sendSecure(target.channel->socket(), magic, status, payload) || delivered;
        return delivered;
    }

    int deliverToAccounts(ServerContext& ctx, const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        if (userIds.isEmpty()) return 0;

        const auto targets = ctx.state.signedInSessions(model::users(userIds));

        // Serialised once, sealed for each.
        const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);
        int delivered = 0;
        for (const auto& target : targets)
            if (target.channel->layer->sendSecureJson(target.channel->socket(), magic, 0, json)) ++delivered;
        return delivered;
    }

    bool isAcceptableChatContent(const QString& content, int maxLength) {
        if (content.isEmpty() || content.size() > maxLength) return false;
        // Code points, not UTF-16 units: one astral character is two units but
        // still one code point to the transform.
        return content.toUcs4().size() >= 2;
    }

    // Author names are resolved at read time, from user_id, in one batched
    // lookup rather than one per message; the role shown is the top one they
    // hold now, from memory. Cards carry their state as it is now, with what
    // the viewer answered on them, again in one lookup; forum posts theirs.
    QJsonArray messagesToJson(ServerContext& ctx, std::vector<model::Message>& messages, uint64_t viewer) {
        QSet<uint64_t> authorIds;
        std::vector<uint64_t> cardIds, forumIds, postIds;
        for (const auto& msg : messages) {
            if (msg.userId() != 0) authorIds.insert(msg.userId());
            if (msg.kind() == QLatin1String("rcard") && !msg.deleted()) postIds.push_back(msg.id().toULongLong());
            if (model::cards::isCardKind(msg.kind()) && !msg.deleted()) cardIds.push_back(msg.id().toULongLong());
            if (msg.kind() == model::forum::kForum && !msg.deleted()) forumIds.push_back(msg.id().toULongLong());
        }

        if (!cardIds.empty()) {
            const QHash<uint64_t, QJsonObject> states = ctx.messageController.cardStates(cardIds, viewer);
            for (auto& msg : messages)
                if (const auto it = states.constFind(msg.id().toULongLong()); it != states.constEnd()) msg.setCard(*it);
        }

        // A reflex's post with buttons: decided, by whom and how.
        if (!postIds.empty() && ctx.reflexes) {
            const QHash<uint64_t, QJsonObject> states = ctx.reflexes->postStates(postIds);
            for (auto& msg : messages)
                if (const auto it = states.constFind(msg.id().toULongLong()); it != states.constEnd()) msg.setCard(*it);
        }

        if (!forumIds.empty()) {
            const QHash<uint64_t, QJsonObject> states = ctx.messageController.forumStates(forumIds);
            for (auto& msg : messages)
                if (const auto it = states.constFind(msg.id().toULongLong()); it != states.constEnd()) msg.setCard(*it);
        }

        // Replies in a question and answer forum's posts: their votes, and whether the viewer gave one.
        // Whether a thread is one is asked once for each.
        QHash<uint64_t, bool> answering;
        std::vector<uint64_t> answerIds;
        for (const auto& msg : messages) {
            if (msg.deleted() || !msg.kind().isEmpty()) continue;
            const uint64_t thread = msg.channelId().toULongLong();
            auto known = answering.constFind(thread);
            if (known == answering.constEnd()) {
                bool qa = false;
                if (ctx.messageController.parentOf(thread) != 0 && ctx.messageController.channelType(thread) == model::ChannelType::Forum)
                    if (const auto post = ctx.messageController.forumPostByThread(thread))
                        qa = ctx.messageController.forumQa(post->channelId);
                known = answering.insert(thread, qa);
            }
            if (*known) answerIds.push_back(msg.id().toULongLong());
        }
        if (!answerIds.empty()) {
            const auto votes = ctx.messageController.forumVotes(answerIds, viewer);
            const std::unordered_set<uint64_t> answers(answerIds.begin(), answerIds.end());
            for (auto& msg : messages) {
                const uint64_t id = msg.id().toULongLong();
                if (!answers.count(id)) continue;
                const auto v = votes.value(id);
                msg.setAnswer(QJsonObject{ {"votes", v.votes}, {"voted", v.mine} });
            }
        }

        QHash<uint64_t, model::User> authors = ctx.userDatabase.getUsersByIds(authorIds);
        QHash<uint64_t, QString> topRoles;

        QJsonArray msgArray;
        for (auto& msg : messages) {
            // A reflex's post, under the name and picture it has now; deleted ones keep theirs.
            if (!msg.reflexId().isEmpty() && ctx.reflexes) {
                const auto persona = ctx.reflexes->personaOf(msg.reflexId().toULongLong());
                msg.setReflex(msg.reflexId(), persona.name, persona.picture);
            }

            auto it = authors.find(msg.userId());
            if (it != authors.end()) {
                msg.setUsername(it->username());
                auto top = topRoles.constFind(msg.userId());
                if (top == topRoles.constEnd()) top = topRoles.insert(msg.userId(), ctx.roles.topRole(msg.userId()).name);
                msg.setAuthorRole(*top);
            }
            msgArray.append(msg.toJsonObject());
        }
        return msgArray;
    }

    QJsonArray rolesAllowedIn(ServerContext& ctx, uint64_t channel, model::Permission wanted) {
        using namespace synapsys::model;

        const QVector<Overwrite> applying = ctx.roles.effectiveOverwrites(channel, ctx.messageController.categoryOf(channel));
        const QVector<RoleDef> roles = ctx.roles.roles();

        QJsonArray allowed;
        for (const RoleDef& role : roles) {
            const QVector<quint64> held = role.id == kEveryoneRoleId ? QVector<quint64>{ role.id }
                                                                     : QVector<quint64>{ kEveryoneRoleId, role.id };
            // As a role, not as anyone in particular: what is said about members is not a role's.
            const quint64 perms = model::channelPermissions(roles, held, role.id == kOwnerRoleId, 0, applying);
            if (hasPermission(perms, wanted)) allowed.append(QString::number(role.id));
        }
        return allowed;
    }

    bool mayApplyOverwritesOf(ServerContext& ctx, uint64_t actorId, quint64 roleId, bool giving) {
        for (const auto& placed : ctx.roles.overwritesForRole(roleId)) {
            const quint64 bits = giving ? placed.overwrite.allow : placed.overwrite.deny;
            if (bits == 0) continue;

            const quint64 held = placed.category
                ? ctx.roles.channelPermissions(actorId, 0, placed.targetId)
                : ctx.roles.channelPermissions(actorId, placed.targetId, ctx.messageController.categoryOf(placed.targetId));
            if (!model::canGrant(held, bits)) return false;
        }
        return true;
    }

    QString roleChangeRefusal(ServerContext& ctx, uint64_t actorId, uint64_t targetId, quint64 roleId, bool giving, uint64_t* lockedIn) {
        if (lockedIn) *lockedIn = 0;
        using namespace synapsys::model;

        // Read live: a role taken away a moment ago still shows on a connection's copy.
        const quint64 actorPerms = ctx.roles.serverPermissions(actorId);
        if (!hasPermission(actorPerms, ManageRoles)) return QStringLiteral("FORBIDDEN");
        if (targetId != actorId && !ctx.roles.canTarget(actorId, targetId)) return QStringLiteral("INSUFFICIENT_RANK");

        const auto role = ctx.roles.role(roleId);
        if (!role) return QStringLiteral("ROLE_NOT_FOUND");
        if (!canManageRole(ctx.roles.topPosition(actorId), ctx.roles.isOwner(actorId), *role)) return QStringLiteral("FORBIDDEN");
        if (role->isEveryone()) return QStringLiteral("BUILTIN");

        // Handing a role on is handing its permissions on: only ones the
        // actor holds, however low the role sits.
        if (giving && !canGrant(actorPerms, role->permissions)) return QStringLiteral("CANNOT_GRANT");

        // And what its overwrites allow in channels and categories, or,
        // taken away, what they deny: each bounded by what the actor
        // holds where it lands, as an overwrite set by hand would be.
        // One's own roles included: dropping a role that keeps one out
        // of a channel is letting oneself in.
        if (!mayApplyOverwritesOf(ctx, actorId, roleId, giving)) return QStringLiteral("CANNOT_GRANT");

        // A role a lock leaves its channel open to lets in whoever is given it: only for one who could
        // lift that lock by hand, or who is not kept out by it themselves.
        if (giving) {
            const qint64 now = QDateTime::currentMSecsSinceEpoch();
            for (uint64_t channel : ctx.messageController.allChannels()) {
                const auto held = ctx.roles.moderation(channel);
                if (!held.lockActive(now) || !held.exempt.contains(roleId) || !ctx.roles.lockedOut(actorId, channel)) continue;
                const quint64 there = ctx.roles.channelPermissions(actorId, channel, ctx.messageController.categoryOf(channel));
                if (hasPermission(there, ManageChannels)) continue;
                if (lockedIn) *lockedIn = channel;
                return QStringLiteral("CANNOT_GRANT");
            }
        }
        return {};
    }

    bool mayModerateAuthor(ServerContext& ctx, uint64_t actorId, uint64_t authorId) {
        if (authorId == actorId) return true;
        if (authorId == 0 || authorId == static_cast<uint64_t>(model::User::kDeletedUserId)) return true;

        // A reflex's post is answered for by nobody below anyone: whoever may moderate messages may moderate it.
        if (authorId == model::Message::kReflexAuthorId) return true;
        return ctx.roles.canTarget(actorId, authorId);
    }

    std::vector<model::Thread> othersThreadsOf(ServerContext& ctx, const QString& messageId, uint64_t channel, uint64_t author) {
        std::vector<model::Thread> threads = ctx.messageController.threadsGoingWith(messageId.toULongLong(), channel);
        if (!ctx.messageController.othersWroteIn(threads, author)) threads.clear();
        return threads;
    }

    std::vector<model::Thread> threadsTakenBy(ServerContext& ctx, uint64_t actor, const QString& messageId, uint64_t channel,
                                              uint64_t author, bool& allowed) {
        std::vector<model::Thread> threads = actor == author
            ? othersThreadsOf(ctx, messageId, channel, author)
            : ctx.messageController.threadsGoingWith(messageId.toULongLong(), channel);

        // What is protected is what others wrote: whoever only opened a thread
        // and wrote nothing in it has nothing in it to lose.
        allowed = true;
        for (const model::Thread& t : threads) {
            for (const uint64_t writer : ctx.messageController.authorsIn(t.id))
                if (!mayModerateAuthor(ctx, actor, writer)) { allowed = false; break; }
            if (!allowed) break;
        }
        return threads;
    }

    std::optional<ErrorCode> blockRefusal(ServerContext& ctx, uint64_t from, uint64_t to) {
        switch (ctx.services.blocks.between(from, to)) {
            case services::BlockList::Between::First:  return ErrorCode::BlockedByYou;
            case services::BlockList::Between::Second: return ErrorCode::Blocked;
            case services::BlockList::Between::None:   break;
        }
        return std::nullopt;
    }

    // --- Time-outs, locks, slow mode and the invite pause ---

    QString timeoutRefusal(ServerContext& ctx, uint64_t userId) {
        return ctx.roles.isTimedOut(userId) && !ctx.roles.isOwner(userId)
                   && !model::hasPermission(ctx.roles.serverPermissions(userId), model::Administrator)
                   ? QStringLiteral("TIMED_OUT") : QString();
    }

    QString interactionRefusal(ServerContext& ctx, uint64_t userId, const QString& channelId) {
        const QString timedOut = timeoutRefusal(ctx, userId);
        if (!timedOut.isEmpty()) return timedOut;

        bool ok = false;
        const uint64_t id = channelId.toULongLong(&ok);
        if (!ok || id == 0) return {};
        return ctx.roles.lockedOut(userId, ctx.messageController.permissionsFrom(id)) ? QStringLiteral("CHANNEL_LOCKED") : QString();
    }

    const char* threadWriteRefusal(ServerContext& ctx, uint64_t channel, quint64 perms) {
        if (channel == 0 || ctx.messageController.parentOf(channel) == 0) return nullptr;

        if (ctx.messageController.channelType(channel) == model::ChannelType::Forum) {
            if (model::hasPermission(perms, model::ManageForumPosts)) return nullptr;
            const auto post = ctx.messageController.forumPostByThread(channel);
            return post && post->state.locked ? "POST_LOCKED" : nullptr;
        }

        const auto thread = ctx.messageController.thread(channel);
        if (!thread || (!thread->archived && !thread->locked)) return nullptr;
        if (thread->archived) return "THREAD_ARCHIVED";

        // Locked: only whoever manages threads of its kind, as a private one's own permission says.
        const model::Permission manage = thread->isPrivate ? model::ManagePrivateThreads : model::ManagePublicThreads;
        return model::hasPermission(perms, manage) ? nullptr : "THREAD_LOCKED";
    }

    int takeSlowModeTurn(ServerContext& ctx, uint64_t userId, const QString& channelId, quint64 perms) {
        if (model::hasPermission(perms, model::ManageMessages) || model::hasPermission(perms, model::ManageChannels)) return 0;

        bool ok = false;
        const uint64_t id = channelId.toULongLong(&ok);
        if (!ok || id == 0) return 0;

        const uint64_t channel = ctx.messageController.permissionsFrom(id);
        const int seconds = ctx.roles.moderation(channel).slowSeconds;
        return ctx.services.slowMode.take(channel, userId, seconds, QDateTime::currentMSecsSinceEpoch());
    }

    int sendToUser(ServerContext& ctx, uint64_t userId, quint32 magic, const QJsonObject& body) {
        const auto targets = ctx.state.signedInSessions([userId](const model::Client& c) { return static_cast<uint64_t>(c.user.userId()) == userId; });

        int sent = 0;
        for (const auto& target : targets)
            if (target.channel->layer->sendSecure(target.channel->socket(), magic, 0, body)) ++sent;
        return sent;
    }

    int sendToUsers(ServerContext& ctx, quint32 magic, const std::vector<std::pair<uint64_t, QJsonObject>>& bodies) {
        if (bodies.empty()) return 0;

        QHash<uint64_t, qsizetype> wanted;
        wanted.reserve(static_cast<qsizetype>(bodies.size()));
        for (qsizetype i = 0; i < static_cast<qsizetype>(bodies.size()); ++i) wanted.insert(bodies[static_cast<size_t>(i)].first, i);

        const auto targets = ctx.state.signedInSessions([&wanted](const model::Client& c) {
            return wanted.contains(static_cast<uint64_t>(c.user.userId()));
        });

        int sent = 0;
        for (const auto& target : targets) {
            const QJsonObject& body = bodies[static_cast<size_t>(wanted.value(target.userId))].second;
            if (target.channel->layer->sendSecure(target.channel->socket(), magic, 0, body)) ++sent;
        }
        return sent;
    }
}
