#include "src/controller/handlers/HandlerSupport.h"
#include "src/services/PlexusCalls.h"
#include "src/services/PlexusDm.h"
#include "src/services/PlexusHubs.h"
#include "src/rules/DeviceRules.h"
#include "src/controller/handlers/SyncHandler.h"
#include "src/rules/SyncRules.h"

#include <unordered_set>
#include "src/controller/CallService.h"
#include "src/controller/PresenceController.h"
#include "src/controller/reflexes/ReflexEngine.h"

#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Forum.h"
#include "src/network/OutboundQueue.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/dotenv.h"

#include <QDateTime>
#include <QDebug>
#include <QHash>
#include <QRunnable>
#include <QThreadPool>

#include <sodium.h>

#include <atomic>

#include <sys/socket.h>
#include <algorithm>
#include <mutex>
#include <vector>

namespace synapsys::controller {

    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic) {
        // One lookup, not a scan of every session on the server: this runs
        // for every request, under the mutex all of them share.
        bool isClientLoggedIn = false;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            isClientLoggedIn = ctx.state.userOnSocket.count(clientSocket) != 0;
        }

        if (!isClientLoggedIn) {
            // On the request's own response channel where it has one, so
            // whatever is waiting for that response hears about it. MAGIC_ERROR
            // otherwise: a refusal the client never sees is worse than one it
            // has to interpret, and a dropped message would simply vanish.
            secureLayer->sendSecure(clientSocket,
                                    responseMagic != 0 ? responseMagic : MAGIC_ERROR,
                                    1, {{"error", "NOT_CONNECTED"}});
            return false;
        }

        return true;
    }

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

    QJsonObject withThread(QJsonObject details, const model::Thread& thread) {
        if (thread.isPrivate) details["private"] = true;
        else details["thread"] = thread.name;
        return details;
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

    bool deliverToDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId, quint32 magic, const QJsonObject& payload) {
        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& c : ctx.state.clients) {
                if (static_cast<uint64_t>(c.user.userId()) != userId || c.deviceId != deviceId
                    || c.deviceState != model::DeviceState::Linked)
                    continue;
                auto it = ctx.state.channels.find(c.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
            }
        }

        bool delivered = false;
        for (const auto& target : targets)
            delivered = target->layer->sendSecure(target->socket(), magic, 0, payload) || delivered;
        return delivered;
    }

    int deliverToAccounts(ServerContext& ctx, const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        if (userIds.isEmpty()) return 0;

        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            std::unordered_set<SocketType> seen;
            for (const auto& c : ctx.state.clients) {
                if (!userIds.contains(static_cast<uint64_t>(c.user.userId())) || !seen.insert(c.socket).second) continue;
                auto it = ctx.state.channels.find(c.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
            }
        }

        // Serialised once, sealed for each.
        const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);
        int delivered = 0;
        for (const auto& target : targets)
            if (target->layer->sendSecureJson(target->socket(), magic, 0, json)) ++delivered;
        return delivered;
    }

    bool deleteAccount(ServerContext& ctx, const model::User& user, const AccountDeletion& options,
                       SocketType requesterSocket) {
        const uint64_t userId = static_cast<uint64_t>(user.userId());
        if (userId == 0) return false;

        // Closed first, so nothing is written as the account while what it
        // left is being taken away, and no login slips in meanwhile: an
        // inactive account cannot log in, and one checking its password now
        // is caught by the revocation. Opened again if the deletion fails.
        const bool wasActive = user.isActive();
        if (wasActive) ctx.userDatabase.deactivateUser(static_cast<qint64>(userId));
        auto reopen = [&] { if (wasActive) ctx.userDatabase.reactivateUser(static_cast<qint64>(userId)); };

        disconnectUserSessions(ctx, userId, QStringLiteral("ACCOUNT_DELETED"), requesterSocket);
        if (requesterSocket >= 0) {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            ctx.state.eraseClientsIf([requesterSocket](const model::Client& c) { return c.socket == requesterSocket; });
        }

        QSet<QString> changedChannels;
        try {
            ctx.messageController.forgetRuleAgreement(userId);
            changedChannels = ctx.messageController.purgeAuthor(userId, options.removeMessages,
                                                                options.removeMetadata, ctx.state.hardDelete);
        } catch (const std::exception& e) {
            qWarning() << "Deleting an account: its messages could not be dealt with:" << e.what();
            reopen();
            return false;
        }

        // Where people on linked servers know it, read before the cascade takes the rows.
        const auto plexusPlan = ctx.plexusDm ? ctx.plexusDm->forgetPlan(userId) : services::PlexusDm::ForgetPlan{};
        const auto hubPlan = ctx.plexusHubs ? ctx.plexusHubs->leavePlan(userId) : services::PlexusHubs::LeavePlan{};

        // ON DELETE CASCADE takes keys, roles, conversation pairs and mailboxes.
        // Nothing left that names it means the audit log too: what it did and
        // what was done to it stay, by and to nobody in particular, in the
        // same transaction as the row.
        if (!ctx.userDatabase.deleteUser(static_cast<qint64>(userId), options.removeMetadata)) {
            reopen();
            return false;
        }

        // Its queued items leave the links, and each linked server it talked with forgets it.
        if (ctx.plexusDm) ctx.plexusDm->forget(plexusPlan);

        // Out of every hub: its posts there go as its messages here did; signed posts cannot be made nobody's,
        // so asking for no trace takes them too.
        if (ctx.plexusHubs)
            ctx.plexusHubs->leaveAll(hubPlan, QStringLiteral("deleted"), options.removeMessages || options.removeMetadata, options.removeMetadata);

        // Its calls across servers end now, not at the next sweep.
        if (ctx.plexusCalls) ctx.plexusCalls->memberGone(userId);

        ctx.roles.forgetUser(userId);
        ctx.services.invites.forgetUser(QString::number(userId));
        ctx.services.blocks.forgetUser(userId);
        if (ctx.calls) ctx.calls->registry().forget(userId);

        // Nor any time-out, lock or invite pause they set as a moderator.
        if (options.removeMetadata) {
            ctx.roles.forgetModerator(userId);
            ctx.services.invitePause.forgetBy(userId);
        }

        for (const QString& channelId : changedChannels) {
            if (channelId.isEmpty()) continue;
            ctx.messageController.broadcastBulkDelete({{"channelId", channelId}, {"hard", true}});
        }
        return true;
    }

    bool isAcceptableChatContent(const QString& content, int maxLength) {
        if (content.isEmpty() || content.size() > maxLength) return false;
        // Code points, not UTF-16 units: one astral character is two units but
        // still one code point to the transform.
        return content.toUcs4().size() >= 2;
    }

    void recordAudit(ServerContext& ctx, uint64_t actorId, const QString& action, model::AuditTarget kind,
               uint64_t targetId, const QJsonObject& details) {
        model::AuditEntry entry;
        entry.id = generateSnowflake();
        entry.actorId = actorId;
        entry.action = action;
        entry.targetKind = kind;
        entry.targetId = targetId;
        entry.details = details;
        if (!ctx.userDatabase.appendAuditEntry(entry))
            qWarning() << "Audit log: could not record" << action;

        // At most once an hour, whichever worker gets there first. The
        // hourly retention sweep prunes too, for a server nobody moderates.
        static std::atomic<qint64> nextPrune{0};
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        qint64 due = nextPrune.load();
        if (now < due || !nextPrune.compare_exchange_strong(due, now + 3600 * 1000)) return;

        pruneAuditLog(ctx);
    }

    int pruneAuditLog(ServerContext& ctx) {
        static const int days = std::clamp(dotenv::config.get<int>("AUDIT_LOG_DAYS", 90), 1, 3650);
        const qint64 cutoffMs = QDateTime::currentMSecsSinceEpoch() - qint64(days) * 24 * 3600 * 1000;

        // The same layout generateSnowflake() writes: milliseconds above bit 22.
        return ctx.userDatabase.pruneAuditLog(static_cast<uint64_t>(cutoffMs) << 22);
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

    uint64_t auditPlaceOf(ServerContext& ctx, uint64_t channelId) {
        const uint64_t parent = ctx.messageController.parentOf(channelId);
        return parent != 0 ? parent : channelId;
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
        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& client : ctx.state.clients) {
                if (static_cast<uint64_t>(client.user.userId()) != userId) continue;
                auto it = ctx.state.channels.find(client.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
            }
        }

        int sent = 0;
        for (const auto& channel : targets)
            if (channel->layer && channel->layer->sendSecure(channel->socket(), magic, 0, body)) ++sent;
        return sent;
    }

    int sendToUsers(ServerContext& ctx, quint32 magic, const std::vector<std::pair<uint64_t, QJsonObject>>& bodies) {
        if (bodies.empty()) return 0;

        QHash<uint64_t, qsizetype> wanted;
        wanted.reserve(static_cast<qsizetype>(bodies.size()));
        for (qsizetype i = 0; i < static_cast<qsizetype>(bodies.size()); ++i) wanted.insert(bodies[static_cast<size_t>(i)].first, i);

        std::vector<std::pair<qsizetype, std::shared_ptr<model::ClientChannel>>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& client : ctx.state.clients) {
                const auto want = wanted.constFind(static_cast<uint64_t>(client.user.userId()));
                if (want == wanted.cend()) continue;

                auto it = ctx.state.channels.find(client.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.emplace_back(*want, it->second);
            }
        }

        int sent = 0;
        for (const auto& [index, channel] : targets)
            if (channel->layer && channel->layer->sendSecure(channel->socket(), magic, 0, bodies[static_cast<size_t>(index)].second)) ++sent;
        return sent;
    }

    void announceTimeoutChange(ServerContext& ctx, uint64_t userId) {
        // Their channels' permissions, from which their client draws what it
        // offers, and the badge everyone sees on them.
        ctx.messageController.sendChannelStructureToUser(userId);
        if (ctx.presence) ctx.presence->refreshUserList();
    }

    void scheduleTimeoutEnd(ServerContext& ctx, uint64_t userId, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("timeout:") + QString::number(userId), [&ctx, userId, untilMs] {
            if (ctx.roles.clearTimeout(userId, untilMs)) announceTimeoutChange(ctx, userId);
        });
    }

    void scheduleLockEnd(ServerContext& ctx, uint64_t channelId, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("lock:") + QString::number(channelId), [&ctx, channelId, untilMs] {
            if (ctx.roles.liftExpiredLock(channelId, untilMs)) ctx.messageController.broadcastChannelStructure();
        });
    }

    void scheduleInvitePauseEnd(ServerContext& ctx, qint64 untilMs) {
        ctx.services.scheduler.at(untilMs, QStringLiteral("invite-pause"), [&ctx, untilMs] {
            if (ctx.services.invitePause.resume(untilMs)) broadcastInvitePause(ctx);
        });
    }

    void broadcastInvitePause(ServerContext& ctx) {
        std::vector<std::pair<std::shared_ptr<model::ClientChannel>, uint64_t>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& client : ctx.state.clients) {
                auto it = ctx.state.channels.find(client.socket);
                if (it == ctx.state.channels.end() || !it->second || !it->second->usable()) continue;
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
            }
        }

        // Asked after the lock is dropped, as the roster does.
        const QJsonObject body = ctx.services.invitePause.json();
        for (const auto& [channel, userId] : targets) {
            const quint64 perms = ctx.roles.serverPermissions(userId);
            if (!model::hasPermission(perms, model::CreateInvites) && !model::hasPermission(perms, model::BanMembers)) continue;
            if (channel->layer) channel->layer->sendSecure(channel->socket(), MAGIC_INVITE_PAUSE_CHANGED, 0, body);
        }
    }

    QJsonArray liveInvitesJson(ServerContext& ctx) {
        QJsonArray out;
        for (const auto& ic : ctx.services.invites.live()) {
            out.append(QJsonObject{
                {"code", ic.code},
                {"createdAt", ic.createdAt.toString(Qt::ISODate)},
                {"expiresAt", ic.expiresAt.toString(Qt::ISODate)},
                {"by", ic.createdBy},
            });
        }
        return out;
    }

    void broadcastInvites(ServerContext& ctx) {
        std::vector<std::pair<std::shared_ptr<model::ClientChannel>, uint64_t>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            for (const auto& client : ctx.state.clients) {
                auto it = ctx.state.channels.find(client.socket);
                if (it == ctx.state.channels.end() || !it->second || !it->second->usable()) continue;
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
            }
        }

        // The codes are ways in: only to whoever may make them, asked after the lock is dropped.
        const QJsonObject body{ {"invites", liveInvitesJson(ctx)} };
        for (const auto& [channel, userId] : targets) {
            if (!model::hasPermission(ctx.roles.serverPermissions(userId), model::CreateInvites)) continue;
            if (channel->layer) channel->layer->sendSecure(channel->socket(), MAGIC_INVITES_CHANGED, 0, body);
        }
    }

    namespace {
        /** @brief Every slow mode's writes are forgotten after the longest one, six hours, and a margin. */
        constexpr qint64 kSlowSweepEveryMs = 10 * 60 * 1000;
        constexpr qint64 kSlowForgetAfterMs = 6 * 3600 * 1000 + 60 * 1000;

        /** @brief What is kept only for a while goes once its time is up, not only at a restart. */
        constexpr qint64 kRetentionSweepEveryMs = 3600 * 1000;

        /** @brief Expired attachment records go within minutes; lookups skip them meanwhile. */
        constexpr qint64 kAttachmentSweepEveryMs = 5 * 60 * 1000;

        /** @brief The sync log's sweep: as often as a compaction's lease lasts, so lapsed pages go within two of them. */
        constexpr qint64 kSyncSweepEveryMs = sync::kLeaseMs;

        /** @brief Docs files no page or kept version names any more go once a day, the first ten minutes after start. */
        constexpr qint64 kDocFileSweepEveryMs = 24 * 3600 * 1000;
        constexpr qint64 kDocFileSweepFirstMs = 10 * 60 * 1000;

        /** @brief The retention sweep's own thread: one at a time, and never the Scheduler's. */
        QThreadPool& retentionPool() {
            static QThreadPool* pool = [] {
                auto* p = new QThreadPool;
                p->setMaxThreadCount(1);
                return p;
            }();
            return *pool;
        }

        std::atomic<bool> retentionSweeping{false};
        std::atomic<bool> attachmentSweeping{false};
        std::atomic<bool> docFileSweeping{false};
        std::atomic<bool> syncSweeping{false};
        std::atomic<bool> retentionStopped{false};

        /**
         * @brief Hands the sweep to its own thread and returns at once.
         *
         * A first run deletes months of audit log, and any of it may wait on
         * a pooled connection: on the Scheduler's thread that would hold up
         * every time-out, lock and pause ending meanwhile. One still running
         * when the next is due is let finish; the next hour comes anyway.
         */
        void sweepRetention(ServerContext& ctx) {
            if (retentionStopped.load() || retentionSweeping.exchange(true)) return;

            retentionPool().start(QRunnable::create([&ctx] {
                try {
                    if (!retentionStopped.load()) {
                        pruneAuditLog(ctx);
                        ctx.userDatabase.sweepExpired();
                        ctx.services.invites.prune();
                    }
                } catch (const std::exception& e) {
                    qWarning() << "The retention sweep failed:" << e.what();
                } catch (...) {
                    qWarning() << "The retention sweep failed";
                }
                retentionSweeping.store(false);
            }));
        }

        void scheduleRetentionSweep(ServerContext& ctx) {
            ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kRetentionSweepEveryMs, QStringLiteral("retention-sweep"), [&ctx] {
                scheduleRetentionSweep(ctx);
                sweepRetention(ctx);
            });
        }

        /** @brief Deletes expired attachment records on the retention sweep's thread, which waits for it at shutdown. */
        void sweepAttachments(ServerContext& ctx) {
            if (retentionStopped.load() || attachmentSweeping.exchange(true)) return;

            retentionPool().start(QRunnable::create([&ctx] {
                if (!retentionStopped.load()) ctx.messageController.attachments().sweepExpired();
                attachmentSweeping.store(false);
            }));
        }

        void scheduleAttachmentSweep(ServerContext& ctx) {
            ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kAttachmentSweepEveryMs, QStringLiteral("attachment-sweep"), [&ctx] {
                scheduleAttachmentSweep(ctx);
                sweepAttachments(ctx);
            });
        }

        /** @brief Frees docs files nothing names any more, on the retention sweep's thread. */
        void sweepDocFiles(ServerContext& ctx) {
            if (retentionStopped.load() || docFileSweeping.exchange(true)) return;

            retentionPool().start(QRunnable::create([&ctx] {
                try {
                    if (!retentionStopped.load()) ctx.messageController.sweepDocFiles();
                } catch (const std::exception& e) {
                    qWarning() << "The docs file sweep failed:" << e.what();
                }
                docFileSweeping.store(false);
            }));
        }

        void scheduleDocFileSweep(ServerContext& ctx, qint64 inMs) {
            ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + inMs, QStringLiteral("doc-file-sweep"), [&ctx] {
                scheduleDocFileSweep(ctx, kDocFileSweepEveryMs);
                sweepDocFiles(ctx);
            });
        }

        /** @brief Settles the sync log's lapsed compactions and stray file pins, on the retention sweep's thread. */
        void sweepSync(ServerContext& ctx) {
            if (retentionStopped.load() || syncSweeping.exchange(true)) return;

            retentionPool().start(QRunnable::create([&ctx] {
                try {
                    if (!retentionStopped.load()) sweepSyncLog(ctx);
                } catch (const std::exception& e) {
                    qWarning() << "The sync log sweep failed:" << e.what();
                }
                syncSweeping.store(false);
            }));
        }

        void scheduleSyncSweep(ServerContext& ctx) {
            ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kSyncSweepEveryMs, QStringLiteral("sync-sweep"), [&ctx] {
                scheduleSyncSweep(ctx);
                sweepSync(ctx);
            });
        }

        void scheduleSlowModeSweep(ServerContext& ctx) {
            ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kSlowSweepEveryMs, QStringLiteral("slow-sweep"), [&ctx] {
                ctx.services.slowMode.sweep(QDateTime::currentMSecsSinceEpoch(), kSlowForgetAfterMs);
                scheduleSlowModeSweep(ctx);
            });
        }
    }

    void scheduleModerationTimers(ServerContext& ctx) {
        for (const auto& [userId, until] : ctx.roles.timeoutDeadlines()) scheduleTimeoutEnd(ctx, userId, until);
        for (const auto& [channelId, until] : ctx.roles.lockDeadlines()) scheduleLockEnd(ctx, channelId, until);

        const auto pause = ctx.services.invitePause.state();
        if (!pause.indefinite && pause.untilMs != 0) scheduleInvitePauseEnd(ctx, pause.untilMs);

        scheduleSlowModeSweep(ctx);
        scheduleAttachmentSweep(ctx);
        scheduleDocFileSweep(ctx, kDocFileSweepFirstMs);
        scheduleSyncSweep(ctx);

        // Once now, as the server starts, then hourly.
        ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch(), QStringLiteral("retention-sweep"), [&ctx] {
            scheduleRetentionSweep(ctx);
            sweepRetention(ctx);
        });
    }

    void stopRetentionSweeps() {
        retentionStopped.store(true);
        retentionPool().waitForDone();
    }
}
