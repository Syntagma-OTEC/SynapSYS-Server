#include "src/handlers/devices/SyncHandler.h"
#include "src/channels/MessageController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/store/mongo/AttachmentDatabase.h"
#include "src/utils/Clock.h"

#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

#include <array>
#include <functional>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include <sodium.h>

namespace synapsys::controller {

using model::DeviceState;
using sync::EntryResult;
using sync::Kind;

namespace {
    using synapsys::utils::nowMs;

    /** @brief One frame for one connection, sent once a lock is let go. */
    struct Outgoing {
        std::shared_ptr<model::ClientChannel> channel;
        quint32 magic = 0;
        QJsonObject payload;
    };

    void sendAll(const std::vector<Outgoing>& out) {
        for (const Outgoing& o : out)
            if (o.channel && o.channel->usable()) o.channel->layer->sendSecure(o.channel->socket(), o.magic, 0, o.payload);
    }

    /** @brief The connection a linked device of an account has open, if it has one. */
    std::pair<SocketType, std::shared_ptr<model::ClientChannel>> linkedConnection(ServerContext& ctx, uint64_t userId,
                                                                                const QString& deviceId) {
        const auto found = ctx.state.signedInSessions([&](const model::Client& c) {
            return static_cast<uint64_t>(c.user.userId()) == userId && c.deviceId == deviceId && c.deviceState == DeviceState::Linked;
        });
        if (found.empty()) return { -1, nullptr };
        return { found.front().channel->socket(), found.front().channel };
    }

    /** @brief The channel a connection has, or null once it is gone. */
    std::shared_ptr<model::ClientChannel> channelFor(ServerContext& ctx, SocketType socket) {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.channels.find(socket);
        return it == ctx.state.channels.end() ? nullptr : it->second;
    }

    /** @brief A payload's decoded size, from its base64 alone. */
    qint64 decodedSize(const QString& b64) {
        return (b64.size() / 4) * 3 - (b64.endsWith(QLatin1String("==")) ? 2 : b64.endsWith(QLatin1Char('=')) ? 1 : 0);
    }

    // --- Pins, one account at a time ----------------------------------------------------

    /**
     * @brief The striped locks that keep an account's pins in MongoDB and in sync_log_pins in step.
     *
     * A pin lives in two stores that share no transaction: MongoDB's syncPins
     * keeps the file, sync_log_pins counts it. Every change to an account's
     * pins runs its MongoDB and SQL steps under the account's stripe, so two
     * of them never interleave. Accounts share a stripe only by their number.
     */
    std::mutex& pinStripe(uint64_t userId) {
        static std::array<std::mutex, 64> stripes;
        return stripes[std::hash<uint64_t>{}(userId) % stripes.size()];
    }

    // --- Append budgets ------------------------------------------------------------

    /**
     * @brief Each device's budget of bytes to append, refilling; past it an append waits.
     *
     * The frame count is the transfer limiter's; this bounds the bytes, which
     * a frame count alone does not when one frame may carry megabytes.
     */
    class AppendBudgets {
    public:
        static AppendBudgets& instance() {
            static AppendBudgets budgets;
            return budgets;
        }

        /** @return 0 if @p bytes may go now; otherwise how many seconds to wait. */
        int take(const QString& key, qint64 bytes, qint64 now) {
            std::lock_guard<std::mutex> lock(mutex_);

            // Bounded: full buckets are what a forgotten key would come back as anyway.
            if (budgets_.size() > 4096) {
                for (auto it = budgets_.begin(); it != budgets_.end();) {
                    it->refill(now);
                    it = it->tokens >= it->capacity ? budgets_.erase(it) : std::next(it);
                }
            }

            auto it = budgets_.find(key);
            if (it == budgets_.end())
                it = budgets_.insert(key, sync::ByteBudget::full(sync::kAppendBurstBytes, sync::kAppendBytesPerSecond, now));
            if (it->take(bytes, now)) return 0;
            return it->secondsUntil(bytes);
        }

    private:
        std::mutex mutex_;
        QHash<QString, sync::ByteBudget> budgets_;
    };

    // --- Telling the other devices -----------------------------------------------------

    /**
     * @brief MAGIC_SYNC_APPENDED to an account's linked devices, at most once a second per account.
     *
     * Live only: a device that is not connected reads the log when it is.
     * Within the second, the newest sequence number and its writer are told;
     * a device that wrote everything in it is not told of its own entries.
     */
    class AppendedPush {
    public:
        static AppendedPush& instance() {
            static AppendedPush push;
            return push;
        }

        void note(ServerContext& ctx, uint64_t userId, const QString& device, qint64 seq) {
            bool schedule = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                Pending& p = pending_[userId];
                p.seq = std::max(p.seq, seq);
                p.device = device;
                p.writers.insert(device);
                schedule = !p.scheduled;
                p.scheduled = true;
            }
            if (!schedule) return;

            ServerContext* context = &ctx;
            ctx.services.scheduler.at(nowMs() + 1000, QStringLiteral("sync-appended:") + QString::number(userId),
                                      [context, userId] { AppendedPush::instance().flush(*context, userId); });
        }

    private:
        struct Pending {
            qint64 seq = 0;
            QString device;
            QSet<QString> writers;
            bool scheduled = false;
        };

        void flush(ServerContext& ctx, uint64_t userId) {
            Pending p;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const auto it = pending_.find(userId);
                if (it == pending_.end()) return;
                p = it->second;
                pending_.erase(it);
            }

            const auto targets = ctx.state.signedInSessions([&](const model::Client& c) {
                return static_cast<uint64_t>(c.user.userId()) == userId && c.deviceState == DeviceState::Linked
                    && !(p.writers.size() == 1 && p.writers.contains(c.deviceId));
            });

            const QJsonObject told{ {"seq", p.seq}, {"device", p.device} };
            for (const auto& t : targets) t.channel->layer->sendSecure(t.channel->socket(), MAGIC_SYNC_APPENDED, 0, told);
        }

        std::mutex mutex_;
        std::unordered_map<uint64_t, Pending> pending_;
    };

    // --- Catch-up relay ---------------------------------------------------------------

    /** @brief One side of a catch-up. */
    struct Side {
        SocketType socket = -1;
        std::weak_ptr<model::ClientChannel> channel;
        QString deviceId;
    };

    /** @brief One catch-up: the device that came back, and the sibling that gives. */
    struct Pair {
        uint64_t userId = 0;
        Side asker;
        Side giver;
        qint64 expiresAtMs = 0;
        quint64 bytes = 0;
        int inFlight[2] = { 0, 0 }; ///< Unacknowledged payloads: [0] from the asker, [1] from the giver.
    };

    /**
     * @brief Every catch-up running, by pair id; several per account, one per two devices.
     *
     * Its lock covers only its own tables; frames are sent after it is let
     * go, as DeviceLinkHandler's relay does. Lock order: offer() takes
     * ctx.state.mutex inside it, briefly, to see that both connections are
     * still registered; nothing takes this lock while holding that one.
     *
     * A side is known by its connection's channel, not its socket number
     * alone: a number a closed connection let go of may be another's by now.
     */
    class PeerRelay {
    public:
        static PeerRelay& instance() {
            static PeerRelay relay;
            return relay;
        }

        /**
         * @brief Pairs two devices; a catch-up the two already ran is replaced.
         * @param pairId Set to the new pair's id.
         * @return Empty once paired; OFFLINE if either connection is closing; TOO_MANY_PAIRS otherwise.
         */
        QString offer(ServerContext& ctx, uint64_t userId, const Side& asker, const Side& giver, QString* pairId,
                      std::vector<Outgoing>& out) {
            std::lock_guard<std::mutex> lock(mutex_);
            sweep(out);

            // Both still registered, under this lock: a connection closing has left the table before
            // it ends its pairs here, so a pair made now cannot outlive it.
            const auto alive = [&ctx](const Side& side) {
                const auto channel = side.channel.lock();
                if (!channel || !channel->usable()) return false;
                std::lock_guard<std::mutex> state(ctx.state.mutex);
                const auto it = ctx.state.channels.find(side.socket);
                return it != ctx.state.channels.end() && it->second == channel;
            };
            if (!alive(asker) || !alive(giver)) return text(ErrorCode::Offline);

            // One per two devices, whichever asked.
            for (auto it = pairs_.begin(); it != pairs_.end();) {
                auto next = std::next(it);
                const Pair& p = it->second;
                const bool same = p.userId == userId
                    && ((p.asker.deviceId == asker.deviceId && p.giver.deviceId == giver.deviceId)
                        || (p.asker.deviceId == giver.deviceId && p.giver.deviceId == asker.deviceId));
                if (same) endLocked(it, QStringLiteral("REPLACED"), out);
                it = next;
            }

            int ofAccount = 0;
            for (const auto& [id, p] : pairs_)
                if (p.userId == userId) ++ofAccount;
            if (ofAccount >= sync::kMaxPairsPerAccount || countOf(asker.socket) >= sync::kMaxPairsPerConnection
                || countOf(giver.socket) >= sync::kMaxPairsPerConnection)
                return text(ErrorCode::TooManyPairs);

            QByteArray bytes(16, '\0');
            randombytes_buf(bytes.data(), static_cast<size_t>(bytes.size()));
            *pairId = QString::fromLatin1(bytes.toHex());

            Pair pair;
            pair.userId = userId;
            pair.asker = asker;
            pair.giver = giver;
            pair.expiresAtMs = nowMs() + sync::kPeerPairMs;
            pairs_.emplace(*pairId, pair);
            bySocket_[asker.socket].insert(*pairId);
            bySocket_[giver.socket].insert(*pairId);

            out.push_back({ asker.channel.lock(), MAGIC_SYNC_PEER_PAIRED,
                            { {"pairId", *pairId}, {"role", "asker"}, {"peerDeviceId", giver.deviceId} } });
            out.push_back({ giver.channel.lock(), MAGIC_SYNC_PEER_PAIRED,
                            { {"pairId", *pairId}, {"role", "giver"}, {"peerDeviceId", asker.deviceId} } });
            return QString();
        }

        /**
         * @brief One frame from a side of a pair: an acknowledgement, a payload, or both.
         * @param notPaired Set when the sender is in no such pair, and nothing was relayed.
         */
        std::vector<Outgoing> relay(const QString& pairId, SocketType from, const model::ClientChannel* fromChannel, int ack,
                                    const QString& payload, qint64 decoded, bool* notPaired) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);
            sweep(out);

            auto it = pairs_.find(pairId);
            *notPaired = it == pairs_.end()
                      || (!isSide(it->second.asker, from, fromChannel) && !isSide(it->second.giver, from, fromChannel));
            if (*notPaired) return out;

            Pair& pair = it->second;
            const bool fromAsker = isSide(pair.asker, from, fromChannel);
            const int mine = fromAsker ? 0 : 1;
            const Side& peer = fromAsker ? pair.giver : pair.asker;

            // An acknowledgement frees what the other side sent: never more than it has waiting.
            if (ack > 0) {
                if (ack > pair.inFlight[1 - mine]) {
                    endLocked(it, text(ErrorCode::FlowControl), out);
                    return out;
                }
                pair.inFlight[1 - mine] -= ack;
                out.push_back({ peer.channel.lock(), MAGIC_SYNC_PEER_MSG, { {"pairId", pairId}, {"ack", ack} } });
            }

            if (!payload.isEmpty()) {
                // Only so much on the way at once, and only so much in all.
                if (pair.inFlight[mine] >= sync::kPeerWindow) {
                    endLocked(it, text(ErrorCode::FlowControl), out);
                    return out;
                }
                if (pair.bytes + static_cast<quint64>(decoded) > sync::kPeerMaxBytes) {
                    endLocked(it, text(ErrorCode::TooLarge), out);
                    return out;
                }

                pair.bytes += static_cast<quint64>(decoded);
                ++pair.inFlight[mine];
                out.push_back({ peer.channel.lock(), MAGIC_SYNC_PEER_MSG, { {"pairId", pairId}, {"payload", payload} } });
            }
            return out;
        }

        /** @brief One side ends its pair; the other side is told @p reason. */
        std::vector<Outgoing> endPair(const QString& pairId, SocketType from, const model::ClientChannel* fromChannel,
                                      const QString& reason) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);

            auto it = pairs_.find(pairId);
            if (it == pairs_.end()
                || (!isSide(it->second.asker, from, fromChannel) && !isSide(it->second.giver, from, fromChannel)))
                return out;
            const Side& other = isSide(it->second.asker, from, fromChannel) ? it->second.giver : it->second.asker;
            out.push_back({ other.channel.lock(), MAGIC_SYNC_PEER_END, { {"pairId", pairId}, {"reason", reason} } });
            forgetLocked(it);
            return out;
        }

        /** @brief Every pair @p socket is part of ends; each other side is told @p reason. */
        std::vector<Outgoing> endBySocket(SocketType socket, const QString& reason) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);

            const auto owned = bySocket_.find(socket);
            if (owned == bySocket_.end()) return out;
            const QSet<QString> ids = owned->second;
            for (const QString& id : ids) {
                auto it = pairs_.find(id);
                if (it == pairs_.end()) continue;
                const Side& other = it->second.asker.socket == socket ? it->second.giver : it->second.asker;
                out.push_back({ other.channel.lock(), MAGIC_SYNC_PEER_END, { {"pairId", id}, {"reason", reason} } });
                forgetLocked(it);
            }
            bySocket_.erase(socket);
            return out;
        }

        /** @brief Every pair of an account ends; both sides are told. */
        std::vector<Outgoing> endAccount(uint64_t userId, const QString& reason) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto it = pairs_.begin(); it != pairs_.end();) {
                auto next = std::next(it);
                if (it->second.userId == userId) endLocked(it, reason, out);
                it = next;
            }
            return out;
        }

    private:
        using Pairs = std::unordered_map<QString, Pair>;

        /** @brief Whether a frame from @p socket on @p channel comes from @p side: the same number and the same connection. */
        static bool isSide(const Side& side, SocketType socket, const model::ClientChannel* channel) {
            return channel && side.socket == socket && side.channel.lock().get() == channel;
        }

        int countOf(SocketType socket) const {
            const auto it = bySocket_.find(socket);
            return it == bySocket_.end() ? 0 : static_cast<int>(it->second.size());
        }

        /** @brief Ends a pair, telling both sides why. */
        void endLocked(Pairs::iterator it, const QString& reason, std::vector<Outgoing>& out) {
            const QJsonObject told{ {"pairId", it->first}, {"reason", reason} };
            out.push_back({ it->second.asker.channel.lock(), MAGIC_SYNC_PEER_END, told });
            out.push_back({ it->second.giver.channel.lock(), MAGIC_SYNC_PEER_END, told });
            forgetLocked(it);
        }

        void forgetLocked(Pairs::iterator it) {
            for (const SocketType s : { it->second.asker.socket, it->second.giver.socket }) {
                auto owned = bySocket_.find(s);
                if (owned == bySocket_.end()) continue;
                owned->second.remove(it->first);
                if (owned->second.isEmpty()) bySocket_.erase(owned);
            }
            pairs_.erase(it);
        }

        /** @brief Ends every pair past its time. */
        void sweep(std::vector<Outgoing>& out) {
            const qint64 now = nowMs();
            for (auto it = pairs_.begin(); it != pairs_.end();) {
                auto next = std::next(it);
                if (it->second.expiresAtMs <= now) endLocked(it, QStringLiteral("EXPIRED"), out);
                it = next;
            }
        }

        std::mutex mutex_;
        Pairs pairs_;
        std::unordered_map<SocketType, QSet<QString>> bySocket_;
    };

    /** @brief An entry's answer, as the client reads it. */
    QJsonObject resultJson(const EntryResult& r) {
        switch (r.code) {
            case EntryResult::Code::Stored:       return { {"seq", r.seq} };
            case EntryResult::Code::Exists:       return { {"error", text(ErrorCode::Exists)} };
            case EntryResult::Code::LogFull:      return { {"error", text(ErrorCode::LogFull)} };
            case EntryResult::Code::Disabled:     return { {"error", text(ErrorCode::Disabled)} };
            case EntryResult::Code::NoCompaction: return { {"error", text(ErrorCode::NoCompaction)} };
        }
        return { {"error", text(ErrorCode::InvalidFormat)} };
    }
}

SyncHandler::SyncHandler(ServerContext& context)
    : FramesOf(context), store_(context.userDatabase) {}

bool SyncHandler::stillListed(uint64_t userId, const QString& deviceId) {
    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(userId);
    return list.found && list.devices.contains(deviceId);
}

void SyncHandler::handleAppend(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString deviceId = r.client.deviceId;
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    // Per device: so many frames, as a file's chunks, and so many bytes.
    const QString budgetKey = QStringLiteral("syncw:%1:%2").arg(QString::number(r.userId), deviceId);
    if (!r.budget(ctx.services.limiters[app::Limit::Transfer], budgetKey)) return;

    // Read whole first: a frame that does not read is refused whole, an entry that does not on its own.
    QVector<sync::EntryIn> entries;
    if (!sync::parseAppend(r.body, &entries).isEmpty()) return r.fail(ErrorCode::InvalidFormat);

    qint64 bytes = 0;
    for (const sync::EntryIn& e : entries) bytes += e.blob.size();
    if (const int wait = AppendBudgets::instance().take(budgetKey, bytes, nowMs()); wait > 0)
        return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", wait}});

    // From here to the release, the account's pins are this append's alone: MongoDB and SQL stay in step.
    auto pinLock = lockSyncPins(r.userId);

    // A device removed since its hello writes nothing.
    if (!stillListed(r.userId, deviceId)) {
        pinLock.unlock();
        return r.fail(ErrorCode::DeviceNotLinked);
    }

    // The files a message entry asks to keep: only DM files the account sent or received, kept
    // in MongoDB before the entry is stored, and let go of again if it is not.
    auto& files = ctx.messageController.attachments();
    struct PinState {
        bool ok = false;
        bool added = false;
        qint64 size = 0;
    };
    QHash<QString, PinState> pins;
    for (const sync::EntryIn& e : entries) {
        if (!e.error.isEmpty() || e.kind != Kind::Message) continue;
        for (const QString& id : e.pins) {
            if (pins.contains(id)) continue;
            PinState state;
            const auto record = files.find(id);
            const sync::AttachmentFacts facts{ record.has_value(), record && record->dm, record ? record->owner : 0,
                                               record ? record->recipient : 0 };
            if (sync::mayPin(facts, r.userId)) {
                const services::PinResult result = files.pinForAccount(id, r.userId);
                state.ok = result != services::PinResult::Gone;
                state.added = result == services::PinResult::Added;
                state.size = record->size;
            }
            pins.insert(id, state);
        }
    }

    QVector<sync::StoreEntry> toStore;
    QVector<int> stored(entries.size(), -1);
    QHash<int, QStringList> missing;
    for (qsizetype i = 0; i < entries.size(); ++i) {
        const sync::EntryIn& e = entries[i];
        if (!e.error.isEmpty()) continue;

        sync::StoreEntry s;
        s.in = &e;
        if (e.kind == Kind::Message) {
            for (const QString& id : e.pins) {
                const PinState p = pins.value(id);
                if (p.ok) s.pins.append({ id, p.size });
                else missing[static_cast<int>(i)] << id;
            }
        }
        stored[i] = static_cast<int>(toStore.size());
        toStore << s;
    }

    const sync::AppendResult result = store_.append(r.userId, deviceId, toStore, maxSyncLogBytes(), nowMs());

    // What the log did not take is let go of again, unless it holds it after all; what it took and MongoDB
    // did not hold yet is held.
    QSet<QString> taken;
    for (const EntryResult& one : result.results) {
        for (const QString& id : one.pinned) taken.insert(id);
        for (const QString& id : one.kept) taken.insert(id);
    }
    QStringList release;
    for (auto it = pins.constBegin(); it != pins.constEnd(); ++it)
        if (it->added && !taken.contains(it.key())) release << it.key();
    if (result.ok) {
        for (const EntryResult& one : result.results)
            for (const QString& id : one.pinned)
                if (!pins.value(id).added) files.pinForAccount(id, r.userId);
        release << result.unpinned;
    }
    releaseSyncPins(ctx, r.userId, release);
    pinLock.unlock();

    if (!result.ok) return r.fail(ErrorCode::ServerError);

    QJsonArray results;
    qint64 lastSeq = 0;
    for (qsizetype i = 0; i < entries.size(); ++i) {
        if (stored[i] < 0) {
            results.append(QJsonObject{ {"error", text(ErrorCode::InvalidFormat)} });
            continue;
        }
        const EntryResult& entry = result.results[stored[i]];
        QJsonObject one = resultJson(entry);
        if (entry.code == EntryResult::Code::Stored) {
            // A compaction's page is nobody's to read before its commit, which tells the others then.
            if (entries[i].kind != Kind::Snapshot) lastSeq = std::max(lastSeq, entry.seq);
            if (const auto m = missing.constFind(static_cast<int>(i)); m != missing.constEnd())
                one["missing"] = QJsonArray::fromStringList(*m);
        }
        results.append(one);
    }

    r.ok({{"status", "success"}, {"results", results}, {"used", result.used}, {"cap", maxSyncLogBytes()},
          {"enabled", result.enabled}});

    if (lastSeq > 0) AppendedPush::instance().note(ctx, r.userId, deviceId, lastSeq);
}

void SyncHandler::handleRead(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    const QString budgetKey = QStringLiteral("syncr:%1:%2").arg(QString::number(r.userId), r.client.deviceId);
    if (!r.budget(ctx.services.limiters[app::Limit::Query], budgetKey)) return;

    const auto after = r.body.contains("after") ? sync::seqIn(r.body.value("after")) : std::optional<qint64>(0);
    const auto max = r.body.contains("max") ? devices::unsignedInCastFirst(r.body.value("max"), sync::kMaxReadEntries)
                                            : std::optional<quint32>(sync::kMaxReadEntries);
    if (!after || !max || *max == 0) return r.fail(ErrorCode::InvalidFormat);

    const sync::ReadResult page = store_.read(r.userId, *after, static_cast<int>(*max));
    if (!page.ok) return r.fail(ErrorCode::ServerError);

    QJsonArray entries;
    for (const sync::ReadEntry& e : page.entries)
        entries.append(QJsonObject{ {"seq", e.seq}, {"skv", static_cast<qint64>(e.skv)},
                                    {"tag", QString::fromLatin1(e.tag.toBase64())}, {"kind", e.kind},
                                    {"blob", QString::fromLatin1(e.sealed.toBase64())}, {"device", e.device} });

    r.ok({{"status", "success"}, {"entries", entries}, {"more", page.more}, {"upto", page.upto},
          {"used", page.used}, {"cap", maxSyncLogBytes()}, {"enabled", page.enabled}});
}

void SyncHandler::handleCompactBegin(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("synccompact:%1").arg(r.userId))) return;
    if (!stillListed(r.userId, r.client.deviceId)) return r.fail(ErrorCode::DeviceNotLinked);

    const sync::BeginResult begun = store_.begin(r.userId, r.client.deviceId, nowMs());
    if (!begun.ok) return r.fail(ErrorCode::ServerError);
    if (!begun.error.isEmpty()) return r.fail(begun.error, {{"retryAfterSeconds", begun.retryAfterSeconds}});

    r.ok({{"status", "success"}, {"compactionId", begun.compactionId},
          {"leaseSeconds", static_cast<int>(sync::kLeaseMs / 1000)}});
}

void SyncHandler::handleCompactCommit(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("synccompact:%1").arg(r.userId))) return;

    sync::Commit commit;
    if (const QString error = sync::parseCommit(r.body, &commit); !error.isEmpty()) return r.fail(error);
    if (!stillListed(r.userId, r.client.deviceId)) return r.fail(ErrorCode::DeviceNotLinked);

    // The files the fold dropped are the log's no more: let go of in the same turn of the account's pins.
    sync::CommitResult done;
    {
        const auto pinLock = lockSyncPins(r.userId);
        done = store_.commit(r.userId, r.client.deviceId, commit, nowMs());
        if (done.ok && done.error.isEmpty()) releaseSyncPins(ctx, r.userId, done.unpinned);
    }
    if (!done.ok) return r.fail(ErrorCode::ServerError);
    if (!done.error.isEmpty()) return r.fail(done.error);

    QJsonArray pageSeqs;
    for (const qint64 seq : done.pageSeqs) pageSeqs.append(seq);
    r.ok({{"status", "success"}, {"used", done.used}, {"cap", maxSyncLogBytes()}, {"deleted", done.deleted},
          {"unpinned", static_cast<int>(done.unpinned.size())}, {"pageSeqs", pageSeqs}});

    // The pages are readable from now on, under their new numbers: the others are told as of an append.
    if (!done.pageSeqs.isEmpty()) AppendedPush::instance().note(ctx, r.userId, r.client.deviceId, done.pageSeqs.back());
}

void SyncHandler::handleSetEnabled(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("syncswitch:%1").arg(r.userId))) return;

    if (!r.body.value("enabled").isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool enabled = r.body.value("enabled").toBool();
    if (!stillListed(r.userId, r.client.deviceId)) return r.fail(ErrorCode::DeviceNotLinked);

    // Off: the files the log kept are let go of, as the messages are, in the same turn of the account's pins.
    sync::SwitchResult set;
    {
        const auto pinLock = lockSyncPins(r.userId);
        set = store_.setEnabled(r.userId, enabled, nowMs());
        if (set.ok) releaseSyncPins(ctx, r.userId, set.unpinned);
    }
    if (!set.ok) return r.fail(ErrorCode::ServerError);

    r.ok({{"status", "success"}, {"enabled", set.enabled}, {"used", set.used}, {"cap", maxSyncLogBytes()}});

    if (set.changed)
        recordAudit(ctx, r.userId, set.enabled ? model::AuditAction::SyncEnabled : model::AuditAction::SyncDisabled, model::AuditTarget::User, r.userId);
}

void SyncHandler::handlePeerOffer(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString to = r.body.value("toDeviceId").toString();

    // Every answer names the device asked for, so the asker knows which of its offers it is.
    const QString named = sync::isHexId(to) ? to : QString();
    r.echo("toDeviceId", named);
    if (r.client.deviceState != DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    // Thirty a minute per device.
    const QString key = QStringLiteral("syncoffer:%1:%2").arg(QString::number(r.userId), r.client.deviceId);
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Prekey];
    if (!limiter.take(key))
        return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", std::max(1, limiter.secondsUntilUnlocked(key))}});

    if (named.isEmpty()) return r.fail(ErrorCode::InvalidFormat);

    // Both devices in the account's list now; the other one connected and linked.
    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(r.userId);
    if (const QString error = sync::mayOffer(list.found ? list.devices : QStringList(), r.client.deviceId, to); !error.isEmpty())
        return r.fail(error);

    const auto [giverSocket, giverChannel] = linkedConnection(ctx, r.userId, to);
    if (!giverChannel) return r.fail(ErrorCode::Offline);

    const Side asker{ r.socket, channelFor(ctx, r.socket), r.client.deviceId };
    const Side giver{ giverSocket, giverChannel, to };
    QString pairId;
    std::vector<Outgoing> out;
    if (const QString error = PeerRelay::instance().offer(ctx, r.userId, asker, giver, &pairId, out); !error.isEmpty()) {
        r.fail(error);
        sendAll(out);
        return;
    }

    r.ok({{"status", "success"}, {"pairId", pairId}, {"toDeviceId", to}});
    sendAll(out);
}

void SyncHandler::handlePeerMessage(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString pairId = sync::isHexId(r.body.value("pairId").toString()) ? r.body.value("pairId").toString() : QString();
    const QString payload = r.body.value("payload").toString();
    const auto self = channelFor(ctx, r.socket);

    // Anything malformed ends the pair it names, on both sides.
    const QString invalid = text(ErrorCode::InvalidFormat);
    const auto malformed = [&] {
        if (!pairId.isEmpty()) sendAll(PeerRelay::instance().endPair(pairId, r.socket, self.get(), invalid));
        r.layer->sendSecure(r.socket, MAGIC_SYNC_PEER_END, 0, {{"pairId", pairId}, {"reason", invalid}});
    };
    if (pairId.isEmpty()) return malformed();

    int ack = 0;
    if (r.body.contains("ack")) {
        const auto n = devices::unsignedInCastFirst(r.body.value("ack"), sync::kPeerWindow);
        if (!n || *n == 0) return malformed();
        ack = static_cast<int>(*n);
    }

    qint64 decoded = 0;
    if (!payload.isEmpty()) {
        if (!devices::isBase64UpTo(payload, static_cast<int>(sync::kPeerMaxPayloadBytes))) return malformed();
        decoded = decodedSize(payload);

        // The transfer's budget, as a link's: a refused payload is sent again later; its acknowledgement goes on.
        const QString key = QStringLiteral("syncpeer:") + QString::number(r.userId);
        if (!ctx.services.limiters[app::Limit::Transfer].take(key)) {
            r.layer->sendSecure(r.socket, MAGIC_SYNC_PEER_MSG, 1,
                {{"pairId", pairId}, {"error", text(ErrorCode::RateLimited)},
                 {"retryAfterSeconds", std::max(1, ctx.services.limiters[app::Limit::Transfer].secondsUntilUnlocked(key))}});
            bool notPaired = false;
            if (ack > 0) sendAll(PeerRelay::instance().relay(pairId, r.socket, self.get(), ack, QString(), 0, &notPaired));
            return;
        }
    }

    if (ack == 0 && payload.isEmpty()) return;

    bool notPaired = false;
    const std::vector<Outgoing> out = PeerRelay::instance().relay(pairId, r.socket, self.get(), ack, payload, decoded, &notPaired);
    if (notPaired) r.layer->sendSecure(r.socket, MAGIC_SYNC_PEER_END, 0, {{"pairId", pairId}, {"reason", text(ErrorCode::NotPaired)}});
    sendAll(out);
}

void SyncHandler::handlePeerEnd(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Quietly over budget: an ending nobody answers, which the next one repeats.
    const QString key = QStringLiteral("syncpeerend:") + QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Chat].take(key)) return;

    const QString pairId = r.body.value("pairId").toString();
    if (!sync::isHexId(pairId)) return;
    sendAll(PeerRelay::instance().endPair(pairId, r.socket, channelFor(ctx, r.socket).get(), sync::reasonIn(r.body.value("reason"))));
}

void syncConnectionClosed(SocketType socket) {
    sendAll(PeerRelay::instance().endBySocket(socket, QStringLiteral("GONE")));
}

void endAccountSyncPeers(uint64_t userId, const QString& reason) {
    sendAll(PeerRelay::instance().endAccount(userId, reason));
}

std::unique_lock<std::mutex> lockSyncPins(uint64_t userId) {
    return std::unique_lock<std::mutex>(pinStripe(userId));
}

void releaseSyncPins(ServerContext& ctx, uint64_t userId, const QStringList& ids) {
    if (ids.isEmpty()) return;

    // Only what the log holds no pin for: a file it holds stays kept, whoever took it. Unsure, nothing goes; the sweep comes back.
    sync::SyncStore store(ctx.userDatabase);
    const auto held = store.heldPins(userId, ids);
    if (!held) return;
    ctx.messageController.attachments().unpinForAccount(sync::pinsNotHeld(ids, *held), userId, services::kDmFileLifetimeSecs);
}

void sweepSyncLog(ServerContext& ctx) {
    sync::SyncStore store(ctx.userDatabase);

    // Compactions nobody finished: their pages go, for accounts that write nothing meanwhile too. More wait for the next sweep.
    store.settleLapsedLeases(nowMs(), sync::kSweepBatch);

    // Files MongoDB keeps for a log that holds no pin for them: an append or a release cut short.
    auto& files = ctx.messageController.attachments();
    QString after;
    for (;;) {
        QString last;
        const QVector<services::AttachmentRecord> page = files.syncPinnedFiles(after, sync::kSweepBatch, &last);

        QHash<uint64_t, QStringList> byAccount;
        for (const services::AttachmentRecord& r : page)
            for (const uint64_t account : r.syncPins) byAccount[account] << r.id;

        for (auto it = byAccount.constBegin(); it != byAccount.constEnd(); ++it) {
            const auto pinLock = lockSyncPins(it.key());
            releaseSyncPins(ctx, it.key(), it.value());
        }

        if (last.isEmpty()) break;
        after = last;
    }
}

}
