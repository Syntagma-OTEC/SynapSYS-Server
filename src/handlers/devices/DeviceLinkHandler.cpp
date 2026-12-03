#include "src/handlers/devices/DeviceLinkHandler.h"

#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"

#include <QDateTime>
#include <QJsonObject>

#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace synapsys::controller {

namespace {
    /** @brief How long a link waits to be joined. */
    constexpr qint64 kPendingMs = 10 * 60 * 1000;

    /** @brief How long a paired link may run. */
    constexpr qint64 kPairedMs = 2 * 60 * 60 * 1000;

    /** @brief Largest payload, decoded. */
    constexpr qint64 kMaxPayloadBytes = 192 * 1024;

    /** @brief Most payloads one way the receiving side has not acknowledged. */
    constexpr int kWindow = 8;

    /** @brief Most bytes one link carries, both ways together. */
    constexpr quint64 kMaxLinkBytes = 4ull * 1024 * 1024 * 1024;

    /** @brief One frame for one connection, sent once the relay's lock is let go. */
    struct Outgoing {
        std::shared_ptr<model::ClientChannel> channel;
        quint32 magic = 0;
        QJsonObject payload;
    };

    /** @brief One side of a link. */
    struct Side {
        SocketType socket = -1;
        std::weak_ptr<model::ClientChannel> channel;
        QString deviceId;
    };

    /** @brief An account's pending link, and, once joined, the pair. */
    struct Link {
        Side fresh;               ///< The device being linked, which waited.
        Side old;                 ///< The linked device that joined; no socket until then.
        QString sid;
        QString platform;
        qint64 expiresAtMs = 0;
        bool paired = false;
        quint64 bytes = 0;
        int inFlight[2] = { 0, 0 }; ///< Unacknowledged payloads: [0] from the new device, [1] from the old one.
    };

    /**
     * @brief Every pending link, by account; one per account.
     *
     * Its lock covers only its own tables. Frames are sent after it is let
     * go, as every fan-out on this server: a send must not hold up another
     * connection's worker.
     */
    class Relay {
    public:
        static Relay& instance() {
            static Relay relay;
            return relay;
        }

        /** @brief Sends what a step left to send. */
        static void send(const std::vector<Outgoing>& out) {
            for (const Outgoing& o : out)
                if (o.channel && o.channel->usable()) o.channel->layer->sendSecure(o.channel->socket(), o.magic, 0, o.payload);
        }

        /** @return Empty once waiting; LINK_BUSY while the account's link is paired and transferring. */
        QString wait(uint64_t userId, const Side& fresh, const QString& sid, const QString& platform, std::vector<Outgoing>& out) {
            std::lock_guard<std::mutex> lock(mutex_);
            sweep(out);

            // One per account: an older one that waits is told it was replaced.
            // A paired one is a transfer under way, which no wait cuts short.
            if (auto it = links_.find(userId); it != links_.end()) {
                if (it->second.paired) return text(ErrorCode::LinkBusy);
                const bool same = it->second.fresh.socket == fresh.socket;
                endLocked(it, QStringLiteral("REPLACED"), out, !same);
            }

            Link link;
            link.fresh = fresh;
            link.sid = sid;
            link.platform = platform;
            link.expiresAtMs = QDateTime::currentMSecsSinceEpoch() + kPendingMs;
            links_[userId] = link;
            bySocket_[fresh.socket] = userId;
            return QString();
        }

        /** @return Empty once paired; NO_PENDING_LINK otherwise. */
        QString join(uint64_t userId, const Side& old, std::vector<Outgoing>& out) {
            std::lock_guard<std::mutex> lock(mutex_);
            sweep(out);

            auto it = links_.find(userId);
            if (it == links_.end() || it->second.paired || it->second.fresh.socket == old.socket
                || bySocket_.count(old.socket) != 0)
                return text(ErrorCode::NoPendingLink);

            Link& link = it->second;
            link.old = old;
            link.paired = true;
            link.expiresAtMs = QDateTime::currentMSecsSinceEpoch() + kPairedMs;
            bySocket_[old.socket] = userId;

            out.push_back({ link.fresh.channel.lock(), MAGIC_LINK_PAIRED,
                            { {"role", "new"}, {"sid", link.sid}, {"platform", link.platform}, {"peerDeviceId", old.deviceId} } });
            out.push_back({ old.channel.lock(), MAGIC_LINK_PAIRED,
                            { {"role", "old"}, {"sid", link.sid}, {"platform", link.platform}, {"peerDeviceId", link.fresh.deviceId} } });
            return QString();
        }

        /**
         * @brief One frame from a paired side: an acknowledgement, a payload, or both.
         * @param ack How many payloads the sender has received, 0 for none.
         * @param payload The payload's base64, empty for none.
         * @param decoded Its decoded size.
         * @param notPaired Set when the sender is in no paired link, and nothing was relayed.
         */
        std::vector<Outgoing> relay(SocketType from, int ack, const QString& payload, qint64 decoded, bool* notPaired) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);
            sweep(out);

            const auto owner = bySocket_.find(from);
            auto it = owner == bySocket_.end() ? links_.end() : links_.find(owner->second);
            *notPaired = it == links_.end() || !it->second.paired;
            if (*notPaired) return out;

            Link& link = it->second;
            const bool fromFresh = link.fresh.socket == from;
            const int mine = fromFresh ? 0 : 1;
            const Side& peer = fromFresh ? link.old : link.fresh;

            // An acknowledgement frees what the other side sent: never more than it has waiting.
            if (ack > 0) {
                if (ack > link.inFlight[1 - mine]) {
                    endLocked(it, text(ErrorCode::FlowControl), out, true);
                    return out;
                }
                link.inFlight[1 - mine] -= ack;
                out.push_back({ peer.channel.lock(), MAGIC_LINK_MSG, { {"ack", ack} } });
            }

            if (!payload.isEmpty()) {
                // Only so much on the way at once, and only so much in all.
                if (link.inFlight[mine] >= kWindow) {
                    endLocked(it, text(ErrorCode::FlowControl), out, true);
                    return out;
                }
                if (link.bytes + static_cast<quint64>(decoded) > kMaxLinkBytes) {
                    endLocked(it, text(ErrorCode::TooLarge), out, true);
                    return out;
                }

                link.bytes += static_cast<quint64>(decoded);
                ++link.inFlight[mine];
                out.push_back({ peer.channel.lock(), MAGIC_LINK_MSG, { {"payload", payload} } });
            }
            return out;
        }

        /** @brief The link @p socket is part of ends; the other side is told @p reason. */
        std::vector<Outgoing> endBySocket(SocketType socket, const QString& reason) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);

            const auto owner = bySocket_.find(socket);
            if (owner == bySocket_.end()) return out;
            auto it = links_.find(owner->second);
            if (it == links_.end()) {
                bySocket_.erase(owner);
                return out;
            }

            // Only the other side: the one ending knows, or is gone.
            Link& link = it->second;
            const Side* other = link.fresh.socket == socket ? (link.paired ? &link.old : nullptr) : &link.fresh;
            if (other) out.push_back({ other->channel.lock(), MAGIC_LINK_END, { {"reason", reason} } });
            forgetLocked(it);
            return out;
        }

        /** @brief Ends an account's link, if @p listed (when given) holds its new device. */
        std::vector<Outgoing> endAccount(uint64_t userId, const QStringList* listed, const QString& reason) {
            std::vector<Outgoing> out;
            std::lock_guard<std::mutex> lock(mutex_);

            auto it = links_.find(userId);
            if (it == links_.end()) return out;
            if (listed && !listed->contains(it->second.fresh.deviceId)) return out;
            endLocked(it, reason, out, true);
            return out;
        }

    private:
        using Links = std::unordered_map<uint64_t, Link>;

        /**
         * @brief Ends a link, telling its sides why.
         * @param tellFresh Whether the new device is told too; the old one always is, once it joined.
         */
        void endLocked(Links::iterator it, const QString& reason, std::vector<Outgoing>& out, bool tellFresh) {
            Link& link = it->second;
            const QJsonObject told{ {"reason", reason} };
            if (tellFresh) out.push_back({ link.fresh.channel.lock(), MAGIC_LINK_END, told });
            if (link.paired) out.push_back({ link.old.channel.lock(), MAGIC_LINK_END, told });
            forgetLocked(it);
        }

        void forgetLocked(Links::iterator it) {
            bySocket_.erase(it->second.fresh.socket);
            if (it->second.paired) bySocket_.erase(it->second.old.socket);
            links_.erase(it);
        }

        /** @brief Ends every link past its time. */
        void sweep(std::vector<Outgoing>& out) {
            const qint64 now = QDateTime::currentMSecsSinceEpoch();
            for (auto it = links_.begin(); it != links_.end();) {
                auto next = std::next(it);
                if (it->second.expiresAtMs <= now) endLocked(it, QStringLiteral("EXPIRED"), out, true);
                it = next;
            }
        }

        std::mutex mutex_;
        Links links_;
        std::unordered_map<SocketType, uint64_t> bySocket_;
    };

    /** @brief The channel a connection has, or null once it is gone. */
    std::shared_ptr<model::ClientChannel> channelFor(ServerContext& ctx, SocketType socket) {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.channels.find(socket);
        return it == ctx.state.channels.end() ? nullptr : it->second;
    }

    /** @brief A reason a client may pass on: a short word in capitals, or nothing. */
    QString reasonIn(const QJsonValue& v) {
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 32) return QStringLiteral("ENDED");
        for (const QChar c : s)
            if (!((c >= u'A' && c <= u'Z') || c == u'_')) return QStringLiteral("ENDED");
        return s;
    }
}

void DeviceLinkHandler::handleWait(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], QStringLiteral("linkwait:") + QString::number(r.userId))) return;

    const QString sid = r.body.value("sid").toString();
    const QString platform = r.body.value("platform").toString();
    static const QStringList kPlatforms{ QStringLiteral("linux"), QStringLiteral("windows"), QStringLiteral("macos"),
                                         QStringLiteral("other") };
    if (!devices::isDeviceId(sid) || !kPlatforms.contains(platform)) return r.fail(ErrorCode::InvalidFormat);

    // Only a device the list does not hold links; the gate let nothing else through, asked again here.
    if (r.client.deviceState != model::DeviceState::Unlinked) return r.fail(ErrorCode::DeviceNotLinked);

    const Side fresh{ r.socket, channelFor(ctx, r.socket), r.client.deviceId };
    std::vector<Outgoing> out;
    const QString busy = Relay::instance().wait(r.userId, fresh, sid, platform, out);

    if (busy.isEmpty()) r.ok({{"status", "success"}});
    else r.fail(busy);
    Relay::send(out);
}

void DeviceLinkHandler::handleJoin(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Each join is one guess at six words: five an hour, right or wrong.
    const QString key = QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::LinkJoin].take(key))
        return r.fail(ErrorCode::RateLimited,
                      {{"retryAfterSeconds", std::max(1, ctx.services.limiters[app::Limit::LinkJoin].secondsUntilUnlocked(key))}});

    if (r.client.deviceState != model::DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    std::vector<Outgoing> out;
    const Side old{ r.socket, channelFor(ctx, r.socket), r.client.deviceId };
    if (const QString error = Relay::instance().join(r.userId, old, out); !error.isEmpty()) {
        r.fail(error);
        Relay::send(out);
        return;
    }

    r.ok({{"status", "success"}});
    Relay::send(out);
}

void DeviceLinkHandler::handleMessage(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString payload = r.body.value("payload").toString();

    int ack = 0;
    if (r.body.contains("ack")) {
        const auto n = devices::unsignedInCastFirst(r.body.value("ack"), kWindow);
        if (!n || *n == 0) {
            Relay::send(Relay::instance().endBySocket(r.socket, text(ErrorCode::InvalidFormat)));
            r.layer->sendSecure(r.socket, MAGIC_LINK_END, 0, {{"reason", text(ErrorCode::InvalidFormat)}});
            return;
        }
        ack = static_cast<int>(*n);
    }

    qint64 decoded = 0;
    if (!payload.isEmpty()) {
        if (!devices::isBase64UpTo(payload, static_cast<int>(kMaxPayloadBytes))) {
            Relay::send(Relay::instance().endBySocket(r.socket, text(ErrorCode::InvalidFormat)));
            r.layer->sendSecure(r.socket, MAGIC_LINK_END, 0, {{"reason", text(ErrorCode::InvalidFormat)}});
            return;
        }
        decoded = (payload.size() / 4) * 3 - (payload.endsWith(QLatin1String("==")) ? 2 : payload.endsWith(QLatin1Char('=')) ? 1 : 0);

        // The transfer's budget, as a file's chunks have theirs: a refused payload is sent again later.
        const QString key = QStringLiteral("link:") + QString::number(r.userId);
        if (!ctx.services.limiters[app::Limit::Transfer].take(key)) {
            r.layer->sendSecure(r.socket, MAGIC_LINK_MSG, 1,
                {{"error", text(ErrorCode::RateLimited)},
                 {"retryAfterSeconds", std::max(1, ctx.services.limiters[app::Limit::Transfer].secondsUntilUnlocked(key))}});
            bool notPaired = false;
            if (ack > 0) Relay::send(Relay::instance().relay(r.socket, ack, QString(), 0, &notPaired));
            return;
        }
    }

    if (ack == 0 && payload.isEmpty()) return;

    bool notPaired = false;
    const std::vector<Outgoing> out = Relay::instance().relay(r.socket, ack, payload, decoded, &notPaired);
    if (notPaired) r.layer->sendSecure(r.socket, MAGIC_LINK_END, 0, {{"reason", text(ErrorCode::NotPaired)}});
    Relay::send(out);
}

void DeviceLinkHandler::handleEnd(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Quietly over budget: an ending nobody answers, which the next one repeats.
    const QString key = QStringLiteral("linkend:") + QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Chat].take(key)) return;

    Relay::send(Relay::instance().endBySocket(r.socket, reasonIn(r.body.value("reason"))));
}

void linkConnectionClosed(SocketType socket) {
    Relay::send(Relay::instance().endBySocket(socket, QStringLiteral("GONE")));
}

void endAccountLink(uint64_t userId, const QStringList* listed, const QString& reason) {
    Relay::send(Relay::instance().endAccount(userId, listed, reason));
}

}
