/**
 * @file PlexusRules.h
 * @brief The rules of Plexus links (17g-1) that need no database and no socket.
 *
 * A Plexus link joins this server to another one its operator named: both
 * operators add each other by a name of their own (the alias), an address and
 * the other server's identity fingerprint, and the link comes up only once
 * both did. What a link carries is opaque queued items; see PlexusLinks.h.
 *
 * Here: what an alias, a fingerprint and an item kind may be, when the next
 * dial is due, which link version and features two servers agree on, which of
 * two connections to one peer stays, whether a received item is taken, and
 * the budgets an inbound link is held to. Kept apart so each is unit tested.
 */

#pragma once

#include "../network/IdentityFingerprint.h"

#include <sodium.h>

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <optional>

namespace synapsys::services::plexus {

    /** @brief Links one server may hold when MAX_PLEXUS_LINKS does not say. */
    inline constexpr int kDefaultMaxLinks = 64;

    /** @brief The most MAX_PLEXUS_LINKS is taken to mean, whatever it says. */
    inline constexpr int kMaxLinksCeiling = 256;

    /** @brief Items one link's queue may hold when PLEXUS_QUEUE_MAX_ITEMS does not say. */
    inline constexpr int kDefaultQueueMaxItems = 10000;

    /** @brief The most PLEXUS_QUEUE_MAX_ITEMS is taken to mean. */
    inline constexpr int kQueueMaxItemsCeiling = 1000000;

    /** @brief Bytes of item bodies one link's queue may hold, in MB, when PLEXUS_QUEUE_MAX_MB does not say. */
    inline constexpr int kDefaultQueueMaxMb = 256;

    /** @brief The most PLEXUS_QUEUE_MAX_MB is taken to mean. */
    inline constexpr int kQueueMaxMbCeiling = 16384;

    /** @brief How long an item waits for its link before it is dropped, when PLEXUS_QUEUE_TTL_HOURS does not say: a week. */
    inline constexpr int kDefaultQueueTtlHours = 168;

    /** @brief The most PLEXUS_QUEUE_TTL_HOURS is taken to mean: a year. */
    inline constexpr int kQueueTtlHoursCeiling = 8760;

    /** @brief Frames a second one link may send this server, when PLEXUS_LINK_RATE does not say. */
    inline constexpr int kDefaultLinkRate = 50;

    /** @brief The most PLEXUS_LINK_RATE is taken to mean. */
    inline constexpr int kLinkRateCeiling = 10000;

    /** @brief How many frames above the rate a link may send at once: this many seconds' worth. */
    inline constexpr int kBurstSeconds = 4;

    /** @brief Acknowledgements and liveness frames a link may send, as a multiple of its item rate. */
    inline constexpr int kControlPerItem = 4;

    /** @brief The share of the lower of both sides' limits a sender keeps to, so it never strikes the other. */
    inline constexpr double kPaceShare = 0.8;

    /** @brief MB a minute one link may send this server, when PLEXUS_LINK_MB_PER_MIN does not say. */
    inline constexpr int kDefaultLinkMbPerMin = 64;

    /** @brief The most PLEXUS_LINK_MB_PER_MIN is taken to mean. */
    inline constexpr int kLinkMbPerMinCeiling = 4096;

    /**
     * @brief The largest item body, in bytes.
     *
     * An item travels as base64 in one frame, and a frame holds at most the
     * 4 MiB every request is held to; this leaves room for the rest of it.
     */
    inline constexpr int kMaxItemBodyBytes = 2816 * 1024;

    /** @brief The longest alias. */
    inline constexpr int kMaxAliasLength = 32;

    /** @brief The longest item kind. */
    inline constexpr int kMaxKindLength = 32;

    /** @brief The link versions this server speaks. */
    inline constexpr int kLinkVersionMin = 1;
    inline constexpr int kLinkVersionMax = 1;

    /** @brief The feature of 17g-1: the link itself. */
    inline const QString kFeatureLink = QStringLiteral("link/v1");

    /** @brief Cross-server DMs (17g-2): the item kinds of services/PlexusDmRules.h. */
    inline const QString kFeatureDm = QStringLiteral("dm/v1");

    /** @brief Files, profiles, blocks and forgetting across links (17g-3): the item kinds of services/PlexusPeopleRules.h. */
    inline const QString kFeatureDm2 = QStringLiteral("dm/v2");

    /** @brief DM calls across links (17g-4): the live lane and the item kind of services/PlexusCallRules.h. */
    inline const QString kFeatureCall = QStringLiteral("call/v1");

    /** @brief Plexus Hubs (17g-5): the item kinds and live ops of services/PlexusHubRules.h. */
    inline const QString kFeatureHub = QStringLiteral("hub/v1");

    /**
     * @brief Friends (17h): the link's people understand friend requests. Nothing new crosses: a friend request and its
     *        answer are sealed DM message kinds on dm/v1; a client offers Add friend only for servers that announce this.
     */
    inline const QString kFeatureFriend = QStringLiteral("friend/v1");

    /** @brief Frames a second and bytes a minute of the hub live lane, each way, apart from the call lane's (17g-5). */
    inline constexpr int kHubLiveFramesPerSecond = 100;
    inline constexpr qint64 kHubLiveBytesPerMinute = 16 * 1024 * 1024;

    /**
     * @brief Frames a second and bytes a minute of hub files on the live lane, each way (17g-6b): the hub frames whose op is
     *        file or fileAnswer, counted apart from the rest of the hub lane, so a file never starves history and events.
     */
    inline constexpr int kHubFileFramesPerSecond = 50;
    inline constexpr qint64 kHubFileBytesPerMinute = 64 * 1024 * 1024;

    /**
     * @brief Whether a live frame's body is one of hub files (op file or fileAnswer) or of a hub's move (17g-6d: moveExport,
     *        moveExportAnswer, whose pages and files share the files' budget, apart from the rest of the hub lane), told by a
     *        cheap scan before it is parsed.
     */
    inline bool hubFileFrame(const QByteArray& body) {
        return body.contains("\"op\":\"file\"") || body.contains("\"op\":\"fileAnswer\"") || body.contains("\"op\":\"moveExport\"")
            || body.contains("\"op\":\"moveExportAnswer\"");
    }

    /** @brief The ops hubFileFrame() finds, as the parsed frame names them (a frame whose scan and op disagree is malformed). */
    inline bool hubFileOp(const QString& op) {
        return op == QLatin1String("file") || op == QLatin1String("fileAnswer") || op == QLatin1String("moveExport")
            || op == QLatin1String("moveExportAnswer");
    }

    /**
     * @return Every feature this server announces in its hello, in its order; call/v1 only with a way to take part in
     *         calls; hub/v1 always (17g-5); friend/v1 always (17h).
     */
    inline QStringList ownFeatures(bool calls = false) {
        QStringList out{ kFeatureLink, kFeatureDm, kFeatureDm2 };
        if (calls) out << kFeatureCall;
        out << kFeatureHub << kFeatureFriend;
        return out;
    }

    /** @brief Most features one side may announce, and the longest name of one. */
    inline constexpr int kMaxFeatures = 16;
    inline constexpr int kMaxFeatureLength = 32;

    /** @brief Longest the hello exchange may take, on either side. */
    inline constexpr int kHelloTimeoutMs = 10000;

    /** @brief A link that sent nothing for this long sends a PING. */
    inline constexpr int kPingIdleMs = 30000;

    /** @brief A link that heard nothing for this long is down. */
    inline constexpr int kDeadAfterMs = 90000;

    /** @brief The same two while a call is live on the link (17g-4): a dead link is found within seconds. */
    inline constexpr int kLivePingIdleMs = 5000;
    inline constexpr int kLiveDeadAfterMs = 15000;

    /** @brief The first wait before dialing again, and the longest. */
    inline constexpr qint64 kBackoffBaseMs = 5000;
    inline constexpr qint64 kBackoffCapMs = 300000;

    /** @brief Strikes that pause a link by themselves, within kStrikeWindowMs. */
    inline constexpr int kStrikesToPause = 5;
    inline constexpr qint64 kStrikeWindowMs = 600000;

    /** @brief Items sent and not yet acknowledged, at most, and their bytes (a larger item goes alone). */
    inline constexpr int kWindowFrames = 64;
    inline constexpr qint64 kWindowBytes = 1024 * 1024;

    /** @brief Nonces of the hello exchange and the queue epochs, in bytes. */
    inline constexpr int kNonceBytes = 32;
    inline constexpr int kEpochBytes = 16;

    /**
     * @brief Whether @p alias is one: 1 to 32 of a-z, 0-9 and '-', a letter first.
     * @param alias Already trimmed and lowered by the caller.
     */
    inline bool validAlias(const QString& alias) {
        if (alias.isEmpty() || alias.size() > kMaxAliasLength) return false;
        if (alias.at(0) < QLatin1Char('a') || alias.at(0) > QLatin1Char('z')) return false;

        for (const QChar c : alias) {
            const bool ok = (c >= QLatin1Char('a') && c <= QLatin1Char('z'))
                         || (c >= QLatin1Char('0') && c <= QLatin1Char('9')) || c == QLatin1Char('-');
            if (!ok) return false;
        }
        return true;
    }

    /** @return @p text trimmed and in lower case, the form an alias is checked and kept in. */
    inline QString normalizedAlias(const QString& text) { return text.trimmed().toLower(); }

    /**
     * @brief Reads a fingerprint as a person copied it: any case, with spaces or colons or neither.
     * @param text What was typed; at most a few hundred characters are looked at.
     * @return The 32 raw bytes, or nothing unless it is exactly 64 hex digits.
     */
    inline std::optional<QByteArray> parseFingerprint(const QString& text) {
        if (text.size() > 200) return std::nullopt;

        QByteArray hex;
        for (const QChar c : text) {
            if (c == QLatin1Char(' ') || c == QLatin1Char(':') || c == QLatin1Char('\t')) continue;
            const char l = static_cast<char>(c.toLower().unicode());
            const bool digit = (l >= '0' && l <= '9') || (l >= 'a' && l <= 'f');
            if (c.unicode() > 0x7f || !digit) return std::nullopt;
            hex.append(l);
        }
        if (hex.size() != 64) return std::nullopt;

        return QByteArray::fromHex(hex);
    }

    /** @return The raw fingerprint of a server identity key: the BLAKE2b-256 identityFingerprint() prints. */
    inline QByteArray fingerprintOf(const QByteArray& identityKey) {
        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(identityKey.constData()), identityKey.size(), nullptr, 0);
        return out;
    }

    /** @return @p raw as identityFingerprint() prints one: sixteen groups of four hex digits, colons between. */
    inline QString formatFingerprint(const QByteArray& raw) {
        const QByteArray hex = raw.toHex();
        QString out;
        for (int i = 0; i < hex.size(); i += 4) {
            if (i > 0) out += QLatin1Char(':');
            out += QString::fromLatin1(hex.mid(i, 4));
        }
        return out;
    }

    /** @return The first four groups of @p raw's fingerprint and an ellipsis, for the console's table. */
    inline QString shortFingerprint(const QByteArray& raw) {
        return formatFingerprint(raw.left(8)) + QStringLiteral("…");
    }

    /** @brief Whether two raw fingerprints are the same, in constant time. */
    inline bool sameFingerprint(const QByteArray& a, const QByteArray& b) {
        return a.size() == crypto_generichash_BYTES && b.size() == crypto_generichash_BYTES
            && sodium_memcmp(a.constData(), b.constData(), static_cast<size_t>(a.size())) == 0;
    }

    /**
     * @brief Whether @p kind names an item kind: 1 to 32 of a-z, 0-9, '/', '.', '_' and '-', a letter first.
     * @param kind As the sender gave it.
     */
    inline bool validKind(const QString& kind) {
        if (kind.isEmpty() || kind.size() > kMaxKindLength) return false;
        if (kind.at(0) < QLatin1Char('a') || kind.at(0) > QLatin1Char('z')) return false;

        for (const QChar c : kind) {
            const bool ok = (c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))
                         || c == QLatin1Char('/') || c == QLatin1Char('.') || c == QLatin1Char('_') || c == QLatin1Char('-');
            if (!ok) return false;
        }
        return true;
    }

    /**
     * @brief How long to wait before the next dial after @p failures failed ones in a row.
     *
     * 5 s after the first, doubling to 5 min, each spread by ±20 % so servers
     * that lost each other at once do not all dial again at once.
     *
     * @param failures Failed dials since the last success; at least 1.
     * @param unit A random number in [0, 1), which picks the point in the spread.
     * @param baseMs The first wait, kBackoffBaseMs but for tests.
     * @param capMs The longest, kBackoffCapMs but for tests.
     * @return Milliseconds.
     */
    inline qint64 backoffMs(int failures, double unit, qint64 baseMs = kBackoffBaseMs, qint64 capMs = kBackoffCapMs) {
        qint64 wait = baseMs;
        for (int i = 1; i < failures && wait < capMs; ++i) wait *= 2;
        wait = std::min(wait, capMs);

        const double spread = 0.8 + 0.4 * std::clamp(unit, 0.0, 0.999999);
        return static_cast<qint64>(static_cast<double>(wait) * spread);
    }

    /**
     * @brief The link version two servers agree on: the highest both speak.
     * @return It, or nothing when the ranges do not meet (or one is not a range).
     */
    inline std::optional<int> agreeVersion(int ownMin, int ownMax, int peerMin, int peerMax) {
        if (peerMin < 1 || peerMin > peerMax || ownMin > ownMax) return std::nullopt;

        const int low = std::max(ownMin, peerMin);
        const int high = std::min(ownMax, peerMax);
        if (low > high) return std::nullopt;

        return high;
    }

    /** @return The features both announce, in this server's order. */
    inline QStringList commonFeatures(const QStringList& own, const QStringList& peer) {
        QStringList out;
        for (const QString& f : own)
            if (peer.contains(f) && !out.contains(f)) out << f;
        return out;
    }

    /**
     * @brief Which of two connections to one peer stays, when both are up.
     *
     * The one dialed by the server whose fingerprint is lower, bytewise over
     * the raw 32 bytes: both sides work it out alike and close the other.
     *
     * @return true when the one this server dialed stays.
     */
    inline bool keepDialedByMe(const QByteArray& ownFingerprint, const QByteArray& peerFingerprint) {
        const int n = std::min(ownFingerprint.size(), peerFingerprint.size());
        const int c = std::memcmp(ownFingerprint.constData(), peerFingerprint.constData(), static_cast<size_t>(n));
        return c < 0 || (c == 0 && ownFingerprint.size() < peerFingerprint.size());
    }

    /** @brief What becomes of a received item. */
    enum class Receive {
        Take,       ///< The next one: handled, then acknowledged.
        Duplicate,  ///< Taken already: acknowledged again and dropped.
        Gap,        ///< Out of order: the link is cut and resent from its oldest unacknowledged.
    };

    /**
     * @brief Whether the item numbered @p seq is taken, after @p last was.
     *
     * Items are taken in order, each once. @p jump is the sender saying the
     * items before this one are gone from its queue (expired, or the first
     * item it sends on a connection): a later number is then taken too.
     */
    inline Receive decideReceive(quint64 last, quint64 seq, bool jump) {
        if (seq == 0) return Receive::Gap;
        if (seq <= last) return Receive::Duplicate;
        if (seq == last + 1 || jump) return Receive::Take;
        return Receive::Gap;
    }

    /**
     * @brief Whether a queue holding @p count items of @p bytes has room for one more of @p adding bytes.
     *
     * A full queue refuses the item, and the caller is told; nothing already
     * queued is pushed out for it.
     */
    inline bool queueHasRoom(qint64 count, qint64 bytes, qint64 adding, qint64 maxItems, qint64 maxBytes) {
        return count < maxItems && bytes + adding <= maxBytes;
    }

    /** @brief Whether an item that expires at @p expiresAtMs has, at @p nowMs. */
    inline bool isExpired(qint64 expiresAtMs, qint64 nowMs) { return expiresAtMs <= nowMs; }

    /**
     * @brief The highest number the expiry sweep leaves alone: what is out on the connection may still be taken.
     * @param up Whether the link has a connection up.
     * @param lastSent The last item sent on it.
     */
    inline quint64 sweepFloor(bool up, quint64 lastSent) { return up ? lastSent : 0; }

    /**
     * @brief Whether the item numbered @p seq goes out marked as a jump.
     *
     * The first item on a connection, and any that does not follow the one
     * sent before it (those between expired): the receiver then takes it
     * though it is not the next it expects.
     */
    inline bool sendsAsJump(bool firstOnConnection, quint64 lastSent, quint64 seq) {
        return firstOnConnection || (lastSent != 0 && seq != lastSent + 1);
    }

    /**
     * @class TokenBucket
     * @brief A budget that refills steadily: @p capacity at once, @p capacity again every @p periodMs.
     */
    class TokenBucket {
    public:
        TokenBucket() = default;

        TokenBucket(double capacity, double perPeriod, qint64 periodMs)
            : capacity_(std::max(1.0, capacity)), perMs_(std::max(0.0, perPeriod) / std::max<qint64>(1, periodMs)),
              tokens_(capacity_) {}

        /**
         * @brief Spends @p cost if there is that much, after refilling for the time since the last call.
         * @return false when the budget is short; nothing is spent then.
         */
        bool take(double cost, qint64 nowMs) {
            refill(nowMs);
            if (tokens_ < cost) return false;
            tokens_ -= cost;
            return true;
        }

        /** @brief Whether @p cost could be spent now, without spending it. */
        bool has(double cost, qint64 nowMs) {
            refill(nowMs);
            return tokens_ >= cost;
        }

        /** @return What is left after refilling. */
        double available(qint64 nowMs) {
            refill(nowMs);
            return tokens_;
        }

        /**
         * @brief Gives the budget another size and rate, keeping what is left of it (never more than the new size).
         *
         * A link's pace on a new connection (17g-7): made anew it would start
         * full, and a sender that reconnects every few seconds would burst
         * past what the other side's limiter still has room for.
         */
        void reshape(double capacity, double perPeriod, qint64 periodMs, qint64 nowMs) {
            refill(nowMs);
            capacity_ = std::max(1.0, capacity);
            perMs_ = std::max(0.0, perPeriod) / std::max<qint64>(1, periodMs);
            tokens_ = std::min(tokens_, capacity_);
        }

    private:
        void refill(qint64 nowMs) {
            if (lastMs_ != 0 && nowMs > lastMs_) tokens_ = std::min(capacity_, tokens_ + static_cast<double>(nowMs - lastMs_) * perMs_);
            if (nowMs > lastMs_ || lastMs_ == 0) lastMs_ = nowMs;
        }

        double capacity_ = 1.0;
        double perMs_ = 0.0;
        double tokens_ = 1.0;
        qint64 lastMs_ = 0;
    };

    /**
     * @class InboundLimiter
     * @brief What one link may send this server: items a second with a burst, item bytes a minute, and control frames.
     *
     * Only items (LINK_FRAME) count against the item budgets, which the hello
     * announces and the other side paces to. Acknowledgements, PINGs and
     * PONGs follow from what this side sends and are counted apart, at
     * kControlPerItem times the item rate, so they cannot flood either.
     */
    class InboundLimiter {
    public:
        InboundLimiter() = default;

        /**
         * @param itemsPerSecond PLEXUS_LINK_RATE; the burst is kBurstSeconds of it.
         * @param bytesPerMinute PLEXUS_LINK_MB_PER_MIN in bytes.
         */
        InboundLimiter(int itemsPerSecond, qint64 bytesPerMinute)
            : items_(static_cast<double>(itemsPerSecond) * kBurstSeconds, itemsPerSecond, 1000),
              bytes_(static_cast<double>(bytesPerMinute), static_cast<double>(bytesPerMinute), 60000),
              control_(static_cast<double>(itemsPerSecond) * kControlPerItem * kBurstSeconds,
                       static_cast<double>(itemsPerSecond) * kControlPerItem, 1000) {}

        /** @return Whether an item frame of @p bytes is within both item budgets; it is counted when it is. */
        bool admitItem(qint64 bytes, qint64 nowMs) {
            if (!items_.has(1, nowMs) || !bytes_.has(static_cast<double>(bytes), nowMs)) return false;
            items_.take(1, nowMs);
            bytes_.take(static_cast<double>(bytes), nowMs);
            return true;
        }

        /** @return Whether one more acknowledgement, PING or PONG is within its budget; counted when it is. */
        bool admitControl(qint64 nowMs) { return control_.take(1, nowMs); }

    private:
        TokenBucket items_;
        TokenBucket bytes_;
        TokenBucket control_;
    };

    /**
     * @brief The pace a sender keeps on a link: kPaceShare of the lower of its own and the other side's limit.
     * @param own This server's own limit (PLEXUS_LINK_RATE, or bytes a minute).
     * @param announced What the other side's hello said it takes; 0 when it said nothing.
     */
    inline double paceOf(double own, double announced) {
        const double lower = announced > 0 ? std::min(own, announced) : own;
        return std::max(1.0, kPaceShare * lower);
    }

    /**
     * @class StrikeCounter
     * @brief Strikes against a link: kStrikesToPause within kStrikeWindowMs pause it.
     */
    class StrikeCounter {
    public:
        /** @return true when this strike is the one that pauses the link. */
        bool strike(qint64 nowMs) {
            while (!at_.empty() && nowMs - at_.front() >= kStrikeWindowMs) at_.pop_front();
            at_.push_back(nowMs);
            while (static_cast<int>(at_.size()) > kStrikesToPause) at_.pop_front();
            return static_cast<int>(at_.size()) >= kStrikesToPause;
        }

        /** @brief Forgets every strike, as a resume by hand does. */
        void clear() { at_.clear(); }

        /** @return Strikes within the window as of the last one. */
        int count() const { return static_cast<int>(at_.size()); }

    private:
        std::deque<qint64> at_;
    };

}
