/**
 * @file PlexusHubMoveRules.h
 * @brief Moving a hub to another host: limits, the item kinds, the former-hosts chain, and the
 *        pages of a move's copy, each read as strictly as a fresh write.
 *
 * A move runs between the hub's host (the old host) and one linked server
 * (the target). The old host announces it (hub/moveask), the target's operator
 * accepts (hub/moveanswer), the old host then answers every write MOVING and
 * the target pulls the hub section by section over the live lane
 * (moveExport, pages of at most kMaxLiveAnswerBytes) and its files with the
 * protocol 66 file op in move mode. Every page is checked here before a byte
 * of it is kept: ids, lengths, signatures' and keys' sizes, the counts the
 * old host froze at acceptance. When everything is in, the target asks for
 * the switch (hub/moveready); the old host signs hubMovedMessage() with its
 * identity key and queues hub/moved to the target and every taking-part
 * server, which check that signature with the old host's PEERS key.
 *
 * Former hosts: posts and cards keep the host key they were signed for. The
 * hub carries its former hosts as a chain, oldest first, each link signed by
 * that host over hubMovedMessage(its key, hub, the next host's key, time);
 * the last link names the current host. chainValid() is the check a client
 * makes too.
 *
 * Header-only: nothing here touches a store or a link (tests/tst_plexushubmove.cpp).
 */

#pragma once

#include "src/rules/plexus/PlexusHubRules.h"
#include "src/plexus/hubs/PlexusHubStore.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <optional>
#include <vector>

namespace synapsys::services::plexushub::move {

    // --- Limits -----------------------------------------------------------------------------------------------

    /** @brief No page and no chunk for this long while copying: the move fails (stalled) and the hub opens again (M4). */
    inline constexpr qint64 kStallMs = 15LL * 60 * 1000;

    /** @brief How long the old host (and every server that heard of the move) keeps a moved hub's pointer (M5). */
    inline constexpr qint64 kPointerLifeMs = 30LL * 24 * 3600 * 1000;

    /** @brief Former hosts a chain may name: a hub moved more often than this cannot move again. */
    inline constexpr int kMaxChain = 16;   // As the client believes (17G6D As built (client)).

    /** @brief Items one export page carries at most (its bytes are capped at kMaxLiveAnswerBytes too). */
    inline constexpr int kPageItems = 400;

    /** @brief A picture travels in pieces of this many base64 characters (as the avatar answer's). */
    inline constexpr int kAvatarPieceChars = 48 * 1024;

    /** @brief Export pages one old host answers a target per ten seconds, and file pieces in move mode. */
    inline constexpr int kPagesPerWindow = 300;
    inline constexpr int kPiecesPerWindow = 600;

    /** @brief Moves an owner or operator may start for one hub in ten minutes (each asks the target first). */
    inline constexpr int kStartsPerHub = 12;

    /** @brief Cards a hub may carry over (current and superseded ones), posts and replies, reactions, files: bounds of a count. */
    inline constexpr qint64 kMaxCards = 1000000;
    inline constexpr qint64 kMaxPosts = 100000000;
    inline constexpr qint64 kMaxReactions = 1000000000;
    inline constexpr qint64 kMaxFiles = 10000000;
    inline constexpr qint64 kMaxChunks = 1LL << 40;

    // --- Item kinds (between servers, on a link with hub/v1); lower case, as plexus::validKind() wants ----------

    namespace kind {
        inline const QString Ask    = QStringLiteral("hub/moveask");      ///< Old host -> target: the move, with its estimate.
        inline const QString Answer = QStringLiteral("hub/moveanswer");   ///< Target -> old host: accept or decline.
        inline const QString Ready  = QStringLiteral("hub/moveready");    ///< Target -> old host: everything is in.
        inline const QString Moved  = QStringLiteral("hub/moved");        ///< Old host -> target and every taking-part server.
        inline const QString Cancel = QStringLiteral("hub/movecancel");   ///< Either way: called off, with the reason.

        inline QStringList all() { return { Ask, Answer, Ready, Moved, Cancel }; }
    }

    /** @brief MOVE_FAILED's reasons (header): the hub stays where it was and opens again. */
    inline bool validReason(const QString& r) {
        return r == QLatin1String("refused") || r == QLatin1String("cancelled") || r == QLatin1String("stalled") || r == QLatin1String("limits")
            || r == QLatin1String("invalid") || r == QLatin1String("collision");
    }

    /** @brief A move's states: asked (announced), copying (accepted: read-only on the old host), switching (all in). */
    inline bool validState(const QString& s) {
        return s == QLatin1String("asked") || s == QLatin1String("copying") || s == QLatin1String("switching");
    }

    // --- The copy's sections ---------------------------------------------------------------------------------------

    /**
     * @return The sections of the copy, in the order the target asks for them. pins travel inside the posts (a pin is a
     *         post's state) and are counted from them; reactions and pictures have sections of their own.
     */
    inline const QStringList& sections() {
        static const QStringList all{ QStringLiteral("meta"), QStringLiteral("channels"), QStringLiteral("servers"), QStringLiteral("cards"),
                                      QStringLiteral("members"), QStringLiteral("roles"), QStringLiteral("bans"), QStringLiteral("posts"),
                                      QStringLiteral("reactions"), QStringLiteral("avatars"), QStringLiteral("files") };
        return all;
    }

    /** @return The section after @p s; empty after the last. */
    inline QString nextSection(const QString& s) {
        const int i = static_cast<int>(sections().indexOf(s));
        return i >= 0 && i + 1 < sections().size() ? sections().at(i + 1) : QString();
    }

    /** @brief A cursor: the id of the last document of a page (plus a picture's next piece); bounded. */
    inline bool validCursor(const QString& c) { return c.size() <= 256 && !c.contains(QChar(0)); }

    // --- Counts ----------------------------------------------------------------------------------------------------

    /** @brief How much of each kind a hub holds: the old host's word, which the copy must match exactly. */
    struct Counts {
        qint64 channels = 0, servers = 0, cards = 0, members = 0, roles = 0, bans = 0, posts = 0, replies = 0, pins = 0, reactions = 0,
               avatars = 0, files = 0, chunks = 0;

        bool operator==(const Counts& o) const {
            return channels == o.channels && servers == o.servers && cards == o.cards && members == o.members && roles == o.roles
                && bans == o.bans && posts == o.posts && replies == o.replies && pins == o.pins && reactions == o.reactions
                && avatars == o.avatars && files == o.files && chunks == o.chunks;
        }
        bool operator!=(const Counts& o) const { return !(*this == o); }

        /** @return What progress counts: every item, files by their chunks (header: done/total). */
        qint64 total() const { return channels + servers + cards + members + roles + bans + posts + replies + reactions + avatars + chunks; }

        QJsonObject json() const {
            return QJsonObject{ {"channels", static_cast<double>(channels)}, {"servers", static_cast<double>(servers)},
                                {"cards", static_cast<double>(cards)}, {"members", static_cast<double>(members)},
                                {"roles", static_cast<double>(roles)}, {"bans", static_cast<double>(bans)},
                                {"posts", static_cast<double>(posts)}, {"replies", static_cast<double>(replies)},
                                {"pins", static_cast<double>(pins)}, {"reactions", static_cast<double>(reactions)},
                                {"avatars", static_cast<double>(avatars)}, {"files", static_cast<double>(files)},
                                {"chunks", static_cast<double>(chunks)} };
        }

        /** @brief Counts as another server sent them: every one there, each within what a hub can hold. */
        static std::optional<Counts> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            const auto field = [&](const char* key, qint64 max, qint64* out) {
                const auto n = plexus::wholeNumber(o.value(QLatin1String(key)), 0, max);
                if (!n) return false;
                *out = *n;
                return true;
            };
            Counts c;
            const bool ok = field("channels", kMaxChannels, &c.channels) && field("servers", kMaxServersCeiling, &c.servers)
                         && field("cards", kMaxCards, &c.cards) && field("members", kMaxCards, &c.members)
                         && field("roles", kMaxRoleHolders, &c.roles) && field("bans", kMaxBans, &c.bans)
                         && field("posts", kMaxPosts, &c.posts) && field("replies", kMaxPosts, &c.replies)
                         && field("pins", static_cast<qint64>(kMaxPins) * kMaxChannels, &c.pins)
                         && field("reactions", kMaxReactions, &c.reactions) && field("avatars", kMaxCards, &c.avatars)
                         && field("files", kMaxFiles, &c.files) && field("chunks", kMaxChunks, &c.chunks);
            if (!ok || c.pins > c.posts || c.chunks < c.files) return std::nullopt;
            return c;
        }
    };

    /**
     * @brief How far the frozen counts may lie beyond the estimate the target's operator accepted: twice each, plus a
     *        fixed slack, plus what the hub may have gained per hour between the ask and the acceptance (at most two days of it).
     */
    inline constexpr qint64 kEstimateSlack = 1000;
    inline constexpr qint64 kGrowthItemsPerHour = 20000;     ///< Posts, replies, reactions.
    inline constexpr qint64 kGrowthMembersPerHour = 2000;    ///< Cards, members, pictures.
    inline constexpr qint64 kGrowthHoursCap = 48;

    /** @return Whether the frozen counts @p frozen hold to the estimate @p estimate, @p elapsedMs after the ask. */
    inline bool withinEstimate(const Counts& frozen, const Counts& estimate, qint64 elapsedMs) {
        const qint64 hours = std::min(kGrowthHoursCap, std::max<qint64>(0, elapsedMs) / (3600 * 1000) + 1);
        const auto holds = [&](qint64 got, qint64 announced, qint64 perHour) { return got <= 2 * announced + kEstimateSlack + perHour * hours; };
        return holds(frozen.posts, estimate.posts, kGrowthItemsPerHour) && holds(frozen.replies, estimate.replies, kGrowthItemsPerHour)
            && holds(frozen.reactions, estimate.reactions, kGrowthItemsPerHour) && holds(frozen.cards, estimate.cards, kGrowthMembersPerHour)
            && holds(frozen.members, estimate.members, kGrowthMembersPerHour) && holds(frozen.avatars, estimate.avatars, kGrowthMembersPerHour);
    }

    // --- The former hosts' chain ----------------------------------------------------------------------------------

    /** @return The bytes a host signs when its hub moves on (the header's hubMovedMessage()). */
    inline QByteArray movedMessage(const QByteArray& oldKey, const QString& hub, const QByteArray& newKey, qint64 time) {
        return network::hubMovedMessage(oldKey, hub.toLatin1(), newKey, time);
    }

    /** @brief One former host: its key, the host it handed the hub to, when, and its signature over that. */
    struct HostLink {
        QString fp;            ///< fpOf(key).
        QByteArray key;        ///< Its identity key (32 bytes).
        QString next;          ///< The host after it (64 hex).
        qint64 time = 0;
        QByteArray sig;        ///< key's signature over movedMessage(key, hub, the next host's key, time).

        QJsonObject json() const {
            return QJsonObject{ {"fp", fp}, {"key", b64(key)}, {"next", next}, {"time", static_cast<double>(time)}, {"sig", b64(sig)} };
        }

        static std::optional<HostLink> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            HostLink h;
            h.fp = o.value(QLatin1String("fp")).toString();
            h.next = o.value(QLatin1String("next")).toString();
            const auto key = plexus::exactBase64(o.value(QLatin1String("key")), crypto_sign_PUBLICKEYBYTES);
            const auto sig = plexus::exactBase64(o.value(QLatin1String("sig")), crypto_sign_BYTES);
            const auto time = timeIn(o.value(QLatin1String("time")));
            if (!isFp(h.fp) || !isFp(h.next) || !key || !sig || !time || *time == 0 || fpOf(*key) != h.fp || h.next == h.fp) return std::nullopt;
            h.key = *key;
            h.sig = *sig;
            h.time = *time;
            return h;
        }
    };

    /** @return A chain as JSON (hosts:[...]). */
    inline QJsonArray chainJson(const std::vector<HostLink>& chain) {
        QJsonArray out;
        for (const HostLink& h : chain) out.append(h.json());
        return out;
    }

    /** @return A chain read strictly: at most kMaxChain links, each valid; nothing otherwise. */
    inline std::optional<std::vector<HostLink>> chainIn(const QJsonValue& v) {
        std::vector<HostLink> out;
        if (v.isUndefined() || v.isNull()) return out;
        if (!v.isArray() || v.toArray().size() > kMaxChain) return std::nullopt;
        for (const QJsonValue& item : v.toArray()) {
            const auto h = HostLink::parse(item);
            if (!h) return std::nullopt;
            out.push_back(*h);
        }
        return out;
    }

    /**
     * @brief Whether @p chain leads, link by link, to the host with @p currentKey: each link's fp is its key's, each names
     *        the next link's host (the last: the current host), each signature verifies, and no time goes back.
     *        An empty chain is valid (the hub never moved).
     */
    inline bool chainValid(const std::vector<HostLink>& chain, const QString& hub, const QByteArray& currentKey) {
        if (static_cast<int>(chain.size()) > kMaxChain || currentKey.size() != crypto_sign_PUBLICKEYBYTES) return false;
        qint64 last = 0;
        for (std::size_t i = 0; i < chain.size(); ++i) {
            const HostLink& h = chain[i];
            const QByteArray& nextKey = i + 1 < chain.size() ? chain[i + 1].key : currentKey;
            if (fpOf(h.key) != h.fp || fpOf(nextKey) != h.next || h.time < last) return false;
            if (!plexus::verifySignature(h.key, h.sig, movedMessage(h.key, hub, nextKey, h.time))) return false;
            last = h.time;
        }
        return true;
    }

    /** @return Whether a host fingerprint is one of @p chain's (a signature made for it may be shown with host = fp). */
    inline bool inChain(const std::vector<HostLink>& chain, const QString& fp) {
        for (const HostLink& h : chain)
            if (h.fp == fp) return true;
        return false;
    }

    // --- Items -----------------------------------------------------------------------------------------------------

    /** @brief A list of server fingerprints: at most kMaxServersCeiling, each 64 hex, none twice. */
    inline std::optional<QStringList> fpsIn(const QJsonValue& v) {
        QStringList out;
        if (v.isUndefined() || v.isNull()) return out;
        if (!v.isArray() || v.toArray().size() > kMaxServersCeiling) return std::nullopt;
        for (const QJsonValue& item : v.toArray()) {
            const QString fp = item.toString();
            if (!isFp(fp) || out.contains(fp)) return std::nullopt;
            out << fp;
        }
        return out;
    }

    /** @brief hub/moveask: old host -> target, the move and its estimate (the counts at the time of asking). */
    struct AskItem {
        QString hub, name, description;
        int members = 0;
        qint64 posts = 0;
        qint64 bytes = 0;
        QStringList servers;   ///< The hub's servers but the two ends.
        Counts counts;
        QString by;            ///< owner or operator.

        QByteArray body() const {
            return bodyOf({ {"hub", hub}, {"name", name}, {"description", description}, {"members", members},
                            {"posts", static_cast<double>(posts)}, {"bytes", static_cast<double>(bytes)},
                            {"servers", QJsonArray::fromStringList(servers)}, {"counts", counts.json()}, {"by", by} });
        }

        static std::optional<AskItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            AskItem a;
            a.hub = o->value(QLatin1String("hub")).toString();
            a.name = cleanText(o->value(QLatin1String("name")).toString(), kMaxNameChars);
            a.description = cleanText(o->value(QLatin1String("description")).toString(), kMaxDescriptionChars, true);
            a.by = o->value(QLatin1String("by")).toString();
            const auto members = countIn(o->value(QLatin1String("members")), kMaxMembersCeiling);
            const auto posts = plexus::wholeNumber(o->value(QLatin1String("posts")), 0, 2 * kMaxPosts);
            const auto bytes = plexus::wholeNumber(o->value(QLatin1String("bytes")), 0, static_cast<qint64>(kMaxHubFilesMbCeiling) * 1024 * 1024);
            const auto servers = fpsIn(o->value(QLatin1String("servers")));
            const auto counts = Counts::parse(o->value(QLatin1String("counts")));
            if (!isId(a.hub) || a.name.isEmpty() || !members || !posts || !bytes || !servers || !counts
                || (a.by != QLatin1String("owner") && a.by != QLatin1String("operator")))
                return std::nullopt;
            a.members = *members;
            a.posts = *posts;
            a.bytes = *bytes;
            a.servers = *servers;
            a.counts = *counts;
            return a;
        }
    };

    /** @brief hub/moveanswer {hub, accept, unlinked?}: target -> old host. */
    struct AnswerItem {
        QString hub;
        bool accept = false;
        QStringList unlinked;  ///< The hub's servers the target has no link to (they leave at the switch).

        QByteArray body() const {
            return bodyOf({ {"hub", hub}, {"accept", accept}, {"unlinked", QJsonArray::fromStringList(unlinked)} });
        }

        static std::optional<AnswerItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o || !o->value(QLatin1String("accept")).isBool()) return std::nullopt;
            AnswerItem a;
            a.hub = o->value(QLatin1String("hub")).toString();
            a.accept = o->value(QLatin1String("accept")).toBool();
            const auto unlinked = fpsIn(o->value(QLatin1String("unlinked")));
            if (!isId(a.hub) || !unlinked) return std::nullopt;
            a.unlinked = *unlinked;
            return a;
        }
    };

    /** @brief hub/moveready {hub, counts}: target -> old host, every count matched. */
    struct ReadyItem {
        QString hub;
        Counts counts;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"counts", counts.json()} }); }

        static std::optional<ReadyItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            ReadyItem r;
            r.hub = o->value(QLatin1String("hub")).toString();
            const auto counts = Counts::parse(o->value(QLatin1String("counts")));
            if (!isId(r.hub) || !counts) return std::nullopt;
            r.counts = *counts;
            return r;
        }
    };

    /**
     * @brief hub/moved {hub, newFp, newKey, time, sig, hosts, servers}: old host -> target and every taking-part server.
     *
     * sig: the old host's signature over movedMessage(old key, hub, newKey, time). hosts: the whole chain after this
     * move, oldest first; its last link is this one ({fp: old host, key, next: newFp, time, sig}). servers: the servers
     * that stay in the hub (the unlinked ones were removed with hub/removed reason moved).
     */
    struct MovedItem {
        QString hub;
        QString newFp;
        QByteArray newKey;
        qint64 time = 0;
        QByteArray sig;
        std::vector<HostLink> hosts;
        QStringList servers;

        QByteArray body() const {
            return bodyOf({ {"hub", hub}, {"newFp", newFp}, {"newKey", b64(newKey)}, {"time", static_cast<double>(time)}, {"sig", b64(sig)},
                            {"hosts", chainJson(hosts)}, {"servers", QJsonArray::fromStringList(servers)} });
        }

        /** @brief Whether @p oldKey signed this move, and the chain's last link is that very signature. */
        bool signedBy(const QByteArray& oldKey) const {
            if (hosts.empty()) return false;
            const HostLink& last = hosts.back();
            return plexus::verifySignature(oldKey, sig, movedMessage(oldKey, hub, newKey, time)) && last.key == oldKey && last.next == newFp
                && last.time == time && last.sig == sig;
        }

        static std::optional<MovedItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            MovedItem m;
            m.hub = o->value(QLatin1String("hub")).toString();
            m.newFp = o->value(QLatin1String("newFp")).toString();
            const auto key = plexus::exactBase64(o->value(QLatin1String("newKey")), crypto_sign_PUBLICKEYBYTES);
            const auto sig = plexus::exactBase64(o->value(QLatin1String("sig")), crypto_sign_BYTES);
            const auto time = timeIn(o->value(QLatin1String("time")));
            const auto hosts = chainIn(o->value(QLatin1String("hosts")));
            const auto servers = fpsIn(o->value(QLatin1String("servers")));
            if (!isId(m.hub) || !isFp(m.newFp) || !key || fpOf(*key) != m.newFp || !sig || !time || *time == 0 || !hosts || hosts->empty()
                || !servers)
                return std::nullopt;
            m.newKey = *key;
            m.sig = *sig;
            m.time = *time;
            m.hosts = *hosts;
            m.servers = *servers;
            return m;
        }
    };

    /** @brief hub/movecancel {hub, reason}: either way. */
    struct CancelItem {
        QString hub;
        QString reason;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"reason", reason} }); }

        static std::optional<CancelItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            CancelItem c{ o->value(QLatin1String("hub")).toString(), o->value(QLatin1String("reason")).toString() };
            if (!isId(c.hub) || !validReason(c.reason)) return std::nullopt;
            return c;
        }
    };

    // --- The copy's items ----------------------------------------------------------------------------------------

    /** @return A host fingerprint field: absent = @p fallback (the exporting host), else 64 hex; nothing for anything else. */
    inline std::optional<QString> hostIn(const QJsonObject& o, const QString& fallback) {
        const QJsonValue v = o.value(QLatin1String("host"));
        if (v.isUndefined()) return fallback;
        const QString fp = v.toString();
        if (!isFp(fp)) return std::nullopt;
        return fp;
    }

    /** @return Bytes of exactly @p size from base64, or nothing. */
    inline std::optional<QByteArray> exactIn(const QJsonValue& v, int size) { return plexus::exactBase64(v, size); }

    /** @brief meta: the hub record, its former hosts before this move, and the counts the old host froze. */
    struct Meta {
        QString hub, name, description;
        QString creatorFp;     ///< Always 64 hex on the wire.
        uint64_t creator = 0;  ///< 0: the creator's account is gone (no owner).
        qint64 createdAt = 0;
        std::vector<HostLink> hosts;
        Counts counts;
        qint64 bytes = 0;      ///< The files' bytes.

        QJsonObject json() const {
            return QJsonObject{ {"hub", hub}, {"name", name}, {"description", description}, {"creatorFp", creatorFp},
                                {"creator", QString::number(creator)}, {"createdAt", static_cast<double>(createdAt)}, {"hosts", chainJson(hosts)},
                                {"counts", counts.json()}, {"bytes", static_cast<double>(bytes)} };
        }

        static std::optional<Meta> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            Meta m;
            m.hub = o.value(QLatin1String("hub")).toString();
            m.name = cleanText(o.value(QLatin1String("name")).toString(), kMaxNameChars);
            m.description = cleanText(o.value(QLatin1String("description")).toString(), kMaxDescriptionChars, true);
            m.creatorFp = o.value(QLatin1String("creatorFp")).toString();
            const QString creator = o.value(QLatin1String("creator")).toString();
            bool numeric = false;
            m.creator = creator.toULongLong(&numeric);
            const auto createdAt = timeIn(o.value(QLatin1String("createdAt")));
            const auto hosts = chainIn(o.value(QLatin1String("hosts")));
            const auto counts = Counts::parse(o.value(QLatin1String("counts")));
            const auto bytes = plexus::wholeNumber(o.value(QLatin1String("bytes")), 0, static_cast<qint64>(kMaxHubFilesMbCeiling) * 1024 * 1024);
            if (!isId(m.hub) || m.name.isEmpty() || !isFp(m.creatorFp) || !numeric || creator.size() > 20 || !createdAt || !hosts
                || static_cast<int>(hosts->size()) >= kMaxChain || !counts || !bytes)
                return std::nullopt;
            m.createdAt = *createdAt;
            m.hosts = *hosts;
            m.counts = *counts;
            m.bytes = *bytes;
            return m;
        }
    };

    /** @brief servers: one row of the hub's servers. */
    inline QJsonObject serverJson(const ServerRow& r) {
        return QJsonObject{ {"fp", r.fp}, {"state", r.state}, {"since", static_cast<double>(r.since)}, {"mayJoin", r.mayJoin} };
    }

    inline std::optional<ServerRow> serverIn(const QJsonValue& v, const QString& hub) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        ServerRow r;
        r.hub = hub;
        r.fp = o.value(QLatin1String("fp")).toString();
        r.state = o.value(QLatin1String("state")).toString();
        const auto since = timeIn(o.value(QLatin1String("since")));
        if (!isFp(r.fp) || !since || !o.value(QLatin1String("mayJoin")).isBool()
            || (r.state != QLatin1String("host") && r.state != QLatin1String("member") && r.state != QLatin1String("invited")))
            return std::nullopt;
        r.since = *since;
        r.mayJoin = o.value(QLatin1String("mayJoin")).toBool();
        return r;
    }

    /** @brief cards: a card as kept (Card::json, host? included). @param exporter The exporting host: an absent host is it. */
    inline std::optional<Card> cardIn(const QJsonValue& v, const QString& exporter) {
        auto c = Card::parse(v);
        if (!c) return std::nullopt;
        const auto host = hostIn(v.toObject(), exporter);
        if (!host) return std::nullopt;
        c->host = *host;
        return c;
    }

    /** @brief members: {card, joinedAt, left}. */
    inline QJsonObject memberJson(const Member& m) {
        return QJsonObject{ {"card", m.card.json()}, {"joinedAt", static_cast<double>(m.joinedAt)}, {"left", m.left} };
    }

    inline std::optional<Member> memberIn(const QJsonValue& v, const QString& hub, const QString& exporter) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        const auto card = cardIn(o.value(QLatin1String("card")), exporter);
        const auto joinedAt = timeIn(o.value(QLatin1String("joinedAt")));
        if (!card || !joinedAt || !o.value(QLatin1String("left")).isBool()) return std::nullopt;
        return Member{ hub, *card, *joinedAt, o.value(QLatin1String("left")).toBool() };
    }

    /** @brief roles: {fp, userId, role, byFp, byUserId, at} (byFp empty: the operator). */
    inline QJsonObject roleJson(const RoleRow& r) {
        return QJsonObject{ {"fp", r.fp}, {"userId", QString::number(r.userId)}, {"role", r.role}, {"byFp", r.byFp},
                            {"byUserId", QString::number(r.byUserId)}, {"at", static_cast<double>(r.at)} };
    }

    /** @brief A who-acted pair: byFp empty or 64 hex, byUserId a decimal (0 for the operator). */
    inline bool byIn(const QJsonObject& o, QString* fp, uint64_t* userId) {
        *fp = o.value(QLatin1String("byFp")).toString();
        const QString id = o.value(QLatin1String("byUserId")).toString();
        bool numeric = false;
        *userId = id.toULongLong(&numeric);
        return (fp->isEmpty() || isFp(*fp)) && numeric && id.size() <= 20;
    }

    inline std::optional<RoleRow> roleIn(const QJsonValue& v, const QString& hub) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        RoleRow r;
        r.hub = hub;
        r.fp = o.value(QLatin1String("fp")).toString();
        r.role = o.value(QLatin1String("role")).toString();
        const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
        const auto at = timeIn(o.value(QLatin1String("at")));
        if (!isFp(r.fp) || !userId || !at || (r.role != QLatin1String("admin") && r.role != QLatin1String("moderator"))
            || !byIn(o, &r.byFp, &r.byUserId))
            return std::nullopt;
        r.userId = *userId;
        r.at = *at;
        return r;
    }

    /** @brief bans: {fp, userId, byFp, byUserId, at}. */
    inline QJsonObject banJson(const BanRow& b) {
        return QJsonObject{ {"fp", b.fp}, {"userId", QString::number(b.userId)}, {"byFp", b.byFp}, {"byUserId", QString::number(b.byUserId)},
                            {"at", static_cast<double>(b.at)} };
    }

    inline std::optional<BanRow> banIn(const QJsonValue& v, const QString& hub) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        BanRow b;
        b.hub = hub;
        b.fp = o.value(QLatin1String("fp")).toString();
        const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
        const auto at = timeIn(o.value(QLatin1String("at")));
        if (!isFp(b.fp) || !userId || !at || !byIn(o, &b.byFp, &b.byUserId)) return std::nullopt;
        b.userId = *userId;
        b.at = *at;
        return b;
    }

    /** @brief A post's files as kept: {id, hash, size} each, at most kMaxFilesPerPost, none twice, size at least 1. */
    inline std::optional<std::vector<FileRef>> keptFilesIn(const QJsonValue& v) {
        const auto files = filesIn(v);
        if (!files) return std::nullopt;
        std::vector<FileRef> out = *files;
        const QJsonArray list = v.toArray();
        for (std::size_t i = 0; i < out.size(); ++i) {
            const auto size = plexus::wholeNumber(list.at(static_cast<qsizetype>(i)).toObject().value(QLatin1String("size")), 1, plexusdm::kLargestSize);
            if (!size) return std::nullopt;
            out[i].size = *size;
        }
        return out;
    }

    inline QJsonArray keptFilesJson(const std::vector<FileRef>& files) {
        QJsonArray out;
        for (const FileRef& f : files) out.append(f.json());
        return out;
    }

    /** @brief posts: a post or reply whole, as the old host keeps it (its words opened; the target seals them anew). */
    inline QJsonObject postJson(const Post& p) {
        QJsonObject o{ {"postId", p.postId}, {"ch", p.channel}, {"seq", static_cast<double>(p.seq)}, {"fp", p.fp},
                       {"userId", QString::number(p.userId)} };
        if (!p.thread.isEmpty()) o.insert(QStringLiteral("thread"), p.thread);
        if (p.replySeq > 0)
            o.insert(QStringLiteral("replies"), QJsonObject{ {"seq", static_cast<double>(p.replySeq)}, {"count", p.replyCount},
                                                             {"last", static_cast<double>(p.replyLast)} });
        if (p.pinTime > 0) {
            o.insert(QStringLiteral("pinTime"), static_cast<double>(p.pinTime));
            o.insert(QStringLiteral("pinSig"), b64(p.pinSig));
        }
        if (p.deleted) {
            QJsonObject del{ {"time", static_cast<double>(p.delTime)}, {"sig", b64(p.delSig)}, {"signPub", b64(p.delSignPub)} };
            if (!p.delHostFp.isEmpty()) del.insert(QStringLiteral("host"), p.delHostFp);
            o.insert(QStringLiteral("del"), del);
            return o;
        }
        if (p.removed) {
            QJsonObject removed{ {"time", static_cast<double>(p.removedTime)}, {"byFp", p.removedByFp},
                                 {"byUserId", QString::number(p.removedByUserId)} };
            if (!p.removedSig.isEmpty()) {
                removed.insert(QStringLiteral("sig"), b64(p.removedSig));
                removed.insert(QStringLiteral("signPub"), b64(p.removedSignPub));
                if (!p.removedHostFp.isEmpty()) removed.insert(QStringLiteral("host"), p.removedHostFp);
            }
            o.insert(QStringLiteral("removed"), removed);
            return o;
        }
        o.insert(QStringLiteral("time"), static_cast<double>(p.time));
        o.insert(QStringLiteral("stored"), static_cast<double>(p.stored));
        o.insert(QStringLiteral("text"), p.text);
        o.insert(QStringLiteral("sig"), b64(p.sig));
        o.insert(QStringLiteral("signPub"), b64(p.signPub));
        if (!p.hostFp.isEmpty()) o.insert(QStringLiteral("host"), p.hostFp);
        if (!p.files.empty()) o.insert(QStringLiteral("files"), keptFilesJson(p.files));
        if (p.pinned) {
            o.insert(QStringLiteral("pinned"), true);
            o.insert(QStringLiteral("pinnedAt"), static_cast<double>(p.pinnedAt));
        }
        if (p.edited) {
            QJsonObject edit{ {"time", static_cast<double>(p.editTime)}, {"text", p.editText}, {"sig", b64(p.editSig)},
                              {"signPub", b64(p.editSignPub)} };
            if (!p.editFiles.empty()) edit.insert(QStringLiteral("files"), keptFilesJson(p.editFiles));
            if (!p.editHostFp.isEmpty()) edit.insert(QStringLiteral("host"), p.editHostFp);
            o.insert(QStringLiteral("edit"), edit);
        }
        return o;
    }

    /**
     * @brief A post as a fresh write is held to: ids, the author, the words (1..kMaxTextChars), each signature 64 bytes and
     *        each key 32, files as an act names them; a deleted or removed one keeps none of its words.
     * @param exporter The exporting host: a signature without host was made for it.
     */
    inline std::optional<Post> postIn(const QJsonValue& v, const QString& hub, const QString& exporter) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        Post p;
        p.hub = hub;
        p.postId = o.value(QLatin1String("postId")).toString();
        p.channel = o.value(QLatin1String("ch")).toString();
        p.fp = o.value(QLatin1String("fp")).toString();
        p.thread = o.value(QLatin1String("thread")).toString();
        const auto seq = plexus::wholeNumber(o.value(QLatin1String("seq")), 1, plexusdm::kLargestSize);
        const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
        if (!isId(p.postId) || !isId(p.channel) || !isFp(p.fp) || !seq || !userId) return std::nullopt;
        if (o.contains(QLatin1String("thread")) && (!isId(p.thread) || p.thread == p.postId)) return std::nullopt;
        p.seq = *seq;
        p.userId = *userId;

        if (o.contains(QLatin1String("replies"))) {
            const QJsonObject r = o.value(QLatin1String("replies")).toObject();
            const auto rseq = plexus::wholeNumber(r.value(QLatin1String("seq")), 1, plexusdm::kLargestSize);
            const auto count = plexus::wholeNumber(r.value(QLatin1String("count")), 0, kMaxPosts);
            const auto last = timeIn(r.value(QLatin1String("last")));
            if (!p.thread.isEmpty() || !rseq || !count || !last || *count > *rseq) return std::nullopt;
            p.replySeq = *rseq;
            p.replyCount = static_cast<int>(*count);
            p.replyLast = *last;
        }
        if (o.contains(QLatin1String("pinTime"))) {
            const auto pinTime = timeIn(o.value(QLatin1String("pinTime")));
            const auto pinSig = exactIn(o.value(QLatin1String("pinSig")), crypto_sign_BYTES);
            if (!pinTime || *pinTime == 0 || !pinSig) return std::nullopt;
            p.pinTime = *pinTime;
            p.pinSig = *pinSig;
        }

        const QJsonValue del = o.value(QLatin1String("del"));
        const QJsonValue removed = o.value(QLatin1String("removed"));
        const bool wordsThere = o.contains(QLatin1String("text")) || o.contains(QLatin1String("sig")) || o.contains(QLatin1String("edit"))
                             || o.contains(QLatin1String("files")) || o.contains(QLatin1String("pinned"));
        if (!del.isUndefined()) {
            const QJsonObject d = del.toObject();
            const auto time = timeIn(d.value(QLatin1String("time")));
            const auto sig = exactIn(d.value(QLatin1String("sig")), crypto_sign_BYTES);
            const auto signPub = exactIn(d.value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
            const auto host = hostIn(d, exporter);
            if (!del.isObject() || !removed.isUndefined() || wordsThere || !time || *time == 0 || !sig || !signPub || !host) return std::nullopt;
            p.deleted = true;
            p.delTime = *time;
            p.delSig = *sig;
            p.delSignPub = *signPub;
            p.delHostFp = *host;
            return p;
        }
        if (!removed.isUndefined()) {
            const QJsonObject r = removed.toObject();
            const auto time = timeIn(r.value(QLatin1String("time")));
            if (!removed.isObject() || wordsThere || !time || *time == 0 || !byIn(r, &p.removedByFp, &p.removedByUserId) || !isFp(p.removedByFp))
                return std::nullopt;
            p.removed = true;
            p.removedTime = *time;
            if (r.contains(QLatin1String("sig"))) {
                const auto sig = exactIn(r.value(QLatin1String("sig")), crypto_sign_BYTES);
                const auto signPub = exactIn(r.value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
                const auto host = hostIn(r, exporter);
                if (!sig || !signPub || !host) return std::nullopt;
                p.removedSig = *sig;
                p.removedSignPub = *signPub;
                p.removedHostFp = *host;
            } else if (r.contains(QLatin1String("signPub")) || r.contains(QLatin1String("host"))) {
                return std::nullopt;
            }
            return p;
        }

        // Still there: the words as an act carries them, signed.
        const auto time = timeIn(o.value(QLatin1String("time")));
        const auto stored = timeIn(o.value(QLatin1String("stored")));
        const QJsonValue text = o.value(QLatin1String("text"));
        const auto sig = exactIn(o.value(QLatin1String("sig")), crypto_sign_BYTES);
        const auto signPub = exactIn(o.value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
        const auto host = hostIn(o, exporter);
        const auto files = keptFilesIn(o.value(QLatin1String("files")));
        if (!time || *time == 0 || !stored || *stored == 0 || !text.isString() || !validText(text.toString()) || !sig || !signPub || !host || !files)
            return std::nullopt;
        p.time = *time;
        p.stored = *stored;
        p.text = text.toString();
        p.sig = *sig;
        p.signPub = *signPub;
        p.hostFp = *host;
        p.files = *files;
        if (o.contains(QLatin1String("pinned"))) {
            const auto pinnedAt = timeIn(o.value(QLatin1String("pinnedAt")));
            if (o.value(QLatin1String("pinned")) != QJsonValue(true) || !p.thread.isEmpty() || !pinnedAt) return std::nullopt;
            p.pinned = true;
            p.pinnedAt = *pinnedAt;
        }
        if (o.contains(QLatin1String("edit"))) {
            const QJsonObject e = o.value(QLatin1String("edit")).toObject();
            const auto etime = timeIn(e.value(QLatin1String("time")));
            const QJsonValue etext = e.value(QLatin1String("text"));
            const auto esig = exactIn(e.value(QLatin1String("sig")), crypto_sign_BYTES);
            const auto esignPub = exactIn(e.value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
            const auto ehost = hostIn(e, exporter);
            const auto efiles = keptFilesIn(e.value(QLatin1String("files")));
            if (!etime || *etime == 0 || !etext.isString() || !validText(etext.toString()) || !esig || !esignPub || !ehost || !efiles)
                return std::nullopt;
            // An edit keeps some of the post's files, never another.
            for (const FileRef& f : *efiles)
                if (std::find(p.files.begin(), p.files.end(), f) == p.files.end()) return std::nullopt;
            p.edited = true;
            p.editTime = *etime;
            p.editText = etext.toString();
            p.editSig = *esig;
            p.editSignPub = *esignPub;
            p.editHostFp = *ehost;
            p.editFiles = *efiles;
        }
        return p;
    }

    /** @brief reactions: {postId, emoji, fp, userId, sig, time, on}. */
    inline QJsonObject reactionJson(const QString& postId, const Reaction& r) {
        return QJsonObject{ {"postId", postId}, {"emoji", r.emoji}, {"fp", r.fp}, {"userId", QString::number(r.userId)}, {"sig", b64(r.sig)},
                            {"time", static_cast<double>(r.time)}, {"on", r.on} };
    }

    inline std::optional<std::pair<QString, Reaction>> reactionIn(const QJsonValue& v) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        Reaction r;
        const QString postId = o.value(QLatin1String("postId")).toString();
        r.emoji = o.value(QLatin1String("emoji")).toString();
        r.fp = o.value(QLatin1String("fp")).toString();
        const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
        const auto sig = exactIn(o.value(QLatin1String("sig")), crypto_sign_BYTES);
        const auto time = timeIn(o.value(QLatin1String("time")));
        if (!isId(postId) || !validEmoji(r.emoji) || !isFp(r.fp) || !userId || !sig || !time || !o.value(QLatin1String("on")).isBool())
            return std::nullopt;
        r.userId = *userId;
        r.sig = *sig;
        r.time = *time;
        r.on = o.value(QLatin1String("on")).toBool();
        return std::make_pair(postId, r);
    }

    /** @brief avatars: one piece of one member's picture. */
    struct AvatarPiece {
        QString fp;
        uint64_t userId = 0;
        QString hash;
        int part = 0;
        int parts = 1;
        QString data;          ///< At most kAvatarPieceChars of the picture's base64.

        QJsonObject json() const {
            return QJsonObject{ {"fp", fp}, {"userId", QString::number(userId)}, {"hash", hash}, {"part", part}, {"parts", parts}, {"data", data} };
        }

        static std::optional<AvatarPiece> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            AvatarPiece a;
            a.fp = o.value(QLatin1String("fp")).toString();
            a.hash = o.value(QLatin1String("hash")).toString();
            const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
            const int most = (plexusdm::kMaxPictureBase64 + kAvatarPieceChars - 1) / kAvatarPieceChars;
            const auto part = countIn(o.value(QLatin1String("part")), most);
            const auto parts = countIn(o.value(QLatin1String("parts")), most);
            const QJsonValue data = o.value(QLatin1String("data"));
            if (!isFp(a.fp) || !isFp(a.hash) || !userId || !part || !parts || *parts < 1 || *part >= *parts || !data.isString()
                || data.toString().isEmpty() || data.toString().size() > kAvatarPieceChars)
                return std::nullopt;
            a.userId = *userId;
            a.part = *part;
            a.parts = *parts;
            a.data = data.toString();
            return a;
        }
    };

    /** @brief files: one of the hub's files on a post: its id kept, its author, the post it is on. */
    struct FileItem {
        QString id;
        QString hash;
        qint64 size = 0;
        int chunks = 0;        ///< Stored chunks (plexusdm::localChunksFor(size)).
        QString fp;            ///< The author's server.
        uint64_t userId = 0;
        QString post;
        QString channel;

        QJsonObject json() const {
            return QJsonObject{ {"id", id}, {"hash", hash}, {"size", static_cast<double>(size)}, {"chunks", chunks}, {"fp", fp},
                                {"userId", QString::number(userId)}, {"post", post}, {"ch", channel} };
        }

        /** @param maxBytes The largest file the target takes for a move (none larger than the hub's whole cap). */
        static std::optional<FileItem> parse(const QJsonValue& v, qint64 maxBytes) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            FileItem f;
            f.id = o.value(QLatin1String("id")).toString();
            f.hash = o.value(QLatin1String("hash")).toString();
            f.fp = o.value(QLatin1String("fp")).toString();
            f.post = o.value(QLatin1String("post")).toString();
            f.channel = o.value(QLatin1String("ch")).toString();
            const auto size = plexus::wholeNumber(o.value(QLatin1String("size")), 1, std::max<qint64>(1, maxBytes));
            const auto chunks = countIn(o.value(QLatin1String("chunks")), 1 << 20);
            const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
            if (!isId(f.id) || !isFp(f.hash) || !isFp(f.fp) || !isId(f.post) || !isId(f.channel) || !size || !chunks || !userId
                || *chunks != plexusdm::localChunksFor(*size))
                return std::nullopt;
            f.size = *size;
            f.chunks = *chunks;
            f.userId = *userId;
            return f;
        }
    };

}
