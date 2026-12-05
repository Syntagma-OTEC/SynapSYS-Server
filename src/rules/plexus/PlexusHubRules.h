/**
 * @file PlexusHubRules.h
 * @brief The rules of Plexus Hubs that need no database and no socket.
 *
 * A hub is one shared space of channels that members of linked servers use
 * together, each from their home server. The server that creates it (the
 * host) keeps its only copy; the servers taking part keep which hubs they take
 * part in and which of their own members joined (services/PlexusHubs.h).
 *
 * Here: the limits, what a name, a text and an emoji may be, the item kinds
 * between servers and their bodies, the member card and the signatures every
 * act carries (shared/SecureProtocol.h hubMemberMessage(), hubPostMessage()),
 * and the post as clients see it. Every item from another server is read as
 * if hostile: a field missing, of the wrong type or out of bounds drops it.
 * Kept apart so each is unit tested (tests/tst_plexushub.cpp, with the shared
 * vectors of workbench/17G5-VECTORS.md and workbench/17G6A-VECTORS.md).
 *
 * Protocol 65 adds hub ranks (owner, admin, moderator, member), the
 * acts that use them (remove, pin, unpin, role, kick, ban, unban, channel),
 * replies in threads, and hub/out; rights() says who may do what.
 *
 * Protocol 66 adds files on posts, replies and edits (FileRef, the
 * files section of the payload, workbench/17G6B-VECTORS.md), the binary
 * hub/file item a home server queues right before the act that names its
 * file, and the search query (SearchQuery).
 */

#pragma once

#include "src/rules/plexus/PlexusDmRules.h"
#include "src/rules/plexus/PlexusPeopleRules.h"
#include "src/plexus/link/PlexusWire.h"
#include "src/model/SearchText.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <sodium.h>

#include <QtEndian>

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <optional>
#include <vector>

namespace synapsys::services::plexushub {

    // --- Limits (D9) ----------------------------------------------------------------------------------

    /** @brief Hubs one server may host when MAX_HUBS_PER_SERVER does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultMaxHosted = 8;
    inline constexpr int kMaxHostedCeiling = 64;

    /** @brief Members one hub may have when MAX_HUB_MEMBERS does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultMaxMembers = 5000;
    inline constexpr int kMaxMembersCeiling = 50000;

    /** @brief Servers one hub may have, its host among them, when MAX_HUB_SERVERS does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultMaxServers = 32;
    inline constexpr int kMaxServersCeiling = 128;

    /** @brief Hubs hosted elsewhere one server may take part in (or be invited to). */
    inline constexpr int kMaxTakenPart = 32;

    /** @brief Channels one hub may have. */
    inline constexpr int kMaxChannels = 50;

    /** @brief Longest hub name, description and channel name, in characters. */
    inline constexpr int kMaxNameChars = 64;
    inline constexpr int kMaxDescriptionChars = 300;
    inline constexpr int kMaxChannelNameChars = 32;

    /** @brief Longest post text, in UTF-16 code units (QString::size()), as the client counts it. */
    inline constexpr int kMaxTextChars = 4000;

    /** @brief Longest emoji, in UTF-8 bytes, and the most distinct emoji on one post. */
    inline constexpr int kMaxEmojiBytes = 32;
    inline constexpr int kMaxEmojiPerPost = 20;

    /** @brief Reaction documents one member may keep on one post, taken back ones too: twice the emoji a post carries. */
    inline constexpr int kMaxReactionDocsPerMember = 2 * kMaxEmojiPerPost;

    /** @brief Host rate limits: ops per member and per server in kOpWindowSeconds, joins per server a minute. */
    inline constexpr int kOpsPerMember = 10;
    inline constexpr int kOpsPerServer = 200;
    inline constexpr int kOpWindowSeconds = 10;
    inline constexpr int kJoinsPerServerPerMinute = 30;

    /**
     * @brief Host: acts of one member refused BAD_SIGNATURE that verify under a key the host does not hold for them yet
     *        (their new card on the way) pass without a strike this many times in the window; past that the link is struck.
     */
    inline constexpr int kNewKeyRefusalsPerMember = 5;
    inline constexpr int kNewKeyRefusalWindowSeconds = 600;

    /**
     * @brief Host: cards one member keeps (older ones go once nothing kept is signed by them), and member documents one
     *        server may have in one hub, left ones too, as a multiple of MAX_HUB_MEMBERS; left members who left no trace are
     *        pruned (kPruneLeftAtOnce a join) before a join past that is refused HUB_FULL.
     */
    inline constexpr int kMaxCardsPerMember = 8;
    inline constexpr int kMemberDocsPerMaxMembers = 2;
    inline constexpr int kPruneLeftAtOnce = 16;

    /** @return The member documents one server may keep in a hub of @p maxMembers, left ones too. */
    inline int memberDocsCap(int maxMembers) { return std::max(1, maxMembers) * kMemberDocsPerMaxMembers; }

    /** @brief Host: live reads per (server, member) in kOpWindowSeconds: history and members pages, and pictures. */
    inline constexpr int kReadsPerMember = 20;
    inline constexpr int kAvatarsPerMember = 10;

    /** @brief Home server: picture requests one member, and one link, may have waiting at once. */
    inline constexpr int kMaxAvatarFetchesPerMember = 2;
    inline constexpr int kMaxAvatarFetchesPerLink = 8;

    /** @brief Invites from one linked server that may wait for an answer at once, and how long one waits. */
    inline constexpr int kMaxInvitesPerLink = 4;
    inline constexpr qint64 kInviteLifeMs = 30LL * 24 * 3600 * 1000;

    /** @brief The largest history page and members page a client may ask for. */
    inline constexpr int kMaxHistoryPage = 50;
    inline constexpr int kMaxMembersPage = 200;

    /** @brief How long a home server waits for the host's answer to a live request (HOST_OFFLINE after). */
    inline constexpr qint64 kLiveTimeoutMs = 10000;

    /** @brief Live requests one member, and the whole server, may have waiting at once. */
    inline constexpr int kMaxPendingPerMember = 8;
    inline constexpr int kMaxPendingTotal = 2000;

    /** @brief Bytes a live answer's JSON may take, under PLEXUS_LINK_LIVE's frame cap of 96 KiB. */
    inline constexpr int kMaxLiveAnswerBytes = 88 * 1024;

    /** @brief Base64 characters of one piece of an avatar answer; a picture goes in pieces under the frame cap. */
    inline constexpr int kAvatarPieceChars = 64 * 1024;

    /** @brief How far an act's own time may lie behind (a queue keeps an op seven days) or ahead of the host's clock. */
    inline constexpr qint64 kMaxActAgeMs = 8LL * 24 * 3600 * 1000;
    inline constexpr qint64 kMaxActAheadMs = 10LL * 60 * 1000;

    /** @brief How often a hosted hub's changed counts go to its servers at most (hub/info). */
    inline constexpr qint64 kInfoMinGapMs = 2000;

    /** @brief Pinned posts one channel may have (E7), and the most admins and moderators one hub may have (E1). */
    inline constexpr int kMaxPins = 50;
    inline constexpr int kMaxRoleHolders = 50;

    /** @brief Bans one hub may hold (E8), and the most a roles answer lists (newest first, under the frame cap). */
    inline constexpr int kMaxBans = 10000;
    inline constexpr int kMaxBansShown = 400;

    /** @brief The largest threads page a client may ask for. */
    inline constexpr int kMaxThreadsPage = 50;

    /** @brief How long the host keeps a member act's opId (acts are taken only within kMaxActAgeMs, so a replay is refused). */
    inline constexpr qint64 kModActLifeMs = 9LL * 24 * 3600 * 1000;

    /** @brief Leaves and withdraws a home server remembers, to send again to a hub's new host. */
    inline constexpr int kMaxSentAway = 4096;

    /** @brief Leaves a target holds for a hub while it is staged, taken once it opens. */
    inline constexpr int kMaxHeldAtSwitch = 2000;

    /** @brief Posts a ban with removePosts tells live, one remove event each; more are seen on the next fetch. */
    inline constexpr int kMaxRemoveEvents = 100;

    // --- Files and search (protocol 66, F4-F6) ----------------------------------------------------------

    /** @brief Files one post, reply or edit may name. */
    inline constexpr int kMaxFilesPerPost = 10;

    /** @brief MB of files one hosted hub may hold when MAX_HUB_FILES_MB does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultMaxHubFilesMb = 10240;
    inline constexpr int kMaxHubFilesMbCeiling = 1024 * 1024;

    /** @brief How long an upload for a hub waits for the act that names it (as an unsent channel upload). */
    inline constexpr qint64 kUnsentFileLifetimeSecs = 60 * 60;

    /**
     * @brief How long a file parked on the host waits for its act: it comes right after its chunks, so the hour of an unsent upload
     *.
     */
    inline constexpr qint64 kParkedFileLifetimeSecs = kUnsentFileLifetimeSecs;

    /** @brief How long a chunk a move copies in may wait for its file to be whole and bound (a move's copy takes hours). */
    inline constexpr qint64 kMovedChunkLifetimeSecs = 24 * 60 * 60;

    /** @brief Raw bytes of one piece of a file chunk on the live lane: 48 KiB, 64 KiB as base64, under the frame cap. */
    inline constexpr int kFilePieceBytes = 48 * 1024;

    /** @brief Home server: files one member may fetch from a host at once, chunks they may have asked for, and chunks per link. */
    inline constexpr int kMaxFileFetchesPerMember = 4;
    inline constexpr int kMaxFileChunksPerMember = 12;
    inline constexpr int kMaxFileChunksPerLink = 32;

    /** @brief Host: pieces of files one (server, member) may ask for in kOpWindowSeconds (about 9 MiB). */
    inline constexpr int kFilePiecesPerMember = 200;

    /** @brief File bytes one member of a linked server may park on the host an hour, and one link, counted in kFileBudgetUnit. */
    inline constexpr qint64 kParkBytesPerMemberPerHour = 100LL * 1024 * 1024;
    inline constexpr qint64 kParkBytesPerLinkPerHour = 2048LL * 1024 * 1024;

    /** @brief Pushes of files being queued at once on a home server; more are refused SERVER_ERROR (busy). */
    inline constexpr int kMaxConcurrentFilePushes = 2;

    /** @brief Searches one member, and one server's members together, may run on the host in kOpWindowSeconds. */
    inline constexpr int kSearchesPerMember = 10;
    inline constexpr int kSearchesPerServer = 100;

    /** @brief Pieces of one chunk a home server asks the host for at once (the rest as these come). */
    inline constexpr int kPiecesInFlight = 2;

    /** @brief The largest search page, and how far into the results paging reaches. */
    inline constexpr int kMaxSearchPage = 25;
    inline constexpr int kMaxSearchReach = 500;

    enum class LiveOp { History, Members, Avatar, Pins, Threads, Roles, File, Search };

    enum class LiveBudget { Reads, Avatars, FilePieces, Searches };

    /** @brief Who reads a hub hosted here: joined (NOT_FOUND without such a hub), joined (always NOT_MEMBER), or the answer decides. */
    enum class LiveGate { JoinedHub, Joined, Open };

    /** @brief A read on the live lane: its op (the answer's adds "Answer"), budget, gate, and the list it pages with blocks hidden. */
    struct LiveOpRow {
        LiveOp op;
        const char* wire;
        LiveBudget budget;
        LiveGate gate;
        const char* listKey;
        int most;
        int cardsPer;
    };

    inline constexpr LiveOpRow kLiveOps[] = {
        { LiveOp::History, "history", LiveBudget::Reads,      LiveGate::JoinedHub, "posts",  kMaxHistoryPage, 2 },
        { LiveOp::Members, "members", LiveBudget::Reads,      LiveGate::JoinedHub, nullptr,  0,               0 },
        { LiveOp::Avatar,  "avatar",  LiveBudget::Avatars,    LiveGate::Joined,    nullptr,  0,               0 },
        { LiveOp::Pins,    "pins",    LiveBudget::Reads,      LiveGate::JoinedHub, "posts",  kMaxPins,        3 },
        { LiveOp::Threads, "threads", LiveBudget::Reads,      LiveGate::JoinedHub, "roots",  kMaxThreadsPage, 3 },
        { LiveOp::Roles,   "roles",   LiveBudget::Reads,      LiveGate::Open,      nullptr,  0,               0 },
        { LiveOp::File,    "file",    LiveBudget::FilePieces, LiveGate::JoinedHub, nullptr,  0,               0 },
        { LiveOp::Search,  "search",  LiveBudget::Searches,   LiveGate::JoinedHub, "posts",  kMaxSearchPage,  3 },
    };

    inline constexpr bool liveOpsInOrder() {
        for (std::size_t i = 0; i < std::size(kLiveOps); ++i)
            if (static_cast<std::size_t>(kLiveOps[i].op) != i) return false;
        return true;
    }
    static_assert(liveOpsInOrder(), "kLiveOps follows LiveOp");

    inline constexpr const LiveOpRow& liveRow(LiveOp op) { return kLiveOps[static_cast<std::size_t>(op)]; }

    inline std::optional<LiveOp> liveOpOf(const QString& wire) {
        for (const LiveOpRow& row : kLiveOps)
            if (wire == QLatin1String(row.wire)) return row.op;
        return std::nullopt;
    }

    /** @brief The name of the channel every new hub starts with. */
    inline const QString kLobby = QStringLiteral("lobby");

    // --- Item kinds (between servers, on a link with hub/v1) ------------------------------------------

    namespace kind {
        inline const QString Invite   = QStringLiteral("hub/invite");
        inline const QString Answer   = QStringLiteral("hub/answer");
        inline const QString Withdraw = QStringLiteral("hub/withdraw");
        inline const QString Removed  = QStringLiteral("hub/removed");
        inline const QString Info     = QStringLiteral("hub/info");
        inline const QString Join     = QStringLiteral("hub/join");
        inline const QString Joined   = QStringLiteral("hub/joined");
        inline const QString Leave    = QStringLiteral("hub/leave");
        inline const QString Op       = QStringLiteral("hub/op");
        // The header writes hub/opState; item kinds are lower case (plexus::validKind()), so it is this.
        inline const QString OpState  = QStringLiteral("hub/opstate");
        inline const QString Out      = QStringLiteral("hub/out");   ///< Protocol 65: a member removed or banned, host -> home.
        inline const QString File     = QStringLiteral("hub/file");  ///< Protocol 66: one chunk of a file, home -> host, binary.

        /** @return Every kind of hub/v1. */
        inline QStringList all() { return { Invite, Answer, Withdraw, Removed, Info, Join, Joined, Leave, Op, OpState, Out, File }; }
    }

    // --- Fields ---------------------------------------------------------------------------------------

    /** @brief Whether @p s is 32 lower-case hex digits: a hub, channel, post or op id. */
    inline bool isId(const QString& s) { return synapsys::json::hexIn(s, 32); }

    /** @brief Whether @p s is 64 lower-case hex digits: a server's fingerprint as hubs name it. */
    inline bool isFp(const QString& s) { return synapsys::json::hexIn(s, 64); }

    /** @return A fresh id: 32 lower-case hex digits. */
    inline QString newId() { return QString::fromLatin1(plexus::randomBytes(16).toHex()); }

    /** @return The fingerprint of @p identityKey as hubs name it: 64 lower-case hex digits. */
    inline QString fpOf(const QByteArray& identityKey) {
        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(identityKey.constData()), identityKey.size(), nullptr, 0);
        return QString::fromLatin1(out.toHex());
    }

    /** @return BLAKE2b-256 (no key) of @p data: the payload hash hubPostMessage() binds. */
    inline QByteArray payloadHash(const QByteArray& data) {
        QByteArray out(32, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(data.constData()), static_cast<unsigned long long>(data.size()), nullptr, 0);
        return out;
    }

    /**
     * @brief A name or description as a hub keeps it: one line, nothing invisible, trimmed; empty when none or too long.
     * @param maxChars kMaxNameChars, kMaxDescriptionChars or kMaxChannelNameChars.
     * @param multiLine Line breaks kept (a description), else read as spaces.
     */
    inline QString cleanText(const QString& raw, int maxChars, bool multiLine = false) {
        if (raw.size() > maxChars * 4) return {};
        QString out;
        out.reserve(raw.size());
        for (const char32_t c : raw.toUcs4()) {
            const auto category = QChar::category(c);
            if (category == QChar::Other_Format) continue;
            if (multiLine && c == U'\n') {
                out += QLatin1Char('\n');
                continue;
            }
            const bool breaking = category == QChar::Other_Control || category == QChar::Separator_Line
                                  || category == QChar::Separator_Paragraph || category == QChar::Other_Surrogate
                                  || category == QChar::Other_NotAssigned || category == QChar::Other_PrivateUse;
            out += breaking ? QStringLiteral(" ") : QString::fromUcs4(&c, 1);
        }
        out = multiLine ? out.trimmed() : out.simplified();
        return out.size() <= maxChars ? out : QString();
    }

    /** @brief Whether @p text may be a post's text (or an edit's): 1..kMaxTextChars, no NUL. */
    inline bool validText(const QString& text) {
        return !text.isEmpty() && text.size() <= kMaxTextChars && !text.contains(QChar(0));
    }

    /** @brief Whether @p emoji may be a reaction: 1..kMaxEmojiBytes bytes of UTF-8, no space or control character. */
    inline bool validEmoji(const QString& emoji) {
        const QByteArray bytes = emoji.toUtf8();
        if (bytes.isEmpty() || bytes.size() > kMaxEmojiBytes) return false;
        for (const char32_t c : emoji.toUcs4()) {
            const auto category = QChar::category(c);
            if (c == U' ' || category == QChar::Other_Control || category == QChar::Separator_Line
                || category == QChar::Separator_Paragraph || category == QChar::Separator_Space || category == QChar::Other_Surrogate)
                return false;
        }
        return true;
    }

    /** @brief A channel's type: text or announcement; voice or streaming (protocol 67), which hold a call beside their chat. */
    inline bool validChannelType(const QString& type) {
        return type == QLatin1String("text") || type == QLatin1String("announcement") || type == QLatin1String("voice")
            || type == QLatin1String("streaming");
    }

    /** @brief Whether a channel of @p type holds a call (protocol 67): voice and streaming. */
    inline bool holdsCall(const QString& type) {
        return type == QLatin1String("voice") || type == QLatin1String("streaming");
    }

    /** @brief A streaming channel's screens and cameras at once: 4 unless the host's operator sets 1 to 16 (protocol 67). */
    inline constexpr int kDefaultMaxStreams = 4;
    inline constexpr int kMaxStreamsCeiling = 16;

    /** @brief The acts on the hub itself (protocol 65): channel = the hub, postId = opId. */
    inline bool memberActOp(const QString& op) {
        return op == QLatin1String("role") || op == QLatin1String("kick") || op == QLatin1String("ban") || op == QLatin1String("unban")
            || op == QLatin1String("channel") || op == QLatin1String("move") || op == QLatin1String("movecancel");
    }

    /** @brief The owner's acts that move the hub to another host or call that off (protocol 68). */
    inline bool moveOp(const QString& op) { return op == QLatin1String("move") || op == QLatin1String("movecancel"); }

    /** @brief The acts a member may take in a hub. */
    inline bool validOp(const QString& op) {
        return op == QLatin1String("post") || op == QLatin1String("edit") || op == QLatin1String("delete")
            || op == QLatin1String("react") || op == QLatin1String("unreact") || op == QLatin1String("reply")
            || op == QLatin1String("remove") || op == QLatin1String("pin") || op == QLatin1String("unpin") || memberActOp(op);
    }

    // --- Ranks (protocol 65, E1/E2) ---------------------------------------------------------------------

    /** @brief A member's rank in a hub; one acts only on members of a strictly lower rank. */
    enum class Rank { Member = 0, Moderator = 1, Admin = 2, Owner = 3 };

    /** @return The rank a role row names: admin, moderator; anything else is a member. */
    inline Rank rankOf(const QString& role) {
        if (role == QLatin1String("admin")) return Rank::Admin;
        if (role == QLatin1String("moderator")) return Rank::Moderator;
        return Rank::Member;
    }

    /** @return The role's name as clients see it: owner, admin, moderator, member. */
    inline QString roleName(Rank r) {
        switch (r) {
            case Rank::Owner:     return QStringLiteral("owner");
            case Rank::Admin:     return QStringLiteral("admin");
            case Rank::Moderator: return QStringLiteral("moderator");
            case Rank::Member:    return QStringLiteral("member");
        }
        return QStringLiteral("member");
    }

    /** @brief A role a member act may give: admin, moderator or member (owner is never given). */
    inline bool validRole(const QString& role) {
        return role == QLatin1String("admin") || role == QLatin1String("moderator") || role == QLatin1String("member");
    }

    /**
     * @brief Whether a member of rank @p actor may take @p op on a target of rank @p target (E2).
     *
     * remove: the target is the post's author; kick, ban, unban, role: the member; role also needs @p newRole below the
     * actor (admins make moderators, the owner admins). pin, unpin: moderators and up; channel: admins and up.
     * @return Empty when allowed; else NOT_ALLOWED.
     */
    inline QString rights(const QString& op, Rank actor, Rank target, const QString& newRole = QString()) {
        const auto below = [&](Rank r) { return static_cast<int>(r) < static_cast<int>(actor); };
        bool ok = false;
        if (op == QLatin1String("pin") || op == QLatin1String("unpin")) ok = actor >= Rank::Moderator;
        else if (op == QLatin1String("channel")) ok = actor >= Rank::Admin;
        else if (op == QLatin1String("remove") || op == QLatin1String("kick")) ok = actor >= Rank::Moderator && below(target);
        else if (op == QLatin1String("ban") || op == QLatin1String("unban")) ok = actor >= Rank::Admin && below(target);
        else if (op == QLatin1String("role")) ok = actor >= Rank::Admin && below(target) && validRole(newRole) && below(rankOf(newRole));
        return ok ? QString() : QStringLiteral("NOT_ALLOWED");
    }

    /**
     * @brief Whether a ban may be lifted: the host's operator always; a ban the operator set by the operator alone; one
     *        the owner set by the owner; any other by the owner or the one who set it. rights() is checked as well.
     * @return Empty when allowed; else NOT_ALLOWED.
     */
    inline QString unbanRights(bool actorIsOperator, bool actorIsOwner, bool actorSetIt, bool setByOperator, bool setByOwner) {
        bool ok = false;
        if (actorIsOperator) ok = true;
        else if (setByOperator) ok = false;
        else if (setByOwner) ok = actorIsOwner;
        else ok = actorIsOwner || actorSetIt;
        return ok ? QString() : QStringLiteral("NOT_ALLOWED");
    }

    /**
     * @brief Whether a member act may remove a channel: the owner always; an admin only one that holds no post still
     *        there (removing it would take the owner's and other admins' posts, which no admin may remove one by one).
     * @return Empty when allowed; else NOT_ALLOWED.
     */
    inline QString channelRemoveRights(Rank actor, bool holdsPosts) {
        const bool ok = actor >= Rank::Owner || (actor >= Rank::Admin && !holdsPosts);
        return ok ? QString() : QStringLiteral("NOT_ALLOWED");
    }

    /** @brief Whether an act's own time is within what the host takes, against its clock @p nowMs. */
    inline bool actTimeOk(qint64 timeMs, qint64 nowMs) {
        return timeMs > 0 && timeMs >= nowMs - kMaxActAgeMs && timeMs <= nowMs + kMaxActAheadMs;
    }

    /** @brief A whole time in ms, as a JSON number; nothing for anything else. */
    inline std::optional<qint64> timeIn(const QJsonValue& v) { return plexus::wholeNumber(v, 0, plexusdm::kLargestSize); }

    /** @brief A count as a JSON number in 0..max. */
    inline std::optional<int> countIn(const QJsonValue& v, int max) {
        const auto n = plexus::wholeNumber(v, 0, max);
        if (!n) return std::nullopt;
        return static_cast<int>(*n);
    }

    /** @brief A string of at most @p maxChars; nothing for anything else. */
    inline std::optional<QString> stringIn(const QJsonValue& v, int maxChars) {
        if (!v.isString() || v.toString().size() > maxChars) return std::nullopt;
        return v.toString();
    }

    using synapsys::json::objectIn;

    /** @return @p o as an item body. */
    inline QByteArray bodyOf(const QJsonObject& o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); }

    /** @return @p raw as base64 text. */
    inline QString b64(const QByteArray& raw) { return QString::fromLatin1(raw.toBase64()); }

    // --- Channels -------------------------------------------------------------------------------------

    /** @brief One channel of a hub, as clients and servers see it. */
    struct Channel {
        QString id;
        QString name;
        QString type = QStringLiteral("text");
        int position = 0;
        qint64 last = 0;   ///< The newest seq, 0 for none.
        int maxStreams = kDefaultMaxStreams;   ///< Streaming channels only (protocol 67): screens and cameras at once, 1-16.

        QJsonObject json() const {
            QJsonObject o{ {"id", id}, {"name", name}, {"type", type}, {"position", position}, {"last", static_cast<double>(last)} };
            if (type == QLatin1String("streaming")) o.insert(QStringLiteral("maxStreams"), maxStreams);
            return o;
        }

        static std::optional<Channel> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            Channel c;
            c.id = o.value(QLatin1String("id")).toString();
            c.name = cleanText(o.value(QLatin1String("name")).toString(), kMaxChannelNameChars);
            c.type = o.value(QLatin1String("type")).toString();
            const auto position = countIn(o.value(QLatin1String("position")), 10000);
            const auto last = timeIn(o.value(QLatin1String("last")));
            if (!isId(c.id) || c.name.isEmpty() || !validChannelType(c.type) || !position || !last) return std::nullopt;
            c.position = *position;
            c.last = *last;

            // A streaming channel's streams at once (protocol 67): absent reads as the default, anything else out of range drops it.
            if (c.type == QLatin1String("streaming") && o.contains(QLatin1String("maxStreams"))) {
                const auto streams = countIn(o.value(QLatin1String("maxStreams")), kMaxStreamsCeiling);
                if (!streams || *streams < 1) return std::nullopt;
                c.maxStreams = *streams;
            }
            return c;
        }
    };

    /** @brief Channels from another server: at most kMaxChannels, each valid, no id twice; nothing otherwise. */
    inline std::optional<QJsonArray> channelsIn(const QJsonValue& v) {
        if (!v.isArray() || v.toArray().size() > kMaxChannels) return std::nullopt;
        QJsonArray out;
        QStringList seen;
        for (const QJsonValue& c : v.toArray()) {
            const auto parsed = Channel::parse(c);
            if (!parsed || seen.contains(parsed->id)) return std::nullopt;
            seen << parsed->id;
            out.append(parsed->json());
        }
        return out;
    }

    // --- Member cards ---------------------------------------------------------------------------------

    /**
     * @brief A member's card: their home server's word that this account joined this hub with this signing key.
     *
     * Signed (hubMemberMessage()): host key, hub, home server key, userId, username, displayName, avatarHash, signPub,
     * issuedAt (version 2: bannerHash, bio, customStatus too), so a host cannot show one member's posts under another's
     * name or picture. Each is cleaned as the home server keeps it (else refused); the host serves the pictures only
     * when they rebuild to the signed hashes.
     */
    struct Card {
        QString fp;            ///< The home server, 64 lower-case hex digits.
        uint64_t userId = 0;
        QString username;
        QString displayName;
        QString avatarHash;
        QByteArray signPub;    ///< 32 bytes.
        qint64 issuedAt = 0;
        QByteArray cardSig;    ///< 64 bytes.
        QString host;          ///< Protocol 68: the fingerprint of the former host whose key the card was signed for; empty = the current host.
        QByteArray serverKey;  ///< the home server's key (its fingerprint's), kept so the card verifies once that server left.
        QString bannerHash, bio, customStatus;  ///< Version 2, for one who shares them: cleaned as the home server keeps its own.

        QJsonObject json() const {
            QJsonObject o{ {"fp", fp}, {"userId", QString::number(userId)}, {"username", username}, {"displayName", displayName},
                           {"avatarHash", avatarHash}, {"signPub", b64(signPub)}, {"issuedAt", static_cast<double>(issuedAt)},
                           {"cardSig", b64(cardSig)} };
            if (!host.isEmpty()) o.insert(QStringLiteral("host"), host);
            if (!serverKey.isEmpty()) o.insert(QStringLiteral("serverKey"), b64(serverKey));
            for (const auto& [key, value] : { std::pair{ "bannerHash", &bannerHash }, std::pair{ "bio", &bio }, std::pair{ "customStatus", &customStatus } })
                if (!value->isEmpty()) o.insert(QLatin1String(key), *value);
            return o;
        }

        /** @brief The bytes the home server signs. */
        QByteArray message(const QByteArray& hostKey, const QString& hubId, const QByteArray& serverKey) const {
            return network::hubMemberMessage(hostKey, hubId.toLatin1(), serverKey, userId, username.toUtf8(), displayName.toUtf8(),
                                             avatarHash.toLatin1(), signPub, issuedAt, bannerHash.toLatin1(), bio.toUtf8(), customStatus.toUtf8());
        }

        /** @brief Whether the card is signed by @p serverKey for this hub on the host with @p hostKey. */
        bool signedBy(const QByteArray& hostKey, const QString& hubId, const QByteArray& serverKey) const {
            return fp == fpOf(serverKey) && plexus::verifySignature(serverKey, cardSig, message(hostKey, hubId, serverKey));
        }

        /** @brief A card as a server sent it: every field there and in bounds, the username one this server would take. */
        static std::optional<Card> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            Card c;
            c.fp = o.value(QLatin1String("fp")).toString();
            const auto userId = synapsys::json::userIdIn(o.value(QLatin1String("userId")));
            const auto username = stringIn(o.value(QLatin1String("username")), 64);
            const auto displayName = stringIn(o.value(QLatin1String("displayName")), 64);
            const auto avatarHash = stringIn(o.value(QLatin1String("avatarHash")), 64);
            const auto signPub = plexus::exactBase64(o.value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
            const auto issuedAt = timeIn(o.value(QLatin1String("issuedAt")));
            const auto cardSig = plexus::exactBase64(o.value(QLatin1String("cardSig")), crypto_sign_BYTES);
            if (!isFp(c.fp) || !userId || !username || !utils::isValidUsername(*username) || !displayName || !avatarHash || !signPub
                || !issuedAt || *issuedAt == 0 || !cardSig)
                return std::nullopt;

            // Signed as it is shown: a name that would not survive the cleaning, or a hash that is not one, is refused.
            if (!displayName->isEmpty() && plexusdm::cleanRemoteDisplayName(*displayName) != *displayName) return std::nullopt;
            if (!avatarHash->isEmpty() && !isFp(*avatarHash)) return std::nullopt;
            c.userId = *userId;
            c.username = *username;
            c.displayName = *displayName;
            c.avatarHash = *avatarHash;
            c.signPub = *signPub;
            c.issuedAt = *issuedAt;
            c.cardSig = *cardSig;

            const auto optional = [&o](const char* key, int most) {
                const QJsonValue v = o.value(QLatin1String(key));
                return v.isUndefined() ? std::optional<QString>(QString()) : stringIn(v, most);
            };
            const auto bannerHash = optional("bannerHash", 64);
            const auto bio = optional("bio", model::User::kBioMaxLength);
            const auto customStatus = optional("customStatus", model::User::kStatusMaxLength);
            if (!bannerHash || (!bannerHash->isEmpty() && !isFp(*bannerHash)) || !bio || model::User::cleanBio(*bio) != *bio
                || !customStatus || model::User::cleanStatus(*customStatus) != *customStatus)
                return std::nullopt;
            c.bannerHash = *bannerHash;
            c.bio = *bio;
            c.customStatus = *customStatus;

            // The home server's key: only the one its fingerprint names.
            if (o.contains(QLatin1String("serverKey"))) {
                const auto key = plexus::exactBase64(o.value(QLatin1String("serverKey")), crypto_sign_PUBLICKEYBYTES);
                if (!key || fpOf(*key) != c.fp) return std::nullopt;
                c.serverKey = *key;
            }
            return c;
        }
    };

    // --- Files (protocol 66) ------------------------------------------------------------------------------

    /**
     * @brief One file of a post, reply or edit: the id the host keeps it under and the hash of the blob as uploaded.
     *
     * id: the attachmentId on the author's own host, else parkedFileId(home fp, attachmentId). hash:
     * BLAKE2b-256 of the encrypted blob, lower hex; signed with the act, checked by the host and by every viewer.
     */
    struct FileRef {
        QString id;            ///< 32 lower-case hex digits.
        QString hash;          ///< 64 lower-case hex digits.
        qint64 size = 0;       ///< The blob's bytes, as the host stored it; not part of an act.

        bool operator==(const FileRef& o) const { return id == o.id && hash == o.hash; }

        /** @brief As acts carry it: {id, hash}. */
        QJsonObject actJson() const { return QJsonObject{ {"id", id}, {"hash", hash} }; }

        /** @brief As posts show it: {id, hash, size}. */
        QJsonObject json() const { return QJsonObject{ {"id", id}, {"hash", hash}, {"size", static_cast<double>(size)} }; }
    };

    /** @return The files of @p v as an act names them: at most kMaxFilesPerPost, each {id, hash} valid, no id twice; nothing otherwise. */
    inline std::optional<std::vector<FileRef>> filesIn(const QJsonValue& v) {
        std::vector<FileRef> out;
        if (v.isUndefined() || v.isNull()) return out;
        if (!v.isArray() || v.toArray().size() > kMaxFilesPerPost) return std::nullopt;
        for (const QJsonValue& item : v.toArray()) {
            if (!item.isObject()) return std::nullopt;
            FileRef f{ item.toObject().value(QLatin1String("id")).toString(), item.toObject().value(QLatin1String("hash")).toString(), 0 };
            if (!isId(f.id) || !isFp(f.hash)) return std::nullopt;
            for (const FileRef& seen : out)
                if (seen.id == f.id) return std::nullopt;
            out.push_back(f);
        }
        return out;
    }

    /** @return The files section of a payload: empty for none, else 0x00 and "<id>:<hash>\n" for each, in order. */
    inline QByteArray filesSection(const std::vector<FileRef>& files) {
        if (files.empty()) return QByteArray();
        QByteArray out(1, '\0');
        for (const FileRef& f : files) out += f.id.toLatin1() + ':' + f.hash.toLatin1() + '\n';
        return out;
    }

    /** @return BLAKE2b-256 of a blob, as a file's hash names it (64 lower-case hex digits). */
    inline QString fileHash(const QByteArray& blob) { return QString::fromLatin1(payloadHash(blob).toHex()); }

    /** @return The largest blob of a file of @p mb MB, as maxAttachmentBlobBytes() reckons it; 0 for none. */
    inline qint64 fileBlobLimit(int mb) { return plexusdm::blobLimitBytes(mb); }

    /**
     * @brief hub/file: one chunk of a file, home -> host, right before the act that names the file (binary).
     *
     * "SPH1" | u16 big-endian header length (1..kMaxFileHeaderBytes) | header JSON with exactly {hub, fileId (32 hex:
     * the home attachmentId), userId, index, count, size} | data: count = ceil(size / 2 MiB) chunks, each exactly
     * min(2 MiB, size - index * 2 MiB).
     */
    struct FileChunk {
        QString hub;
        QString fileId;
        uint64_t userId = 0;
        int index = 0;
        int count = 0;
        qint64 size = 0;
        QByteArray data;

        QByteArray body() const {
            const QByteArray header = bodyOf(QJsonObject{ {"hub", hub}, {"fileId", fileId}, {"userId", QString::number(userId)}, {"index", index},
                                                          {"count", count}, {"size", static_cast<double>(size)} });
            QByteArray out;
            out.reserve(6 + header.size() + data.size());
            out.append("SPH1", 4);
            const quint16 length = qToBigEndian(static_cast<quint16>(header.size()));
            out.append(reinterpret_cast<const char*>(&length), 2);
            out.append(header);
            out.append(data);
            return out;
        }

        /** @brief The header alone (no data copied), for matching queued items; false for anything else. */
        static bool header(const QByteArray& body, QString* hub, QString* fileId, uint64_t* userId) {
            if (body.size() < 6 || !body.startsWith("SPH1")) return false;
            const quint16 length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(body.constData() + 4));
            if (length == 0 || length > plexusdm::kMaxFileHeaderBytes || body.size() < 6 + length) return false;
            const auto o = objectIn(body.mid(6, length));
            if (!o) return false;
            *hub = o->value(QLatin1String("hub")).toString();
            *fileId = o->value(QLatin1String("fileId")).toString();
            const auto u = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            if (!isId(*hub) || !isId(*fileId) || !u) return false;
            *userId = *u;
            return true;
        }

        /**
         * @brief Reads one, strictly: the magic, a header of exactly its six keys, sizes that agree with each other.
         * @param maxBlobBytes The largest blob this server takes; larger is no chunk (@p tooLarge set when that is all).
         */
        static std::optional<FileChunk> parse(const QByteArray& body, qint64 maxBlobBytes, bool* tooLarge = nullptr) {
            if (tooLarge) *tooLarge = false;
            if (body.size() < 6 || !body.startsWith("SPH1")) return std::nullopt;
            const quint16 length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(body.constData() + 4));
            if (length == 0 || length > plexusdm::kMaxFileHeaderBytes || body.size() < 6 + length) return std::nullopt;
            const auto o = objectIn(body.mid(6, length));
            if (!o || o->size() != 6) return std::nullopt;

            FileChunk c;
            c.hub = o->value(QLatin1String("hub")).toString();
            c.fileId = o->value(QLatin1String("fileId")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            const auto size = plexus::wholeNumber(o->value(QLatin1String("size")), 1, plexusdm::kLargestSize);
            const auto count = plexus::wholeNumber(o->value(QLatin1String("count")), 1, 1 << 20);
            const auto index = plexus::wholeNumber(o->value(QLatin1String("index")), 0, 1 << 20);
            if (!isId(c.hub) || !isId(c.fileId) || !userId || !size || !count || !index) return std::nullopt;
            c.userId = *userId;
            c.size = *size;
            c.count = static_cast<int>(*count);
            c.index = static_cast<int>(*index);
            if (c.count != plexusdm::linkChunksFor(c.size) || c.index >= c.count) return std::nullopt;
            if (body.size() - 6 - length != plexusdm::linkChunkSize(c.size, c.index)) return std::nullopt;

            // Well formed, but more than this server takes: told apart, so the act naming it is refused FILE_TOO_LARGE.
            if (maxBlobBytes <= 0 || c.size > maxBlobBytes) {
                if (tooLarge) *tooLarge = true;
                return std::nullopt;
            }
            c.data = body.mid(6 + length);
            return c;
        }
    };

    // --- Acts ---------------------------------------------------------------------------------------------

    /**
     * @brief One act of a member: post, edit, delete, react, unreact; and (protocol 65) reply, remove, pin, unpin, and the
     *        acts on the hub itself: role, kick, ban, unban, channel (channel = the hub, postId = opId).
     */
    struct Act {
        QString opId;
        QString op;
        QString channel;
        QString postId;
        qint64 time = 0;
        QString text;          ///< post, edit, reply.
        QString emoji;         ///< react, unreact.
        QByteArray sig;        ///< 64 bytes.

        QString thread;        ///< reply: the root post.
        QString targetFp;      ///< role, kick, ban, unban: the member (fp, targetUserId); move (protocol 68): the new host.
        uint64_t targetUserId = 0;
        QString role;          ///< role: admin, moderator or member.
        bool removePosts = false;   ///< ban.
        QString sub;           ///< channel: add, rename, remove or move.
        QString targetChannel; ///< channel: rename, remove, move.
        QString name;          ///< channel: add, rename (as signed; the host cleans it).
        QString type;          ///< channel: add (empty = text), rename (empty = unchanged).
        int position = -1;     ///< channel: move (and add, optional); -1 for none.

        std::vector<FileRef> files;   ///< post, reply, edit (protocol 66): the files it names (an edit: those it keeps).

        /** @brief Whether this op may name files: post, reply and edit. */
        bool takesFiles() const { return op == QLatin1String("post") || op == QLatin1String("reply") || op == QLatin1String("edit"); }

        /** @brief Whether this acts on the hub itself rather than on a post. */
        bool onHub() const { return memberActOp(op); }

        /** @return "<fp>:<userId>", the target as the payloads name it. */
        QByteArray targetText() const { return (targetFp + QLatin1Char(':') + QString::number(targetUserId)).toUtf8(); }

        /** @brief The UTF-8 bytes whose hash the signature binds (header, protocol 65 block). */
        QByteArray payload() const {
            if (op == QLatin1String("post") || op == QLatin1String("edit")) return text.toUtf8() + filesSection(files);
            if (op == QLatin1String("reply")) return thread.toLatin1() + text.toUtf8() + filesSection(files);
            if (op == QLatin1String("react") || op == QLatin1String("unreact")) return emoji.toUtf8();
            if (op == QLatin1String("role")) return targetText() + ':' + role.toUtf8();
            if (op == QLatin1String("kick") || op == QLatin1String("unban")) return targetText();
            if (op == QLatin1String("ban")) return targetText() + (removePosts ? ":1" : ":0");
            if (op == QLatin1String("channel"))
                return (sub + QLatin1Char('\n') + targetChannel + QLatin1Char('\n') + type + QLatin1Char('\n')
                        + (position >= 0 ? QString::number(position) : QString()) + QLatin1Char('\n') + name).toUtf8();
            if (op == QLatin1String("move")) return QByteArrayLiteral("move:") + targetFp.toLatin1();
            if (op == QLatin1String("movecancel")) return QByteArrayLiteral("movecancel");
            return QByteArray();
        }

        /** @brief The bytes the author signs. */
        QByteArray message(const QByteArray& hostKey, const QString& hubId, const QByteArray& authorServerKey, uint64_t authorUserId) const {
            return network::hubPostMessage(hostKey, hubId.toLatin1(), channel.toLatin1(), authorServerKey, authorUserId, op.toLatin1(),
                                           postId.toLatin1(), time, payloadHash(payload()));
        }

        /** @brief Whether @p signPub signed this act. */
        bool signedBy(const QByteArray& signPub, const QByteArray& hostKey, const QString& hubId, const QByteArray& authorServerKey,
                      uint64_t authorUserId) const {
            return plexus::verifySignature(signPub, sig, message(hostKey, hubId, authorServerKey, authorUserId));
        }

        /**
         * @brief Reads an act from a client frame or an item: the shape only (ids, op, sizes); rights and signature are the host's.
         *
         * Fields an op does not use are not read (so they never reach the payload); a used one of the wrong type refuses it.
         * @param error Set to INVALID_FORMAT or TOO_LONG when it is refused.
         */
        static std::optional<Act> parse(const QJsonObject& o, QString* error) {
            *error = QStringLiteral("INVALID_FORMAT");
            Act a;
            a.opId = o.value(QLatin1String("opId")).toString();
            a.op = o.value(QLatin1String("op")).toString();
            a.channel = o.value(QLatin1String("channel")).toString();
            a.postId = o.value(QLatin1String("postId")).toString();
            const auto time = timeIn(o.value(QLatin1String("time")));
            const auto sig = plexus::exactBase64(o.value(QLatin1String("sig")), crypto_sign_BYTES);
            if (!isId(a.opId) || !validOp(a.op) || !isId(a.channel) || !isId(a.postId) || !time || *time == 0 || !sig) return std::nullopt;
            a.time = *time;
            a.sig = *sig;

            // Acts on the hub name themselves: postId is the opId.
            if (a.onHub() && a.postId != a.opId) return std::nullopt;

            const auto textIn = [&]() -> bool {
                const QJsonValue text = o.value(QLatin1String("text"));
                if (!text.isString()) return false;
                a.text = text.toString();
                if (a.text.size() > kMaxTextChars) {
                    *error = QStringLiteral("TOO_LONG");
                    return false;
                }
                return validText(a.text);
            };

            // The files a post, reply or edit names (protocol 66): part of what is signed.
            if (a.takesFiles()) {
                const auto files = filesIn(o.value(QLatin1String("files")));
                if (!files) return std::nullopt;
                a.files = *files;
            }

            if (a.op == QLatin1String("post") || a.op == QLatin1String("edit")) {
                if (!textIn()) return std::nullopt;
            } else if (a.op == QLatin1String("reply")) {
                a.thread = o.value(QLatin1String("thread")).toString();
                if (!isId(a.thread) || a.thread == a.postId) return std::nullopt;
                if (!textIn()) return std::nullopt;
            } else if (a.op == QLatin1String("react") || a.op == QLatin1String("unreact")) {
                const QJsonValue emoji = o.value(QLatin1String("emoji"));
                if (!emoji.isString()) return std::nullopt;
                a.emoji = emoji.toString();
                if (a.emoji.toUtf8().size() > kMaxEmojiBytes) {
                    *error = QStringLiteral("TOO_LONG");
                    return std::nullopt;
                }
                if (!validEmoji(a.emoji)) return std::nullopt;
            } else if (a.op == QLatin1String("role") || a.op == QLatin1String("kick") || a.op == QLatin1String("ban")
                       || a.op == QLatin1String("unban")) {
                const QJsonValue target = o.value(QLatin1String("target"));
                if (!target.isObject()) return std::nullopt;
                a.targetFp = target.toObject().value(QLatin1String("fp")).toString();
                const auto userId = synapsys::json::userIdIn(target.toObject().value(QLatin1String("userId")));
                if (!isFp(a.targetFp) || !userId) return std::nullopt;
                a.targetUserId = *userId;
                if (a.op == QLatin1String("role")) {
                    a.role = o.value(QLatin1String("role")).toString();
                    if (!validRole(a.role)) return std::nullopt;
                }
                if (a.op == QLatin1String("ban")) {
                    const QJsonValue removePosts = o.value(QLatin1String("removePosts"));
                    if (!removePosts.isBool()) return std::nullopt;
                    a.removePosts = removePosts.toBool();
                }
            } else if (a.op == QLatin1String("move")) {
                // The new host (protocol 68): one of the hub's servers, by its fingerprint.
                a.targetFp = o.value(QLatin1String("target")).toString();
                if (!isFp(a.targetFp)) return std::nullopt;
            } else if (a.op == QLatin1String("channel")) {
                a.sub = o.value(QLatin1String("sub")).toString();
                const bool add = a.sub == QLatin1String("add");
                const bool rename = a.sub == QLatin1String("rename");
                const bool move = a.sub == QLatin1String("move");
                if (!add && !rename && !move && a.sub != QLatin1String("remove")) return std::nullopt;
                if (!add) {
                    a.targetChannel = o.value(QLatin1String("target")).toString();
                    if (!isId(a.targetChannel)) return std::nullopt;
                }
                if (add || rename) {
                    const QJsonValue name = o.value(QLatin1String("name"));
                    if (!name.isString()) return std::nullopt;
                    a.name = name.toString();
                    if (a.name.size() > kMaxChannelNameChars) {
                        *error = QStringLiteral("TOO_LONG");
                        return std::nullopt;
                    }
                    if (cleanText(a.name, kMaxChannelNameChars).isEmpty()) return std::nullopt;
                    const QJsonValue type = o.value(QLatin1String("type"));
                    if (!type.isUndefined() && !type.isNull()) {
                        if (!type.isString() || !validChannelType(type.toString())) return std::nullopt;
                        a.type = type.toString();
                    }
                }
                if (add || move) {
                    const QJsonValue position = o.value(QLatin1String("position"));
                    if (move || (!position.isUndefined() && !position.isNull())) {
                        const auto p = countIn(position, 10000);
                        if (!p) return std::nullopt;
                        a.position = *p;
                    }
                }
            }
            error->clear();
            return a;
        }

        /** @brief The act's fields as a client frame and an item carry them (without hub, userId). */
        QJsonObject json() const {
            QJsonObject o{ {"opId", opId}, {"op", op}, {"channel", channel}, {"postId", postId}, {"time", static_cast<double>(time)},
                           {"sig", b64(sig)} };
            if (op == QLatin1String("post") || op == QLatin1String("edit") || op == QLatin1String("reply")) o.insert(QStringLiteral("text"), text);
            if (op == QLatin1String("reply")) o.insert(QStringLiteral("thread"), thread);
            if (takesFiles() && !files.empty()) {
                QJsonArray list;
                for (const FileRef& f : files) list.append(f.actJson());
                o.insert(QStringLiteral("files"), list);
            }
            if (op == QLatin1String("react") || op == QLatin1String("unreact")) o.insert(QStringLiteral("emoji"), emoji);
            if (op == QLatin1String("role") || op == QLatin1String("kick") || op == QLatin1String("ban") || op == QLatin1String("unban"))
                o.insert(QStringLiteral("target"), QJsonObject{ {"fp", targetFp}, {"userId", QString::number(targetUserId)} });
            if (op == QLatin1String("role")) o.insert(QStringLiteral("role"), role);
            if (op == QLatin1String("move")) o.insert(QStringLiteral("target"), targetFp);
            if (op == QLatin1String("ban")) o.insert(QStringLiteral("removePosts"), removePosts);
            if (op == QLatin1String("channel")) {
                o.insert(QStringLiteral("sub"), sub);
                if (!targetChannel.isEmpty()) o.insert(QStringLiteral("target"), targetChannel);
                if (sub == QLatin1String("add") || sub == QLatin1String("rename")) o.insert(QStringLiteral("name"), name);
                if (!type.isEmpty()) o.insert(QStringLiteral("type"), type);
                if (position >= 0) o.insert(QStringLiteral("position"), position);
            }
            return o;
        }
    };

    // --- Items ----------------------------------------------------------------------------------------

    /** @brief hub/invite {hub, name, description, servers}: host -> server. */
    struct InviteItem {
        QString hub, name, description;
        int servers = 0;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"name", name}, {"description", description}, {"servers", servers} }); }

        static std::optional<InviteItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            InviteItem i;
            i.hub = o->value(QLatin1String("hub")).toString();
            i.name = cleanText(o->value(QLatin1String("name")).toString(), kMaxNameChars);
            i.description = cleanText(o->value(QLatin1String("description")).toString(), kMaxDescriptionChars, true);
            const auto servers = countIn(o->value(QLatin1String("servers")), kMaxServersCeiling);
            if (!isId(i.hub) || i.name.isEmpty() || !o->value(QLatin1String("description")).isString() || !servers) return std::nullopt;
            i.servers = *servers;
            return i;
        }
    };

    /** @brief hub/answer {hub, accept}: server -> host. */
    struct AnswerItem {
        QString hub;
        bool accept = false;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"accept", accept} }); }

        static std::optional<AnswerItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o || !o->value(QLatin1String("accept")).isBool()) return std::nullopt;
            AnswerItem a{ o->value(QLatin1String("hub")).toString(), o->value(QLatin1String("accept")).toBool() };
            if (!isId(a.hub)) return std::nullopt;
            return a;
        }
    };

    /** @brief hub/withdraw {hub}: server -> host. */
    struct WithdrawItem {
        QString hub;

        QByteArray body() const { return bodyOf({ {"hub", hub} }); }

        static std::optional<WithdrawItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o || !isId(o->value(QLatin1String("hub")).toString())) return std::nullopt;
            return WithdrawItem{ o->value(QLatin1String("hub")).toString() };
        }
    };

    /** @brief hub/removed {hub, reason: removed|closed}: host -> server. */
    struct RemovedItem {
        QString hub;
        QString reason;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"reason", reason} }); }

        static std::optional<RemovedItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            RemovedItem r{ o->value(QLatin1String("hub")).toString(), o->value(QLatin1String("reason")).toString() };
            // moved (protocol 68): the hub went to a host this server has no link to.
            if (!isId(r.hub) || (r.reason != QLatin1String("removed") && r.reason != QLatin1String("closed") && r.reason != QLatin1String("moved")))
                return std::nullopt;
            return r;
        }
    };

    /**
     * @brief hub/info {hub, name, description, servers, members, channels, moving?}: host -> server, on any change.
     *
     * moving (protocol 68): {to, name?, state: asked|copying|switching, done, total} while a move of the hub runs, so a
     * taking-part server answers its members' writes MOVING itself and lists the move; name is the target's own.
     */
    struct InfoItem {
        QString hub, name, description;
        int servers = 0;
        int members = 0;
        QJsonArray channels;
        QJsonObject moving;

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"name", name}, {"description", description}, {"servers", servers}, {"members", members},
                           {"channels", channels} };
            if (!moving.isEmpty()) o.insert(QStringLiteral("moving"), moving);
            return bodyOf(o);
        }

        static std::optional<InfoItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            InfoItem i;
            i.hub = o->value(QLatin1String("hub")).toString();
            i.name = cleanText(o->value(QLatin1String("name")).toString(), kMaxNameChars);
            i.description = cleanText(o->value(QLatin1String("description")).toString(), kMaxDescriptionChars, true);
            const auto servers = countIn(o->value(QLatin1String("servers")), kMaxServersCeiling);
            const auto members = countIn(o->value(QLatin1String("members")), kMaxMembersCeiling);
            const auto channels = channelsIn(o->value(QLatin1String("channels")));
            if (!isId(i.hub) || i.name.isEmpty() || !servers || !members || !channels) return std::nullopt;
            i.servers = *servers;
            i.members = *members;
            i.channels = *channels;

            // A move under way: kept only when every field reads.
            const QJsonObject moving = o->value(QLatin1String("moving")).toObject();
            const QString state = moving.value(QLatin1String("state")).toString();
            const auto done = timeIn(moving.value(QLatin1String("done")));
            const auto total = timeIn(moving.value(QLatin1String("total")));
            if (isFp(moving.value(QLatin1String("to")).toString()) && done && total
                && (state == QLatin1String("asked") || state == QLatin1String("copying") || state == QLatin1String("switching")))
                i.moving = QJsonObject{ {"to", moving.value(QLatin1String("to"))}, {"state", state}, {"done", static_cast<double>(*done)},
                                        {"total", static_cast<double>(*total)},
                                        {"name", plexusdm::cleanServerName(moving.value(QLatin1String("name")).toString())} };
            return i;
        }
    };

    /** @brief A member's picture and banner, base64 as the home server keeps them; the host rebuilds them. Empty for none. */
    struct Pictures {
        QString avatar, banner;
    };

    /** @brief hub/join {hub, card, avatar?, banner?}: home -> host. */
    struct JoinItem {
        QString hub;
        Card card;
        Pictures pictures;

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"card", card.json()} };
            if (!pictures.avatar.isEmpty()) o.insert(QStringLiteral("avatar"), pictures.avatar);
            if (!pictures.banner.isEmpty()) o.insert(QStringLiteral("banner"), pictures.banner);
            return bodyOf(o);
        }

        static std::optional<JoinItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            JoinItem j;
            j.hub = o->value(QLatin1String("hub")).toString();
            const auto card = Card::parse(o->value(QLatin1String("card")));
            if (!isId(j.hub) || !card) return std::nullopt;
            j.card = *card;
            for (const auto& [key, into] : { std::pair{ "avatar", &j.pictures.avatar }, std::pair{ "banner", &j.pictures.banner } }) {
                if (!o->contains(QLatin1String(key))) continue;
                const QJsonValue a = o->value(QLatin1String(key));
                if (!a.isString() || a.toString().size() > plexusdm::kMaxPictureBase64) return std::nullopt;
                *into = a.toString();
            }
            return j;
        }
    };

    /** @brief hub/joined {hub, userId, ok, error?}: host -> home. */
    struct JoinedItem {
        QString hub;
        uint64_t userId = 0;
        bool ok = false;
        QString error;

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"userId", QString::number(userId)}, {"ok", ok} };
            if (!error.isEmpty()) o.insert(QStringLiteral("error"), error);
            return bodyOf(o);
        }

        static std::optional<JoinedItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o || !o->value(QLatin1String("ok")).isBool()) return std::nullopt;
            JoinedItem j;
            j.hub = o->value(QLatin1String("hub")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            if (!isId(j.hub) || !userId) return std::nullopt;
            j.userId = *userId;
            j.ok = o->value(QLatin1String("ok")).toBool();
            j.error = o->value(QLatin1String("error")).toString().left(32);
            return j;
        }
    };

    /**
     * @brief hub/leave {hub, userId, reason?, removePosts?, removeReactions?}: home -> host.
     *
     * reason: left (the member's own choice, the default), deleted (the account
     * is gone at home), banned. On deleted, removePosts and removeReactions say
     * what the home server did with the account's own channel messages and
     * reactions, so the host does the same with its posts (D8).
     */
    struct LeaveItem {
        QString hub;
        uint64_t userId = 0;
        QString reason = QStringLiteral("left");
        bool removePosts = false;
        bool removeReactions = false;

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"userId", QString::number(userId)} };
            if (reason != QLatin1String("left")) o.insert(QStringLiteral("reason"), reason);
            if (removePosts) o.insert(QStringLiteral("removePosts"), true);
            if (removeReactions) o.insert(QStringLiteral("removeReactions"), true);
            return bodyOf(o);
        }

        static std::optional<LeaveItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            LeaveItem l;
            l.hub = o->value(QLatin1String("hub")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            if (!isId(l.hub) || !userId) return std::nullopt;
            l.userId = *userId;
            if (o->contains(QLatin1String("reason"))) {
                l.reason = o->value(QLatin1String("reason")).toString();
                if (l.reason != QLatin1String("left") && l.reason != QLatin1String("deleted") && l.reason != QLatin1String("banned"))
                    return std::nullopt;
            }
            l.removePosts = l.reason == QLatin1String("deleted") && o->value(QLatin1String("removePosts")).toBool(false);
            l.removeReactions = l.reason == QLatin1String("deleted") && o->value(QLatin1String("removeReactions")).toBool(false);
            return l;
        }
    };

    /**
     * @brief hub/op {hub, opId, userId, op, channel, postId, time, text?, emoji?, sig, signPub?}: home -> host.
     *
     * signPub: the member's signing key the home server checked the act against (the one its latest card names).
     * An act that verifies under it but not under the card the host holds is refused without a strike: the new card
     * is on its way. One that verifies under neither is forged.
     */
    struct OpItem {
        QString hub;
        uint64_t userId = 0;
        Act act;
        QByteArray signPub;

        QByteArray body() const {
            QJsonObject o = act.json();
            o.insert(QStringLiteral("hub"), hub);
            o.insert(QStringLiteral("userId"), QString::number(userId));
            if (!signPub.isEmpty()) o.insert(QStringLiteral("signPub"), b64(signPub));
            return bodyOf(o);
        }

        /** @param error Set to INVALID_FORMAT or TOO_LONG when the act is refused but hub and userId are readable. */
        static std::optional<OpItem> parse(const QByteArray& body, QString* error = nullptr) {
            QString why;
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            OpItem i;
            i.hub = o->value(QLatin1String("hub")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            const auto act = Act::parse(*o, &why);
            if (error) *error = why;
            if (!isId(i.hub) || !userId || !act) return std::nullopt;
            i.userId = *userId;
            i.act = *act;
            if (o->contains(QLatin1String("signPub"))) {
                const auto key = plexus::exactBase64(o->value(QLatin1String("signPub")), crypto_sign_PUBLICKEYBYTES);
                if (!key) return std::nullopt;
                i.signPub = *key;
            }
            return i;
        }

        /** @brief hub, userId and opId of an op item whose act did not read; for refusing it by name. */
        static bool header(const QByteArray& body, QString* hub, uint64_t* userId, QString* opId) {
            const auto o = objectIn(body);
            if (!o) return false;
            *hub = o->value(QLatin1String("hub")).toString();
            *opId = o->value(QLatin1String("opId")).toString();
            const auto u = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            if (!isId(*hub) || !isId(*opId) || !u) return false;
            *userId = *u;
            return true;
        }
    };

    /** @brief hub/opstate {hub, opId, userId, state: stored|refused, seq?, error?}: host -> home. */
    struct OpStateItem {
        QString hub;
        QString opId;
        uint64_t userId = 0;
        QString state;
        qint64 seq = 0;
        QString error;
        QString newHostFp;     ///< Protocol 68: with MOVED, where the hub lives now.
        QStringList unlinked;  ///< Protocol 68: a stored owner's move: the hub's servers that leave at the switch.

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"opId", opId}, {"userId", QString::number(userId)}, {"state", state} };
            if (seq > 0) o.insert(QStringLiteral("seq"), static_cast<double>(seq));
            if (!error.isEmpty()) o.insert(QStringLiteral("error"), error);
            if (!newHostFp.isEmpty()) o.insert(QStringLiteral("newHostFp"), newHostFp);
            if (!unlinked.isEmpty()) o.insert(QStringLiteral("unlinked"), QJsonArray::fromStringList(unlinked));
            return bodyOf(o);
        }

        static std::optional<OpStateItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            OpStateItem s;
            s.hub = o->value(QLatin1String("hub")).toString();
            s.opId = o->value(QLatin1String("opId")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            s.state = o->value(QLatin1String("state")).toString();
            if (!isId(s.hub) || !isId(s.opId) || !userId || (s.state != QLatin1String("stored") && s.state != QLatin1String("refused")))
                return std::nullopt;
            s.userId = *userId;
            if (o->contains(QLatin1String("seq"))) {
                const auto seq = timeIn(o->value(QLatin1String("seq")));
                if (!seq) return std::nullopt;
                s.seq = *seq;
            }
            s.error = o->value(QLatin1String("error")).toString().left(32);
            if (isFp(o->value(QLatin1String("newHostFp")).toString())) s.newHostFp = o->value(QLatin1String("newHostFp")).toString();

            // Fingerprints only, at most a hub's servers, each once (anything else is left out).
            const QJsonArray unlinked = o->value(QLatin1String("unlinked")).toArray();
            if (unlinked.size() <= kMaxServersCeiling)
                for (const QJsonValue& v : unlinked)
                    if (isFp(v.toString()) && !s.unlinked.contains(v.toString())) s.unlinked << v.toString();
            return s;
        }
    };

    /** @brief hub/out {hub, userId, reason: removed|banned}: host -> home (protocol 65): a member taken out of a hub. */
    struct OutItem {
        QString hub;
        uint64_t userId = 0;
        QString reason;

        QByteArray body() const { return bodyOf({ {"hub", hub}, {"userId", QString::number(userId)}, {"reason", reason} }); }

        static std::optional<OutItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            OutItem i;
            i.hub = o->value(QLatin1String("hub")).toString();
            i.reason = o->value(QLatin1String("reason")).toString();
            const auto userId = synapsys::json::userIdIn(o->value(QLatin1String("userId")));
            if (!isId(i.hub) || !userId || (i.reason != QLatin1String("removed") && i.reason != QLatin1String("banned"))) return std::nullopt;
            i.userId = *userId;
            return i;
        }
    };

    // --- Search (protocol 66, F6) ------------------------------------------------------------------------

    /**
     * @brief What a member looks for in a hub: HUB_SEARCH's fields, and the live search op's (without hostFp).
     *
     * text: words as typed (model/SearchText.h, as local search); channel: one channel of the hub, empty for all;
     * author: one member; has: file, image or link; before/after: ms against a post's stored time; offset/limit:
     * the page, newest first, never past kMaxSearchReach.
     */
    struct SearchQuery {
        QString text;
        QString channel;
        QString authorFp;
        uint64_t authorUserId = 0;
        QString has;
        qint64 before = 0;   ///< 0: no bound.
        qint64 after = 0;    ///< 0: no bound.
        int offset = 0;
        int limit = kMaxSearchPage;

        bool hasAuthor() const { return !authorFp.isEmpty(); }

        /** @return The has bit model::search::Has names it by; 0 for none. */
        std::uint8_t hasBit() const {
            if (has == QLatin1String("file")) return model::search::HasFile;
            if (has == QLatin1String("image")) return model::search::HasImage;
            if (has == QLatin1String("link")) return model::search::HasLink;
            return 0;
        }

        /** @brief The fields as a frame carries them. */
        QJsonObject json() const {
            QJsonObject o{ {"offset", offset}, {"limit", limit} };
            if (!text.isEmpty()) o.insert(QStringLiteral("text"), text);
            if (!channel.isEmpty()) o.insert(QStringLiteral("channel"), channel);
            if (hasAuthor()) o.insert(QStringLiteral("author"), QJsonObject{ {"fp", authorFp}, {"userId", QString::number(authorUserId)} });
            if (!has.isEmpty()) o.insert(QStringLiteral("has"), has);
            if (before > 0) o.insert(QStringLiteral("before"), static_cast<double>(before));
            if (after > 0) o.insert(QStringLiteral("after"), static_cast<double>(after));
            return o;
        }

        /**
         * @brief Reads a query from a client frame or a live frame: every field in bounds, at least one of text (with a word in
         *        it), author and has.
         * @param error Set to INVALID_FORMAT or TOO_LONG when it is refused.
         */
        static std::optional<SearchQuery> parse(const QJsonObject& o, QString* error) {
            *error = QStringLiteral("INVALID_FORMAT");
            SearchQuery q;
            const auto present = [&](const char* key) {
                const QJsonValue v = o.value(QLatin1String(key));
                return !v.isUndefined() && !v.isNull();
            };

            if (present("text")) {
                const QJsonValue v = o.value(QLatin1String("text"));
                if (!v.isString()) return std::nullopt;
                if (v.toString().size() > model::search::kMaxQueryChars) {
                    *error = QStringLiteral("TOO_LONG");
                    return std::nullopt;
                }
                q.text = v.toString();
            }
            if (present("channel")) {
                q.channel = o.value(QLatin1String("channel")).toString();
                if (!isId(q.channel)) return std::nullopt;
            }
            if (present("author")) {
                const QJsonObject a = o.value(QLatin1String("author")).toObject();
                q.authorFp = a.value(QLatin1String("fp")).toString();
                const auto userId = synapsys::json::userIdIn(a.value(QLatin1String("userId")));
                if (!isFp(q.authorFp) || !userId) return std::nullopt;
                q.authorUserId = *userId;
            }
            if (present("has")) {
                q.has = o.value(QLatin1String("has")).toString();
                if (q.hasBit() == 0) return std::nullopt;
            }
            for (const char* key : { "before", "after" }) {
                if (!present(key)) continue;
                const auto t = timeIn(o.value(QLatin1String(key)));
                if (!t) return std::nullopt;
                (QLatin1String(key) == QLatin1String("before") ? q.before : q.after) = *t;
            }
            if (present("offset")) {
                const auto offset = countIn(o.value(QLatin1String("offset")), kMaxSearchReach - 1);
                if (!offset) return std::nullopt;
                q.offset = *offset;
            }
            if (present("limit")) {
                const auto limit = countIn(o.value(QLatin1String("limit")), kMaxSearchPage);
                if (!limit || *limit < 1) return std::nullopt;
                q.limit = *limit;
            }
            q.limit = std::min(q.limit, kMaxSearchReach - q.offset);

            // Something to look by: a word, a member, or what posts hold.
            if (model::search::terms(q.text).isEmpty() && !q.hasAuthor() && q.has.isEmpty()) return std::nullopt;
            error->clear();
            return q;
        }
    };

    // --- Errors ---------------------------------------------------------------------------------------

    /** @brief Whether @p error is one the header names, so one from another server is passed on as it is (else SERVER_ERROR). */
    inline QString knownError(const QString& error) {
        static const QStringList known{ QStringLiteral("INVALID_FORMAT"), QStringLiteral("NOT_FOUND"), QStringLiteral("NOT_MEMBER"),
                                        QStringLiteral("NOT_ALLOWED"), QStringLiteral("CLOSED"), QStringLiteral("HUB_FULL"),
                                        QStringLiteral("HUBS_FULL"), QStringLiteral("SERVERS_FULL"), QStringLiteral("NOT_LINKED"),
                                        QStringLiteral("NOT_SUPPORTED"), QStringLiteral("HOST_OFFLINE"), QStringLiteral("BAD_SIGNATURE"),
                                        QStringLiteral("TOO_LONG"), QStringLiteral("RATE_LIMITED"), QStringLiteral("JOINS_STOPPED"),
                                        QStringLiteral("PEER_UNREACHABLE"), QStringLiteral("BANNED"), QStringLiteral("FILE_TOO_LARGE"),
                                        QStringLiteral("HUB_STORAGE_FULL"), QStringLiteral("MOVING"), QStringLiteral("MOVED"),
                                        QStringLiteral("MOVE_PENDING"), QStringLiteral("TOO_LARGE"), QStringLiteral("MOVE_FAILED") };
        return known.contains(error) ? error : QStringLiteral("SERVER_ERROR");
    }

    /** @brief Whether an error means the act was malformed or forged: the link that carried it is struck. */
    inline bool strikes(const QString& error) {
        return error == QLatin1String("BAD_SIGNATURE") || error == QLatin1String("INVALID_FORMAT");
    }

}
