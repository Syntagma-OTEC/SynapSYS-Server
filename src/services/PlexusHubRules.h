/**
 * @file PlexusHubRules.h
 * @brief The rules of Plexus Hubs (17g-5, link feature "hub/v1") that need no database and no socket.
 *
 * A hub is one shared space of channels that members of linked servers use
 * together, each from their home server. The server that creates it (the
 * host) keeps its only copy; the servers taking part keep which hubs they take
 * part in and which of their own members joined (services/PlexusHubs.h).
 *
 * Here: the limits, what a name, a text and an emoji may be, the item kinds
 * between servers and their bodies, the member card and the signatures every
 * act carries (network/SecureProtocol.h hubMemberMessage(), hubPostMessage()),
 * and the post as clients see it. Every item from another server is read as
 * if hostile: a field missing, of the wrong type or out of bounds drops it.
 * Kept apart so each is unit tested (tests/tst_plexushub.cpp, with the shared
 * vectors of workbench/17G5-VECTORS.md).
 */

#pragma once

#include "PlexusDmRules.h"
#include "PlexusPeopleRules.h"
#include "PlexusWire.h"
#include "../network/SecureProtocol.h"

#include <sodium.h>

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <optional>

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

    /** @brief Host rate limits: ops per member and per server in kOpWindowSeconds, joins per server a minute. */
    inline constexpr int kOpsPerMember = 10;
    inline constexpr int kOpsPerServer = 200;
    inline constexpr int kOpWindowSeconds = 10;
    inline constexpr int kJoinsPerServerPerMinute = 30;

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

        /** @return Every kind of hub/v1. */
        inline QStringList all() { return { Invite, Answer, Withdraw, Removed, Info, Join, Joined, Leave, Op, OpState }; }
    }

    // --- Fields ---------------------------------------------------------------------------------------

    /** @brief Whether @p s is 32 lower-case hex digits: a hub, channel, post or op id. */
    inline bool isId(const QString& s) {
        if (s.size() != 32) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /** @brief Whether @p s is 64 lower-case hex digits: a server's fingerprint as hubs name it. */
    inline bool isFp(const QString& s) {
        if (s.size() != 64) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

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

    /** @brief A channel's type: text or announcement. */
    inline bool validChannelType(const QString& type) {
        return type == QLatin1String("text") || type == QLatin1String("announcement");
    }

    /** @brief The acts a member may take in a hub. */
    inline bool validOp(const QString& op) {
        return op == QLatin1String("post") || op == QLatin1String("edit") || op == QLatin1String("delete")
            || op == QLatin1String("react") || op == QLatin1String("unreact");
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

    /** @brief Parses @p body as a JSON object; nothing for anything else. */
    inline std::optional<QJsonObject> objectIn(const QByteArray& body) { return plexusdm::objectIn(body); }

    /** @return @p o as an item body. */
    inline QByteArray bodyOf(const QJsonObject& o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); }

    /** @return @p raw as base64 text. */
    inline QString b64(const QByteArray& raw) { return QString::fromLatin1(raw.toBase64()); }

    /** @brief An Ed25519 signature check; false for any key or signature of the wrong size. */
    inline bool verified(const QByteArray& key, const QByteArray& signature, const QByteArray& message) {
        return key.size() == crypto_sign_PUBLICKEYBYTES && signature.size() == crypto_sign_BYTES
            && crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(signature.constData()),
                                           reinterpret_cast<const unsigned char*>(message.constData()),
                                           static_cast<unsigned long long>(message.size()),
                                           reinterpret_cast<const unsigned char*>(key.constData())) == 0;
    }

    // --- Channels -------------------------------------------------------------------------------------

    /** @brief One channel of a hub, as clients and servers see it. */
    struct Channel {
        QString id;
        QString name;
        QString type = QStringLiteral("text");
        int position = 0;
        qint64 last = 0;   ///< The newest seq, 0 for none.

        QJsonObject json() const {
            return QJsonObject{ {"id", id}, {"name", name}, {"type", type}, {"position", position}, {"last", static_cast<double>(last)} };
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
     * Signed fields (hubMemberMessage()): the host's key, the hub, the home
     * server's key, userId, username, displayName, avatarHash, signPub,
     * issuedAt; so a host cannot show one member's posts under another's name
     * or picture. displayName is cleaned by the home server as every server
     * cleans a remote one (a card whose name would read otherwise is refused);
     * avatarHash is the hash of the picture the home server rebuilt, which the
     * host rebuilds again and serves only when it hashes the same.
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

        QJsonObject json() const {
            return QJsonObject{ {"fp", fp}, {"userId", QString::number(userId)}, {"username", username}, {"displayName", displayName},
                                {"avatarHash", avatarHash}, {"signPub", b64(signPub)}, {"issuedAt", static_cast<double>(issuedAt)},
                                {"cardSig", b64(cardSig)} };
        }

        /** @brief The bytes the home server signs. */
        QByteArray message(const QByteArray& hostKey, const QString& hubId, const QByteArray& serverKey) const {
            return network::hubMemberMessage(hostKey, hubId.toLatin1(), serverKey, userId, username.toUtf8(), displayName.toUtf8(),
                                             avatarHash.toLatin1(), signPub, issuedAt);
        }

        /** @brief Whether the card is signed by @p serverKey for this hub on the host with @p hostKey. */
        bool signedBy(const QByteArray& hostKey, const QString& hubId, const QByteArray& serverKey) const {
            return fp == fpOf(serverKey) && verified(serverKey, cardSig, message(hostKey, hubId, serverKey));
        }

        /** @brief A card as a server sent it: every field there and in bounds, the username one this server would take. */
        static std::optional<Card> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            Card c;
            c.fp = o.value(QLatin1String("fp")).toString();
            const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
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
            return c;
        }
    };

    // --- Acts -----------------------------------------------------------------------------------------

    /** @brief One act of a member: post, edit, delete, react or unreact. */
    struct Act {
        QString opId;
        QString op;
        QString channel;
        QString postId;
        qint64 time = 0;
        QString text;     ///< post, edit.
        QString emoji;    ///< react, unreact.
        QByteArray sig;   ///< 64 bytes.

        /** @brief The UTF-8 bytes whose hash the signature binds. */
        QByteArray payload() const {
            if (op == QLatin1String("post") || op == QLatin1String("edit")) return text.toUtf8();
            if (op == QLatin1String("react") || op == QLatin1String("unreact")) return emoji.toUtf8();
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
            return verified(signPub, sig, message(hostKey, hubId, authorServerKey, authorUserId));
        }

        /**
         * @brief Reads an act from a client frame or an item: the shape only (ids, op, sizes); rights and signature are the host's.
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

            if (a.op == QLatin1String("post") || a.op == QLatin1String("edit")) {
                const QJsonValue text = o.value(QLatin1String("text"));
                if (!text.isString()) return std::nullopt;
                a.text = text.toString();
                if (a.text.size() > kMaxTextChars) {
                    *error = QStringLiteral("TOO_LONG");
                    return std::nullopt;
                }
                if (!validText(a.text)) return std::nullopt;
            } else if (a.op == QLatin1String("react") || a.op == QLatin1String("unreact")) {
                const QJsonValue emoji = o.value(QLatin1String("emoji"));
                if (!emoji.isString()) return std::nullopt;
                a.emoji = emoji.toString();
                if (a.emoji.toUtf8().size() > kMaxEmojiBytes) {
                    *error = QStringLiteral("TOO_LONG");
                    return std::nullopt;
                }
                if (!validEmoji(a.emoji)) return std::nullopt;
            }
            error->clear();
            return a;
        }

        /** @brief The act's fields as a client frame and an item carry them (without hub, userId). */
        QJsonObject json() const {
            QJsonObject o{ {"opId", opId}, {"op", op}, {"channel", channel}, {"postId", postId}, {"time", static_cast<double>(time)},
                           {"sig", b64(sig)} };
            if (op == QLatin1String("post") || op == QLatin1String("edit")) o.insert(QStringLiteral("text"), text);
            if (op == QLatin1String("react") || op == QLatin1String("unreact")) o.insert(QStringLiteral("emoji"), emoji);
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
            if (!isId(r.hub) || (r.reason != QLatin1String("removed") && r.reason != QLatin1String("closed"))) return std::nullopt;
            return r;
        }
    };

    /** @brief hub/info {hub, name, description, servers, members, channels}: host -> server, on any change. */
    struct InfoItem {
        QString hub, name, description;
        int servers = 0;
        int members = 0;
        QJsonArray channels;

        QByteArray body() const {
            return bodyOf({ {"hub", hub}, {"name", name}, {"description", description}, {"servers", servers}, {"members", members},
                            {"channels", channels} });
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
            return i;
        }
    };

    /** @brief hub/join {hub, card, avatar?}: home -> host. */
    struct JoinItem {
        QString hub;
        Card card;
        QString avatar;   ///< Base64 of the member's picture as the home server keeps it; the host rebuilds it. Empty for none.

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"card", card.json()} };
            if (!avatar.isEmpty()) o.insert(QStringLiteral("avatar"), avatar);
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
            if (o->contains(QLatin1String("avatar"))) {
                const QJsonValue a = o->value(QLatin1String("avatar"));
                if (!a.isString() || a.toString().size() > plexusdm::kMaxPictureBase64) return std::nullopt;
                j.avatar = a.toString();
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
            const auto userId = plexusdm::userIdIn(o->value(QLatin1String("userId")));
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
            const auto userId = plexusdm::userIdIn(o->value(QLatin1String("userId")));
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
            const auto userId = plexusdm::userIdIn(o->value(QLatin1String("userId")));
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
            const auto u = plexusdm::userIdIn(o->value(QLatin1String("userId")));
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

        QByteArray body() const {
            QJsonObject o{ {"hub", hub}, {"opId", opId}, {"userId", QString::number(userId)}, {"state", state} };
            if (seq > 0) o.insert(QStringLiteral("seq"), static_cast<double>(seq));
            if (!error.isEmpty()) o.insert(QStringLiteral("error"), error);
            return bodyOf(o);
        }

        static std::optional<OpStateItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            OpStateItem s;
            s.hub = o->value(QLatin1String("hub")).toString();
            s.opId = o->value(QLatin1String("opId")).toString();
            const auto userId = plexusdm::userIdIn(o->value(QLatin1String("userId")));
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
            return s;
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
                                        QStringLiteral("PEER_UNREACHABLE") };
        return known.contains(error) ? error : QStringLiteral("SERVER_ERROR");
    }

    /** @brief Whether an error means the act was malformed or forged: the link that carried it is struck. */
    inline bool strikes(const QString& error) {
        return error == QLatin1String("BAD_SIGNATURE") || error == QLatin1String("INVALID_FORMAT");
    }

}
