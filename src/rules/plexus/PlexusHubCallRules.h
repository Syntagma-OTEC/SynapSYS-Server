/**
 * @file PlexusHubCallRules.h
 * @brief The rules of calls in hub voice and streaming channels that need no database and no socket.
 *
 * A hub call lives on the host's LiveKit in the room h<hub>_<channel>. Its
 * participants are the hub's joined members, each at most once: the host's
 * own as u<id>.<device>, those of other servers as r<serverTag>-<id>.<slot>
 * (the DM store key their client knows them by, and a slot per session),
 * reaching LiveKit only through their home server's tunnel and relay
 * (services/PlexusCalls.h). The host makes a random key per call and seals
 * it to each participant's card key (crypto_box_seal to the X25519 form of
 * the card's Ed25519 signPub), so a home server carries it unread; a new key
 * goes out whenever someone leaves.
 *
 * Here: the limits, the room's name, the participant as the wire has it, the
 * sealing, what a participant may send to LiveKit in each state, a member's
 * own changes (HUB_CALL_SET) and who may moderate whom. Every field from a
 * client or another server is read as if hostile. Kept apart so each is unit
 * tested (tests/tst_plexushubcall.cpp).
 */

#pragma once

#include "src/voice/LiveKit.h"
#include "src/rules/plexus/PlexusCallRules.h"
#include "src/rules/plexus/PlexusHubRules.h"

#include <sodium.h>

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <cstddef>
#include <cstdint>
#include <optional>

namespace synapsys::services::plexushubcall {

    // --- Limits (V5) ----------------------------------------------------------------------------------

    /** @brief Participants one hub call may have when MAX_HUB_CALL_MEMBERS does not say, and the most it is taken to mean. */
    inline constexpr int kDefaultMaxCallMembers = 25;
    inline constexpr int kMaxCallMembersCeiling = 100;

    /** @brief Hub call sessions over one link (either way) when PLEXUS_HUB_CALL_SESSIONS_PER_LINK does not say, and the ceiling. */
    inline constexpr int kDefaultSessionsPerLink = 32;
    inline constexpr int kSessionsPerLinkCeiling = 128;

    /** @brief Hub call sessions one server holds at once, hosted and relayed each. */
    inline constexpr int kMaxSessionsPerServer = 128;

    /** @brief Tickets per member: kTicketsPerMember in kTicketWindowSeconds, at home and on the host. */
    inline constexpr int kTicketsPerMember = 10;
    inline constexpr int kTicketWindowSeconds = 600;

    /** @brief Host and home: one's own changes, moderation and reads (joined, list) per member in kOpWindowSeconds. */
    inline constexpr int kSetsPerMember = 20;
    inline constexpr int kModeratesPerMember = 10;
    inline constexpr int kReadsPerMember = 20;
    inline constexpr int kOpWindowSeconds = 10;

    /** @brief Host: requests of all kinds from one member server in kOpWindowSeconds. */
    inline constexpr int kOpsPerServer = 400;

    /** @brief Home: requests one member, and the whole server, may have waiting for the host at once. */
    inline constexpr int kMaxPendingPerMember = 8;
    inline constexpr int kMaxPendingTotal = 1000;

    /** @brief Longest stream title, in characters (as a channel call's). */
    inline constexpr int kMaxTitleChars = 64;

    /** @brief A call key's bytes, and the ring of key indexes it moves round (as a channel call's). */
    inline constexpr int kKeyBytes = 32;
    inline constexpr int kKeyRingSize = 16;

    /** @brief How long a ticket may wait for its holder to connect, and a participant may be away from LiveKit, before they go. */
    inline constexpr qint64 kAbsentMs = 60000;
    inline constexpr qint64 kTestAbsentMs = 4000;

    /** @brief How often the host looks at its calls, and LiveKit's own list of rooms. */
    inline constexpr qint64 kSweepMs = 10000;
    inline constexpr qint64 kTestSweepMs = 1000;
    inline constexpr qint64 kRoomListMs = 60000;
    inline constexpr qint64 kTestRoomListMs = 2000;

    /** @brief The most participants a list from another server may name. */
    inline constexpr int kMaxListed = kMaxCallMembersCeiling;

    // --- Names ----------------------------------------------------------------------------------------

    /** @return LiveKit's room for the call of a hub's channel. */
    inline QString roomFor(const QString& hub, const QString& channel) { return QStringLiteral("h%1_%2").arg(hub, channel); }

    /** @return Whether @p room is named as roomFor() names one. The host's sweep of LiveKit's rooms looks into these. */
    inline bool isHubRoom(const QString& room) {
        return room.size() == 66 && room.at(0) == QLatin1Char('h') && room.at(33) == QLatin1Char('_')
            && plexushub::isId(room.mid(1, 32)) && plexushub::isId(room.mid(34, 32));
    }

    /** @brief Whether @p reason is one HUB_CALL_ENDED names. */
    inline bool validEndReason(const QString& reason) {
        static const QStringList known{ QStringLiteral("disconnected"), QStringLiteral("left"), QStringLiteral("banned"), QStringLiteral("host"),
                                        QStringLiteral("link"), QStringLiteral("time"), QStringLiteral("channel"),
                                        QStringLiteral("moved") };   // moved: the hub went to another host (protocol 68).
        return known.contains(reason);
    }

    /** @brief Whether @p action is one HUB_CALL_MODERATE takes. */
    inline bool validAction(const QString& action) {
        return action == QLatin1String("mute") || action == QLatin1String("unmute") || action == QLatin1String("disconnect")
            || action == QLatin1String("stopstream");
    }

    /**
     * @return The host's refusal as a home server passes it on: one the header names for hub calls, or CALL_UNAVAILABLE for
     *         anything else, so a host cannot put words of its own in a member's client.
     */
    inline QString passedError(const QString& error) {
        static const QStringList known{
            QStringLiteral("NOT_FOUND"), QStringLiteral("NOT_MEMBER"), QStringLiteral("BANNED"), QStringLiteral("CHANNEL_NOT_FOUND"),
            QStringLiteral("CALL_FULL"), QStringLiteral("CALLS_FULL"), QStringLiteral("STREAMS_FULL"), QStringLiteral("ROOM_SHARE_TAKEN"),
            QStringLiteral("NOT_ALLOWED"), QStringLiteral("NOT_SUPPORTED"), QStringLiteral("RATE_LIMITED"), QStringLiteral("INVALID_FORMAT"),
            QStringLiteral("NO_TICKET"), QStringLiteral("NOT_IN_CALL"), QStringLiteral("VOICE_UNAVAILABLE"), QStringLiteral("TOO_LONG"),
            QStringLiteral("MOVING"),   // Protocol 68: the hub is being moved; no new tickets until it is through.
        };
        return known.contains(error) ? error : QStringLiteral("CALL_UNAVAILABLE");
    }

    // --- The key (V3) ---------------------------------------------------------------------------------

    /** @return A fresh call key: kKeyBytes random bytes. */
    inline QByteArray freshKey() {
        QByteArray key(kKeyBytes, '\0');
        randombytes_buf(key.data(), static_cast<size_t>(key.size()));
        return key;
    }

    /**
     * @brief Seals @p key to a card's signing key: crypto_box_seal to the X25519 form of the Ed25519 @p signPub.
     * @return The sealed bytes (crypto_box_SEALBYTES more than the key); empty for a key that has no X25519 form.
     */
    inline QByteArray sealKey(const QByteArray& signPub, const QByteArray& key) {
        if (signPub.size() != crypto_sign_PUBLICKEYBYTES || key.isEmpty()) return {};
        unsigned char curve[crypto_box_PUBLICKEYBYTES];
        if (crypto_sign_ed25519_pk_to_curve25519(curve, reinterpret_cast<const unsigned char*>(signPub.constData())) != 0) return {};
        QByteArray sealed(key.size() + static_cast<int>(crypto_box_SEALBYTES), '\0');
        if (crypto_box_seal(reinterpret_cast<unsigned char*>(sealed.data()), reinterpret_cast<const unsigned char*>(key.constData()),
                            static_cast<unsigned long long>(key.size()), curve) != 0)
            return {};
        return sealed;
    }

    /**
     * @brief Opens what sealKey() sealed, with the account's Ed25519 key pair (as a member's client does).
     * @return The key; empty when it does not open.
     */
    inline QByteArray openKey(const QByteArray& signPub, const QByteArray& signSecret, const QByteArray& sealed) {
        if (signPub.size() != crypto_sign_PUBLICKEYBYTES || signSecret.size() != crypto_sign_SECRETKEYBYTES
            || sealed.size() <= static_cast<int>(crypto_box_SEALBYTES))
            return {};
        unsigned char pk[crypto_box_PUBLICKEYBYTES];
        unsigned char sk[crypto_box_SECRETKEYBYTES];
        if (crypto_sign_ed25519_pk_to_curve25519(pk, reinterpret_cast<const unsigned char*>(signPub.constData())) != 0
            || crypto_sign_ed25519_sk_to_curve25519(sk, reinterpret_cast<const unsigned char*>(signSecret.constData())) != 0)
            return {};
        QByteArray key(sealed.size() - static_cast<int>(crypto_box_SEALBYTES), '\0');
        const int opened = crypto_box_seal_open(reinterpret_cast<unsigned char*>(key.data()), reinterpret_cast<const unsigned char*>(sealed.constData()),
                                                static_cast<unsigned long long>(sealed.size()), pk, sk);
        sodium_memzero(sk, sizeof(sk));
        return opened == 0 ? key : QByteArray();
    }

    /**
     * @return The bytes the host's identity key signs for one sealed key (header hubCallKeyMessage()): the host, the call,
     *         the session it is for, its index and BLAKE2b-256 of the sealed key as sent.
     */
    inline QByteArray keyMessage(const QByteArray& hostKey, const QString& hub, const QString& channel, const QString& callId, int keyIndex,
                                 const QByteArray& sealed) {
        return network::hubCallKeyMessage(hostKey, hub.toLatin1(), channel.toLatin1(), callId.toLatin1(), static_cast<quint32>(keyIndex),
                                          plexushub::payloadHash(sealed));
    }

    /** @brief Whether @p keySig is the host's (@p hostKey) signature over a sealed key for this call, session and index. */
    inline bool keySigned(const QByteArray& hostKey, const QString& hub, const QString& channel, const QString& callId, int keyIndex,
                          const QByteArray& sealed, const QByteArray& keySig) {
        return plexus::verifySignature(hostKey, keySig, keyMessage(hostKey, hub, channel, callId, keyIndex, sealed));
    }

    // --- Participants ----------------------------------------------------------------------------------

    /** @brief One participant of a hub call as the wire has it (fields only when not their default). */
    struct Participant {
        QString fp;                 ///< Their home server, 64 hex digits (the host's own for its members).
        uint64_t userId = 0;
        bool muted = false;         ///< Their own.
        bool deafened = false;      ///< Their own.
        bool serverMuted = false;   ///< A hub moderator's: no microphone.
        bool voice = true;          ///< false: only watching a streaming channel.
        bool screen = false;
        bool camera = false;
        QString title;              ///< Their stream's title while they show one.
        qint64 liveSince = 0;       ///< When their stream began (ms), while they show one.
        bool watching = false;      ///< A voice channel: watching the screen shared there.

        /** @return Whether they show a screen or a camera. */
        bool live() const { return screen || camera; }

        QJsonObject json() const {
            QJsonObject o{ {"fp", fp}, {"userId", QString::number(userId)} };
            if (muted) o.insert(QStringLiteral("muted"), true);
            if (deafened) o.insert(QStringLiteral("deafened"), true);
            if (serverMuted) o.insert(QStringLiteral("serverMuted"), true);
            if (!voice) o.insert(QStringLiteral("voice"), false);
            if (screen) o.insert(QStringLiteral("screen"), true);
            if (camera) o.insert(QStringLiteral("camera"), true);
            if (!title.isEmpty()) o.insert(QStringLiteral("title"), title);
            if (liveSince > 0) o.insert(QStringLiteral("liveSince"), static_cast<double>(liveSince));
            if (watching) o.insert(QStringLiteral("watching"), true);
            return o;
        }

        /** @brief One participant from another server: every field of its type and bounds, or nothing. */
        static std::optional<Participant> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            Participant p;
            p.fp = o.value(QLatin1String("fp")).toString();
            const auto userId = plexusdm::userIdIn(o.value(QLatin1String("userId")));
            if (!plexushub::isFp(p.fp) || !userId) return std::nullopt;
            p.userId = *userId;

            // Each flag a boolean if it is there at all.
            const auto flag = [&o](const char* key, bool fallback, bool* out) {
                const QJsonValue f = o.value(QLatin1String(key));
                if (f.isUndefined()) {
                    *out = fallback;
                    return true;
                }
                if (!f.isBool()) return false;
                *out = f.toBool();
                return true;
            };
            if (!flag("muted", false, &p.muted) || !flag("deafened", false, &p.deafened) || !flag("serverMuted", false, &p.serverMuted)
                || !flag("voice", true, &p.voice) || !flag("screen", false, &p.screen) || !flag("camera", false, &p.camera)
                || !flag("watching", false, &p.watching))
                return std::nullopt;

            if (o.contains(QLatin1String("title"))) {
                const QJsonValue t = o.value(QLatin1String("title"));
                if (!t.isString() || t.toString().size() > kMaxTitleChars) return std::nullopt;
                p.title = plexushub::cleanText(t.toString(), kMaxTitleChars);
            }
            if (o.contains(QLatin1String("liveSince"))) {
                const auto since = plexushub::timeIn(o.value(QLatin1String("liveSince")));
                if (!since) return std::nullopt;
                p.liveSince = *since;
            }
            return p;
        }
    };

    /** @brief A list of participants from another server: at most kMaxListed, each valid, nobody twice; nothing otherwise. */
    inline std::optional<QJsonArray> participantsIn(const QJsonValue& v) {
        if (!v.isArray() || v.toArray().size() > kMaxListed) return std::nullopt;
        QJsonArray out;
        QStringList seen;
        for (const QJsonValue& each : v.toArray()) {
            const auto p = Participant::parse(each);
            if (!p) return std::nullopt;
            const QString who = p->fp + QLatin1Char(':') + QString::number(p->userId);
            if (seen.contains(who)) return std::nullopt;
            seen << who;
            out.append(p->json());
        }
        return out;
    }

    /**
     * @return What a participant may send to LiveKit (LiveKit::Source bits): the microphone while in the talk (always in a voice
     *         channel; a streaming channel's watcher only listens) and not muted by a moderator; a screen or camera the host
     *         granted; never a camera in a voice channel.
     */
    inline quint8 sourcesFor(const QString& channelType, const Participant& p) {
        quint8 out = 0;
        const bool voiceChannel = channelType == QLatin1String("voice");
        if ((voiceChannel || p.voice) && !p.serverMuted) out |= LiveKit::Microphone;
        if (p.screen) out |= LiveKit::ScreenShare;
        if (p.camera && !voiceChannel) out |= LiveKit::CameraVideo;
        return out;
    }

    /** @brief Whether a hub member of rank @p actor may mute, disconnect or stop the stream of one of rank @p target (V4). */
    inline bool mayModerate(plexushub::Rank actor, plexushub::Rank target) {
        return actor >= plexushub::Rank::Moderator && static_cast<int>(target) < static_cast<int>(actor);
    }

    // --- One's own changes (HUB_CALL_SET) ---------------------------------------------------------------

    /** @brief The fields of HUB_CALL_SET (and the live callSet) that were given. */
    struct SetRequest {
        std::optional<bool> muted;
        std::optional<bool> deafened;
        std::optional<bool> voice;
        std::optional<bool> screen;
        std::optional<bool> camera;
        std::optional<QString> title;
        std::optional<bool> watching;

        /** @return Whether it changes nothing at all. */
        bool empty() const { return !muted && !deafened && !voice && !screen && !camera && !title && !watching; }

        /** @return The fields as the live callSet carries them. */
        QJsonObject json() const {
            QJsonObject o;
            if (muted) o.insert(QStringLiteral("muted"), *muted);
            if (deafened) o.insert(QStringLiteral("deafened"), *deafened);
            if (voice) o.insert(QStringLiteral("voice"), *voice);
            if (screen) o.insert(QStringLiteral("screen"), *screen);
            if (camera) o.insert(QStringLiteral("camera"), *camera);
            if (title) o.insert(QStringLiteral("title"), *title);
            if (watching) o.insert(QStringLiteral("watching"), *watching);
            return o;
        }

        /**
         * @brief Reads the fields of @p o: each a boolean (title a string) when given; at least one.
         * @param error Set to INVALID_FORMAT or TOO_LONG (a title past kMaxTitleChars).
         */
        static std::optional<SetRequest> parse(const QJsonObject& o, QString* error) {
            *error = QStringLiteral("INVALID_FORMAT");
            SetRequest r;
            const auto flag = [&o](const char* key, std::optional<bool>* out) {
                const QJsonValue v = o.value(QLatin1String(key));
                if (v.isUndefined() || v.isNull()) return true;
                if (!v.isBool()) return false;
                *out = v.toBool();
                return true;
            };
            if (!flag("muted", &r.muted) || !flag("deafened", &r.deafened) || !flag("voice", &r.voice) || !flag("screen", &r.screen)
                || !flag("camera", &r.camera) || !flag("watching", &r.watching))
                return std::nullopt;
            const QJsonValue title = o.value(QLatin1String("title"));
            if (!title.isUndefined() && !title.isNull()) {
                if (!title.isString()) return std::nullopt;
                if (title.toString().size() > kMaxTitleChars) {
                    *error = QStringLiteral("TOO_LONG");
                    return std::nullopt;
                }
                r.title = plexushub::cleanText(title.toString(), kMaxTitleChars);
            }
            if (r.empty()) return std::nullopt;
            error->clear();
            return r;
        }
    };

}
