/**
 * @file PlexusPeopleRules.h
 * @brief Files, profiles, blocks and forgetting across links: the item kinds of "dm/v2", read strictly, and
 *        the decisions that need no database.
 *
 * Header-only and free of server state, so each rule is tested on its own
 * (tests/tst_plexusdm.cpp). PlexusDm reads what it needs and asks these.
 *
 * As with "dm/v1" (PlexusDmRules.h), the other server is never trusted:
 * every field is read as if hostile, and an item that does not read as its
 * kind says is dropped whole.
 *
 * Kinds (feature "dm/v2"; a peer with only "dm/v1" gets none of them):
 * - dm/file/v1, binary: "SPF1" | u16 big-endian header length | header JSON {id, fileId, fromUserId, toUserId, index,
 *   count, size} | the chunk's bytes (kLinkChunkBytes, the last one shorter). One file is pushed as count chunks
 *   before the dm/msg/v1 that names it (its `files`), in one batch of the queue.
 * - dm/profile/v1 {id, fromUserId, toUserIds: [...], username, displayName, avatar?}: a member's profile, for the
 *   people over there it talks with; the avatar is base64 of a PNG or GIF the receiving server rebuilds.
 * - srv/profile/v1 {id, name, icon?}: the server's own name and still icon, for the badges members see.
 * - dm/forget/v1 {id, userId}: an account there is gone (deleted, or erased by Apoptosis): forget it.
 *
 * A pushed file is parked on the receiving server under an id both sides
 * and the recipient's client derive (parkedFileId()), so the sender's
 * server never names an id on the other one.
 */

#pragma once

#include "src/rules/plexus/PlexusDmRules.h"
#include "src/model/User.h"

#include <sodium.h>

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QtEndian>

#include <algorithm>
#include <cstdint>
#include <optional>

namespace synapsys::services::plexusdm {

    // --- Names ------------------------------------------------------------------------------------------

    // The feature a link carries these under is plexus::kFeatureDm2 ("dm/v2", PlexusRules.h).

    namespace kind {
        inline const QString File          = QStringLiteral("dm/file/v1");
        inline const QString Profile       = QStringLiteral("dm/profile/v1");
        inline const QString ServerProfile = QStringLiteral("srv/profile/v1");
        inline const QString Forget        = QStringLiteral("dm/forget/v1");
    }

    // --- Limits -----------------------------------------------------------------------------------------

    /** @brief Bytes of one pushed chunk on a link; the last chunk of a file is shorter. Fits kMaxItemBodyBytes with its header. */
    inline constexpr int kLinkChunkBytes = static_cast<int>(kFileChunkBytes);

    /** @brief Bytes of one stored chunk (the attachment store's, handlers/chat/AttachmentHandler.h). */
    inline constexpr int kLocalChunkBytes = 256 * 1024;

    /** @brief Stored chunks per pushed chunk. */
    inline constexpr int kLocalPerLinkChunk = kLinkChunkBytes / kLocalChunkBytes;

    /** @brief Longest header of a file item, in bytes. */
    inline constexpr int kMaxFileHeaderBytes = 1024;

    /** @brief The magic that starts a file item. */
    inline constexpr char kFileMagic[4] = { 'S', 'P', 'F', '1' };

    /** @brief Files one message may name (as kMaxAttachmentsPerMessage). */
    inline constexpr int kMaxFilesPerMessage = 10;

    /** @brief How long a file uploaded for a person there waits for its message, before it is pushed. */
    inline constexpr qint64 kUnsentFileLifetimeSecs = 60 * 60;

    // The sender's server: its own queue and its own members.
    /** @brief Pushes being queued at once; more are refused SERVER_BUSY. */
    inline constexpr int kMaxConcurrentPushes = 2;

    // The recipient's server: what a link and a person there may park.
    /** @brief File bytes one person there may push an hour. */
    inline constexpr qint64 kFileBytesPerRemotePerHour = 100LL * 1024 * 1024;
    /** @brief File bytes one link may push an hour. */
    inline constexpr qint64 kFileBytesPerLinkPerHour = 2048LL * 1024 * 1024;
    /** @brief The byte budgets count in pieces of this many bytes. */
    inline constexpr qint64 kFileBudgetUnit = 64 * 1024;
    /** @brief Parked bytes one link may hold, when PLEXUS_FILES_MAX_MB does not say. */
    inline constexpr int kDefaultFilesMaxMb = 2048;
    inline constexpr int kFilesMaxMbCeiling = 1024 * 1024;
    /** @brief Parked files per recipient, and of those per person there (as locally per sender). */
    inline constexpr int kMaxParkedPerRecipient = 200;
    inline constexpr int kMaxParkedPerRemoteSender = 40;

    /** @brief Profiles a link may send an hour, and per person there. */
    inline constexpr int kProfilesPerLink = 600;
    inline constexpr int kProfilesPerRemoteAccount = 12;
    /** @brief A member's changed profile goes to a link at most this often. */
    inline constexpr qint64 kProfileMinGapMs = 5 * 60 * 1000;
    /** @brief Profiles one fetch may ask for. */
    inline constexpr int kMaxProfileFetch = 100;
    /** @brief Profiles sent with a request or an acceptance, per member and link, an hour. */
    inline constexpr int kProfilesOutPerMemberLink = 12;
    /** @brief A server profile a link may send an hour; and how often one is sent again on a link that came up. */
    inline constexpr int kServerProfilesPerLink = 12;
    inline constexpr qint64 kServerProfileResendMs = 60 * 60 * 1000;
    /** @brief How long a link must have been up before the server profile goes on it. */
    inline constexpr qint64 kServerProfileDelayMs = 5 * 1000;

    /** @brief Forgets a link may send an hour. */
    inline constexpr int kForgetsPerLink = 600;

    /** @brief People on other servers the operator may block, in all. */
    inline constexpr int kMaxOperatorBlockedUsers = 10000;

    /** @brief A server's name as a link says it: as ServerProfile keeps its own, at most this long. */
    inline constexpr int kMaxServerNameChars = 40;

    /** @brief Largest still icon or avatar a link may carry, base64 (the avatar's GIF bound, 1 MiB, in base64). */
    inline constexpr int kMaxPictureBase64 = 4 * ((1024 * 1024 + 2) / 3);

    /**
     * @brief The largest file a member may send to a person on a linked server, in MB.
     *
     * The lower of this server's MAX_ATTACHMENT_MB, the peer's (its hello),
     * and a quarter of this server's queue (PLEXUS_QUEUE_MAX_MB / 4); 0
     * when any of them is 0.
     */
    inline int remoteFileLimitMb(int ownMb, int peerMb, qint64 queueMaxBytes) {
        const qint64 quarter = queueMaxBytes / 4 / (1024 * 1024);
        const qint64 limit = std::min<qint64>({ static_cast<qint64>(ownMb), static_cast<qint64>(peerMb), quarter });
        return static_cast<int>(std::max<qint64>(0, limit));
    }

    /** @return The largest blob for a file of @p mb: the file and what encrypting it adds, as maxAttachmentBlobBytes() reckons it. */
    inline qint64 blobLimitBytes(int mb) {
        const qint64 file = static_cast<qint64>(std::max(0, mb)) * 1024 * 1024;
        return file > 0 ? file + file / 1024 + 4096 : 0;
    }

    /** @return How many link chunks a blob of @p size bytes is pushed in. */
    inline int linkChunksFor(qint64 size) { return static_cast<int>((size + kLinkChunkBytes - 1) / kLinkChunkBytes); }

    /** @return How many stored chunks a blob of @p size bytes is kept in. */
    inline int localChunksFor(qint64 size) { return static_cast<int>((size + kLocalChunkBytes - 1) / kLocalChunkBytes); }

    /** @return The bytes of link chunk @p index of a blob of @p size. */
    inline qint64 linkChunkSize(qint64 size, int index) {
        return std::min<qint64>(kLinkChunkBytes, size - static_cast<qint64>(index) * kLinkChunkBytes);
    }

    /**
     * @brief The id a pushed file is parked under on the recipient's server, as the recipient's client also derives it.
     *
     * hex(BLAKE2b-128("SynapSYS/plexus/file/v1" || senderServerFingerprint (32 raw bytes) || fileId (16 raw bytes))).
     * Test vector: fingerprint 00 01 .. 1f, fileId f0 f1 .. ff -> fcf4e679abb16afc03d0ac570f003cf8.
     *
     * @return 32 lower-case hex digits; empty for inputs of the wrong length.
     */
    inline QString parkedFileId(const QByteArray& senderServerFingerprint, const QByteArray& fileId) {
        if (senderServerFingerprint.size() != 32 || fileId.size() != 16) return {};
        const QByteArray input = QByteArrayLiteral("SynapSYS/plexus/file/v1") + senderServerFingerprint + fileId;
        unsigned char out[16];
        crypto_generichash(out, sizeof(out), reinterpret_cast<const unsigned char*>(input.constData()),
                           static_cast<unsigned long long>(input.size()), nullptr, 0);
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(out), sizeof(out)).toHex());
    }

    /** @return The 16 raw bytes of an attachment id (32 lower-case hex digits); empty for anything else. */
    inline QByteArray fileIdOf(const QString& attachmentId) {
        if (attachmentId.size() != 32) return {};
        for (const QChar c : attachmentId)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return {};
        return QByteArray::fromHex(attachmentId.toLatin1());
    }

    // --- dm/file/v1 -------------------------------------------------------------------------------------

    /** @brief One pushed chunk of a file. */
    struct FileChunk {
        QByteArray id;           ///< The item's own id.
        QByteArray fileId;       ///< 16 raw bytes: the sender's attachment id.
        uint64_t fromUserId = 0;
        uint64_t toUserId = 0;
        int index = 0;
        int count = 0;
        qint64 size = 0;         ///< The whole blob's.
        QByteArray data;

        QByteArray toBody() const {
            const QByteArray header = bodyOf(QJsonObject{ {"id", b64(id)}, {"fileId", b64(fileId)},
                                                          {"fromUserId", QString::number(fromUserId)},
                                                          {"toUserId", QString::number(toUserId)}, {"index", index},
                                                          {"count", count}, {"size", static_cast<double>(size)} });
            QByteArray out;
            out.reserve(6 + header.size() + data.size());
            out.append(kFileMagic, 4);
            const quint16 length = qToBigEndian(static_cast<quint16>(header.size()));
            out.append(reinterpret_cast<const char*>(&length), 2);
            out.append(header);
            out.append(data);
            return out;
        }

        /**
         * @brief Reads one, strictly: the magic, a header that reads whole, sizes that agree with each other.
         * @param maxBlobBytes The largest blob this server takes from a link; larger is no chunk.
         */
        static std::optional<FileChunk> parse(const QByteArray& body, qint64 maxBlobBytes) {
            if (body.size() < 6 || body.left(4) != QByteArray(kFileMagic, 4)) return std::nullopt;
            const quint16 length = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(body.constData() + 4));
            if (length == 0 || length > kMaxFileHeaderBytes || body.size() < 6 + length) return std::nullopt;

            const auto o = objectIn(body.mid(6, length));
            if (!o || o->size() != 7) return std::nullopt;
            FileChunk c;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto fileId = idIn(o->value(QLatin1String("fileId")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            const auto size = plexus::wholeNumber(o->value(QLatin1String("size")), 1, std::max<qint64>(1, maxBlobBytes));
            const auto count = plexus::wholeNumber(o->value(QLatin1String("count")), 1, 1 << 20);
            const auto index = plexus::wholeNumber(o->value(QLatin1String("index")), 0, 1 << 20);
            if (!id || !fileId || !from || !to || !size || !count || !index || maxBlobBytes <= 0) return std::nullopt;

            c.id = *id;
            c.fileId = *fileId;
            c.fromUserId = *from;
            c.toUserId = *to;
            c.size = *size;
            c.count = static_cast<int>(*count);
            c.index = static_cast<int>(*index);
            if (c.count != linkChunksFor(c.size) || c.index >= c.count) return std::nullopt;

            c.data = body.mid(6 + length);
            if (c.data.size() != linkChunkSize(c.size, c.index)) return std::nullopt;
            return c;
        }
    };

    // --- dm/profile/v1 and srv/profile/v1 ---------------------------------------------------------------

    /**
     * @brief A display name from another server, cleaned as this server keeps its own: one line, nothing invisible,
     *        at most 32 characters, and never one that reads as everyone, here, or mixes look-alike scripts.
     * @return The cleaned name; empty when it is none or would not be taken here.
     */
    inline QString cleanRemoteDisplayName(const QString& raw) {
        QString out;
        out.reserve(std::min<qsizetype>(raw.size(), 256));
        for (const char32_t c : raw.left(256).toUcs4()) {
            const auto category = QChar::category(c);
            if (category == QChar::Other_Format) continue;
            if (c == 0x115F || c == 0x1160 || c == 0x3164 || c == 0xFFA0 || c == 0x034F || c == 0x180E) continue;
            const bool breaking = category == QChar::Other_Control || category == QChar::Separator_Line
                                  || category == QChar::Separator_Paragraph || category == QChar::Other_Surrogate
                                  || category == QChar::Other_NotAssigned || category == QChar::Other_PrivateUse;
            if (breaking) out += QLatin1Char(' ');
            else out += QString::fromUcs4(&c, 1);
        }
        out = out.simplified();
        if (out.isEmpty() || out.size() > 32) return {};

        const QString key = utils::lookAlikeKey(out);
        if (key.isEmpty() || key == QLatin1String("everyone") || key == QLatin1String("here") || utils::mixesLookAlikeScripts(out))
            return {};
        return out;
    }

    /**
     * @brief A server's name from another server: one line, nothing invisible, 2..40 characters, and never one that
     *        mixes look-alike scripts; empty otherwise.
     */
    inline QString cleanServerName(const QString& raw) {
        QString out;
        for (const char32_t c : raw.left(256).toUcs4()) {
            const auto category = QChar::category(c);
            if (category == QChar::Other_Format) continue;
            if (c == 0x115F || c == 0x1160 || c == 0x3164 || c == 0xFFA0 || c == 0x034F || c == 0x180E) continue;
            const bool breaking = category == QChar::Other_Control || category == QChar::Separator_Line
                                  || category == QChar::Separator_Paragraph || category == QChar::Other_Surrogate
                                  || category == QChar::Other_NotAssigned || category == QChar::Other_PrivateUse;
            out += breaking ? QStringLiteral(" ") : QString::fromUcs4(&c, 1);
        }
        out = out.simplified();
        if (out.size() < 2 || out.size() > kMaxServerNameChars || utils::mixesLookAlikeScripts(out)) return {};
        return out;
    }

    /**
     * @return Whether a linked server's name for itself, @p name (cleaned), reads as one of @p others: this server's own
     *         name, another linked server's name for itself, or an alias the operator gave a link. Such a name
     *         is not kept: members would see that server's badges under a name that is not its own.
     */
    inline bool imitatesServerName(const QString& name, const QStringList& others) {
        const QString key = utils::lookAlikeKey(name);
        if (key.isEmpty()) return false;
        return std::any_of(others.begin(), others.end(), [&key](const QString& other) {
            return !other.isEmpty() && utils::lookAlikeKey(other) == key;
        });
    }

    /** @brief dm/profile/v1: a member of the sending server, for the people on this one it talks with. */
    struct ProfileItem {
        QByteArray id;
        uint64_t fromUserId = 0;
        QList<uint64_t> toUserIds;
        QString username;
        QString displayName;   ///< As sent; cleanRemoteDisplayName() before it is kept.
        QString avatar;        ///< Base64, as sent; rebuilt before it is kept. Empty for none.
        QString bio;           ///< profile/v1 only, for one who shares it: as sent, cleaned as a bio before it is kept.
        QString customStatus;  ///< profile/v1 only, likewise: cleaned as a status before it is kept.
        QString banner;        ///< profile/v1 only, likewise: base64, rebuilt as a banner before it is kept.

        QByteArray toBody() const {
            QJsonArray to;
            for (const uint64_t u : toUserIds) to.append(QString::number(u));
            QJsonObject o{ {"id", b64(id)}, {"fromUserId", QString::number(fromUserId)}, {"toUserIds", to}, {"username", username},
                           {"displayName", displayName} };
            for (const auto& [key, value] : { std::pair{ "avatar", &avatar }, std::pair{ "bio", &bio }, std::pair{ "customStatus", &customStatus },
                                              std::pair{ "banner", &banner } })
                if (!value->isEmpty()) o.insert(QLatin1String(key), *value);
            return bodyOf(o);
        }

        static std::optional<ProfileItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            ProfileItem p;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const QJsonValue to = o->value(QLatin1String("toUserIds"));
            const QJsonValue name = o->value(QLatin1String("username"));
            const QJsonValue shown = o->value(QLatin1String("displayName"));
            if (!id || !from || !to.isArray() || !name.isString() || !shown.isString()) return std::nullopt;

            p.username = name.toString();
            p.displayName = shown.toString();
            if (!isLookupName(p.username) || p.displayName.size() > 256) return std::nullopt;

            const QJsonArray ids = to.toArray();
            if (ids.isEmpty() || ids.size() > kMaxNamedUsers) return std::nullopt;
            QSet<uint64_t> seen;
            for (const QJsonValue& v : ids) {
                const auto u = userIdIn(v);
                if (!u) return std::nullopt;
                if (!seen.contains(*u)) p.toUserIds.append(*u);
                seen.insert(*u);
            }

            const auto take = [&o](const char* key, qsizetype most, QString& into) {
                const QJsonValue v = o->value(QLatin1String(key));
                if (v.isUndefined()) return true;
                if (!v.isString() || v.toString().isEmpty() || v.toString().size() > most) return false;
                into = v.toString();
                return true;
            };
            if (!take("avatar", kMaxPictureBase64, p.avatar) || !take("bio", model::User::kBioMaxLength, p.bio)
                || !take("customStatus", model::User::kStatusMaxLength, p.customStatus) || !take("banner", kMaxPictureBase64, p.banner))
                return std::nullopt;
            p.id = *id;
            p.fromUserId = *from;
            return p;
        }

        /** @return What the sending server compares to tell an unchanged profile: BLAKE2b-256 of its fields (@p extras: bio, status, banner). */
        static QByteArray hashOf(const QString& username, const QString& displayName, const QString& avatarHash, const QString& extras = {}) {
            QByteArray input = username.toUtf8() + '\n' + displayName.toUtf8() + '\n' + avatarHash.toLatin1();
            if (!extras.isEmpty()) input += '\n' + extras.toUtf8();
            QByteArray out(crypto_generichash_BYTES, '\0');
            crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), static_cast<size_t>(out.size()),
                               reinterpret_cast<const unsigned char*>(input.constData()), static_cast<unsigned long long>(input.size()),
                               nullptr, 0);
            return out;
        }
    };

    /** @brief srv/profile/v1: the sending server's own name and still icon. */
    struct ServerProfileItem {
        QByteArray id;
        QString name;
        QString icon;   ///< Base64 of a PNG, as sent; rebuilt before it is kept. Empty for none.

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"name", name} };
            if (!icon.isEmpty()) o.insert(QStringLiteral("icon"), icon);
            return bodyOf(o);
        }

        static std::optional<ServerProfileItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            ServerProfileItem s;
            const auto id = idIn(o->value(QLatin1String("id")));
            const QJsonValue name = o->value(QLatin1String("name"));
            if (!id || !name.isString() || name.toString().size() > 256) return std::nullopt;
            const QJsonValue icon = o->value(QLatin1String("icon"));
            if (!icon.isUndefined()) {
                if (!icon.isString() || icon.toString().isEmpty() || icon.toString().size() > kMaxPictureBase64) return std::nullopt;
                s.icon = icon.toString();
            }
            s.id = *id;
            s.name = name.toString();
            return s;
        }
    };

    // --- dm/forget/v1 -----------------------------------------------------------------------------------

    /** @brief dm/forget/v1: an account on the sending server is gone; the receiver forgets what it kept of it. */
    struct ForgetItem {
        QByteArray id;
        uint64_t userId = 0;

        QByteArray toBody() const { return bodyOf(QJsonObject{ {"id", b64(id)}, {"userId", QString::number(userId)} }); }

        static std::optional<ForgetItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto user = userIdIn(o->value(QLatin1String("userId")));
            if (!id || !user) return std::nullopt;
            return ForgetItem{ *id, *user };
        }
    };

    // --- The gate ---------------------------------------------------------------------------------------

    /** @brief Whether a profile may be shown to, or kept for, a member with this pair: one it began or accepted. */
    inline bool profileShown(const PairRow& row) { return row.exists && (row.accepted || row.requestedByLocal); }

    /** @brief Whether one more block fits: local and remote blocks share one cap (BlockSet::kMaxPerUser). */
    inline bool blockFits(int localBlocks, int remoteBlocks, int cap) { return localBlocks + remoteBlocks < cap; }

    /**
     * @brief Whether a pushed file may be parked: a conversation the member accepted, no block either way, and a member
     *        who collects it (online, or keeps a mailbox).
     */
    inline bool fileParked(const PairRow& row, bool blockedByMember, bool blockedByOperator, bool online, bool mailboxOn) {
        return row.exists && row.accepted && !blockedByMember && !blockedByOperator && (online || mailboxOn);
    }

}
