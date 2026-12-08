#include "src/handlers/chat/AttachmentHandler.h"
#include "src/channels/MessageController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/MediaAlbums.h"
#include "src/services/export/ExportDownloads.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/utils/dotenv.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QScopeGuard>
#include <algorithm>
#include <mutex>
#include <sodium/randombytes.h>

namespace synapsys::controller {

namespace {
    /** @brief Most uploads one connection may have arriving at once. */
    constexpr int kMaxConcurrentUploads = 4;

    /** @brief Most uploads one user may have waiting, unsent or uncollected. */
    constexpr int kMaxPendingPerUser = 60;

    /** @brief Most DM files parked for one recipient. */
    constexpr int kMaxParkedPerRecipient = 200;

    /** @brief Of those, most from one sender: a fifth, so one partner cannot block everyone else's files. */
    constexpr int kMaxParkedPerSender = 40;

    /** @brief Bytes one user may have announced and not finished, across connections: two full-size files. */
    qint64 maxAnnouncedPerUser() { return 2 * synapsys::controller::maxAttachmentBlobBytes() + kAttachmentChunkBytes; }

    /** @brief How long a reflex file a connection was let fetch stays let, and how many it remembers. */
    constexpr qint64 kReflexAllowedMs = 30 * 1000;
    constexpr int kRememberedReflexFiles = 64;
    constexpr qint64 kPageAllowedMs = 10 * 1000;
    constexpr int kRememberedPageFiles = 64;

    /** @brief How long an upload may go without a chunk before it is dropped. */
    constexpr qint64 kUploadIdleMs = 120 * 1000;

    /** @brief How long a channel upload waits for the message that will name it. */
    constexpr qint64 kUnsentLifetimeSecs = 60 * 60;

    /** @brief How long a DM file waits for its recipient. */
    constexpr qint64 kParkedLifetimeSecs = services::kDmFileLifetimeSecs;

    /** @brief How long an unfinished upload's chunks last on their own, for those left when the server stopped. */
    constexpr qint64 kIncompleteLifetimeSecs = 24ll * 60 * 60;

    QString randomId() {
        unsigned char raw[16];
        randombytes_buf(raw, sizeof(raw));
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(raw), sizeof(raw)).toHex());
    }

    int chunkCountFor(qint64 size) {
        return static_cast<int>((size + kAttachmentChunkBytes - 1) / kAttachmentChunkBytes);
    }

    qint64 chunkSizeAt(qint64 size, int index) {
        const qint64 start = static_cast<qint64>(index) * kAttachmentChunkBytes;
        return std::min<qint64>(kAttachmentChunkBytes, size - start);
    }
}

qint64 maxAttachmentFileBytes() {
    static const qint64 bytes = [] {
        const int mb = std::clamp(dotenv::config.get<int>("MAX_ATTACHMENT_MB", kDefaultMaxAttachmentMb),
                                  1, kMaxAttachmentMbCeiling);
        return static_cast<qint64>(mb) * 1024 * 1024;
    }();
    return bytes;
}

qint64 maxAttachmentBlobBytes() {
    const qint64 file = maxAttachmentFileBytes();
    return file + file / 1024 + 4096;
}

qint64 maxAttachmentStorageBytes() {
    static const qint64 bytes = [] {
        const int mb = std::clamp(dotenv::config.get<int>("MAX_ATTACHMENT_STORAGE_MB", kDefaultMaxAttachmentStorageMb),
                                  1, 1024 * 1024);
        return static_cast<qint64>(mb) * 1024 * 1024;
    }();
    return bytes;
}

QHash<uint64_t, qint64> AttachmentHandler::announcedByUser_;
std::mutex AttachmentHandler::announcedMutex_;

AttachmentHandler::~AttachmentHandler() {
    // Nothing may escape a destructor, or an unreachable database ends the process; the chunks expire anyway.
    try {
        const QStringList unfinished = uploads_.keys();
        for (const QString& id : unfinished) abandon(id);
    } catch (const std::exception&) {
    }
}

qint64 AttachmentHandler::adjustAnnounced(uint64_t owner, qint64 delta) {
    std::lock_guard<std::mutex> lock(announcedMutex_);
    qint64& total = announcedByUser_[owner];
    total = std::max<qint64>(0, total + delta);
    const qint64 now = total;
    if (now == 0) announcedByUser_.remove(owner);
    return now;
}

void AttachmentHandler::expireIdle() {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QStringList stale;
    for (auto it = uploads_.cbegin(); it != uploads_.cend(); ++it)
        if (now - it->lastChunkMs > kUploadIdleMs) stale << it.key();
    for (const QString& id : stale) abandon(id);
}

bool AttachmentHandler::isAttachmentId(const QString& id) {
    static const QRegularExpression re(QStringLiteral("\\A[0-9a-f]{32}\\z"));
    return re.match(id).hasMatch();
}

bool AttachmentHandler::isOnline(uint64_t userId) {
    std::lock_guard<std::mutex> lock(ctx.state.mutex);
    for (const auto& c : ctx.state.clients) {
        // Invisible shows as offline here too, or this answer would give it away.
        if (static_cast<uint64_t>(c.user.userId()) == userId && c.user.presence() != model::Presence::Invisible) return true;
    }
    return false;
}

void AttachmentHandler::abandon(const QString& id) {
    auto it = uploads_.find(id);
    if (it == uploads_.end()) return;
    const bool anyStored = it->received > 0;
    adjustAnnounced(it->owner, -it->size);
    if (it->hubReserved && ctx.plexusHubs) ctx.plexusHubs->uploadEnded(it->hub, it->size);
    uploads_.erase(it);
    if (anyStored) ctx.messageController.attachments().discard(id);
}

void AttachmentHandler::handleBegin(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString ref = r.body["ref"].toString().left(64);
    r.echo("ref", ref);

    const qint64 size = r.body["size"].toInteger(0);
    const QString scope = r.body["scope"].toString();
    const bool hub = scope == QLatin1String("hub");
    if (size <= 0 || (scope != QLatin1String("channel") && scope != QLatin1String("dm") && !hub)) return r.fail(ErrorCode::InvalidFormat);
    if (!hub && size > maxAttachmentBlobBytes()) return r.fail(ErrorCode::AttachmentTooLarge);

    // A hub's file: the hub's checks first, so the answer names the hub's reason.
    const uint64_t userId = r.userId;
    services::PlexusHubs::UploadCheck hubCheck;
    QString hubId, hubHost;
    if (hub) {
        const QJsonValue hostValue = r.body.value(QLatin1String("hostFp"));
        hubHost = hostValue.isString() ? hostValue.toString().toLower() : QString();
        hubId = r.body.value(QLatin1String("hub")).toString();
        if ((!hostValue.isUndefined() && !hostValue.isNull() && !hostValue.isString())
            || (!hubHost.isEmpty() && !services::plexushub::isFp(hubHost)) || !services::plexushub::isId(hubId))
            return r.fail(ErrorCode::InvalidFormat);
        if (!ctx.plexusHubs || !ctx.plexusHubs->ready()) return r.fail(ErrorCode::ServerError);
        hubCheck = ctx.plexusHubs->uploadAllowed(userId, hubHost, hubId, size);
        if (!hubCheck.error.isEmpty()) return r.fail(hubCheck.error);
    }

    // Room a hub hosted here kept is given back if refused below, else when the upload ends.
    const bool hubReserved = hub && hubCheck.linkId == 0;
    auto unreserve = qScopeGuard([&] {
        if (hubReserved) ctx.plexusHubs->uploadEnded(hubId, size);
    });

    const QString limiterKey = QString::number(userId);
    if (!ctx.services.limiters[app::Limit::Upload].isAllowed(limiterKey)) return r.fail(ErrorCode::RateLimited);
    ctx.services.limiters[app::Limit::Upload].recordFailure(limiterKey);   // every upload counts toward the window

    expireIdle();
    if (uploads_.size() >= kMaxConcurrentUploads) return r.fail(ErrorCode::TooManyUploads);
    if (ctx.messageController.attachments().pendingCountForOwner(userId) >= kMaxPendingPerUser)
        return r.fail(ErrorCode::TooManyUploads);
    if (ctx.messageController.attachments().bytesStoredForOwner(userId) + size > maxAttachmentStorageBytes())
        return r.fail(ErrorCode::StorageQuota);

    Upload upload;
    upload.owner = userId;
    upload.size = size;
    upload.chunkCount = chunkCountFor(size);
    upload.lastChunkMs = QDateTime::currentMSecsSinceEpoch();

    if (hub) {
        upload.hub = hubId;
        upload.toLinkId = hubCheck.linkId;
        upload.hubReserved = hubReserved;
        upload.hash = std::make_shared<crypto_generichash_state>();
        crypto_generichash_init(upload.hash.get(), nullptr, 0, 32);
    } else if (scope == QLatin1String("dm") && r.body.contains(QLatin1String("toServer"))) {
        if (!beginRemote(r, upload)) return;
    } else if (scope == QLatin1String("dm")) {
        const uint64_t to = json::idFrom(r.body["toUserId"]);
        if (to == 0 || to == userId) return r.fail(ErrorCode::InvalidUserId);

        // A DM's text conditions: a file nobody could collect is never taken.
        if (!ctx.userDatabase.dmSessionAccepted(userId, to)) return r.fail(ErrorCode::NoDmSession);

        // Blocks either way round too: the session stays accepted after a block, and such a file could never be named.
        if (const auto refusal = blockRefusal(ctx, userId, to)) return r.fail(*refusal);
        if (!isOnline(to) && !ctx.userDatabase.getDmMailboxPreference(to))
            return r.fail(ErrorCode::RecipientOfflineNoMailbox);
        if (ctx.messageController.attachments().parkedCountForRecipient(to) >= kMaxParkedPerRecipient
            || ctx.messageController.attachments().parkedCountForRecipient(to, userId) >= kMaxParkedPerSender)
            return r.fail(ErrorCode::MailboxFull);

        // Fetched by each device the message's keys reach: the recipient's and the sender's others. The sender's
        // device must be on its list now: one removed since it said hello uploads nothing.
        if (r.client.deviceState != model::DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);
        const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(userId, true);
        if (!ours.found || !ours.devices.contains(r.client.deviceId)) return r.fail(ErrorCode::DeviceNotLinked);

        const UserDatabase::DeviceList theirs = ctx.userDatabase.deviceList(to, true);
        if (theirs.reachable.isEmpty()) return r.fail(ErrorCode::NoDevices);
        QStringList fetchers;
        for (const QString& d : theirs.reachable) fetchers << QString::number(to) + QLatin1Char(':') + d;
        for (const QString& d : ours.reachable)
            if (d != r.client.deviceId) fetchers << QString::number(userId) + QLatin1Char(':') + d;

        upload.dm = true;
        upload.recipient = to;
        upload.ownerDevice = r.client.deviceId;
        upload.devices = fetchers;
    }

    // Bounds the promise; an unfed upload costs nothing, since chunks go straight to the database.
    if (adjustAnnounced(userId, size) > maxAnnouncedPerUser()) {
        adjustAnnounced(userId, -size);
        return r.fail(ErrorCode::TooManyUploads);
    }

    const QString id = randomId();
    uploads_.insert(id, upload);
    unreserve.dismiss();

    r.ok({
        {"ref", ref},
        {"attachmentId", id},
        {"chunkSize", kAttachmentChunkBytes},
        {"chunkCount", upload.chunkCount}
    });
}

bool AttachmentHandler::beginRemote(ClientRequest& r, Upload& upload) {
    const uint64_t userId = r.userId;
    const auto server = services::plexusdm::serverIn(r.body.value(QLatin1String("toServer")));
    const auto to = services::plexusdm::userIdIn(r.body.value(QLatin1String("toUserId")));
    if (!server || !to) {
        r.fail(ErrorCode::InvalidUserId);
        return false;
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        r.fail(ErrorCode::NotLinked);
        return false;
    }

    // From a device on the account's list now, as for a local DM file.
    if (r.client.deviceState != model::DeviceState::Linked) {
        r.fail(ErrorCode::DeviceNotLinked);
        return false;
    }
    const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(userId, true);
    if (!ours.found || !ours.devices.contains(r.client.deviceId)) {
        r.fail(ErrorCode::DeviceNotLinked);
        return false;
    }

    // Conversation, blocks and limit are the link service's to decide.
    const QString error = ctx.plexusDm->fileAllowed(*route, userId, *to, upload.size);
    if (!error.isEmpty()) {
        r.fail(error);
        return false;
    }

    // Fetched here by the sender's other devices; the person there gets the copy pushed to their server.
    QStringList fetchers;
    for (const QString& d : ours.reachable)
        if (d != r.client.deviceId) fetchers << QString::number(userId) + QLatin1Char(':') + d;

    upload.dm = true;
    upload.recipient = 0;
    upload.ownerDevice = r.client.deviceId;
    upload.devices = fetchers;
    upload.toLinkId = route->linkId;
    upload.toRemoteUser = *to;
    return true;
}

void AttachmentHandler::handleChunk(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString id = r.echoed("attachmentId");
    const int index = r.body["index"].toInt(-1);

    // Per account; the refusal names the attachment.
    const QString budgetKey = QString::number(r.userId);
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Transfer];
    if (!limiter.take(budgetKey)) return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)}});

    expireIdle();
    auto it = uploads_.find(id);
    if (it == uploads_.end()) return r.fail(ErrorCode::NotFound);

    const QByteArray data = QByteArray::fromBase64(r.body["data"].toString().toLatin1());
    if (index != it->received || data.size() != chunkSizeAt(it->size, index)) {
        abandon(id);
        return r.fail(ErrorCode::BadChunk);
    }

    // Straight to the database: memory holds one chunk, whatever the file's size.
    const QDateTime orphanedAt = QDateTime::currentDateTimeUtc().addSecs(kIncompleteLifetimeSecs);
    if (!ctx.messageController.attachments().putChunk(id, index, data, orphanedAt)) {
        ++it->received;   // so abandon() knows there may be chunks to delete
        abandon(id);
        return r.fail(ErrorCode::ServerError);
    }
    ++it->received;
    it->lastChunkMs = QDateTime::currentMSecsSinceEpoch();
    if (it->hash)
        crypto_generichash_update(it->hash.get(), reinterpret_cast<const unsigned char*>(data.constData()), static_cast<unsigned long long>(data.size()));

    if (it->received < it->chunkCount) {
        r.ok({{"attachmentId", id}, {"index", index}});
        return;
    }

    services::AttachmentRecord record;
    record.id = id;
    record.owner = r.userId;
    record.dm = it->dm;
    record.recipient = it->recipient;
    record.ownerDevice = it->ownerDevice;
    record.devices = it->devices;
    record.size = it->size;
    record.chunkCount = it->chunkCount;
    record.toLinkId = it->toLinkId;
    record.toRemoteUser = it->toRemoteUser;
    // One for a linked server's person waits for its message like a channel upload; once pushed it lives as a DM file.
    record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(it->dm && it->toLinkId == 0 ? kParkedLifetimeSecs : kUnsentLifetimeSecs);

    // A hub's file keeps its hash for the act naming it, and on the host its author.
    if (!it->hub.isEmpty() && it->hash) {
        unsigned char digest[32];
        crypto_generichash_final(it->hash.get(), digest, sizeof(digest));
        record.hub = it->hub;
        record.hash = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(digest), sizeof(digest)).toHex());
        if (it->toLinkId == 0) {
            record.hubFp = ctx.plexusHubs ? ctx.plexusHubs->ownFingerprint() : QString();
            record.hubUser = record.owner;
        }
    }

    // Done either way; finish() deletes the chunks if it fails.
    adjustAnnounced(it->owner, -it->size);
    const bool hubReserved = it->hubReserved;
    const QString hubId = it->hub;
    const qint64 hubSize = it->size;
    uploads_.erase(it);

    const bool finished = ctx.messageController.attachments().finish(record);
    // The hub's kept room goes back: the stored record counts it now.
    if (hubReserved && ctx.plexusHubs) ctx.plexusHubs->uploadEnded(hubId, hubSize);
    if (!finished) return r.fail(ErrorCode::ServerError);
    r.ok({{"attachmentId", id}, {"index", index}, {"stored", true}});
}

void AttachmentHandler::handleFetch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // One answer for missing and forbidden alike, so an id cannot be probed.
    const QString id = r.echoed("attachmentId");
    const int index = r.body["index"].toInt(-1);

    // Per account; the refusal names the chunk.
    const QString budgetKey = QString::number(r.userId);
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Transfer];
    if (!limiter.take(budgetKey))
        return r.fail(ErrorCode::RateLimited, {{"index", index}, {"retryAfterSeconds", limiter.secondsUntilUnlocked(budgetKey)}});

    if (!isAttachmentId(id)) return r.fail(ErrorCode::NotFound);

    if (r.body.contains(QLatin1String("hub"))) return fetchHubFile(r);

    // The asker's own data export, by the id its answer gave.
    if (ctx.exports)
        if (const QJsonObject chunk = ctx.exports->chunk(r.userId, id, index); !chunk.isEmpty()) return r.ok(chunk);

    const auto record = ctx.messageController.attachments().find(id);
    if (!record || index < 0 || index >= record->chunkCount) return r.fail(ErrorCode::NotFound);

    const uint64_t userId = r.userId;
    bool allowed = false;
    if (record->dm) {
        // A device it was sent to; for a file from before devices, its recipient; and any linked device whose
        // account's sync log keeps it, even one linked since.
        allowed = record->devices.isEmpty()
                ? record->recipient == userId
                : r.client.deviceState == model::DeviceState::Linked
                  && record->devices.contains(QString::number(userId) + QLatin1Char(':') + r.client.deviceId);
        if (!allowed && r.client.deviceState == model::DeviceState::Linked && record->syncPins.contains(userId))
            allowed = record->owner == userId || record->recipient == userId;
    } else if (!record->hub.isEmpty()) {
        // A hub's file only through the hub, whoever uploaded it.
        allowed = false;
    } else if (record->owner == userId) {
        allowed = true;
    } else if (record->reflexId != 0) {
        // A reflex's: for reflex managers and wherever one of its posts went; decided once per short while.
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        allowed = reflexAllowed_.value(id, 0) > now;
        if (!allowed) allowed = model::hasPermission(ctx.roles.serverPermissions(userId), model::ManageReflexes);
        if (!allowed) {
            const QVector<uint64_t> shownIn = ctx.messageController.attachments().channelsShowing(id);
            allowed = std::any_of(shownIn.cbegin(), shownIn.cend(),
                                  [&](uint64_t channel) { return ctx.channels.canView(userId, channel); })
                   || ctx.messageController.attachments().isGrantedTo(id, userId);
        }
        if (allowed && reflexAllowed_.value(id, 0) <= now) {
            if (reflexAllowed_.size() >= kRememberedReflexFiles) reflexAllowed_.clear();
            reflexAllowed_.insert(id, now + kReflexAllowedMs);
        }
    } else if (record->albumId != 0) {
        // An album's cover goes wherever its album is seen.
        const auto album = ctx.mediaAlbums ? ctx.mediaAlbums->album(record->albumId) : std::nullopt;
        allowed = album && ctx.channels.canView(userId, album->channelId);
    } else if (record->messageId != 0) {
        // A channel file goes only where its message's or page's channel goes.
        uint64_t channel = ctx.messages.getChannelIdForMessage(QString::number(record->messageId)).toULongLong();
        const bool onPage = channel == 0;
        if (onPage) channel = ctx.messages.docPageChannel(record->messageId);

        allowed = channel != 0 && ctx.channels.canView(userId, channel);

        // A page's file only for its readers; checked once per short while, not per chunk.
        if (allowed && onPage) {
            const qint64 now = QDateTime::currentMSecsSinceEpoch();
            allowed = pageAllowed_.value(id, 0) > now;
            if (!allowed) {
                allowed = ctx.messageController.docRights(channel, userId, ctx.messageController.docPages(channel, false))
                              .value(record->messageId).read;
                if (allowed) {
                    if (pageAllowed_.size() >= kRememberedPageFiles) pageAllowed_.clear();
                    pageAllowed_.insert(id, now + kPageAllowedMs);
                }
            }
        }
    }
    if (!allowed) return r.fail(ErrorCode::NotFound);

    const QByteArray data = ctx.messageController.attachments().chunk(id, index);
    if (data.isEmpty()) return r.fail(ErrorCode::NotFound);

    r.ok({
        {"attachmentId", id},
        {"index", index},
        {"chunkCount", record->chunkCount},
        {"size", record->size},
        {"data", QString::fromLatin1(data.toBase64())}
    });
}

void AttachmentHandler::handleRelease(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString id = r.body["attachmentId"].toString();
    if (!isAttachmentId(id)) return;
    if (ctx.exports && ctx.exports->release(r.userId, id)) return;

    if (uploads_.contains(id)) {
        abandon(id);
        return;
    }

    const auto record = ctx.messageController.attachments().find(id);
    if (!record) return;

    const uint64_t userId = r.userId;

    // A DM file: withdrawn by its sending device, else kept until every device it went to has it; one from before
    // devices goes on its recipient's or sender's release. One a sync log keeps stays.
    if (record->dm) {
        const QString me = QString::number(userId) + QLatin1Char(':') + r.client.deviceId;
        const bool sender = record->owner == userId && (record->ownerDevice.isEmpty() || record->ownerDevice == r.client.deviceId);
        if (sender || (record->devices.isEmpty() && record->recipient == userId))
            ctx.messageController.attachments().removeUnlessPinned(id);
        else if (!r.client.deviceId.isEmpty() && record->devices.contains(me))
            ctx.messageController.attachments().releaseByDevice(id, me);
        return;
    }

    // A hub's file on a post goes only with the post; else by its uploader.
    if (!record->hub.isEmpty() && !record->hubPost.isEmpty()) return;

    // Never a reflex's: an editor closed after saving lets go of files the reflex now keeps.
    if (record->owner == userId && record->messageId == 0 && record->reflexId == 0)
        ctx.messageController.attachments().remove(id);
}

void AttachmentHandler::fetchHubFile(ClientRequest& r) {
    const QString id = r.body.value(QLatin1String("attachmentId")).toString();
    const int index = r.body.value(QLatin1String("index")).toInt(-1);
    const QJsonValue hostValue = r.body.value(QLatin1String("hostFp"));
    const QString hostFp = hostValue.isString() ? hostValue.toString().toLower() : QString();
    const QString hub = r.body.value(QLatin1String("hub")).toString();
    if ((!hostValue.isUndefined() && !hostValue.isNull() && !hostValue.isString()) || (!hostFp.isEmpty() && !services::plexushub::isFp(hostFp))
        || !services::plexushub::isId(hub) || index < 0 || !ctx.plexusHubs || !ctx.plexusHubs->ready())
        return r.fail(ErrorCode::NotFound, {{"index", index}, {"hostFp", hostFp}, {"hub", hub.left(32)}});

    // Answered on the asking connection once the host's pieces are in; a closed one gets nothing.
    std::weak_ptr<model::ClientChannel> weak;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.channels.find(r.socket);
        if (it != ctx.state.channels.end()) weak = it->second;
    }
    ctx.plexusHubs->fetchFile(r.userId, hostFp, hub, id, index,
                              [weak](quint8 status, const QJsonObject& payload) {
        const auto channel = weak.lock();
        if (channel && channel->usable()) channel->layer->sendSecure(channel->socket(), Magic::AttachFetchResponse, status, payload);
    });
}

}
