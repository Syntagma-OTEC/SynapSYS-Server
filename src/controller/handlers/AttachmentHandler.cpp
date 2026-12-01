#include "src/controller/handlers/AttachmentHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/MediaAlbums.h"
#include "src/services/PlexusDm.h"
#include "src/services/PlexusHubs.h"
#include "src/utils/dotenv.h"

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

    /**
     * @brief Most one user may have announced and not finished, across connections.
     *
     * Two full-size files at once. What is bounded here is a promise: an
     * upload that is begun and never fed costs nothing until it is fed, but
     * a user could begin many, and this is how many.
     */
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

    /**
     * @brief How long the chunks of an unfinished upload last on their own.
     *
     * Only for chunks nothing else will delete: those of an upload in
     * progress when the server stopped.
     */
    constexpr qint64 kIncompleteLifetimeSecs = 24ll * 60 * 60;

    QJsonObject parse(const std::string& message) {
        const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
        return doc.isObject() ? doc.object() : QJsonObject();
    }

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

AttachmentHandler::AttachmentHandler(ServerContext& context)
    : ctx(context) {}

AttachmentHandler::~AttachmentHandler() {
    // Nothing may escape a destructor: a database out of reach at this
    // moment would end the process. The chunks expire on their own.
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
        // Invisible shows as not connected, to the sender's question as to
        // everyone else's: this answer would otherwise give it away.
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

void AttachmentHandler::handleBegin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ATTACH_BEGIN_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString ref = obj["ref"].toString().left(64);
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_BEGIN_RESPONSE, 1, {{"ref", ref}, {"error", code}});
    };

    const qint64 size = obj["size"].toInteger(0);
    const QString scope = obj["scope"].toString();
    const bool hub = scope == QLatin1String("hub");
    if (size <= 0 || (scope != QLatin1String("channel") && scope != QLatin1String("dm") && !hub)) return refuse("INVALID_FORMAT");
    if (!hub && size > maxAttachmentBlobBytes()) return refuse("ATTACHMENT_TOO_LARGE");

    // A hub's file: the hub's say first (member, cap, what the hub may hold), so the answer names the hub's reason.
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    services::PlexusHubs::UploadCheck hubCheck;
    QString hubId, hubHost;
    if (hub) {
        const QJsonValue hostValue = obj.value(QLatin1String("hostFp"));
        hubHost = hostValue.isString() ? hostValue.toString().toLower() : QString();
        hubId = obj.value(QLatin1String("hub")).toString();
        if ((!hostValue.isUndefined() && !hostValue.isNull() && !hostValue.isString())
            || (!hubHost.isEmpty() && !services::plexushub::isFp(hubHost)) || !services::plexushub::isId(hubId))
            return refuse("INVALID_FORMAT");
        if (!ctx.plexusHubs || !ctx.plexusHubs->ready()) return refuse("SERVER_ERROR");
        hubCheck = ctx.plexusHubs->uploadAllowed(userId, hubHost, hubId, size);
        if (!hubCheck.error.isEmpty()) {
            static thread_local QByteArray why;
            why = hubCheck.error.toLatin1();
            return refuse(why.constData());
        }
    }

    // A hub hosted here kept room for this upload: given back if it is refused below; else when it ends.
    const bool hubReserved = hub && hubCheck.linkId == 0;
    auto unreserve = qScopeGuard([&] {
        if (hubReserved) ctx.plexusHubs->uploadEnded(hubId, size);
    });

    const QString limiterKey = QString::number(userId);
    if (!ctx.services.uploadLimiter.isAllowed(limiterKey)) return refuse("RATE_LIMITED");
    ctx.services.uploadLimiter.recordFailure(limiterKey);   // every upload counts toward the window

    expireIdle();
    if (uploads_.size() >= kMaxConcurrentUploads) return refuse("TOO_MANY_UPLOADS");
    if (ctx.messageController.attachments().pendingCountForOwner(userId) >= kMaxPendingPerUser)
        return refuse("TOO_MANY_UPLOADS");
    if (ctx.messageController.attachments().bytesStoredForOwner(userId) + size > maxAttachmentStorageBytes())
        return refuse("STORAGE_QUOTA");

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
    } else if (scope == QLatin1String("dm") && obj.contains(QLatin1String("toServer"))) {
        const char* code = nullptr;
        if (!beginRemote(obj, client, upload, &code)) return refuse(code);
    } else if (scope == QLatin1String("dm")) {
        bool ok = false;
        const uint64_t to = obj["toUserId"].toString().toULongLong(&ok);
        if (!ok || to == 0 || to == userId) return refuse("INVALID_USER_ID");

        // The same conditions a DM's text meets: a file nobody could ever
        // collect should not be taken in the first place.
        if (!ctx.userDatabase.dmSessionAccepted(userId, to)) return refuse("NO_DM_SESSION");

        // As a DM's text is refused, either way round: the session stays
        // accepted after a block, and a file parked for someone who blocked
        // the sender could never be named by a message.
        switch (ctx.services.blocks.between(userId, to)) {
            case services::BlockList::Between::First:  return refuse("BLOCKED_BY_YOU");
            case services::BlockList::Between::Second: return refuse("BLOCKED");
            case services::BlockList::Between::None:   break;
        }
        if (!isOnline(to) && !ctx.userDatabase.getDmMailboxPreference(to))
            return refuse("RECIPIENT_OFFLINE_NO_MAILBOX");
        if (ctx.messageController.attachments().parkedCountForRecipient(to) >= kMaxParkedPerRecipient
            || ctx.messageController.attachments().parkedCountForRecipient(to, userId) >= kMaxParkedPerSender)
            return refuse("MAILBOX_FULL");

        // Fetched by each device that can read the message naming it, as the
        // message's keys reach them: the recipient's, and the sender's others.
        // The sender's device as its list has it now: one removed since it said hello uploads nothing.
        if (client.deviceState != model::DeviceState::Linked) return refuse("DEVICE_NOT_LINKED");
        const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(userId, true);
        if (!ours.found || !ours.devices.contains(client.deviceId)) return refuse("DEVICE_NOT_LINKED");

        const UserDatabase::DeviceList theirs = ctx.userDatabase.deviceList(to, true);
        if (theirs.reachable.isEmpty()) return refuse("NO_DEVICES");
        QStringList fetchers;
        for (const QString& d : theirs.reachable) fetchers << QString::number(to) + QLatin1Char(':') + d;
        for (const QString& d : ours.reachable)
            if (d != client.deviceId) fetchers << QString::number(userId) + QLatin1Char(':') + d;

        upload.dm = true;
        upload.recipient = to;
        upload.ownerDevice = client.deviceId;
        upload.devices = fetchers;
    }

    // The user's promise is bounded here; an upload begun and never fed
    // costs nothing, since chunks go to the database as they arrive.
    if (adjustAnnounced(userId, size) > maxAnnouncedPerUser()) {
        adjustAnnounced(userId, -size);
        return refuse("TOO_MANY_UPLOADS");
    }

    const QString id = randomId();
    uploads_.insert(id, upload);
    unreserve.dismiss();

    secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_BEGIN_RESPONSE, 0, {
        {"ref", ref},
        {"attachmentId", id},
        {"chunkSize", kAttachmentChunkBytes},
        {"chunkCount", upload.chunkCount}
    });
}

bool AttachmentHandler::beginRemote(const QJsonObject& obj, Client& client, Upload& upload, const char** code) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto server = services::plexusdm::serverIn(obj.value(QLatin1String("toServer")));
    const auto to = services::plexusdm::userIdIn(obj.value(QLatin1String("toUserId")));
    if (!server || !to) {
        *code = "INVALID_USER_ID";
        return false;
    }

    const auto route = ctx.plexusDm ? ctx.plexusDm->route(*server) : std::nullopt;
    if (!route) {
        *code = "NOT_LINKED";
        return false;
    }

    // From a device the account's list holds now, as a local DM file.
    if (client.deviceState != model::DeviceState::Linked) {
        *code = "DEVICE_NOT_LINKED";
        return false;
    }
    const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(userId, true);
    if (!ours.found || !ours.devices.contains(client.deviceId)) {
        *code = "DEVICE_NOT_LINKED";
        return false;
    }

    // The conversation, the blocks and the limit are the link service's to say.
    static thread_local QByteArray error;
    error = ctx.plexusDm->fileAllowed(*route, userId, *to, upload.size).toLatin1();
    if (!error.isEmpty()) {
        *code = error.constData();
        return false;
    }

    // Fetched here by the sender's other devices; the person there gets the copy pushed to their server.
    QStringList fetchers;
    for (const QString& d : ours.reachable)
        if (d != client.deviceId) fetchers << QString::number(userId) + QLatin1Char(':') + d;

    upload.dm = true;
    upload.recipient = 0;
    upload.ownerDevice = client.deviceId;
    upload.devices = fetchers;
    upload.toLinkId = route->linkId;
    upload.toRemoteUser = *to;
    return true;
}

void AttachmentHandler::handleChunk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ATTACH_CHUNK_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString id = obj["attachmentId"].toString();
    const int index = obj["index"].toInt(-1);
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 1, {{"attachmentId", id}, {"error", code}});
    };

    // Per account, and answered with the attachment it was for.
    const QString budgetKey = QString::number(client.user.userId());
    if (!ctx.services.transferLimiter.isAllowed(budgetKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 1,
            {{"attachmentId", id}, {"error", "RATE_LIMITED"},
             {"retryAfterSeconds", ctx.services.transferLimiter.secondsUntilUnlocked(budgetKey)}});
        return;
    }
    ctx.services.transferLimiter.recordFailure(budgetKey);

    expireIdle();
    auto it = uploads_.find(id);
    if (it == uploads_.end()) return refuse("NOT_FOUND");

    const QByteArray data = QByteArray::fromBase64(obj["data"].toString().toLatin1());
    if (index != it->received || data.size() != chunkSizeAt(it->size, index)) {
        abandon(id);
        return refuse("BAD_CHUNK");
    }

    // Straight to the database: memory holds this one chunk, whatever the file's size.
    const QDateTime orphanedAt = QDateTime::currentDateTimeUtc().addSecs(kIncompleteLifetimeSecs);
    if (!ctx.messageController.attachments().putChunk(id, index, data, orphanedAt)) {
        ++it->received;   // so abandon() knows there may be chunks to delete
        abandon(id);
        return refuse("SERVER_ERROR");
    }
    ++it->received;
    it->lastChunkMs = QDateTime::currentMSecsSinceEpoch();
    if (it->hash)
        crypto_generichash_update(it->hash.get(), reinterpret_cast<const unsigned char*>(data.constData()), static_cast<unsigned long long>(data.size()));

    if (it->received < it->chunkCount) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 0, {{"attachmentId", id}, {"index", index}});
        return;
    }

    services::AttachmentRecord record;
    record.id = id;
    record.owner = static_cast<uint64_t>(client.user.userId());
    record.dm = it->dm;
    record.recipient = it->recipient;
    record.ownerDevice = it->ownerDevice;
    record.devices = it->devices;
    record.size = it->size;
    record.chunkCount = it->chunkCount;
    record.toLinkId = it->toLinkId;
    record.toRemoteUser = it->toRemoteUser;
    // A file for a person on a linked server waits for its message as a channel upload does; pushed, it lives as a DM file.
    record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(it->dm && it->toLinkId == 0 ? kParkedLifetimeSecs : kUnsentLifetimeSecs);

    // A hub's file: its hash for the act that names it, and on the hub's host its author.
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

    // The upload is done either way; finish() deletes the chunks itself if it fails.
    adjustAnnounced(it->owner, -it->size);
    const bool hubReserved = it->hubReserved;
    const QString hubId = it->hub;
    const qint64 hubSize = it->size;
    uploads_.erase(it);

    const bool finished = ctx.messageController.attachments().finish(record);
    // A hub's room kept for it goes back: stored, its record counts it now.
    if (hubReserved && ctx.plexusHubs) ctx.plexusHubs->uploadEnded(hubId, hubSize);
    if (!finished) return refuse("SERVER_ERROR");
    secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 0,
                            {{"attachmentId", id}, {"index", index}, {"stored", true}});
}

void AttachmentHandler::handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ATTACH_FETCH_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString id = obj["attachmentId"].toString();
    const int index = obj["index"].toInt(-1);
    // One answer for missing and forbidden alike, so an id cannot be probed.
    auto refuse = [&]() {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_FETCH_RESPONSE, 1, {{"attachmentId", id}, {"error", "NOT_FOUND"}});
    };

    // Per account, and answered with the chunk it was for.
    const QString budgetKey = QString::number(client.user.userId());
    if (!ctx.services.transferLimiter.isAllowed(budgetKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_FETCH_RESPONSE, 1,
            {{"attachmentId", id}, {"index", index}, {"error", "RATE_LIMITED"},
             {"retryAfterSeconds", ctx.services.transferLimiter.secondsUntilUnlocked(budgetKey)}});
        return;
    }
    ctx.services.transferLimiter.recordFailure(budgetKey);

    if (!isAttachmentId(id)) return refuse();

    // A hub's file: the hub decides, here or on its host.
    if (obj.contains(QLatin1String("hub"))) return fetchHubFile(obj, clientSocket, client, secureLayer);

    const auto record = ctx.messageController.attachments().find(id);
    if (!record || index < 0 || index >= record->chunkCount) return refuse();

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    bool allowed = false;
    if (record->dm) {
        // One of the devices it was sent to; a file from before devices, its recipient;
        // and any linked device of an account whose sync log keeps it, a device linked since among them.
        allowed = record->devices.isEmpty()
                ? record->recipient == userId
                : client.deviceState == model::DeviceState::Linked
                  && record->devices.contains(QString::number(userId) + QLatin1Char(':') + client.deviceId);
        if (!allowed && client.deviceState == model::DeviceState::Linked && record->syncPins.contains(userId))
            allowed = record->owner == userId || record->recipient == userId;
    } else if (!record->hub.isEmpty()) {
        // A hub's file only through the hub (hostFp, hub), whoever uploaded it.
        allowed = false;
    } else if (record->owner == userId) {
        allowed = true;
    } else if (record->reflexId != 0) {
        // A reflex's: for whoever manages reflexes, and wherever one of its posts went; decided once a short while.
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        allowed = reflexAllowed_.value(id, 0) > now;
        if (!allowed) allowed = model::hasPermission(ctx.roles.serverPermissions(userId), model::ManageReflexes);
        if (!allowed) {
            const QVector<uint64_t> shownIn = ctx.messageController.attachments().channelsShowing(id);
            allowed = std::any_of(shownIn.cbegin(), shownIn.cend(),
                                  [&](uint64_t channel) { return ctx.messageController.canView(userId, channel); })
                   || ctx.messageController.attachments().isGrantedTo(id, userId);
        }
        if (allowed && reflexAllowed_.value(id, 0) <= now) {
            if (reflexAllowed_.size() >= kRememberedReflexFiles) reflexAllowed_.clear();
            reflexAllowed_.insert(id, now + kReflexAllowedMs);
        }
    } else if (record->albumId != 0) {
        // An album's cover: wherever its album is seen.
        const auto album = ctx.mediaAlbums ? ctx.mediaAlbums->album(record->albumId) : std::nullopt;
        allowed = album && ctx.messageController.canView(userId, album->channelId);
    } else if (record->messageId != 0) {
        // A channel file goes only where the channel goes: its message's, or its page's.
        uint64_t channel = ctx.messageController.getChannelIdForMessage(QString::number(record->messageId)).toULongLong();
        const bool onPage = channel == 0;
        if (onPage) channel = ctx.messageController.docPageChannel(record->messageId);

        allowed = channel != 0 && ctx.messageController.canView(userId, channel);

        // A page's file, only for whoever may read the page: one hidden from them hides its files too.
        // Asked once for a short while, not for each chunk of a file: the tree it takes is the channel's, without titles.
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
    if (!allowed) return refuse();

    const QByteArray data = ctx.messageController.attachments().chunk(id, index);
    if (data.isEmpty()) return refuse();

    secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_FETCH_RESPONSE, 0, {
        {"attachmentId", id},
        {"index", index},
        {"chunkCount", record->chunkCount},
        {"size", record->size},
        {"data", QString::fromLatin1(data.toBase64())}
    });
}

void AttachmentHandler::handleRelease(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    const QString id = parse(message)["attachmentId"].toString();
    if (!isAttachmentId(id)) return;

    if (uploads_.contains(id)) {
        abandon(id);
        return;
    }

    const auto record = ctx.messageController.attachments().find(id);
    if (!record) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());

    // A DM file: withdrawn by the device that sent it; otherwise kept until
    // every device it was sent to has it. One from before devices goes with
    // its recipient's release, or its sender's. One a sync log keeps stays.
    if (record->dm) {
        const QString me = QString::number(userId) + QLatin1Char(':') + client.deviceId;
        const bool sender = record->owner == userId && (record->ownerDevice.isEmpty() || record->ownerDevice == client.deviceId);
        if (sender || (record->devices.isEmpty() && record->recipient == userId))
            ctx.messageController.attachments().removeUnlessPinned(id);
        else if (!client.deviceId.isEmpty() && record->devices.contains(me))
            ctx.messageController.attachments().releaseByDevice(id, me);
        return;
    }

    // A hub's file on a post goes only with the post; one no post holds yet, by its uploader.
    if (!record->hub.isEmpty() && !record->hubPost.isEmpty()) return;

    // Never a reflex's: an editor closed after its save lets go of what it had attached, which the reflex now keeps.
    if (record->owner == userId && record->messageId == 0 && record->reflexId == 0)
        ctx.messageController.attachments().remove(id);
}

void AttachmentHandler::fetchHubFile(const QJsonObject& obj, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const QString id = obj.value(QLatin1String("attachmentId")).toString();
    const int index = obj.value(QLatin1String("index")).toInt(-1);
    const QJsonValue hostValue = obj.value(QLatin1String("hostFp"));
    const QString hostFp = hostValue.isString() ? hostValue.toString().toLower() : QString();
    const QString hub = obj.value(QLatin1String("hub")).toString();
    if ((!hostValue.isUndefined() && !hostValue.isNull() && !hostValue.isString()) || (!hostFp.isEmpty() && !services::plexushub::isFp(hostFp))
        || !services::plexushub::isId(hub) || index < 0 || !ctx.plexusHubs || !ctx.plexusHubs->ready()) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_FETCH_RESPONSE, 1,
                                {{"attachmentId", id}, {"index", index}, {"hostFp", hostFp}, {"hub", hub.left(32)}, {"error", "NOT_FOUND"}});
        return;
    }

    // Answered on the connection that asked, when the host's pieces are in; a closed one is not answered.
    std::weak_ptr<model::ClientChannel> weak;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.channels.find(clientSocket);
        if (it != ctx.state.channels.end()) weak = it->second;
    }
    ctx.plexusHubs->fetchFile(static_cast<uint64_t>(client.user.userId()), hostFp, hub, id, index,
                              [weak](quint8 status, const QJsonObject& payload) {
        const auto channel = weak.lock();
        if (channel && channel->usable()) channel->layer->sendSecure(channel->socket(), MAGIC_ATTACH_FETCH_RESPONSE, status, payload);
    });
}

}
