#include "AttachmentHandler.h"

#include "HandlerSupport.h"
#include "../../network/SecureProtocol.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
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

    /** @brief Memory all connections together may hold in unfinished uploads. */
    constexpr qint64 kMaxStagedBytes = 256ll * 1024 * 1024;

    /** @brief How long a channel upload waits for the message that will name it. */
    constexpr qint64 kUnsentLifetimeSecs = 60 * 60;

    /** @brief How long a DM file waits for its recipient. */
    constexpr qint64 kParkedLifetimeSecs = 30ll * 24 * 60 * 60;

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

std::atomic<qint64> AttachmentHandler::stagedBytes_{0};

AttachmentHandler::AttachmentHandler(ServerContext& context)
    : ctx(context) {}

AttachmentHandler::~AttachmentHandler() {
    for (auto it = uploads_.cbegin(); it != uploads_.cend(); ++it)
        stagedBytes_.fetch_sub(it->size);
}

bool AttachmentHandler::isAttachmentId(const QString& id) {
    static const QRegularExpression re(QStringLiteral("\\A[0-9a-f]{32}\\z"));
    return re.match(id).hasMatch();
}

bool AttachmentHandler::isOnline(uint64_t userId) {
    std::lock_guard<std::mutex> lock(ctx.state.mutex);
    for (const auto& c : ctx.state.clients)
        if (static_cast<uint64_t>(c.user.userId()) == userId) return true;
    return false;
}

void AttachmentHandler::abandon(const QString& id) {
    auto it = uploads_.find(id);
    if (it == uploads_.end()) return;
    stagedBytes_.fetch_sub(it->size);
    uploads_.erase(it);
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
    if (size <= 0 || (scope != QLatin1String("channel") && scope != QLatin1String("dm"))) return refuse("INVALID_FORMAT");
    if (size > kMaxAttachmentBytes) return refuse("ATTACHMENT_TOO_LARGE");

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QString limiterKey = QString::number(userId);
    if (!ctx.services.uploadLimiter.isAllowed(limiterKey)) return refuse("RATE_LIMITED");
    ctx.services.uploadLimiter.recordFailure(limiterKey);   // every upload counts toward the window

    if (uploads_.size() >= kMaxConcurrentUploads) return refuse("TOO_MANY_UPLOADS");
    if (ctx.messageController.attachments().pendingCountForOwner(userId) >= kMaxPendingPerUser)
        return refuse("TOO_MANY_UPLOADS");

    Upload upload;
    upload.size = size;
    upload.chunkCount = chunkCountFor(size);

    if (scope == QLatin1String("dm")) {
        bool ok = false;
        const uint64_t to = obj["toUserId"].toString().toULongLong(&ok);
        if (!ok || to == 0 || to == userId) return refuse("INVALID_USER_ID");
        // The same conditions a DM's text meets: a file nobody could ever
        // collect should not be taken in the first place.
        if (!ctx.userDatabase.dmSessionAccepted(userId, to)) return refuse("NO_DM_SESSION");
        if (!isOnline(to) && !ctx.userDatabase.getDmMailboxPreference(to))
            return refuse("RECIPIENT_OFFLINE_NO_MAILBOX");
        if (ctx.messageController.attachments().parkedCountForRecipient(to) >= kMaxParkedPerRecipient)
            return refuse("MAILBOX_FULL");
        upload.dm = true;
        upload.recipient = to;
    }

    if (stagedBytes_.fetch_add(size) + size > kMaxStagedBytes) {
        stagedBytes_.fetch_sub(size);
        return refuse("SERVER_BUSY");
    }

    const QString id = randomId();
    uploads_.insert(id, upload);

    secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_BEGIN_RESPONSE, 0, {
        {"ref", ref},
        {"attachmentId", id},
        {"chunkSize", kAttachmentChunkBytes},
        {"chunkCount", upload.chunkCount}
    });
}

void AttachmentHandler::handleChunk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ATTACH_CHUNK_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString id = obj["attachmentId"].toString();
    const int index = obj["index"].toInt(-1);
    auto refuse = [&](const char* code) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 1, {{"attachmentId", id}, {"error", code}});
    };

    auto it = uploads_.find(id);
    if (it == uploads_.end()) return refuse("NOT_FOUND");

    const QByteArray data = QByteArray::fromBase64(obj["data"].toString().toLatin1());
    if (index != it->chunks.size() || data.size() != chunkSizeAt(it->size, index)) {
        abandon(id);
        return refuse("BAD_CHUNK");
    }
    it->chunks.append(data);

    if (it->chunks.size() < it->chunkCount) {
        secureLayer->sendSecure(clientSocket, MAGIC_ATTACH_CHUNK_RESPONSE, 0, {{"attachmentId", id}, {"index", index}});
        return;
    }

    services::AttachmentRecord record;
    record.id = id;
    record.owner = static_cast<uint64_t>(client.user.userId());
    record.dm = it->dm;
    record.recipient = it->recipient;
    record.size = it->size;
    record.chunkCount = it->chunkCount;
    record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(it->dm ? kParkedLifetimeSecs : kUnsentLifetimeSecs);

    const QVector<QByteArray> chunks = std::move(it->chunks);
    abandon(id);

    if (!ctx.messageController.attachments().store(record, chunks)) return refuse("SERVER_ERROR");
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
    if (!isAttachmentId(id)) return refuse();

    const auto record = ctx.messageController.attachments().find(id);
    if (!record || index < 0 || index >= record->chunkCount) return refuse();

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const bool allowed = record->dm ? record->recipient == userId
                                    : (record->messageId != 0 || record->owner == userId);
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
    const bool mayRelease = record->dm ? (record->recipient == userId || record->owner == userId)
                                       : (record->owner == userId && record->messageId == 0);
    if (mayRelease) ctx.messageController.attachments().remove(id);
}

}
