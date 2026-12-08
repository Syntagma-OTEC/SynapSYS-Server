#include "src/services/export/ExportDownloads.h"

#include "src/app/ServerContext.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/chat/AttachmentHandler.h"
#include "src/model/AuditEntry.h"
#include "src/security/ServerKey.h"
#include "src/services/export/DataExport.h"
#include "src/services/export/SealedChunks.h"

#include <QDebug>
#include <QDir>
#include <QFileInfo>

#include <sodium.h>
#include <unistd.h>

namespace synapsys::services {

namespace {

    constexpr qint64 kKeptMs = 7LL * 24 * 3600 * 1000;
    constexpr qint64 kOncePerSeconds = 24 * 3600;

    QString schedulerKey(uint64_t userId) { return QStringLiteral("export:%1").arg(userId); }

}

ExportDownloads::ExportDownloads(model::ServerContext& ctx) : ctx_(ctx) {
    builds_.setMaxThreadCount(1);

    const QDir dir(QString::fromStdString(serverkey::besideKey(serverkey::kExportsFolder)));
    for (const QString& name : dir.entryList({QStringLiteral("*.sealed")}, QDir::Files)) QFile::remove(dir.filePath(name));
}

ExportDownloads::~ExportDownloads() {
    builds_.waitForDone();
    std::lock_guard<std::mutex> lock(mutex_);
    while (!entries_.empty()) drop(entries_.begin());
}

ExportDownloads::Answer ExportDownloads::request(uint64_t userId, QJsonObject* ready, int* retryAfter) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = entries_.find(userId); it != entries_.end()) {
            if (it->second.path.empty()) return Answer::Building;
            *ready = readyJson(it->second);
            return Answer::Ready;
        }
    }

    // Once a day: the newest export the account made itself, as the audit log keeps it.
    model::AuditQuery query;
    query.limit = 1;
    query.actions = {model::auditKey(model::AuditAction::MemberExport)};
    query.actorId = userId;
    bool more = false;
    const std::vector<model::AuditEntry> last = ctx_.userDatabase.auditEntries(query, &more);
    if (!last.empty()) {
        const qint64 since = last.front().at.secsTo(QDateTime::currentDateTimeUtc());
        if (since < kOncePerSeconds) {
            *retryAfter = int(kOncePerSeconds - qMax<qint64>(since, 0));
            return Answer::TooSoon;
        }
    }

    Entry entry;
    QByteArray id(16, Qt::Uninitialized);
    randombytes_buf(id.data(), size_t(id.size()));
    entry.id = QString::fromLatin1(id.toHex());
    entry.key = std::make_shared<utils::SecretBuffer>(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    crypto_aead_xchacha20poly1305_ietf_keygen(entry.key->data());
    entry.key->setSize(entry.key->capacity());
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!entries_.try_emplace(userId, entry).second) return Answer::Building;
    }
    builds_.start([this, userId, id = entry.id, key = entry.key] { build(userId, id, key); });

    // Every session hears of it: a device that did not ask warns its holder.
    controller::sendToUser(ctx_, userId, Magic::DataExportNotice, {{"state", "building"}});
    return Answer::Started;
}

void ExportDownloads::build(uint64_t userId, QString id, std::shared_ptr<utils::SecretBuffer> key) {
    QString why;
    const std::string path = DataExport(ctx_).toFile(userId, userId, &why, key->data());

    QJsonObject notice{{"state", "failed"}};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = entries_.find(userId);
        if (it == entries_.end() || it->second.id != id) {
            // Forgotten while it was built.
            if (!path.empty()) ::unlink(path.c_str());
            return;
        }
        if (path.empty()) {
            qWarning().noquote() << "A member's data export failed:" << why;
            entries_.erase(it);
        } else {
            Entry& entry = it->second;
            entry.path = path;
            entry.size = sealedchunks::plainSize(QFileInfo(QString::fromStdString(path)).size(), controller::kAttachmentChunkBytes);
            entry.chunkCount = int((entry.size + controller::kAttachmentChunkBytes - 1) / controller::kAttachmentChunkBytes);
            entry.expiresAt = QDateTime::currentDateTimeUtc().addMSecs(kKeptMs);
            notice = readyJson(entry);
            notice.insert(QStringLiteral("state"), QStringLiteral("ready"));
            ctx_.services.scheduler.at(entry.expiresAt.toMSecsSinceEpoch(), schedulerKey(userId), [this, userId, id] { release(userId, id); });
        }
    }
    controller::sendToUser(ctx_, userId, Magic::DataExportNotice, notice);
}

QJsonObject ExportDownloads::chunk(uint64_t userId, const QString& id, int index) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(userId);
    if (it == entries_.end() || it->second.id != id || it->second.path.empty() || index < 0 || index >= it->second.chunkCount) return {};

    const QByteArray data = sealedchunks::read(it->second.path, it->second.key->data(), controller::kAttachmentChunkBytes, index);
    if (data.isEmpty()) return {};
    return {{"attachmentId", id}, {"index", index}, {"chunkCount", it->second.chunkCount},
            {"size", it->second.size}, {"data", QString::fromLatin1(data.toBase64())}};
}

bool ExportDownloads::release(uint64_t userId, const QString& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(userId);
    if (it == entries_.end() || it->second.id != id || it->second.path.empty()) return false;
    drop(it);
    return true;
}

void ExportDownloads::forget(uint64_t userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (const auto it = entries_.find(userId); it != entries_.end()) drop(it);
}

QJsonObject ExportDownloads::readyJson(const Entry& entry) const {
    return {{"exportId", entry.id}, {"size", entry.size}, {"chunkCount", entry.chunkCount},
            {"expiresAt", entry.expiresAt.toString(Qt::ISODateWithMs)}};
}

void ExportDownloads::drop(std::map<uint64_t, Entry>::iterator it) {
    if (!it->second.path.empty()) ::unlink(it->second.path.c_str());
    ctx_.services.scheduler.cancel(schedulerKey(it->first));
    entries_.erase(it);
}

}
