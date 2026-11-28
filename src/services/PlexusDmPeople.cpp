/**
 * @file PlexusDmPeople.cpp
 * @brief PlexusDm, files, profiles, blocks and forgetting across links (link feature "dm/v2").
 *
 * The rest of the service is PlexusDm.cpp; the kinds and rules these read
 * are PlexusPeopleRules.h.
 *
 * Files: a member uploads a file for a person there as for anyone (the
 * blob sealed end to end, its key in the message), and its home server
 * pushes it with the message: every chunk and then the message, in one
 * batch of the link's queue, so the message never arrives before its files.
 * The recipient's server parks the chunks under the derived id, checks the
 * file is whole when the message names it, and writes its record for the
 * recipient's devices before the message is held. Every byte that came over
 * the link is bounded per person there, per link and per recipient.
 *
 * Profiles: a member's username, display name and avatar go only to the
 * linked servers where people talk with them, and are kept there only for
 * members who began or accepted that conversation. The receiving server
 * rebuilds the avatar (picture::normalize) and hashes it itself, and cleans
 * the display name as it cleans its own members'; it never stores or serves
 * what came as it came.
 *
 * Blocks: a member's block of a person there is known to the member's own
 * server, which drops what that person sends the member without a word
 * (a message is answered delivered, as it looks to the sender). An
 * operator's block, keyed by the server's fingerprint, ends every member's
 * conversation with the person and refuses them from then on.
 *
 * Forgetting: an account deleted or erased here tells each link it had
 * anything at to forget it; a link's forget drops, in one transaction, every
 * conversation, mailbox row, waiting send and the profile of that person,
 * and their parked files after, and tells members the conversation ended.
 */

#include "PlexusDm.h"

#include "AttachmentDatabase.h"
#include "BlockSet.h"
#include "ServerProfile.h"
#include "UserDatabase.h"
#include "../controller/handlers/UploadedPicture.h"
#include "../model/AuditEntry.h"
#include "../model/User.h"
#include "../shared/SecureProtocol.h"

#include <QDateTime>
#include <QDebug>

#include <algorithm>
#include <chrono>
#include <cmath>

namespace synapsys::services {

using namespace plexusdm;

namespace {
    qint64 steadyMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    /** @brief How many refused files are remembered for the message that names them, and for how long. */
    constexpr int kRefusedKept = 4096;
    constexpr qint64 kRefusedFileMs = 30 * 60 * 1000;

    /** @brief A held control or live frame's mailbox row, as PlexusDm.cpp tells clients. */
    QJsonObject withControlRow(QJsonObject payload, quint64 id) {
        payload.insert(QStringLiteral("mailboxId"), QString::number(id));
        payload.insert(QStringLiteral("mailbox"), QStringLiteral("controls"));
        return payload;
    }

    /** @brief A picture from another server as this one would keep it; empty when it is none or not one. */
    QString rebuiltPicture(const QString& sent, bool stillOnly) {
        if (sent.isEmpty()) return {};
        QString picture = sent;
        bool animated = false;
        if (controller::picture::normalize(picture, controller::picture::avatar(), &animated) != controller::picture::Result::Ok) return {};
        if (stillOnly && animated) return {};
        return picture;
    }

    /** @return A kept profile as members see it: who, and what they show; profile/v1 fields only when there are any. */
    QJsonObject shownProfile(const Store::Profile& p) {
        QJsonObject o{ {"userId", QString::number(p.remoteUserId)}, {"username", p.username}, {"displayName", p.displayName},
                       {"avatarHash", p.avatarHash} };
        for (const auto& [key, value] : { std::pair{ "bio", &p.bio }, std::pair{ "customStatus", &p.customStatus }, std::pair{ "bannerHash", &p.bannerHash } })
            if (!value->isEmpty()) o.insert(QLatin1String(key), *value);
        return o;
    }

    /** @brief Undoes a counter when it goes out of scope. */
    struct Release {
        std::atomic<int>& counter;
        ~Release() { counter.fetch_sub(1); }
    };
}

// --- Files: the sender's server ----------------------------------------------------------------------------

int PlexusDm::fileLimitMb(const Route& route) const {
    if (!route.dm2) return 0;
    return remoteFileLimitMb(links_.ownMaxAttachmentMb(), route.peerMaxFileMb, links_.queueMaxBytes());
}

QString PlexusDm::fileAllowed(const Route& route, uint64_t fromUserId, uint64_t toUserId, qint64 size) {
    if (stopped_.load() || !attachments_) return QStringLiteral("SERVER_BUSY");
    if (!route.dm2) return QStringLiteral("NOT_SUPPORTED");

    // Only within a conversation both agreed to, and never to someone either side blocked.
    if (!messagesAllowed(store_.pair(fromUserId, route.linkId, toUserId)) || operatorBlockedRoute(route, toUserId))
        return QStringLiteral("NO_DM_SESSION");
    if (store_.memberBlocked(fromUserId, route.linkId, toUserId)) return QStringLiteral("BLOCKED_BY_YOU");

    const int limit = fileLimitMb(route);
    if (limit <= 0 || size > blobLimitBytes(limit)) return QStringLiteral("ATTACHMENT_TOO_LARGE");
    return QString();
}

QString PlexusDm::pushWithFiles(const Route& route, const Send& send, const QByteArray& messageBody) {
    if (!attachments_) return QStringLiteral("SERVER_BUSY");

    // Two pushes queued at once at most: each holds one chunk in memory, and a connection of the pool for its batch.
    if (pushing_.fetch_add(1) >= kMaxConcurrentPushes) {
        pushing_.fetch_sub(1);
        return QStringLiteral("SERVER_BUSY");
    }
    const Release release{ pushing_ };

    // Each file the sender's own upload for exactly this person over this link, whole, and within the limit.
    struct Pushed {
        QString id;
        QByteArray fileId;
        qint64 size = 0;
        int linkChunks = 0;
        int localChunks = 0;
    };
    std::vector<Pushed> files;
    const qint64 blobLimit = blobLimitBytes(fileLimitMb(route));
    qint64 total = 0;
    int items = 1;
    for (const QString& id : send.files) {
        const auto record = attachments_->find(id);
        if (!record || !record->dm || record->owner != send.fromUserId || record->toLinkId != route.linkId
            || record->toRemoteUser != send.toUserId || record->size <= 0 || record->size > blobLimit
            || record->chunkCount != localChunksFor(record->size))
            return QStringLiteral("ATTACHMENT_INVALID");

        files.push_back(Pushed{ id, fileIdOf(id), record->size, linkChunksFor(record->size), record->chunkCount });
        total += record->size;
        items += linkChunksFor(record->size);
    }

    // Files queued for a link: half its queue at most, and twice the limit per sender, so a link that is down keeps room for messages.
    qint64 linkBytes = 0, ownerBytes = 0;
    if (!links_.queuedKindBytes(route.linkId, kind::File, send.fromUserId, &linkBytes, &ownerBytes)) return QStringLiteral("SERVER_ERROR");
    if (linkBytes + total > links_.queueMaxBytes() / 2 || ownerBytes + total > 2 * blobLimit) return QStringLiteral("PEER_UNREACHABLE");

    // One chunk of the link at a time: read from the store as it is written into the queue.
    std::size_t file = 0;
    int chunk = 0;
    QString failed;
    const auto make = [&](int index, QString* itemKind, QByteArray* body) -> bool {
        if (index == items - 1) {
            *itemKind = kind::Message;
            *body = messageBody;
            return true;
        }
        if (file >= files.size()) return false;

        const Pushed& f = files[file];
        QByteArray data;
        data.reserve(static_cast<int>(linkChunkSize(f.size, chunk)));
        for (int local = chunk * kLocalPerLinkChunk; local < std::min(f.localChunks, (chunk + 1) * kLocalPerLinkChunk); ++local) {
            const QByteArray piece = attachments_->chunk(f.id, local);
            if (piece.isEmpty()) {
                failed = QStringLiteral("ATTACHMENT_INVALID");
                return false;
            }
            data.append(piece);
        }
        if (data.size() != linkChunkSize(f.size, chunk)) {
            failed = QStringLiteral("ATTACHMENT_INVALID");
            return false;
        }

        FileChunk c;
        c.id = newId();
        c.fileId = f.fileId;
        c.fromUserId = send.fromUserId;
        c.toUserId = send.toUserId;
        c.index = chunk;
        c.count = f.linkChunks;
        c.size = f.size;
        c.data = std::move(data);
        *itemKind = kind::File;
        *body = c.toBody();

        if (++chunk >= f.linkChunks) {
            chunk = 0;
            ++file;
        }
        return true;
    };

    const qint64 test = testTtlMs_.load();
    const qint64 maxBytes = total + static_cast<qint64>(items) * (kMaxFileHeaderBytes + 6) + messageBody.size();
    const auto queued = links_.enqueueBatch(route.fingerprint, items, maxBytes, test > 0 ? test : 0, send.fromUserId, make);
    if (queued.status != PlexusLinks::Enqueued::Ok) {
        if (!failed.isEmpty()) return failed;
        switch (queued.status) {
            case PlexusLinks::Enqueued::QueueFull:
            case PlexusLinks::Enqueued::TooLarge:   return QStringLiteral("PEER_UNREACHABLE");
            case PlexusLinks::Enqueued::NoSuchLink:
            case PlexusLinks::Enqueued::Blocked:    return QStringLiteral("NOT_LINKED");
            case PlexusLinks::Enqueued::Stopped:    return QStringLiteral("SERVER_BUSY");
            default:                                return QStringLiteral("SERVER_ERROR");
        }
    }

    // Kept for the sender's own devices, and for a Retry until a delivery of a send that carried them is heard of.
    if (!attachments_->markPushed(send.files, send.fromUserId, b64(send.sendId)))
        qWarning() << "plexus dm: files pushed for a send could not all be kept for the sender's devices";
    return QString();
}

// --- Files: the recipient's server -------------------------------------------------------------------------

void PlexusDm::refuseFile(const QString& parkedId, const QString& why) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (refusedFiles_.contains(parkedId)) return;
    refusedFiles_.insert(parkedId, { why, steadyMs() });
    refusedOrder_.push_back(parkedId);
    while (refusedOrder_.size() > static_cast<std::size_t>(kRefusedKept)) {
        refusedFiles_.remove(refusedOrder_.front());
        refusedOrder_.pop_front();
    }
}

QString PlexusDm::takeRefusal(const QString& parkedId, bool take) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = refusedFiles_.find(parkedId);
    if (it == refusedFiles_.end()) return {};

    // Past its half hour the note is gone: the budget has refilled, a Retry may push it again.
    const QString why = it->first;
    const bool stale = steadyMs() - it->second >= kRefusedFileMs;
    if (stale || take) refusedFiles_.erase(it);
    return stale ? QString() : why;
}

PlexusDm::Handled PlexusDm::onFile(const Item& item) {
    const auto r = routeOf(item);
    if (!r || !r->dm2 || !attachments_) return Handled::Dropped;

    // Never larger than this server takes, whatever the other one says.
    const qint64 blobLimit = blobLimitBytes(links_.ownMaxAttachmentMb());
    const auto c = FileChunk::parse(item.body, blobLimit);
    if (!c) return Handled::Dropped;

    const QString id = parkedFileId(r->fingerprint, c->fileId);
    const QString who = QStringLiteral("%1:%2").arg(r->linkId).arg(c->fromUserId);
    if (!takeRefusal(id, false).isEmpty()) return Handled::Dropped;

    // Parked only for a member who accepted the conversation and collects it; else nothing. A member who blocked the
    // sender is answered exactly as one who did not (the message decides, and drops it then); the operator's block is not.
    const uint64_t to = c->toUserId;
    if (operatorBlockedRoute(*r, c->fromUserId)) return Handled::Taken;
    if (!db_.userExists(to)
        || !fileParked(store_.pair(to, r->linkId, c->fromUserId), false, false, host_.online && host_.online(to), db_.getDmMailboxPreference(to)))
        return Handled::Dropped;

    // A file once whole, or a chunk stored already, is not written again (a resend after a lost acknowledgement): nor
    // counted again against the caps.
    if (attachments_->find(id) || attachments_->hasChunk(id, c->index * kLocalPerLinkChunk)) return Handled::Taken;

    // The caps, at every chunk and counted from what is stored, finished or not: per recipient, per person there, and
    // the bytes of the link (PLEXUS_FILES_MAX_MB), so chunks pushed without a message are bounded too.
    const int stored = attachments_->storedChunkCount(id);
    const auto usage = attachments_->remoteUsage(r->linkId, c->fromUserId, to);
    if (stored < 0 || !usage.ok) return Handled::Retry;
    const bool known = stored > 0;
    if ((!known && (attachments_->parkedLocalCountForRecipient(to) + usage.recipientFiles >= kMaxParkedPerRecipient
                    || usage.remoteFiles >= kMaxParkedPerRemoteSender))
        || usage.linkBytes + c->data.size() > filesMaxBytes_) {
        refuseFile(id, QStringLiteral("MAILBOX_FULL"));
        if (known) attachments_->discard(id);
        return Handled::Dropped;
    }

    // Bytes an hour per person there and per link; past them the file is refused whole, its chunks so far let go.
    const double units = std::ceil(static_cast<double>(c->data.size()) / kFileBudgetUnit);
    if (!fileBytesPerRemote_.trySpend(who, units) || !fileBytesPerLink_.trySpend(QString::number(r->linkId), units)) {
        refuseFile(id, QStringLiteral("MAILBOX_FULL"));
        attachments_->discard(id);
        return Handled::Dropped;
    }

    // Stored in the store's own chunks, a day to live until the message makes it a file.
    const QDateTime orphanedAt = QDateTime::currentDateTimeUtc().addSecs(24 * 3600);
    for (int j = 0; j * kLocalChunkBytes < c->data.size(); ++j) {
        const QByteArray piece = c->data.mid(j * kLocalChunkBytes, kLocalChunkBytes);
        if (!attachments_->putRemoteChunk(id, c->index * kLocalPerLinkChunk + j, piece, orphanedAt, r->linkId, c->fromUserId, to))
            return Handled::Retry;
    }
    return Handled::Taken;
}

QString PlexusDm::checkFiles(const Route& route, const MessageItem& m, QStringList* fresh) {
    if (!route.dm2 || !attachments_) return QStringLiteral("FILE_MISSING");

    const qint64 blobLimit = blobLimitBytes(links_.ownMaxAttachmentMb());
    for (const FileRef& f : m.files) {
        const QString id = parkedFileId(route.fingerprint, f.fileId);
        if (f.size > blobLimit) return QStringLiteral("FILE_TOO_LARGE");

        // Refused over a cap: this message is refused for it, once; a Retry may push it again.
        if (const QString why = takeRefusal(id, true); !why.isEmpty()) return why;

        // Whole already (the message again, after a lost acknowledgement): it must be the same file for the same people.
        if (const auto record = attachments_->find(id)) {
            if (record->recipient != m.toUserId || record->fromLinkId != route.linkId || record->fromRemoteUser != m.fromUserId
                || record->size != f.size)
                return QStringLiteral("FILE_MISSING");
            continue;
        }

        // Every chunk there, or the file was not pushed (or not whole): the message is refused, not held without it.
        const int stored = attachments_->storedChunkCount(id);
        if (stored < 0) return QStringLiteral("RETRY");
        if (stored != localChunksFor(f.size)) return QStringLiteral("FILE_MISSING");
        fresh->append(id);
    }
    return QString();
}

QString PlexusDm::parkFiles(const Route& route, const MessageItem& m, const QStringList& fresh) {
    QStringList devices;
    for (const QString& d : db_.deviceList(m.toUserId, true).reachable) devices << QString::number(m.toUserId) + QLatin1Char(':') + d;
    if (devices.isEmpty()) return QStringLiteral("NO_DEVICES");

    for (const FileRef& f : m.files) {
        const QString id = parkedFileId(route.fingerprint, f.fileId);
        if (!fresh.contains(id)) continue;

        // An orphan's day until the message is held; then a DM file's thirty days (extendParked()).
        AttachmentRecord record;
        record.id = id;
        record.owner = 0;
        record.dm = true;
        record.recipient = m.toUserId;
        record.devices = devices;
        record.size = f.size;
        record.chunkCount = localChunksFor(f.size);
        record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(24 * 3600);
        record.fromLinkId = route.linkId;
        record.fromRemoteUser = m.fromUserId;
        if (!attachments_->finish(record)) return QStringLiteral("SERVER_ERROR");
    }
    return QString();
}

// --- Profiles ------------------------------------------------------------------------------------------------

void PlexusDm::noDm2(const Route& route, const char* what) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (noDm2Logged_.contains(route.linkId)) return;
        noDm2Logged_.insert(route.linkId);
    }
    qWarning().noquote() << "plexus dm: linked server" << route.alias << "has no dm/v2:" << what << "and later ones are not sent to it";
}

void PlexusDm::sendProfile(const Route& route, uint64_t userId, const QList<uint64_t>& toUserIds, bool always) {
    if (stopped_.load() || toUserIds.isEmpty()) return;
    if (!route.dm2) {
        noDm2(route, "profiles");
        return;
    }

    const model::User user = db_.getUser(userId);
    if (user.userId() == 0) return;
    const QString avatar = user.profilePicture();

    // Banner, bio and status: only on a profile/v1 link, only for one who shares them, the banner only within a picture's bound.
    const bool extras = route.profiles && db_.plexusProfileShared(userId);
    QString banner = extras && !user.bannerHash().isEmpty() ? db_.getAvatarsByHash({ user.bannerHash() }).value(user.bannerHash()) : QString();
    if (banner.size() > kMaxPictureBase64) banner.clear();
    const QString bio = extras ? user.bio() : QString(), status = extras ? user.customStatus() : QString();
    const QByteArray hash = ProfileItem::hashOf(user.username(), user.displayName(), model::User::avatarHashOf(avatar),
                                                extras ? bio + QLatin1Char('\n') + status + QLatin1Char('\n') + model::User::avatarHashOf(banner) : QString());

    // A change goes once; one with a request or an acceptance goes whatever was sent, within its own budget.
    if (!always && store_.profileSent(route.linkId, userId) == hash) return;
    if (always && !profilesOut_.trySpend(QStringLiteral("%1:%2").arg(route.linkId).arg(userId), 1.0)) return;

    bool sent = false;
    for (qsizetype at = 0; at < toUserIds.size(); at += kMaxNamedUsers) {
        ProfileItem p;
        p.id = newId();
        p.fromUserId = userId;
        p.toUserIds = toUserIds.mid(at, kMaxNamedUsers);
        p.username = user.username();
        p.displayName = user.displayName();
        p.avatar = avatar.size() <= kMaxPictureBase64 ? avatar : QString();
        p.bio = bio;
        p.customStatus = status;
        p.banner = banner;
        if (enqueue(route, kind::Profile, p.toBody(), 0, userId) == PlexusLinks::Enqueued::Ok) sent = true;
    }
    if (!sent) return;

    store_.recordProfileSent(route.linkId, userId, hash);

    // Only changes count towards the five minutes: one sent with an acceptance has its own budget.
    if (always) return;
    std::lock_guard<std::mutex> lock(mutex_);
    profileSentAt_[{ route.linkId, userId }] = steadyMs();
}

void PlexusDm::profileChanged(uint64_t userId) {
    if (stopped_.load()) return;

    const QHash<quint64, QList<uint64_t>> partners = store_.profilePartners(userId);
    if (partners.isEmpty()) return;

    // To each link at most once in five minutes: a change within them waits for the tick.
    const qint64 now = steadyMs();
    for (auto it = partners.constBegin(); it != partners.constEnd(); ++it) {
        const auto shown = label(it.key());
        const auto r = shown ? route(QByteArray::fromHex(shown->first.toLatin1())) : std::nullopt;
        if (!r) continue;

        bool sendNow = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto key = std::make_pair(r->linkId, userId);
            const auto last = profileSentAt_.find(key);
            if (last == profileSentAt_.end() || now - last->second >= kProfileMinGapMs) sendNow = true;
            else if (profileDue_.size() < 20000) profileDue_[key] = last->second + kProfileMinGapMs;
        }
        if (sendNow) sendProfile(*r, userId, it.value(), false);
    }
}

void PlexusDm::serverProfileChanged() {
    // Every link that is up gets it at the next tick.
    std::lock_guard<std::mutex> lock(mutex_);
    serverProfileSent_.clear();
}

void PlexusDm::sendServerProfile(const Route& route) {
    if (!serverProfile_ || !route.dm2) return;

    const auto now = serverProfile_->current();
    if (!now) return;
    ServerProfileItem s;
    s.id = newId();
    s.name = now->name;
    s.icon = now->iconBase64.size() <= kMaxPictureBase64 ? now->iconBase64 : QString();
    const QByteArray hash = ProfileItem::hashOf(s.name, QString(), model::User::avatarHashOf(s.icon));
    if (enqueue(route, kind::ServerProfile, s.toBody(), kHeadTtlMs) != PlexusLinks::Enqueued::Ok) return;

    std::lock_guard<std::mutex> lock(mutex_);
    serverProfileSent_[route.linkId] = { hash, steadyMs() };
}

void PlexusDm::tickPeople(qint64 now) {
    // Changed profiles whose five minutes are up.
    std::vector<std::pair<quint64, uint64_t>> due;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = profileDue_.begin(); it != profileDue_.end();) {
            if (it->second > now) {
                ++it;
                continue;
            }
            due.push_back(it->first);
            it = profileDue_.erase(it);
        }
        for (auto it = profileSentAt_.begin(); it != profileSentAt_.end();)
            it = now - it->second > kProfileMinGapMs ? profileSentAt_.erase(it) : std::next(it);
    }
    for (const auto& [linkId, userId] : due) {
        const auto shown = label(linkId);
        const auto r = shown ? route(QByteArray::fromHex(shown->first.toLatin1())) : std::nullopt;
        if (!r) continue;
        const QList<uint64_t> partners = store_.profilePartners(userId).value(linkId);
        if (!partners.isEmpty()) sendProfile(*r, userId, partners, false);
    }

    // The server's own name and icon to each link that has been up with dm/v2 a few seconds (a flapping link sends
    // nothing): once a connection, at most once an hour.
    if (!serverProfile_) return;
    for (const PlexusLinks::Peer& p : links_.peers()) {
        const bool up = p.up && p.features.contains(plexus::kFeatureDm2);
        bool send = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!up) {
                upSince_.erase(p.linkId);
                continue;
            }
            const qint64 since = upSince_.emplace(p.linkId, now).first->second;
            const auto it = serverProfileSent_.find(p.linkId);
            send = now - since >= kServerProfileDelayMs
                && (it == serverProfileSent_.end() || now - it->second.second >= kServerProfileResendMs);
        }
        if (!send) continue;
        if (const auto r = route(p.fingerprint)) sendServerProfile(*r);
    }
}

PlexusDm::Handled PlexusDm::onProfile(const Item& item) {
    const auto p = ProfileItem::parse(item.body);
    const auto r = routeOf(item);
    if (!p || !r || !r->dm2) return Handled::Dropped;

    // Within the link's and the person's budgets; never of someone the operator blocked.
    if (!spend(profilesPerLink_, QString::number(r->linkId))
        || !spend(profilesPerRemote_, QStringLiteral("%1:%2").arg(r->linkId).arg(p->fromUserId)))
        return Handled::Dropped;
    if (operatorBlockedRoute(*r, p->fromUserId)) return Handled::Dropped;

    // Kept only for members who began or accepted a conversation with them and did not block them; the list the other
    // server sent is a hint, never trusted.
    QSet<uint64_t> members = store_.profileMembers(r->linkId, p->fromUserId);
    members.subtract(store_.membersBlocking(r->linkId, p->fromUserId));
    bool listed = false;
    for (const uint64_t u : p->toUserIds)
        if (members.contains(u)) listed = true;
    if (!listed) return Handled::Dropped;

    // Rebuilt and hashed here, cleaned as this server's own names are: never kept or served as it came.
    Store::Profile kept;
    kept.remoteUserId = p->fromUserId;
    kept.username = p->username;
    kept.displayName = cleanRemoteDisplayName(p->displayName);
    const QString avatar = rebuiltPicture(p->avatar, false);
    kept.avatarHash = model::User::avatarHashOf(avatar);

    // Banner, bio and status only over profile/v1, cleaned and rebuilt as this server keeps its own.
    QString banner = r->profiles ? p->banner : QString();
    if (!banner.isEmpty() && controller::picture::normalize(banner, controller::picture::banner()) != controller::picture::Result::Ok) banner.clear();
    if (r->profiles) {
        kept.bio = model::User::cleanBio(p->bio).left(model::User::kBioMaxLength);
        kept.customStatus = model::User::cleanStatus(p->customStatus).left(model::User::kStatusMaxLength);
        kept.bannerHash = model::User::avatarHashOf(banner);
    }

    const auto shown = [](const Store::Profile& x) { return std::tie(x.username, x.displayName, x.avatarHash, x.bio, x.customStatus, x.bannerHash); };
    const auto before = store_.profile(r->linkId, p->fromUserId);
    if (before && shown(*before) == shown(kept)) return Handled::Taken;
    if (!store_.saveProfile(r->linkId, kept, avatar.toLatin1(), banner.toLatin1())) return Handled::Retry;

    if (host_.toAccounts) {
        QJsonObject changed = shownProfile(kept);
        changed.insert(QStringLiteral("server"), r->server);
        changed.insert(QStringLiteral("alias"), r->alias);
        host_.toAccounts(members, MAGIC_PLEXUS_PROFILE_CHANGED, changed);
    }
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onServerProfile(const Item& item) {
    const auto s = ServerProfileItem::parse(item.body);
    const auto r = routeOf(item);
    if (!s || !r || !r->dm2) return Handled::Dropped;
    if (!spend(serverProfilesPerLink_, QString::number(r->linkId))) return Handled::Dropped;

    // A still icon only, rebuilt here; a name as this server keeps its own, and none that reads as this server's or
    // another link's.
    const QString icon = rebuiltPicture(s->icon, true);
    QString name = cleanServerName(s->name);
    QStringList others;
    if (serverProfile_)
        if (const auto own = serverProfile_->current()) others << own->name;
    for (const PlexusLinks::Peer& p : links_.peers())
        if (p.linkId != r->linkId) others << p.peerName << p.alias;
    if (imitatesServerName(name, others)) name.clear();
    if (!links_.setPeerProfile(r->linkId, name, icon.toLatin1(), model::User::avatarHashOf(icon))) return Handled::Retry;
    return Handled::Taken;
}

QJsonArray PlexusDm::profilesJson(uint64_t requester, const Route& route, const QList<uint64_t>& remoteUserIds) {
    QJsonArray out;
    for (const Store::Profile& p : store_.profilesFor(requester, route.linkId, remoteUserIds)) {
        if (!operatorBlockedRoute(route, p.remoteUserId)) out.append(shownProfile(p));
    }
    return out;
}

QHash<QString, QString> PlexusDm::avatarsFor(uint64_t requester, const QSet<QString>& hashes) {
    QHash<QString, QString> out = store_.avatarsFor(requester, hashes);

    // The icons of linked servers, for the badges every member sees.
    for (const PlexusLinks::Peer& p : links_.peers()) {
        if (p.blocked || p.peerIconHash.isEmpty() || !hashes.contains(p.peerIconHash) || out.contains(p.peerIconHash)) continue;
        const QByteArray icon = links_.peerIcon(p.linkId, p.peerIconHash);
        if (!icon.isEmpty()) out.insert(p.peerIconHash, QString::fromLatin1(icon));
    }
    return out;
}

// --- Blocks ----------------------------------------------------------------------------------------------------

bool PlexusDm::operatorBlocked(const QByteArray& fingerprint, uint64_t remoteUserId) const {
    std::lock_guard<std::mutex> lock(blockedMutex_);
    return blockedUsers_.count({ fingerprint, remoteUserId }) > 0;
}

bool PlexusDm::blockedEitherWay(const Route& route, uint64_t member, uint64_t remoteUserId) {
    // Both read every time, so how long an answer takes says nothing of which it was.
    const bool byOperator = operatorBlockedRoute(route, remoteUserId);
    const bool byMember = store_.memberBlocked(member, route.linkId, remoteUserId);
    return byOperator || byMember;
}

bool PlexusDm::callAllowed(const Route& route, uint64_t member, uint64_t remoteUserId) {
    const PairRow row = store_.pair(member, route.linkId, remoteUserId);
    const bool blocked = blockedEitherWay(route, member, remoteUserId);
    return row.exists && row.accepted && !blocked;
}

QString PlexusDm::setMemberBlock(const Route& route, uint64_t member, uint64_t remoteUserId, bool blocked, int localBlocks, qint64* atMs) {
    *atMs = 0;
    if (!blocked) return store_.removeMemberBlock(member, route.linkId, remoteUserId) ? QString() : QStringLiteral("SERVER_ERROR");

    // One cap for local and remote blocks together; one there already changes nothing.
    if (store_.memberBlocked(member, route.linkId, remoteUserId)) {
        store_.addMemberBlock(member, route.linkId, remoteUserId, atMs);
        return QString();
    }
    if (!blockFits(localBlocks, store_.memberBlockCount(member), BlockSet::kMaxPerUser)) return QStringLiteral("BLOCK_LIMIT");
    if (!store_.addMemberBlock(member, route.linkId, remoteUserId, atMs)) return QStringLiteral("SERVER_ERROR");

    // What they parked for the member goes too; and their profile once nobody here talks with them.
    if (attachments_) attachments_->purgeRemote(route.linkId, remoteUserId, member);
    store_.dropProfileIfUnused(route.linkId, remoteUserId);
    return QString();
}

QJsonArray PlexusDm::memberBlocksJson(uint64_t member) {
    QJsonArray out;
    for (const Store::MemberBlock& b : store_.memberBlocks(member)) {
        const auto shown = label(b.linkId);
        if (!shown) continue;
        out.append(QJsonObject{ {"server", shown->first}, {"alias", shown->second}, {"userId", QString::number(b.remoteUserId)},
                                {"at", QString::number(b.atMs)} });
    }
    return out;
}

QString PlexusDm::setUserBlock(const QString& server, const QString& person, bool blocked, uint64_t actor, QJsonObject* shown) {
    // The server: a link's alias, or any server's fingerprint (a block outlives the link).
    QByteArray fingerprint;
    QString alias;
    if (const auto fp = plexus::parseFingerprint(server)) {
        fingerprint = *fp;
    } else {
        const QString wanted = plexus::normalizedAlias(server);
        for (const PlexusLinks::Peer& p : links_.peers())
            if (p.alias == wanted) fingerprint = p.fingerprint;
        if (fingerprint.isEmpty()) return plexus::validAlias(wanted) ? QStringLiteral("NOT_FOUND") : QStringLiteral("INVALID_FORMAT");
    }
    const auto r = route(fingerprint);
    if (r) alias = r->alias;

    // The person: "#<id>", or a name as their kept profile here has it (an all-digit name is a name; ids take the '#').
    QString text = person.trimmed();
    uint64_t userId = 0;
    QString name;
    if (text.startsWith(QLatin1Char('#'))) {
        text.remove(0, 1);
        const auto id = userIdIn(QJsonValue(text));
        if (!id) return QStringLiteral("INVALID_FORMAT");
        userId = *id;
        if (r) {
            if (const auto p = store_.profile(r->linkId, userId)) name = p->username;
        }
    } else {
        if (!isLookupName(text)) return QStringLiteral("INVALID_FORMAT");
        if (!r) return QStringLiteral("NAME_UNKNOWN");
        int matches = 0;
        userId = store_.remoteUserNamed(r->linkId, text, &matches);
        if (matches > 1) return QStringLiteral("NAME_AMBIGUOUS");
        if (userId == 0) return QStringLiteral("NAME_UNKNOWN");
        name = text;
    }

    {
        std::lock_guard<std::mutex> lock(blockedMutex_);
        const auto it = blockedUsers_.find({ fingerprint, userId });
        if (!blocked && it != blockedUsers_.end() && name.isEmpty()) name = it->second.name;
        if (!blocked && it != blockedUsers_.end() && alias.isEmpty()) alias = it->second.alias;
    }
    if (shown)
        *shown = QJsonObject{ {"fingerprint", plexus::formatFingerprint(fingerprint)}, {"alias", alias}, {"userId", QString::number(userId)},
                              {"name", name}, {"blocked", blocked} };

    const QJsonObject details{ {"alias", alias}, {"fingerprint", plexus::formatFingerprint(fingerprint)}, {"userId", QString::number(userId)},
                               {"name", name} };
    if (!blocked) {
        if (!store_.deleteBlockedUser(fingerprint, userId)) return QStringLiteral("SERVER_ERROR");
        bool was = false;
        {
            std::lock_guard<std::mutex> lock(blockedMutex_);
            was = blockedUsers_.erase({ fingerprint, userId }) > 0;
        }
        if (was && host_.auditAs) host_.auditAs(actor, model::audit::PlexusUserUnblock, details);
        return QString();
    }

    {
        std::lock_guard<std::mutex> lock(blockedMutex_);
        if (blockedUsers_.count({ fingerprint, userId })) return QString();
        if (blockedUsers_.size() >= static_cast<std::size_t>(kMaxOperatorBlockedUsers)) return QStringLiteral("TOO_MANY");
    }

    Store::BlockedUser row{ fingerprint, userId, name, alias, QDateTime::currentMSecsSinceEpoch() };
    if (!store_.insertBlockedUser(row)) return QStringLiteral("SERVER_ERROR");
    {
        std::lock_guard<std::mutex> lock(blockedMutex_);
        blockedUsers_[{ fingerprint, userId }] = row;
    }
    if (host_.auditAs) host_.auditAs(actor, model::audit::PlexusUserBlock, details);

    // Every member's conversation with them ends, told as the server's doing; what they left here goes. Their server
    // blocked too has no route, but its link and what was kept for it are there: forgotten all the same, or the
    // conversations would outlive the block once the server is unblocked.
    if (r) {
        forgetPerson(*r, QByteArray(), userId, QStringLiteral("server"));
    } else {
        for (const PlexusLinks::Peer& p : links_.peers()) {
            if (!plexus::sameFingerprint(p.fingerprint, fingerprint)) continue;
            Route kept;
            kept.linkId = p.linkId;
            kept.fingerprint = p.fingerprint;
            kept.server = serverHex(p.fingerprint);
            kept.alias = p.alias;
            forgetPerson(kept, QByteArray(), userId, QStringLiteral("server"));
        }
    }
    return QString();
}

QJsonArray PlexusDm::blockedUsersJson() const {
    std::vector<Store::BlockedUser> rows;
    {
        std::lock_guard<std::mutex> lock(blockedMutex_);
        for (const auto& [key, row] : blockedUsers_) rows.push_back(row);
    }
    std::sort(rows.begin(), rows.end(), [](const Store::BlockedUser& a, const Store::BlockedUser& b) { return a.sinceMs > b.sinceMs; });

    // The alias the link has now, when it is still linked; else the one it had.
    QHash<QByteArray, QString> aliases;
    for (const PlexusLinks::Peer& p : links_.peers()) aliases.insert(p.fingerprint, p.alias);

    QJsonArray out;
    for (const Store::BlockedUser& b : rows)
        out.append(QJsonObject{ {"fingerprint", plexus::formatFingerprint(b.fingerprint)}, {"alias", aliases.value(b.fingerprint, b.alias)},
                                {"userId", QString::number(b.remoteUserId)}, {"name", b.name}, {"since", static_cast<double>(b.sinceMs)} });
    return out;
}

// --- Forgetting --------------------------------------------------------------------------------------------

PlexusDm::Handled PlexusDm::forgetPerson(const Route& route, const QByteArray& itemId, uint64_t remoteUserId, const QString& why) {
    // Each device of each member who had a conversation with them hears it ended, and why; from no device of theirs
    // (an empty from_device_id, never NULL: the column is NOT NULL).
    QJsonObject payload{ {"fromServer", route.server}, {"alias", route.alias}, {"fromUserId", QString::number(remoteUserId)} };
    if (why == QLatin1String("server")) payload.insert(QStringLiteral("by"), QStringLiteral("server"));
    else payload.insert(QStringLiteral("forgotten"), true);

    std::vector<RemoteControl> controls;
    for (const uint64_t member : store_.membersWithRow(route.linkId, remoteUserId))
        for (const QString& device : db_.deviceList(member).devices)
            controls.push_back(RemoteControl{ member, device, QStringLiteral(""), QStringLiteral("END"), payload, 0 });

    switch (store_.forgetRemote(route.linkId, itemId, remoteUserId, controls)) {
        case Delivered::Duplicate: return Handled::Taken;
        case Delivered::Failed:    return Handled::Retry;
        case Delivered::Skipped:
        case Delivered::Done:      break;
    }

    // Their parked files after the rows (the store is another database): none of them is anyone's any more.
    if (attachments_) attachments_->purgeRemote(route.linkId, remoteUserId);
    for (const RemoteControl& c : controls)
        if (host_.toDevice) host_.toDevice(c.toUserId, c.toDeviceId, MAGIC_DM_SESSION_END, 0, c.rowId != 0 ? withControlRow(c.payload, c.rowId) : c.payload);
    return Handled::Taken;
}

PlexusDm::Handled PlexusDm::onForget(const Item& item) {
    const auto f = ForgetItem::parse(item.body);
    const auto r = routeOf(item);
    if (!f || !r || !r->dm2) return Handled::Dropped;

    // A server speaks only for its own members, so this forgets nobody but theirs; so many an hour.
    if (!spend(forgetsPerLink_, QString::number(r->linkId))) return Handled::Dropped;
    return forgetPerson(*r, f->id, f->userId, QStringLiteral("forgotten"));
}

PlexusDm::ForgetPlan PlexusDm::forgetPlan(uint64_t userId) {
    ForgetPlan plan;
    plan.userId = userId;
    if (userId == 0) return plan;
    plan.links = store_.linksOfMember(userId);
    plan.pairs = store_.pairsOfMember(userId);
    return plan;
}

void PlexusDm::forget(const ForgetPlan& plan) {
    if (stopped_.load() || plan.userId == 0) return;

    // What was queued for the account leaves every link first: nothing of it goes after it is gone.
    dropQueued(plan.userId);

    // The profiles of the people it talked with, once nobody else here does.
    for (const auto& [linkId, remote] : plan.pairs) store_.dropProfileIfUnused(linkId, remote);

    for (const quint64 linkId : plan.links) {
        const auto shown = label(linkId);
        const auto r = shown ? route(QByteArray::fromHex(shown->first.toLatin1())) : std::nullopt;
        if (!r || !r->dm) continue;
        if (!r->dm2) {
            noDm2(*r, "forgetting a deleted account");
            continue;
        }

        ForgetItem f{ newId(), plan.userId };
        if (enqueue(*r, kind::Forget, f.toBody()) != PlexusLinks::Enqueued::Ok)
            qWarning().noquote() << "plexus dm: linked server" << r->alias << "could not be told to forget a deleted account";
    }
}

void PlexusDm::dropQueued(uint64_t userId) {
    if (userId == 0) return;
    for (const PlexusLinks::Peer& p : links_.peers())
        if (links_.deleteOwned(p.linkId, userId, { QStringLiteral("dm/") }) < 0)
            qWarning() << "plexus dm: the items queued for a banned account could not all be dropped from link" << p.linkId;
}

}
