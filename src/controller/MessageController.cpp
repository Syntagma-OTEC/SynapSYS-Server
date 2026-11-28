#include "MessageController.h"
#include "../model/Message.h"
#include "../shared/SecureProtocol.h"
#include <array>
#include <iostream>
#include <iterator>
#include <unordered_set>
#include <algorithm>
#include <chrono>
#include <optional>
#include <sys/socket.h>
#include <QDateTime>
#include <QJsonArray>

#include "src/utils/CoreUtils.h"
#include "src/services/RoleService.h"
#include "src/services/MediaAlbums.h"
#include "src/services/RoleMenus.h"
#include "handlers/HandlerSupport.h"
#include "../shared/NCCrypt.h"
#include "../model/Forward.h"
#include "../model/Post.h"
#include <QRegularExpression>

using synapsys::controller::MessageController;
using synapsys::model::Message;
using namespace synapsys::model;
namespace model = synapsys::model;
namespace services = synapsys::services;

namespace {
    /** @brief Longest name a channel or category may have. */
    constexpr int kMaxItemNameLength = 100;

    /**
     * @brief The real id an operation names, a client id from earlier in the batch included.
     * @return 0 if it is neither a number nor a client id already resolved.
     */
    /** @brief An audit entry for something a batch did, its actor filled in by whoever ran the batch. */
    void note(std::vector<model::AuditEntry>& done, const QString& action, model::AuditTarget kind, uint64_t id,
              const QJsonObject& details) {
        model::AuditEntry e;
        e.action = action;
        e.targetKind = kind;
        e.targetId = id;
        e.details = details;
        done.push_back(std::move(e));
    }

    /** @brief A channel or category as an entry names it: its id and its name at the time. */
    QJsonObject itemRef(uint64_t id, const QString& name) {
        return QJsonObject{ {"id", QString::number(id)}, {"name", name} };
    }

    uint64_t resolveItemId(const QString& idStr, const QHash<QString, uint64_t>& mappings) {
        if (idStr.startsWith(QLatin1String("temp-"))) return mappings.value(idStr, 0);
        bool ok = false;
        const uint64_t id = idStr.toULongLong(&ok);
        return ok ? id : 0;
    }
}

// Constructor for MessageController
MessageController::MessageController(ServerState& ctx) : context(ctx) {
    refreshChannelCache();
    for (const auto& row : msgDb.reflexRows(services::MessageDatabase::ReflexRows::Made)) reflexMade_.insert(row.id, row.owner);
    purgeOrphanedMessages();
    loadRules();
    // After the purge, so what it removed is never read.
    msgDb.startIndexing();

    // Last, with everything it reads in place.
    treePusher_ = std::thread([this] { runTreePushes(); });
}

MessageController::~MessageController() {
    // First, while everything it touches is still whole. It waits for a role
    // change in flight (a reflex, a timer) to finish telling this controller;
    // none reaches it afterwards.
    if (roles_) roles_->setHoldersChanged({});

    stopTreePushes();
}

void MessageController::stopTreePushes() {
    {
        std::lock_guard<std::mutex> lock(treesMutex_);
        treesStop_ = true;
    }
    treesAsked_.notify_one();
    if (treePusher_.joinable()) treePusher_.join();
}

void MessageController::purgeOrphanedMessages() {
    QSet<uint64_t> existing;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it) existing.insert(it.key());
    }

    const std::vector<uint64_t> orphans = msgDb.orphanedChannels(existing);
    if (orphans.empty()) return;

    const std::vector<uint64_t> messages = msgDb.deleteMessagesInChannels(orphans);
    attachmentDb.removeForMessages(QVector<uint64_t>(messages.begin(), messages.end()));
    msgDb.removeCards(messages);
    msgDb.removeForums(orphans);
    const std::vector<uint64_t> pages = msgDb.removeDocs(orphans);
    attachmentDb.removeForMessages(QVector<uint64_t>(pages.begin(), pages.end()));
    msgDb.removeLists(orphans);
    msgDb.removeEvents(orphans);
    msgDb.removeScheduling(orphans);
    msgDb.removePostAcksIn(orphans);
    const std::vector<uint64_t> waiting = msgDb.removeScheduledIn(orphans);
    attachmentDb.removeForMessages(QVector<uint64_t>(waiting.begin(), waiting.end()));
    std::cout << "[INFO] Removed " << messages.size() << " message(s) left behind by "
              << orphans.size() << " channel(s) deleted while the server stopped\n";
}

void MessageController::refreshChannelCache() {
    // The tree is read again when next wanted, whatever is read here.
    {
        std::lock_guard<std::mutex> lock(treeMutex_);
        ++treeGeneration_;
        treeKnown_ = false;
    }

    // Read and installed under one lock: two reloads on two workers would
    // otherwise be able to install in the wrong order, and a channel moved
    // out of a category would keep that category's audience.
    std::lock_guard<std::mutex> refresh(channelRefreshMutex_);
    QHash<uint64_t, services::MessageDatabase::ChannelPlace> fresh = msgDb.channelPlaces();

    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels_ = std::move(fresh);
    channelsGeneration_.fetch_add(1, std::memory_order_release);
}

void MessageController::setRoles(services::RoleService& roles) {
    roles_ = &roles;
    roles_->setHoldersChanged([this](uint64_t userId) { holdersChanged(userId); });
    roles_->foldPendingChannels([this](uint64_t channel) { return categoryOf(channel); });
}

void MessageController::holdersChanged(uint64_t userId) {
    // Called with RoleService's writers' lock held, after the change is in
    // memory: whatever is worked out from here on sees it.
    std::lock_guard<std::mutex> lock(visibleMutex_);
    const uint64_t at = ++holdersAt_;
    holderChangedAt_.insert(userId, at);

    holderLog_.emplace_back(at, userId);
    if (holderLog_.size() > kHolderLog) holderLog_.pop_front();

    // Only theirs: everyone else sees what they saw.
    visible_.remove(userId);
}

uint64_t MessageController::categoryOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).category;
}

uint64_t MessageController::reflexOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return reflexMade_.value(channelId, 0);
}

void MessageController::setReflexChannel(uint64_t channelId, uint64_t reflex) {
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        if (reflex == 0) reflexMade_.remove(channelId);
        else reflexMade_.insert(channelId, reflex);
    }

    // The tree says which channels a reflex made; it is read again when next wanted.
    std::lock_guard<std::mutex> lock(treeMutex_);
    ++treeGeneration_;
    treeKnown_ = false;
}

model::ChannelType MessageController::channelType(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).type;
}

std::vector<uint64_t> MessageController::allChannels() {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels.reserve(static_cast<size_t>(channels_.size()));
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it) channels.push_back(it.key());
    return channels;
}

std::vector<uint64_t> MessageController::topLevelChannels() {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->parent == 0) channels.push_back(it.key());
    return channels;
}

std::vector<uint64_t> MessageController::channelsIn(uint64_t categoryId) {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    // Threads carry their parent's category in the cache but are not in it
    // themselves: judged as a channel, one would be judged by the
    // category's set, not by its parent's.
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->category == categoryId && it->parent == 0) channels.push_back(it.key());
    return channels;
}

bool MessageController::showsCategory(uint64_t userId, uint64_t categoryId) {
    if (!roles_ || categoryId == 0) return false;

    const std::vector<uint64_t> channels = channelsIn(categoryId);
    for (uint64_t channel : channels)
        if (hasPermission(roles_->channelPermissions(userId, channel, categoryId), ViewChannel)) return true;
    if (!channels.empty()) return false;

    const quint64 serverPerms = roles_->serverPermissions(userId);
    const bool manages = hasPermission(serverPerms, ManagePermissions) || hasPermission(serverPerms, ManageChannels);
    return manages && hasPermission(roles_->channelPermissions(userId, 0, categoryId), ViewChannel);
}

bool MessageController::canView(uint64_t userId, uint64_t channelId) {
    return viewersAmong({ userId }, channelId).contains(userId);
}

std::shared_ptr<const services::MessageDatabase::ThreadAudience> MessageController::audienceOf(uint64_t channelId, uint64_t* parent,
                                                                                              uint64_t* category) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    const auto it = channels_.constFind(channelId);
    if (it == channels_.constEnd() || !it->audience) return nullptr;
    if (parent) *parent = it->parent;
    if (category) *category = it->category;
    return it->audience;
}

bool MessageController::admits(uint64_t userId, const services::MessageDatabase::ThreadAudience& audience, uint64_t parent,
                               uint64_t category) {
    if (userId == audience.starter || audience.members.contains(userId)) return true;
    if (!roles_) return false;

    const QVector<quint64> held = roles_->rolesOf(userId);
    for (quint64 role : audience.roles)
        if (held.contains(role)) return true;

    // Asked last: it is the dearest to work out, and the rarest reason.
    return managesPrivateThreads(userId, parent, category);
}

bool MessageController::managesPrivateThreads(uint64_t userId, uint64_t parent, uint64_t category) {
    if (!roles_) return false;

    // Remembered with what an account sees, under the same generations, in a key of its own: the top bit says
    // it is this and not a channel's id. Read before anything is looked up, as viewersAmong() does.
    constexpr uint64_t kManagesKey = 1ULL << 63;
    const uint64_t key = parent | kManagesKey;
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);
    uint64_t holderAt = 0;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        const auto it = visible_.constFind(userId);
        if (it != visible_.constEnd() && it->roles == rolesAt && it->channels == channelsAt) {
            const auto known = it->sees.constFind(key);
            if (known != it->sees.constEnd()) return *known;
        }
        holderAt = holderChangedAt_.value(userId);
    }

    const bool manages = hasPermission(roles_->channelPermissions(userId, parent, category), ManagePrivateThreads);

    std::lock_guard<std::mutex> lock(visibleMutex_);
    rememberSeen(userId, key, manages, rolesAt, channelsAt, holderAt);
    return manages;
}

bool MessageController::letsIn(uint64_t userId, uint64_t channelId) {
    uint64_t parent = 0, category = 0;
    const auto audience = audienceOf(channelId, &parent, &category);
    return !audience || admits(userId, *audience, parent, category);
}

bool MessageController::letsIn(uint64_t userId, const model::Thread& thread) {
    if (!thread.isPrivate) return true;
    const services::MessageDatabase::ThreadAudience audience{ thread.createdBy, thread.roles, thread.members };
    return admits(userId, audience, thread.channelId, categoryOf(thread.channelId));
}

bool MessageController::isPrivateThread(uint64_t channelId) {
    return audienceOf(channelId) != nullptr;
}

bool MessageController::seesNow(uint64_t userId, uint64_t from, uint64_t category) {
    return hasPermission(roles_->channelPermissions(userId, from, category), ViewChannel);
}

void MessageController::rememberSeen(uint64_t userId, uint64_t from, bool sees, uint64_t rolesAt, uint64_t channelsAt,
                                     uint64_t holderAt) {
    // Worked out across a change: not kept, and worked out again next time.
    if (roles_->rolesGeneration() != rolesAt || channelsGeneration_.load(std::memory_order_acquire) != channelsAt) return;
    if (holderChangedAt_.value(userId) != holderAt) return;

    VisibleChannels& known = visible_[userId];
    if (known.roles != rolesAt || known.channels != channelsAt) known = VisibleChannels{ rolesAt, channelsAt, {} };
    known.sees.insert(from, sees);
}

bool MessageController::canSendIn(uint64_t userId, uint64_t channelId) {
    if (!roles_) return false;

    uint64_t category = 0, from = channelId;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        auto it = channels_.constFind(channelId);
        if (it == channels_.constEnd()) return false;
        category = it->category;
        if (it->parent != 0) from = it->parent;
    }

    const quint64 perms = roles_->channelPermissions(userId, from, category);
    return hasPermission(perms, ViewChannel) && hasPermission(perms, SendMessages);
}

// Broadcast a message to all connected clients (now encrypted)
void MessageController::broadcastMessage(const std::string& message) {
    QJsonObject payload;
    payload["message"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_SYSTEM_MESSAGE);
}

int MessageController::sweepDocFiles() {
    // A file is named by its id inside the page's words, which the server
    // opens with the channel's key; anything in them shaped like one counts.
    static const QRegularExpression kFileId(QStringLiteral("[0-9a-f]{32}"));
    int freed = 0;
    for (const auto& [pageId, channelId] : msgDb.docPagesWithChannels()) {
        // A save binds its new files and writes the page under this lock: none is ever caught in between.
        const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
        std::unique_lock<std::mutex> lock(*channelLock);

        const QVector<QString> held = attachmentDb.filesOfMessage(pageId);
        if (held.isEmpty()) continue;
        QSet<QString> unnamed(held.begin(), held.end());

        // Only words that open as a page's (an object with its body and files) say what a page names;
        // a version that does not keeps every file, as it might name any of them.
        NCCrypt crypt(channelKey(channelId));
        bool readable = true;
        const auto strike = [&](const QString& sealed) {
            const QString plain = QString::fromStdString(crypt.msgDecrypt(sealed.toStdString()));
            const QJsonDocument parsed = QJsonDocument::fromJson(plain.toUtf8());
            if (!parsed.isObject() || !parsed.object().contains(QStringLiteral("body"))) {
                readable = false;
                return;
            }
            for (auto it = kFileId.globalMatch(plain); it.hasNext();) unnamed.remove(it.next().captured(0));
        };

        const auto page = msgDb.docPage(pageId, true);
        if (!page) continue;
        strike(page->content);

        // Newest versions first, and only until every file is found named. Each one the page keeps
        // must be read: one that cannot be (its seal fails, it is gone meanwhile) might name any file.
        constexpr int kPage = model::docs::kHistoryPageSize;
        int64_t total = 0, read = 0;
        for (int offset = 0; readable && !unnamed.isEmpty(); offset += kPage) {
            bool more = false;
            const auto versions = msgDb.docVersions(pageId, offset, kPage, &more, &total);
            for (const auto& v : versions) {
                if (!readable || unnamed.isEmpty()) break;
                const auto kept = msgDb.docVersion(pageId, v.version);
                if (!kept) {
                    readable = false;
                    break;
                }
                strike(kept->content);
                ++read;
            }
            if (offset + kPage >= total) break;
        }
        if (!readable || (!unnamed.isEmpty() && read < total)) continue;

        for (const QString& id : unnamed) {
            attachmentDb.remove(id);
            ++freed;
        }
    }
    return freed;
}

void MessageController::broadcastIntegrityReadOnly(const QStringList& channelIds) {
    QJsonObject payload;
    payload["code"] = QStringLiteral("INTEGRITY_READ_ONLY");
    payload["channels"] = QJsonArray::fromStringList(channelIds);
    payload["message"] = QStringLiteral("Part of this server's stored data was changed outside the server. Until its operator "
                                        "looks at it, that part is read-only.");
    broadcastPayload(payload, MAGIC_SYSTEM_MESSAGE);
}

// Handle a new chat message from a client (now encrypted broadcast)
bool MessageController::handleClientMessage(const Message& incoming, const QVector<QString>& attachmentIds, uint64_t* madeId,
                                            const QVector<QString>& reflexShown) {
    if (incoming.username().isEmpty() || incoming.content().isEmpty()) {
        std::cerr << "Invalid message received\n";
        return false;
    }

    Message msg = incoming;
    uint64_t msgId = generateSnowflake();
    msg.setId(QString::number(msgId));

    // The files first, each claimed for this message alone. A claim that does
    // not take leaves no message behind it, and nothing bound to one that
    // never was.
    if (!attachmentDb.bindToMessage(attachmentIds, msg.userId(), msgId)) {
        attachmentDb.removeForMessages({ msgId });
        return false;
    }

    // A reflex's are its own, and only noted as shown here, before anyone can read the message that names them.
    const uint64_t channel = msg.channelId().toULongLong();
    if (!attachmentDb.noteShown(reflexShown, channel, msgId)) {
        attachmentDb.removeForMessages({ msgId });
        return false;
    }

    // Refused in a channel that is read-only: its files go with it.
    if (!msgDb.insertMessageWithId(msg, msgId, parentOf(channel) != 0)) {
        attachmentDb.removeForMessages({ msgId });
        return false;
    }

    // A message in a thread brings it back to the channel list, its author
    // following it: said first, so a thread gone quiet is known again, with
    // its channel's key, by the time its message arrives.
    noteThreadActivity(channel, msg.userId());

    QJsonObject payload;
    payload["message"] = msg.toJsonObject();
    broadcastToChannel(payload, MAGIC_CHAT_MESSAGE, channel);
    if (madeId) *madeId = msgId;
    return true;
}

bool MessageController::publishPost(const Message& incoming, uint64_t heldBy, uint64_t* madeId) {
    if (incoming.username().isEmpty() || incoming.content().isEmpty()) return false;

    Message msg = incoming;
    const uint64_t msgId = generateSnowflake();
    msg.setId(QString::number(msgId));

    // Its files, held for it while it waited, are the message's before anyone can read it.
    if (!attachmentDb.rebindMessage(heldBy, msgId)) return false;

    const uint64_t channel = msg.channelId().toULongLong();
    if (!msgDb.insertMessageWithId(msg, msgId, parentOf(channel) != 0)) return false;

    QJsonObject payload;
    payload["message"] = msg.toJsonObject();
    broadcastToChannel(payload, MAGIC_CHAT_MESSAGE, channel);
    if (madeId) *madeId = msgId;
    return true;
}

void MessageController::announcePostAck(uint64_t channelId, uint64_t messageId, int count) {
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)}, {"messageId", QString::number(messageId)}, {"count", count} },
                       MAGIC_POST_ACK_UPDATE, channelId);
}

void MessageController::cancelScheduledGroup(uint64_t groupId) {
    const std::vector<uint64_t> gone = msgDb.removeScheduledGroup(groupId);
    attachmentDb.removeForMessages(QVector<uint64_t>(gone.begin(), gone.end()));
}

void MessageController::announceScheduled(uint64_t channelId) {
    const QJsonObject payload{ {"channelId", QString::number(channelId)} };
    broadcastToSome(payload, MAGIC_POST_SCHEDULED_UPDATE, [this, channelId](const std::vector<uint64_t>& users) {
        QSet<uint64_t> wanted;
        if (!roles_) return wanted;
        for (uint64_t user : viewersAmong(users, channelId)) {
            const quint64 perms = gatedByRules(user, model::permissionsIn(channelType(channelId),
                                               roles_->channelPermissions(user, permissionsFrom(channelId), categoryOf(channelId))));
            if (model::hasPermission(perms, model::CreateAnnouncements) || model::hasPermission(perms, model::ManageAnnouncements))
                wanted.insert(user);
        }
        return wanted;
    });
}

bool MessageController::applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError,
                                          std::vector<model::AuditEntry>* applied) {
    outTempToReal.clear();
    outError.clear();
    std::vector<model::AuditEntry> local;
    std::vector<model::AuditEntry>& done = applied ? *applied : local;
    BatchPlaces placed;

    // Whatever the batch got through before it ended is in the database, so the
    // cache and the tree are read again on every way out, a refusal part-way too.
    struct Refresh {
        MessageController& self;
        ~Refresh() {
            try { self.refreshChannelCache(); }
            catch (const std::exception& e) { qWarning() << "Channel cache refresh failed:" << e.what(); }
        }
    } refresh{ *this };

    // Deletes go last, whatever order they came in. A delete takes the
    // category's channels with it as the database has them at that moment,
    // so one that ran before the layout moved a channel out would delete the
    // channel, its messages and its files too. Everything else keeps its order.
    std::vector<QJsonObject> ordered, deletes;
    for (const QJsonValue& v : ops) {
        if (!v.isObject()) continue;
        QJsonObject op = v.toObject();
        (toChannelOpType(op["type"].toString()) == ChannelOpType::DeleteItem ? deletes : ordered).push_back(std::move(op));
    }
    ordered.insert(ordered.end(), std::make_move_iterator(deletes.begin()), std::make_move_iterator(deletes.end()));

    try {
        for (const QJsonObject& op : ordered) {
            QString type = op["type"].toString();

            ChannelOpType opType = toChannelOpType(type);

            switch (opType) {
            case ChannelOpType::CreateCategory:
                if (!applyCreateCategory(op, outTempToReal, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::CreateChannel:
                if (!applyCreateChannel(op, outTempToReal, placed, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::UpdateItem:
                if (!applyUpdateItem(op, outTempToReal, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::DeleteItem:
                if (!applyDeleteItem(op, outTempToReal, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::SetPermissions:
            case ChannelOpType::ClearPermissions:
                if (!applyPermissionOp(op, outTempToReal, placed, opType == ChannelOpType::ClearPermissions, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::SyncPermissions:
            case ChannelOpType::DetachPermissions:
                if (!applySyncOp(op, outTempToReal, placed, opType == ChannelOpType::SyncPermissions, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::SetLayout:
                if (!applySetLayout(op, outTempToReal, placed, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::Unknown:
                outError = "Unknown operation type: " + type;
                return false;
            }
        }

        return true;
    }
    catch (const std::exception& e) {
        // The driver's words stay in the log; they can name the database host.
        qWarning() << "Channel batch failed:" << e.what();
        outError = QStringLiteral("SERVER_ERROR");
        return false;
    }
}

uint64_t MessageController::categoryInBatch(uint64_t channelId, const BatchPlaces& placed) {
    const auto it = placed.constFind(channelId);
    return it != placed.constEnd() ? *it : categoryOf(channelId);
}

bool MessageController::applyPermissionOp(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, const BatchPlaces& placed,
                                          bool clear, QString& error, std::vector<model::AuditEntry>& done) {
    if (!roles_) { error = "Roles are not available"; return false; }

    const uint64_t id = resolveItemId(op["client_id"].toString().isEmpty() ? op["id"].toString() : op["client_id"].toString(), mappings);
    if (id == 0) { error = "Unknown or unresolved id in permission operation"; return false; }

    const QString kind = op["kind"].toString();
    if (kind != QLatin1String("channel") && kind != QLatin1String("category")) {
        error = "Permission operation needs kind channel or category";
        return false;
    }
    const bool category = kind == QLatin1String("category");
    const uint64_t categoryId = category ? 0 : categoryInBatch(id, placed);
    if (!category && categoryId == 0) { error = "Permission operation on a channel in no category"; return false; }

    // A role or a member: exactly one, checked before the batch ran.
    Overwrite subject;
    subject.member = op.contains("userId");
    bool ok = false;
    subject.id = op[subject.member ? "userId" : "roleId"].toString().toULongLong(&ok);
    if (!ok || subject.id == 0) { error = "Invalid subject in permission operation"; return false; }

    // What it was, for the entry: from what to what, and whether a synced channel took its own copy.
    const bool detaching = !category && roles_->synced(id);
    const Overwrite before = entryFor(roles_->effectiveOverwrites(category ? 0 : id, category ? id : categoryId), subject);

    QString result;
    Overwrite after = subject;
    bool pickDropped = false;
    if (clear) {
        result = roles_->clearOverwrite(id, categoryId, category, subject);
    } else {
        after.allow = op["allow"].toString().toULongLong() & kChannelPermissions;
        after.deny  = op["deny"].toString().toULongLong() & kChannelPermissions & ~after.allow;
        after.required = op["required"].toBool();
        // The account was there when the batch was checked; the database's key holds it to that.
        result = roles_->setOverwrite(id, categoryId, category, after, subject.member, &pickDropped);
    }
    if (!result.isEmpty()) { error = result; return false; }

    // A role members could pick, allowed more here: everyone's list shows it can be picked no more.
    if (pickDropped) broadcastToChannel(QJsonObject{ {"roles", roles_->rolesJson()} }, MAGIC_ROLE_LIST, 0);

    // A clear of nothing on a synced channel leaves it synced and is not an entry.
    if (clear && before.empty()) return true;

    QJsonObject details{
        {"name", msgDb.itemName(id, category)},
        {"allowBefore", QString::number(before.allow)}, {"denyBefore", QString::number(before.deny)},
        {"allow", QString::number(after.allow)}, {"deny", QString::number(after.deny)},
    };
    if (pickDropped) details["pickDropped"] = true;
    if (before.required != after.required) details["required"] = after.required;
    if (subject.member) {
        // Ids only: an account's name is sealed where it is kept, and the log is not to hold it in the clear.
        details["member"] = QJsonObject{ {"id", QString::number(subject.id)} };
    } else {
        const auto role = roles_->role(subject.id);
        details["role"] = QJsonObject{ {"id", QString::number(subject.id)}, {"name", role ? role->name : QString()} };
    }
    if (detaching && !roles_->synced(id)) details["detached"] = true;

    note(done, clear ? model::audit::OverwriteClear : model::audit::OverwriteSet,
         category ? model::AuditTarget::Category : model::AuditTarget::Channel, id, details);
    return true;
}

bool MessageController::applySyncOp(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, const BatchPlaces& placed,
                                    bool sync, QString& error, std::vector<model::AuditEntry>& done) {
    if (!roles_) { error = "Roles are not available"; return false; }

    const uint64_t id = resolveItemId(op["client_id"].toString().isEmpty() ? op["id"].toString() : op["client_id"].toString(), mappings);
    const uint64_t categoryId = id != 0 ? categoryInBatch(id, placed) : 0;
    if (id == 0 || categoryId == 0) { error = "Unknown channel, or one in no category, to sync"; return false; }

    // Already as asked: nothing changes, and nothing is written in the log.
    if (roles_->synced(id) == sync) return true;

    const QString result = sync ? roles_->sync(id) : roles_->detach(id, categoryId);
    if (!result.isEmpty()) { error = result; return false; }

    note(done, sync ? model::audit::OverwriteSync : model::audit::OverwriteDetach, model::AuditTarget::Channel, id,
         { {"name", msgDb.itemName(id, false)}, {"inCategory", itemRef(categoryId, msgDb.itemName(categoryId, true))} });
    return true;
}

// HELPERS

bool MessageController::applyCreateCategory(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error,
                                            std::vector<model::AuditEntry>& done) {
    QString name     = cleanName(op["name"].toString());
    QString clientId = op["client_id"].toString();

    if (name.isEmpty() || clientId.isEmpty()) {
        error = "Missing name or client_id in create_category";
        return false;
    }
    if (name.size() > kMaxItemNameLength) {
        error = QStringLiteral("NAME_TOO_LONG");
        return false;
    }

    uint64_t newId = msgDb.createCategory(name.toStdString());
    mappings[clientId] = newId;
    note(done, model::audit::CategoryCreate, model::AuditTarget::Category, newId, { {"name", name} });
    return true;
}

bool MessageController::applyCreateChannel(const QJsonObject& op, QHash<QString, uint64_t>& mappings, BatchPlaces& placed,
                                           QString& error, std::vector<model::AuditEntry>& done) {
    QString name     = cleanName(op["name"].toString());
    QString clientId = op["client_id"].toString();
    QString catIdStr = op["category_id"].toString();

    if (name.isEmpty() || clientId.isEmpty() || catIdStr.isEmpty()) {
        error = "Missing name, client_id or category_id in create_channel";
        return false;
    }
    if (name.size() > kMaxItemNameLength) {
        error = QStringLiteral("NAME_TOO_LONG");
        return false;
    }

    uint64_t catId;
    if (catIdStr.startsWith("temp-")) {
        if (!mappings.contains(catIdStr)) {
            error = QString("Parent category temp ID not resolved: %1").arg(catIdStr);
            return false;
        }
        catId = mappings[catIdStr];
    } else {
        bool ok = false;
        catId = catIdStr.toULongLong(&ok);
        if (!ok) {
            error = "Invalid category_id format";
            return false;
        }
    }

    // Checked before the batch; a text channel when none was named.
    const model::ChannelType type = model::storedChannelType(op["channel_type"].toString());
    // One set of rules to a server.
    if (type == model::ChannelType::Rules && msgDb.rulesChannel() != 0) {
        error = QStringLiteral("RULES_EXISTS");
        return false;
    }

    // Synced with its category from the start: nothing to write for that.
    uint64_t newId = msgDb.createChannel(catId, name.toStdString(), type);
    mappings[clientId] = newId;
    placed.insert(newId, catId);
    note(done, model::audit::ChannelCreate, model::AuditTarget::Channel, newId,
         { {"name", name}, {"type", model::channelTypeKey(type)},
           {"inCategory", itemRef(catId, msgDb.itemName(catId, true))} });
    return true;
}

bool MessageController::applyUpdateItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error,
                                        std::vector<model::AuditEntry>& done) {
    QString idStr    = op["id"].toString();
    QString clientId = op["client_id"].toString();
    QString name     = cleanName(op["name"].toString());

    uint64_t id = 0;

    if (!clientId.isEmpty()) {
        if (!mappings.contains(clientId)) {
            error = QString("Cannot update: client_id %1 not resolved yet").arg(clientId);
            return false;
        }
        id = mappings[clientId];
    }
    else if (!idStr.isEmpty()) {
        bool ok = false;
        id = idStr.toULongLong(&ok);
        if (!ok || id == 0) {
            error = "Invalid or zero id in update";
            return false;
        }
    }
    else {
        error = "Update operation missing both id and client_id";
        return false;
    }

    if (name.isEmpty()) {
        error = "Update missing or empty name";
        return false;
    }
    if (name.size() > kMaxItemNameLength) {
        error = QStringLiteral("NAME_TOO_LONG");
        return false;
    }

    bool isCategory = (op["type"].toString() == "update_category");

    const QString before = msgDb.itemName(id, isCategory);
    if (!msgDb.updateItemName(id, name.toStdString(), isCategory)) {
        error = QString("Update failed for id %1 (item not found?)").arg(id);
        return false;
    }

    note(done, isCategory ? model::audit::CategoryRename : model::audit::ChannelRename,
         isCategory ? model::AuditTarget::Category : model::AuditTarget::Channel, id,
         { {"from", before}, {"to", name} });
    return true;
}

bool MessageController::applyDeleteItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error,
                                        std::vector<model::AuditEntry>& done) {
    QString idStr    = op["id"].toString();
    QString clientId = op["client_id"].toString();

    uint64_t id = 0;

    if (!clientId.isEmpty()) {
        if (!mappings.contains(clientId)) {
            error = QString("Cannot delete: client_id %1 not resolved").arg(clientId);
            return false;
        }
        id = mappings[clientId];
    }
    else if (!idStr.isEmpty()) {
        bool ok = false;
        id = idStr.toULongLong(&ok);
        if (!ok || id == 0) {
            error = "Invalid or zero id in delete";
            return false;
        }
    }
    else {
        error = "Delete operation missing both id and client_id";
        return false;
    }

    bool isCategory = (op["type"].toString() == "delete_category");

    // The channels that went, a category's included, straight from the
    // database: one created earlier in this same batch is not in the cache yet.
    const QString name = msgDb.itemName(id, isCategory);
    std::vector<uint64_t> removedChannels;
    if (!msgDb.deleteItem(id, isCategory, &removedChannels)) {
        error = QString("Delete failed for id %1 (item not found?)").arg(id);
        return false;
    }

    // What was said in them goes with them, files included: no client can
    // reach a channel that no longer exists.
    const std::vector<uint64_t> messages = msgDb.deleteMessagesInChannels(removedChannels);
    attachmentDb.removeForMessages(QVector<uint64_t>(messages.begin(), messages.end()));
    msgDb.removeCards(messages);

    // A Watch together session showing something of theirs ends.
    if (mediaItemsGone_ && !messages.empty()) mediaItemsGone_(messages);
    msgDb.removeForums(removedChannels);
    const std::vector<uint64_t> pages = msgDb.removeDocs(removedChannels);
    attachmentDb.removeForMessages(QVector<uint64_t>(pages.begin(), pages.end()));
    msgDb.removeLists(removedChannels);
    msgDb.removeEvents(removedChannels);
    msgDb.removeScheduling(removedChannels);
    msgDb.removePostAcksIn(removedChannels);
    const std::vector<uint64_t> waiting = msgDb.removeScheduledIn(removedChannels);
    attachmentDb.removeForMessages(QVector<uint64_t>(waiting.begin(), waiting.end()));

    // The rules go with their channel, and with them what nobody could do without agreeing.
    bool rulesGone = false;
    {
        std::lock_guard<std::mutex> lock(rulesMutex_);
        if (rules_.channel != 0 && std::find(removedChannels.begin(), removedChannels.end(), rules_.channel) != removedChannels.end()) {
            rules_ = RulesState{};
            agreed_.clear();
            rulesGone = true;
        }
    }

    if (rulesGone) {
        msgDb.removeRules();
        broadcastRulesUpdate();
    }

    if (roles_) {
        roles_->removeOverwritesFor(id, isCategory);
        for (uint64_t channel : removedChannels)
            if (isCategory) roles_->removeOverwritesFor(channel, false);
    }

    // A Roles channel's page goes with it, and a media channel's albums.
    if (roleMenus_) roleMenus_->remove(removedChannels);
    if (mediaAlbums_) {
        // Their own covers' files with them.
        const std::vector<uint64_t> albums = mediaAlbums_->albumIdsIn(removedChannels);
        attachmentDb.removeForAlbums(QVector<uint64_t>(albums.cbegin(), albums.cend()));
        mediaAlbums_->removeChannels(removedChannels);
    }

    // A channel a reflex made is no longer its to keep count of once it is gone.
    for (uint64_t channel : removedChannels) {
        if (reflexOf(channel) == 0) continue;
        msgDb.removeReflexRow(services::MessageDatabase::ReflexRows::Made, channel);
        setReflexChannel(channel, 0);
    }

    QJsonObject details{ {"name", name} };
    if (isCategory) details["channels"] = static_cast<int>(removedChannels.size());
    note(done, isCategory ? model::audit::CategoryDelete : model::audit::ChannelDelete,
         isCategory ? model::AuditTarget::Category : model::AuditTarget::Channel, id, details);
    return true;
}

bool MessageController::applySetLayout(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, BatchPlaces& placed,
                                       QString& error, std::vector<model::AuditEntry>& done) {
    if (!op["layout"].isArray() || (op.contains("sync") && !op["sync"].isArray())) {
        error = "Missing layout in set_layout";
        return false;
    }

    // The moved channels that are to follow where they go; every other moved one keeps what applied to it.
    QSet<uint64_t> following;
    for (const QJsonValue& v : op["sync"].toArray()) {
        const uint64_t id = resolveItemId(v.toString(), mappings);
        if (id == 0) {
            error = "Layout syncs a channel that is not known";
            return false;
        }
        following.insert(id);
    }

    std::vector<services::MessageDatabase::LayoutCategory> layout;
    for (const QJsonValue& entryVal : op["layout"].toArray()) {
        const QJsonObject entry = entryVal.toObject();
        services::MessageDatabase::LayoutCategory category;
        category.id = resolveItemId(entry["category"].toString(), mappings);
        if (category.id == 0 || !entry["channels"].isArray()) {
            error = "Layout entry without a known category or a channel list";
            return false;
        }
        for (const QJsonValue& ch : entry["channels"].toArray()) {
            const uint64_t id = resolveItemId(ch.toString(), mappings);
            if (id == 0) {
                error = "Layout names a channel that is not known";
                return false;
            }
            category.channels.push_back(id);
        }
        layout.push_back(std::move(category));
    }

    std::vector<services::MessageDatabase::LayoutMove> moves;
    bool reordered = false;
    if (!msgDb.applyLayout(layout, error, &moves, &reordered)) return false;

    // Known where they now are before their permissions are settled: a
    // channel following its new category would otherwise be judged by the
    // old one's set until the batch ends, and its messages reach that
    // audience meanwhile.
    if (!moves.empty()) refreshChannelCache();

    // A moved channel keeps what applied to it, as its own copy of where it
    // was, or follows where it went: as it was asked. Each move has an entry
    // of its own. A plain reorder is one entry, and only when nothing moved:
    // the moves already say what happened.
    for (const auto& move : moves) {
        placed.insert(move.channel, move.to);

        const bool follows = following.contains(move.channel);
        const QString result = !roles_ ? QString() : follows ? roles_->sync(move.channel) : roles_->detach(move.channel, move.from);
        if (!result.isEmpty()) {
            // Moved, but its permissions not settled: kept out of sight until someone sees to it.
            qWarning() << "A moved channel's permissions could not be settled:" << result;
            error = result;
            return false;
        }

        note(done, model::audit::ChannelMove, model::AuditTarget::Channel, move.channel, {
            {"name", msgDb.itemName(move.channel, false)},
            {"fromCategory", itemRef(move.from, msgDb.itemName(move.from, true))},
            {"toCategory", itemRef(move.to, msgDb.itemName(move.to, true))},
            {"permissions", follows ? QStringLiteral("synced") : QStringLiteral("kept")},
        });
    }
    if (reordered && moves.empty())
        note(done, model::audit::ChannelReorder, model::AuditTarget::None, 0, {});
    return true;
}

QJsonArray MessageController::returnChannelStructure() {
    return wholeTree();
}

QJsonArray MessageController::wholeTree() {
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(treeMutex_);
        if (treeKnown_) return tree_;
        generation = treeGeneration_;
    }

    const QJsonArray fresh = msgDb.getChannelStructure();

    // Kept only if the structure did not change while it was read.
    std::lock_guard<std::mutex> lock(treeMutex_);
    if (generation == treeGeneration_) {
        tree_ = fresh;
        treeKnown_ = true;
    }
    return fresh;
}

QString MessageController::treeKey(uint64_t userId) {
    QVector<quint64> held = roles_ ? roles_->rolesOf(userId) : QVector<quint64>{};
    std::sort(held.begin(), held.end());

    QStringList parts;
    parts.reserve(held.size() + 2);
    for (quint64 role : held) parts << QString::number(role);
    parts << (mustAgreeToRules(userId) ? QStringLiteral("held") : QStringLiteral("free"));

    // Someone a category or channel names as a member sees a tree of their
    // own, shared with whoever is named the same way: by what it says, not
    // by whom, so a private channel's ten members are one tree, not ten.
    const QString named = roles_ ? roles_->memberOverwritesKey(userId) : QString();
    if (!named.isEmpty()) parts << QStringLiteral("member:") + named;

    // And someone timed out, whose permissions everywhere are cut down to reading.
    if (roles_ && roles_->isTimedOut(userId)) parts << QStringLiteral("out");
    return parts.join(u',');
}

std::vector<uint64_t> MessageController::threadsApart() {
    // A forum's posts, a list's items and a media channel's keep their threads in their own place, not in the tree.
    std::vector<uint64_t> apart = forumChannels();
    const std::vector<uint64_t> lists = listChannels();
    apart.insert(apart.end(), lists.begin(), lists.end());
    const std::vector<uint64_t> media = mediaChannels();
    apart.insert(apart.end(), media.begin(), media.end());
    return apart;
}

namespace {
    /** @return The channels of @p tree where the account it was made for manages private threads. */
    void addManagedChannels(const QJsonArray& tree, std::vector<uint64_t>& into) {
        for (const QJsonValue& cat : tree)
            for (const QJsonValue& ch : cat.toObject()["channels"].toArray()) {
                const QJsonObject o = ch.toObject();
                if (hasPermission(o["permissions"].toString().toULongLong(), ManagePrivateThreads))
                    into.push_back(o["id"].toString().toULongLong());
            }
    }
}

QJsonArray MessageController::structureFor(uint64_t userId) {
    const QJsonArray whole = wholeTree();
    if (!roles_) return whole;

    // The threads the channel list shows them, under their channels; a forum's posts are in the forum.
    // Read from the channels their tree holds only, so the cap counts what they may see.
    const QJsonArray tree = filteredTree(whole, userId);
    std::vector<uint64_t> shown;
    for (const QJsonValue& cat : tree)
        for (const QJsonValue& ch : cat.toObject()["channels"].toArray())
            shown.push_back(ch.toObject()["id"].toString().toULongLong());
    // Private threads they are not let into are left out by the read, so another's cannot fill their cap.
    services::MessageDatabase::ThreadViewers viewers;
    viewers.users = { userId };
    for (quint64 role : roles_->rolesOf(userId)) viewers.roles.push_back(role);
    addManagedChannels(tree, viewers.managedIn);

    std::vector<model::Thread> threads = msgDb.threadsShownTo(userId, threadsApart(), shown, viewers);
    threads.erase(std::remove_if(threads.begin(), threads.end(), [&](const model::Thread& t) { return !letsIn(userId, t); }),
                  threads.end());
    return withThreads(tree, threads);
}

QJsonArray MessageController::filteredTree(const QJsonArray& whole, uint64_t userId) {
    // The overwrite tables are for whoever may change them; to everyone
    // else they are a map of who is kept out of what.
    const quint64 serverPerms = roles_->serverPermissions(userId);
    const bool manages = hasPermission(serverPerms, ManagePermissions) || hasPermission(serverPerms, ManageChannels);

    QJsonArray out;
    for (const QJsonValue& catVal : whole) {
        QJsonObject cat = catVal.toObject();
        const uint64_t catId = cat["id"].toString().toULongLong();

        QJsonArray visible;
        for (const QJsonValue& chVal : cat["channels"].toArray()) {
            QJsonObject ch = chVal.toObject();
            const uint64_t chId = ch["id"].toString().toULongLong();
            // Nothing to do with messages where there are none.
            const quint64 perms = gatedByRules(userId, model::permissionsIn(model::storedChannelType(ch["type"].toString()),
                                                                            roles_->channelPermissions(userId, chId, catId)));
            if (!hasPermission(perms, ViewChannel)) continue;
            ch["permissions"] = QString::number(perms);
            ch["overwrites"]  = manages ? roles_->overwritesJson(chId, false) : QJsonArray();
            if (manages) {
                ch["synced"] = roles_->synced(chId);
                if (const uint64_t reflex = reflexOf(chId); reflex != 0) ch["reflex"] = QString::number(reflex);
            }

            // Slow mode and a lock, for everyone who sees the channel: their
            // client says why it waits or why it cannot write.
            const QJsonObject moderation = roles_->moderationJson(chId);
            for (auto it = moderation.constBegin(); it != moderation.constEnd(); ++it) ch.insert(it.key(), it.value());
            visible.append(ch);
        }
        // An empty category is shown to whoever may fill it and could see
        // what they put there. One whose channels are all hidden stays out,
        // name and all.
        const bool empty = cat["channels"].toArray().isEmpty();
        if (visible.isEmpty()
            && !(empty && manages && hasPermission(roles_->channelPermissions(userId, 0, catId), ViewChannel))) continue;

        cat["channels"]   = visible;
        cat["overwrites"] = manages ? roles_->overwritesJson(catId, true) : QJsonArray();
        out.append(cat);
    }
    return out;
}

QJsonArray MessageController::withThreads(QJsonArray tree, const std::vector<model::Thread>& threads) {
    if (threads.empty()) return tree;

    QHash<uint64_t, QJsonArray> byChannel;
    for (const model::Thread& t : threads) byChannel[t.channelId].append(t.toJson());

    for (qsizetype c = 0; c < tree.size(); ++c) {
        QJsonObject cat = tree[c].toObject();
        QJsonArray channels = cat["channels"].toArray();
        bool changed = false;

        for (qsizetype i = 0; i < channels.size(); ++i) {
            QJsonObject ch = channels[i].toObject();
            const auto it = byChannel.constFind(ch["id"].toString().toULongLong());
            if (it == byChannel.constEnd()) continue;

            ch["threads"] = *it;
            channels[i] = ch;
            changed = true;
        }

        if (!changed) continue;
        cat["channels"] = channels;
        tree[c] = cat;
    }
    return tree;
}

std::vector<Message> MessageController::returnChannelHistory(const QString& channelIdStr, const QString& before, int limit) {
    return msgDb.fetchMessagesByChannel(channelIdStr, before, limit);
}

std::vector<Message> MessageController::returnMessagesAfter(const QString& channelIdStr, const QString& after, int limit, bool& more) {
    return msgDb.fetchMessagesAfter(channelIdStr, after, limit, more);
}

QString MessageController::returnNewestMessageId(const QString& channelIdStr) {
    return msgDb.newestMessageId(channelIdStr);
}

std::vector<Message> MessageController::returnMessagesByIds(const QVector<int64_t>& ids) {
    return msgDb.fetchMessagesByIds(ids);
}

bool MessageController::sendSecure(SocketType clientSocket, SecureLayer* secureLayer, quint32 magic, quint8 status, const QJsonObject& payload) {
    if (!secureLayer) {
        qWarning() << "No SecureLayer for socket" << clientSocket << "- skipping send";
        return false;
    }
    return secureLayer->sendSecure(clientSocket, magic, status, payload);
}

void MessageController::broadcastPayload(const QJsonObject& payload, quint32 magic) {
    broadcastWhere(payload, magic, nullptr);
}

void MessageController::broadcastWhere(const QJsonObject& payload, quint32 magic, const std::function<bool(uint64_t)>& wanted) {
    // The whole channel, not the raw pointers inside it. The send happens after
    // the lock is dropped, and a connection ending in between would otherwise
    // free the SecureLayer and close the descriptor this is about to use.
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; };
    std::vector<Target> targets;

    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
        }
    }

    // The same bytes for everyone: serialised once, sealed for each.
    const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);

    // Who may see it is decided after the lock is dropped. It is a permission
    // check per recipient, and the accept thread and every connection ending
    // need this mutex in the meantime.
    for (const Target& t : targets) {
        if (wanted && !wanted(t.userId)) continue;
        const auto& channel = t.channel;
        if (!channel->layer || !channel->layer->sendSecureJson(channel->socket(), magic, 0, json)) {
            std::cerr << "Failed sending message to socket " << channel->socket() << std::endl;
        }
    }
}

void MessageController::broadcastToSome(const QJsonObject& payload, quint32 magic,
                                        const std::function<QSet<uint64_t>(const std::vector<uint64_t>&)>& decide) {
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; };
    std::vector<Target> targets;
    std::vector<uint64_t> users;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable()) {
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
                users.push_back(targets.back().userId);
            }
        }
    }
    if (targets.empty()) return;

    const QSet<uint64_t> to = decide(users);
    const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);
    for (const Target& t : targets) {
        if (!to.contains(t.userId) || !t.channel->layer) continue;
        if (!t.channel->layer->sendSecureJson(t.channel->socket(), magic, 0, json))
            std::cerr << "Failed sending message to socket " << t.channel->socket() << std::endl;
    }
}

void MessageController::broadcastToEach(quint32 magic,
                                        const std::function<QHash<uint64_t, QByteArray>(const std::vector<uint64_t>&)>& decide) {
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; };
    std::vector<Target> targets;
    std::vector<uint64_t> users;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable()) {
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
                users.push_back(targets.back().userId);
            }
        }
    }
    if (targets.empty()) return;

    const QHash<uint64_t, QByteArray> bodies = decide(users);
    for (const Target& t : targets) {
        const auto body = bodies.constFind(t.userId);
        if (body == bodies.constEnd() || !t.channel->layer) continue;
        if (!t.channel->layer->sendSecureJson(t.channel->socket(), magic, 0, *body))
            std::cerr << "Failed sending message to socket " << t.channel->socket() << std::endl;
    }
}

std::shared_ptr<const std::vector<uint64_t>> MessageController::readersOf(uint64_t channelId, uint64_t membersAt,
                                                                          const std::function<std::vector<uint64_t>()>& members) {
    if (!roles_) return std::make_shared<const std::vector<uint64_t>>();

    // Read first, as writersOf() does: an answer worked out across a change is not kept.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);
    uint64_t holdersAt = 0;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        holdersAt = holdersAt_;
    }

    {
        std::lock_guard<std::mutex> lock(writerAnswersMutex_);
        const auto it = readerAnswers_.constFind(channelId);
        if (it != readerAnswers_.constEnd() && it->rolesAt == rolesAt && it->channelsAt == channelsAt
            && it->membersAt == membersAt && it->holdersAt == holdersAt)
            return it->ids;
    }

    const std::vector<uint64_t> everyone = members();
    const QSet<uint64_t> seeing = viewersAmong(everyone, channelId);
    auto readers = std::make_shared<std::vector<uint64_t>>(seeing.cbegin(), seeing.cend());
    std::sort(readers->begin(), readers->end());

    // Kept only if nothing moved meanwhile, and starts over past a bound.
    static constexpr qsizetype kMaxKept = 1024;
    std::lock_guard<std::mutex> lock(writerAnswersMutex_);
    uint64_t holdersNow = 0;
    {
        std::lock_guard<std::mutex> held(visibleMutex_);
        holdersNow = holdersAt_;
    }
    if (roles_->rolesGeneration() == rolesAt && channelsGeneration_.load(std::memory_order_acquire) == channelsAt && holdersNow == holdersAt) {
        if (readerAnswers_.size() >= kMaxKept) readerAnswers_.clear();
        readerAnswers_.insert(channelId, WriterAnswer{ rolesAt, channelsAt, membersAt, holdersAt, readers });
    }
    return readers;
}

QJsonObject MessageController::viewersJson(const ViewerAnswer& answer) {
    if (!answer.listsViewers && answer.listed.isEmpty()) return QJsonObject{ {"all", true} };

    QJsonArray ids;
    for (uint64_t id : answer.listed) ids.append(QString::number(id));
    return QJsonObject{ {answer.listsViewers ? QStringLiteral("viewers") : QStringLiteral("hidden"), ids} };
}

QJsonObject MessageController::channelViewers(uint64_t channelId, uint64_t membersAt,
                                              const std::function<std::vector<uint64_t>()>& members) {
    if (!roles_) return {};

    // Read first, as viewersAmong() does: an answer worked out across a change is not kept.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);

    std::optional<ViewerAnswer> kept;
    {
        std::lock_guard<std::mutex> lock(viewerAnswersMutex_);
        const auto it = viewerAnswers_.constFind(channelId);
        if (it != viewerAnswers_.constEnd() && it->rolesAt == rolesAt && it->channelsAt == channelsAt && it->membersAt == membersAt)
            kept = *it;
    }

    // Who had their held roles changed since it was worked out, if that is still on record.
    uint64_t holdersAt = 0;
    std::vector<uint64_t> changed;
    bool onRecord = false;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        holdersAt = holdersAt_;
        if (kept && kept->holdersAt == holdersAt) return kept->answer;

        onRecord = kept && !holderLog_.empty() && holderLog_.front().first <= kept->holdersAt + 1;
        if (onRecord) {
            QSet<uint64_t> seen;
            for (auto it = holderLog_.crbegin(); it != holderLog_.crend() && it->first > kept->holdersAt; ++it)
                if (!seen.contains(it->second)) {
                    seen.insert(it->second);
                    changed.push_back(it->second);
                }
        }
    }

    // Patched for each of them, which is what a role picked from a menu
    // costs: one check, not one per member. Past a few, worked out again.
    static constexpr std::size_t kMostPatched = 256;
    ViewerAnswer answer;
    if (onRecord && changed.size() <= kMostPatched) {
        answer = *kept;

        uint64_t from = channelId, category = 0;
        {
            std::lock_guard<std::mutex> lock(channelCacheMutex_);
            const auto it = channels_.constFind(channelId);
            if (it != channels_.constEnd()) {
                category = it->category;
                if (it->parent != 0) {
                    from = it->parent;
                    category = channels_.value(from).category;
                }
            }
        }

        for (uint64_t id : changed) {
            const bool sees = seesNow(id, from, category);

            // {all} is a hidden list with nobody on it; a member who stops
            // seeing it starts one. The lists stay right if not the shortest.
            if (answer.listsViewers == sees) answer.listed.insert(id);
            else answer.listed.remove(id);
        }
        answer.answer = viewersJson(answer);
    } else {
        const std::vector<uint64_t> everyone = members();
        const QSet<uint64_t> seeing = viewersAmong(everyone, channelId);

        // Whichever says it in fewer ids.
        if (seeing.size() * 2 <= static_cast<qsizetype>(everyone.size()) && seeing.size() != static_cast<qsizetype>(everyone.size())) {
            answer.listsViewers = true;
            answer.listed = seeing;
        } else {
            for (uint64_t id : everyone)
                if (!seeing.contains(id)) answer.listed.insert(id);
        }
        answer.answer = viewersJson(answer);
    }

    answer.rolesAt = rolesAt;
    answer.channelsAt = channelsAt;
    answer.membersAt = membersAt;
    answer.holdersAt = holdersAt;

    // Kept only if nothing moved meanwhile; the table is one entry per channel
    // asked about, threads included, and starts over past a bound. A held
    // role changed meanwhile is after holdersAt, and patched next time.
    static constexpr qsizetype kMaxKept = 4096;
    std::lock_guard<std::mutex> lock(viewerAnswersMutex_);
    if (roles_->rolesGeneration() == rolesAt && channelsGeneration_.load(std::memory_order_acquire) == channelsAt) {
        if (viewerAnswers_.size() >= kMaxKept) viewerAnswers_.clear();
        viewerAnswers_.insert(channelId, answer);
    }
    return answer.answer;
}

std::shared_ptr<const std::vector<uint64_t>> MessageController::writersOf(uint64_t channelId, uint64_t membersAt,
                                                                          const std::function<std::vector<uint64_t>()>& members) {
    if (!roles_) return std::make_shared<const std::vector<uint64_t>>();

    // Read first, as channelViewers() does: an answer worked out across a change is not kept.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);
    uint64_t holdersAt = 0;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        holdersAt = holdersAt_;
    }

    {
        std::lock_guard<std::mutex> lock(writerAnswersMutex_);
        const auto it = writerAnswers_.constFind(channelId);
        if (it != writerAnswers_.constEnd() && it->rolesAt == rolesAt && it->channelsAt == channelsAt
            && it->membersAt == membersAt && it->holdersAt == holdersAt)
            return it->ids;
    }

    // Who sees it in one step, then who of them may write; a member's roles change
    // starts it over, which is rare next to how often a poll is opened.
    const std::vector<uint64_t> everyone = members();
    const QSet<uint64_t> seeing = viewersAmong(everyone, channelId);
    auto writers = std::make_shared<std::vector<uint64_t>>();
    writers->reserve(static_cast<size_t>(seeing.size()));
    for (uint64_t id : seeing)
        if (canSendIn(id, channelId)) writers->push_back(id);
    std::sort(writers->begin(), writers->end());

    // Kept only if nothing moved meanwhile, and starts over past a bound.
    static constexpr qsizetype kMaxKept = 1024;
    std::lock_guard<std::mutex> lock(writerAnswersMutex_);
    uint64_t holdersNow = 0;
    {
        std::lock_guard<std::mutex> held(visibleMutex_);
        holdersNow = holdersAt_;
    }
    if (roles_->rolesGeneration() == rolesAt && channelsGeneration_.load(std::memory_order_acquire) == channelsAt && holdersNow == holdersAt) {
        if (writerAnswers_.size() >= kMaxKept) writerAnswers_.clear();
        writerAnswers_.insert(channelId, WriterAnswer{ rolesAt, channelsAt, membersAt, holdersAt, writers });
    }
    return writers;
}

QSet<uint64_t> MessageController::viewersAmong(const std::vector<uint64_t>& userIds, uint64_t channelId) {
    QSet<uint64_t> yes;
    if (!roles_) return yes;

    // A private thread by whoever sees its channel and is let in; asked of
    // the few its channel's viewers are, and never remembered: who is in it
    // changes on its own.
    uint64_t privateParent = 0, privateCategory = 0;
    if (const auto audience = audienceOf(channelId, &privateParent, &privateCategory)) {
        QSet<uint64_t> seeing = viewersAmong(userIds, privateParent);
        for (auto it = seeing.begin(); it != seeing.end();)
            it = admits(*it, *audience, privateParent, privateCategory) ? std::next(it) : seeing.erase(it);
        return seeing;
    }

    // Read before anything is looked up: a change made after this is never
    // answered for by what is remembered with these.
    const uint64_t rolesAt = roles_->rolesGeneration();
    const uint64_t channelsAt = channelsGeneration_.load(std::memory_order_acquire);

    // A thread is seen by whoever sees its channel.
    uint64_t from = channelId, category = 0;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        const auto it = channels_.constFind(channelId);
        if (it == channels_.constEnd()) return yes;
        category = it->category;
        if (it->parent != 0) {
            from = it->parent;
            category = channels_.value(from).category;
        }
    }

    // What is remembered and current answers; the rest is worked out outside
    // the lock, each with where its held roles stood before it was.
    std::vector<uint64_t> unknown;
    QHash<uint64_t, uint64_t> holderAt;
    {
        std::lock_guard<std::mutex> lock(visibleMutex_);
        for (uint64_t id : userIds) {
            const auto it = visible_.constFind(id);
            const bool current = it != visible_.constEnd() && it->roles == rolesAt && it->channels == channelsAt;
            const auto seen = current ? it->sees.constFind(from) : QHash<uint64_t, bool>::const_iterator();
            if (current && seen != it->sees.constEnd()) {
                if (*seen) yes.insert(id);
                continue;
            }
            unknown.push_back(id);
            holderAt.insert(id, holderChangedAt_.value(id));
        }
    }
    if (unknown.empty()) return yes;

    QHash<uint64_t, bool> worked;
    for (uint64_t id : unknown) {
        if (worked.contains(id)) continue;
        const bool sees = seesNow(id, from, category);
        worked.insert(id, sees);
        if (sees) yes.insert(id);
    }

    std::lock_guard<std::mutex> lock(visibleMutex_);
    for (auto it = worked.constBegin(); it != worked.constEnd(); ++it)
        rememberSeen(it.key(), from, it.value(), rolesAt, channelsAt, holderAt.value(it.key()));
    return yes;
}

void MessageController::broadcastToChannel(const QJsonObject& payload, quint32 magic, uint64_t channelId) {
    if (channelId == 0) { broadcastPayload(payload, magic); return; }

    // Every recipient decided in one step, from the sets of channels each sees:
    // the roster's worth of users times a message each is the hot path of the whole server.
    broadcastToSome(payload, magic, [this, channelId](const std::vector<uint64_t>& users) { return viewersAmong(users, channelId); });
}

void MessageController::sendChannelStructureTo(SocketType clientSocket, SecureLayer* secureLayer, uint64_t userId) {
    sendSecure(clientSocket, secureLayer, MAGIC_CHANNEL_STRUCTURE, 0, QJsonObject{ {"channels", structureFor(userId)} });
}

void MessageController::broadcastChannelStructure() {
    {
        std::lock_guard<std::mutex> lock(treesMutex_);
        treesWanted_ = true;
    }
    treesAsked_.notify_one();
}

void MessageController::runTreePushes() {
    std::unique_lock<std::mutex> lock(treesMutex_);
    for (;;) {
        treesAsked_.wait(lock, [this] { return treesWanted_ || treesStop_; });
        if (treesStop_) return;

        // Whatever else is asked for meanwhile goes out in this round.
        treesAsked_.wait_for(lock, std::chrono::milliseconds(kTreeFoldMs), [this] { return treesStop_; });
        if (treesStop_) return;
        treesWanted_ = false;

        // An ask during the round sets treesWanted_ again: one more round after this one.
        lock.unlock();
        try {
            pushTreesNow();
        } catch (const std::exception& e) {
            qWarning() << "Sending the channel trees failed:" << e.what();
        } catch (...) {
            qWarning() << "Sending the channel trees failed";
        }
        lock.lock();
    }
}

void MessageController::pushTreesNow() {
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; };
    std::vector<Target> targets;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
        }
    }
    if (targets.empty()) return;

    const QJsonArray whole = wholeTree();
    if (!roles_) {
        const QByteArray json = QJsonDocument(QJsonObject{ {"channels", whole} }).toJson(QJsonDocument::Compact);
        for (const Target& t : targets)
            if (t.channel->layer) t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_CHANNEL_STRUCTURE, 0, json);
        return;
    }

    // Each account's tree first, filtered once per set of held roles: the
    // read below is only of channels one of them sees, and each account is
    // given only threads its own tree shows, so channels hidden from it can
    // never fill its cap.
    struct View {
        QJsonArray tree;
        QSet<uint64_t> channels;     ///< Every channel the tree holds.
        std::vector<int> active;     ///< Threads active now in those channels, in the read's order.
    };
    QHash<QString, View> views;
    std::vector<QString> keys;
    keys.reserve(targets.size());

    std::vector<uint64_t> users;
    users.reserve(targets.size());
    for (const Target& t : targets) {
        users.push_back(t.userId);
        keys.push_back(treeKey(t.userId));
        if (views.contains(keys.back())) continue;

        View view;
        view.tree = filteredTree(whole, t.userId);
        for (const QJsonValue& cat : std::as_const(view.tree))
            for (const QJsonValue& ch : cat.toObject()["channels"].toArray())
                view.channels.insert(ch.toObject()["id"].toString().toULongLong());
        views.insert(keys.back(), std::move(view));
    }
    std::sort(users.begin(), users.end());
    users.erase(std::unique(users.begin(), users.end()), users.end());

    // Every account's threads in one read, each account's picked from it below.
    QSet<uint64_t> seenByAnyone;
    for (const View& view : std::as_const(views)) seenByAnyone.unite(view.channels);
    const std::vector<uint64_t> onlyIn(seenByAnyone.cbegin(), seenByAnyone.cend());
    // The audiences of every account of this round together: a private thread none of them is let into is not read.
    services::MessageDatabase::ThreadViewers viewers;
    viewers.users = users;
    QSet<quint64> heldRoles;
    for (uint64_t user : users)
        for (quint64 role : roles_->rolesOf(user)) heldRoles.insert(role);
    viewers.roles.assign(heldRoles.cbegin(), heldRoles.cend());
    for (const View& view : std::as_const(views)) addManagedChannels(view.tree, viewers.managedIn);

    const std::vector<model::Thread> threads = msgDb.threadsShownToAny(users, threadsApart(), onlyIn, viewers);
    const QDateTime now = QDateTime::currentDateTimeUtc();

    // Split once: a thread active now is shown to everyone who sees its
    // channel, any other only to those following it. Each account's list is
    // the two merged in the read's order, as Thread::shownTo() per account
    // and thread had it, without asking every account about every thread.
    std::vector<int> active;
    QHash<uint64_t, std::vector<int>> followed;

    // A private thread is asked of its own audience, not of every account: the holders of each role, among this
    // round's accounts, and who manages private threads in each channel, are worked out once, not once for each thread.
    QHash<quint64, QVector<uint64_t>> holdersOfRole;
    for (uint64_t user : users)
        for (quint64 role : roles_->rolesOf(user)) holdersOfRole[role].append(user);
    QHash<uint64_t, QVector<uint64_t>> managersIn;
    const auto managersOf = [&](uint64_t channel) -> const QVector<uint64_t>& {
        auto it = managersIn.find(channel);
        if (it == managersIn.end()) {
            QVector<uint64_t> managers;
            const uint64_t category = categoryOf(channel);
            for (uint64_t user : users)
                if (managesPrivateThreads(user, channel, category)) managers.append(user);
            it = managersIn.insert(channel, std::move(managers));
        }
        return *it;
    };

    for (int i = 0; i < static_cast<int>(threads.size()); ++i) {
        const model::Thread& thread = threads[static_cast<size_t>(i)];
        const bool lately = thread.lastActivity.isValid() && thread.lastActivity.secsTo(now) <= model::kThreadActiveSeconds;

        // A private one is each account's own, as a followed one is: only
        // those let in get it, and their lists are keyed by it.
        if (thread.isPrivate) {
            QSet<uint64_t> admitted;
            const auto here = [&users](uint64_t user) { return std::binary_search(users.begin(), users.end(), user); };
            if (here(thread.createdBy)) admitted.insert(thread.createdBy);
            for (quint64 member : thread.members)
                if (here(member)) admitted.insert(member);
            for (quint64 role : thread.roles)
                for (uint64_t holder : holdersOfRole.value(role)) admitted.insert(holder);
            for (uint64_t manager : managersOf(thread.channelId)) admitted.insert(manager);

            for (uint64_t user : admitted) {
                if (!lately && !thread.followers.contains(user)) continue;
                std::vector<int>& list = followed[user];
                if (list.empty() || list.back() != i) list.push_back(i);
            }
            continue;
        }

        if (lately) {
            active.push_back(i);
            continue;
        }

        // Only those this round is for; a thread's followers can be many more.
        for (quint64 follower : thread.followers) {
            if (!std::binary_search(users.begin(), users.end(), static_cast<uint64_t>(follower))) continue;
            std::vector<int>& list = followed[follower];
            if (list.empty() || list.back() != i) list.push_back(i);
        }
    }

    for (View& view : views)
        for (int i : active)
            if (view.channels.contains(threads[static_cast<size_t>(i)].channelId)) view.active.push_back(i);

    // An account's first kMaxShownThreads of the merge, counting only what its
    // tree shows. Two accounts with one tree that follow the same of those
    // see the same list, so that is all its key needs.
    const std::vector<int> nothingFollowed;
    const auto pick = [&](const View& view, const std::vector<int>& own, QString* key, std::vector<model::Thread>* mine) {
        size_t a = 0, f = 0;
        for (int count = 0; count < model::kMaxShownThreads; ++count) {
            while (f < own.size() && !view.channels.contains(threads[static_cast<size_t>(own[f])].channelId)) ++f;

            const bool fromOwn = f < own.size() && (a >= view.active.size() || own[f] < view.active[a]);
            if (!fromOwn && a >= view.active.size()) break;

            const int index = fromOwn ? own[f++] : view.active[a++];
            if (fromOwn && key) *key += QString::number(index) + u',';
            if (mine) mine->push_back(threads[static_cast<size_t>(index)]);
        }
    };

    // Serialised once per tree and list: members who see the same channels
    // and threads get the same bytes.
    QHash<QString, QByteArray> serialised;

    for (size_t i = 0; i < targets.size(); ++i) {
        const Target& t = targets[i];
        const QString& key = keys[i];
        const View& view = *views.constFind(key);

        const auto own = followed.constFind(t.userId);
        const std::vector<int>& theirs = own != followed.constEnd() ? *own : nothingFollowed;

        QString shown = key + u'|';
        if (!theirs.empty()) pick(view, theirs, &shown, nullptr);

        auto json = serialised.constFind(shown);
        if (json == serialised.constEnd()) {
            std::vector<model::Thread> mine;
            pick(view, theirs, nullptr, &mine);
            json = serialised.insert(shown, QJsonDocument(QJsonObject{ {"channels", withThreads(view.tree, mine)} })
                                                .toJson(QJsonDocument::Compact));
        }

        if (!t.channel->layer || !t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_CHANNEL_STRUCTURE, 0, *json))
            std::cerr << "Failed sending the channel tree to socket " << t.channel->socket() << std::endl;
    }
}

bool MessageController::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    return msgDb.editMessage(messageId, newContent, authorUserId);
}

bool MessageController::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete, const QString& knownChannel) {
    const QString channelId = knownChannel.isEmpty() ? msgDb.getChannelIdForMessage(messageId) : knownChannel;
    if (!msgDb.deleteMessage(messageId, authorUserId, hardDelete, parentOf(channelId.toULongLong()) != 0)) return false;

    // A soft delete keeps the tombstone, not what it showed: no files, no card.
    attachmentDb.removeForMessages({ messageId.toULongLong() });
    msgDb.removeCards({ messageId.toULongLong() });

    // A notice about a message that is gone points at nothing: it goes too.
    for (const QString& notice : msgDb.removeNoticesAbout(messageId))
        broadcastMessageDelete(QJsonObject{ {"messageId", notice}, {"channelId", channelId}, {"hard", true} });

    forgetForumMessage(messageId.toULongLong(), channelId.toULongLong());
    forgetMediaItems({ messageId.toULongLong() }, channelId.toULongLong());
    return true;
}

uint64_t MessageController::parentOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).parent;
}

services::MessageDatabase::ThreadStart MessageController::createThread(uint64_t channelId, const QString& name,
                                                                       uint64_t starterMessageId, uint64_t by, model::Thread* made,
                                                                       const services::MessageDatabase::ThreadAudience* audience) {
    // Written and entered as one step against reloads; see channelRefreshMutex_.
    std::lock_guard<std::mutex> refresh(channelRefreshMutex_);
    const auto started = msgDb.createThread(channelId, name, starterMessageId, by, made, audience);
    if (started == services::MessageDatabase::ThreadStart::Done) {
        std::shared_ptr<const services::MessageDatabase::ThreadAudience> kept;
        if (audience)
            kept = std::make_shared<const services::MessageDatabase::ThreadAudience>(
                services::MessageDatabase::ThreadAudience{ by, audience->roles, audience->members });

        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        const services::MessageDatabase::ChannelPlace parent = channels_.value(channelId);
        channels_.insert(made->id, { parent.category, parent.type, channelId, std::move(kept) });
    }
    return started;
}

std::vector<model::Thread> MessageController::threadsOf(uint64_t channelId, int offset, int limit, bool* more, uint64_t viewer) {
    // A page of what the viewer sees: the private ones they are not let into stay out of the read.
    services::MessageDatabase::ThreadViewers viewers;
    if (roles_) {
        viewers.users = { viewer };
        for (quint64 role : roles_->rolesOf(viewer)) viewers.roles.push_back(role);
        if (hasPermission(roles_->channelPermissions(viewer, channelId, categoryOf(channelId)), ManagePrivateThreads))
            viewers.managedIn.push_back(channelId);
    }
    return msgDb.threadsOf(channelId, offset, limit, more, viewers);
}

std::optional<model::Thread> MessageController::deleteThread(uint64_t id) {
    std::optional<model::Thread> gone;
    {
        // Removed and forgotten as one step against reloads; see channelRefreshMutex_.
        std::lock_guard<std::mutex> refresh(channelRefreshMutex_);
        gone = msgDb.deleteThread(id);
        if (!gone) return gone;

        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        channels_.remove(id);
    }

    // What was said in it goes with it, files included.
    const std::vector<uint64_t> messages = msgDb.deleteMessagesInChannels({ id });
    attachmentDb.removeForMessages(QVector<uint64_t>(messages.begin(), messages.end()));
    msgDb.removeCards(messages);
    return gone;
}

void MessageController::broadcastThread(const model::Thread& thread, const QString& op, uint64_t actor) {
    // A new thread has one follower, its maker: that list is nothing to fear.
    // A private one goes to those let in; whoever else sees the message it
    // started from learns only that a thread is there.
    if (op == QLatin1String("created")) {
        broadcastToChannel(QJsonObject{ {"op", op}, {"thread", thread.toJson()} }, MAGIC_THREAD_UPDATE, thread.id);
        if (thread.isPrivate && thread.starterMessageId != 0) {
            const uint64_t id = thread.id, channel = thread.channelId;
            broadcastToSome(QJsonObject{ {"op", op}, {"thread", thread.hiddenJson()} }, MAGIC_THREAD_UPDATE,
                            [this, id, channel](const std::vector<uint64_t>& users) {
                                return viewersAmong(users, channel).subtract(viewersAmong(users, id));
                            });
        }
        return;
    }

    // Anything else goes without the followers, which every poster and every
    // follower is in: one person toggling would seal the whole list for the
    // whole channel. The client keeps the list it has for "activity", and
    // that op carries the name and the count as well.
    QJsonObject slim = thread.toJson();
    slim.remove(QStringLiteral("followers"));
    const QJsonObject news{ {"op", QStringLiteral("activity")}, {"thread", slim} };

    // Whoever followed or stopped is told the list as it stands, on every device of theirs.
    if (op == QLatin1String("updated") && actor != 0) {
        broadcastWhere(QJsonObject{ {"op", op}, {"thread", thread.toJson()} }, MAGIC_THREAD_UPDATE,
                       [actor](uint64_t user) { return user == actor; });

        const uint64_t id = thread.id;
        broadcastToSome(news, MAGIC_THREAD_UPDATE, [this, id, actor](const std::vector<uint64_t>& users) {
            QSet<uint64_t> to = viewersAmong(users, id);
            to.remove(actor);
            return to;
        });
        return;
    }

    // Asked of the thread, not its channel: a private one is told to those let in.
    broadcastToChannel(news, MAGIC_THREAD_UPDATE, thread.id);
}

std::optional<model::Thread> MessageController::setThreadAudience(const model::Thread& before, const QVector<quint64>& roles,
                                                                  const QVector<quint64>& members) {
    QVector<quint64> unfollow;
    for (quint64 member : before.members)
        if (!members.contains(member)) unfollow.append(member);

    // Written and entered as one step against reloads; see channelRefreshMutex_.
    std::shared_ptr<const services::MessageDatabase::ThreadAudience> was;
    std::optional<model::Thread> after;
    {
        std::lock_guard<std::mutex> refresh(channelRefreshMutex_);
        after = msgDb.setThreadAudience(before.id, roles, members, unfollow);
        if (!after) return after;

        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        const auto it = channels_.find(before.id);
        if (it == channels_.end()) return std::nullopt;
        was = it->audience;
        it->audience = std::make_shared<const services::MessageDatabase::ThreadAudience>(
            services::MessageDatabase::ThreadAudience{ after->createdBy, after->roles, after->members });
    }

    // Whoever is let in now gets it whole, followers and all: it is theirs to show.
    const model::Thread now = *after;
    broadcastToChannel(QJsonObject{ {"op", "created"}, {"thread", now.toJson()} }, MAGIC_THREAD_UPDATE, now.id);

    // Whoever was let in and is not now loses it, as if it were gone; the
    // message it started from still says a thread is there.
    if (was) {
        const uint64_t id = now.id, channel = now.channelId, category = categoryOf(now.channelId);
        const QJsonObject gone{ {"op", "removed"}, {"thread", now.hiddenJson()} };
        broadcastToSome(gone, MAGIC_THREAD_UPDATE, [this, id, channel, category, was](const std::vector<uint64_t>& users) {
            QSet<uint64_t> to;
            const QSet<uint64_t> seeing = viewersAmong(users, channel);
            const QSet<uint64_t> still = viewersAmong(users, id);
            for (uint64_t user : seeing)
                if (!still.contains(user) && admits(user, *was, channel, category)) to.insert(user);
            return to;
        });
    }
    return after;
}

QJsonObject MessageController::privateThreadViewers(uint64_t threadId, const std::vector<uint64_t>& memberIds) {
    QJsonArray ids;
    for (uint64_t user : viewersAmong(memberIds, threadId)) ids.append(QString::number(user));
    return QJsonObject{ {"viewers", ids} };
}

bool MessageController::setThreadLock(uint64_t id, bool on, bool byManager) {
    if (!msgDb.setThreadLock(id, on, byManager)) return false;
    if (const auto now = msgDb.thread(id)) broadcastThread(*now, QStringLiteral("changed"));
    return true;
}

bool MessageController::setThreadArchive(uint64_t id, bool on, bool byManager) {
    if (!msgDb.setThreadArchive(id, on, byManager)) return false;
    if (const auto now = msgDb.thread(id)) broadcastThread(*now, QStringLiteral("changed"));
    return true;
}

namespace {
    /**
     * @return A message's words without its files, its link preview or what it replied to; @p files set to how
     *         many pictures, videos, sounds and files it carried.
     */
    QString wordsWithoutFiles(const QString& plain, int* files) {
        namespace detail = synapsys::model::search::detail;
        const synapsys::model::forward::Parts parts = synapsys::model::forward::parts(plain);
        *files = int(parts.images.size() + parts.files.size());

        // A sound, or a file after one, and the link preview after them: what the server's reading stops at.
        static const QRegularExpression audio(QStringLiteral(
            "<audio:([0-9a-f]{32}):([A-Za-z0-9_-]{43}):([0-9]{1,10}):([0-9]{1,13}):([0-9a-f]{32})?:([A-Za-z0-9%._~-]{0,1600})>"));
        QString body = parts.body;
        int pos = 0;
        while (true) {
            if (const auto m = detail::at(audio, body, pos); m.hasMatch()) { ++*files; pos = int(m.capturedEnd(0)); continue; }
            if (const auto m = detail::at(detail::fileToken(), body, pos); m.hasMatch()) { ++*files; pos = int(m.capturedEnd(0)); continue; }
            if (const auto m = detail::at(detail::videoToken(), body, pos); m.hasMatch()) { ++*files; pos = int(m.capturedEnd(0)); continue; }
            if (const auto m = detail::at(detail::linkToken(), body, pos); m.hasMatch()) { pos = int(m.capturedEnd(0)); continue; }
            break;
        }
        return body.mid(pos);
    }
}

MessageController::ThreadMoveResult MessageController::moveThreadToForum(const model::Thread& thread, uint64_t forumId,
                                                                         const QStringList& tags, uint64_t by, uint64_t* postId) {
    // What it said, oldest first: the message it started from, then its own. Only what people wrote: no notices,
    // no cards, nothing deleted.
    std::vector<Message> said;
    if (thread.starterMessageId != 0)
        for (Message& m : returnMessagesByIds({ static_cast<int64_t>(thread.starterMessageId) }))
            if (!m.deleted() && m.kind().isEmpty()) said.push_back(std::move(m));
    bool more = false;
    for (Message& m : returnMessagesAfter(QString::number(thread.id), QStringLiteral("0"), kMaxMovedMessages + 1, more))
        if (!m.deleted() && m.kind().isEmpty()) said.push_back(std::move(m));
    if (more || said.size() > static_cast<size_t>(kMaxMovedMessages)) return ThreadMoveResult::TooLong;
    if (said.empty()) return ThreadMoveResult::NothingToMove;

    // Each opened under the key of where it was, its files taken out.
    const auto words = [this](const Message& m, int* files) -> QString {
        try {
            const std::string plain = NCCrypt(channelKey(m.channelId().toULongLong())).msgDecrypt(m.content().toStdString());
            return wordsWithoutFiles(QString::fromStdString(plain), files);
        } catch (const std::exception&) {
            *files = 0;
            return {};
        }
    };
    const auto seal = [this](uint64_t channel, const QString& plain) {
        return QString::fromStdString(NCCrypt(channelKey(channel)).msgEncrypt(plain.toStdString()));
    };

    // The post: the first message, by its author at its time, named as the thread, saying where it came from.
    const Message& first = said.front();
    int files = 0;
    model::posts::PostText text;
    text.title = thread.name;
    text.body = words(first, &files);
    Message post(QString(), seal(forumId, QString::fromUtf8(QJsonDocument(text.toJson()).toJson(QJsonDocument::Compact))),
                 first.timestamp(), QString::number(forumId));
    post.setUserId(first.userId());
    post.setKind(model::forum::kForum, QString());
    QJsonObject from{ {"channelId", QString::number(thread.channelId)}, {"threadId", QString::number(thread.id)},
                      {"by", QString::number(by)} };
    if (files > 0) from["files"] = files;
    post.setMoved(from);

    uint64_t made = 0;
    if (createForumPost(post, {}, tags, thread.name, &made) != ForumPostResult::Done) return ThreadMoveResult::ThreadLimit;
    const auto record = msgDb.forumPost(made);
    const uint64_t replies = record ? record->state.threadId : 0;

    // The rest its replies, in order; one that said nothing but its files says only how many it left.
    for (size_t i = 1; replies != 0 && i < said.size(); ++i) {
        int kept = 0;
        const QString reply = words(said[i], &kept);
        if (reply.trimmed().isEmpty() && kept == 0) continue;
        Message copy(QString(), seal(replies, reply), said[i].timestamp(), QString::number(replies));
        copy.setUserId(said[i].userId());
        if (kept > 0) copy.setMoved(QJsonObject{ {"files", kept} });
        msgDb.insertMessageWithId(copy, generateSnowflake(), true);
    }

    // The post's count and place in its forum, then the thread locked and pointing at it.
    if (const auto t = msgDb.thread(replies)) {
        if (const auto counted = msgDb.noteForumReplies(replies, t->messageCount, false, 0)) broadcastForumState(*counted);
        broadcastThread(*t, QStringLiteral("changed"));
    }
    msgDb.setThreadMoved(thread.id, forumId, made);
    if (const auto t = msgDb.thread(thread.id)) broadcastThread(*t, QStringLiteral("changed"));

    if (postId) *postId = made;
    return ThreadMoveResult::Done;
}

void MessageController::broadcastThreadDeleted(uint64_t id, uint64_t channelId, const model::Thread* gone) {
    const QJsonObject news{ {"op", "deleted"}, {"threadId", QString::number(id)}, {"channelId", QString::number(channelId)} };
    if (!gone || !gone->isPrivate) {
        broadcastToChannel(news, MAGIC_THREAD_UPDATE, channelId);
        return;
    }

    // A private one is gone to those it was for: it is no longer in the cache to ask, so its audience is read from
    // the thread that went. The rest of the channel is told only when a message it started from showed them a stub.
    const services::MessageDatabase::ThreadAudience audience{ gone->createdBy, gone->roles, gone->members };
    const uint64_t category = categoryOf(channelId);
    const bool stubShown = gone->starterMessageId != 0;
    broadcastToSome(news, MAGIC_THREAD_UPDATE, [this, channelId, category, audience, stubShown](const std::vector<uint64_t>& users) {
        QSet<uint64_t> to;
        for (uint64_t user : viewersAmong(users, channelId))
            if (stubShown || admits(user, audience, channelId, category)) to.insert(user);
        return to;
    });
}

void MessageController::postPinNotice(const QString& channelId, uint64_t pinner, const QString& pinnerName,
                                      const QString& messageId) {
    // No text: what it says is the client's to write, from who and which.
    Message notice(pinnerName, QString(), channelId);
    notice.setUserId(pinner);
    notice.setKind(QStringLiteral("pin"), messageId);
    const uint64_t id = generateSnowflake();
    notice.setId(QString::number(id));
    if (!msgDb.insertMessageWithId(notice, id)) return;
    broadcastToChannel(QJsonObject{ {"message", notice.toJsonObject()} }, MAGIC_CHAT_MESSAGE, channelId.toULongLong());
}

QSet<QString> MessageController::purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata, bool hardDelete) {
    const uint64_t anonymous = static_cast<uint64_t>(model::User::kDeletedUserId);

    // Their forum posts and media items go with the replies under them only
    // when every reply is theirs too: others' words are not theirs to take.
    // The rest stay, no longer anybody's, as a removed author's messages do.
    std::vector<uint64_t> keep;
    if (removeMessages)
        for (const auto& [id, channel] : msgDb.containersBy(userId))
            if (othersWroteIn(threadsGoingWith(id, channel), userId)) keep.push_back(id);

    const auto purge = msgDb.purgeAuthor(userId, removeMessages, removeMetadata, hardDelete, anonymous, keep);

    QVector<uint64_t> removed(purge.removedIds.begin(), purge.removedIds.end());
    attachmentDb.removeForMessages(removed);

    // What they had waiting to go out never does; whether they pressed Got it, and their reminders, go.
    msgDb.forgetPostAcker(userId);
    const std::vector<uint64_t> waiting = msgDb.removeScheduledBy(userId);
    attachmentDb.removeForMessages(QVector<uint64_t>(waiting.begin(), waiting.end()));
    attachmentDb.purgeOwner(userId, removeMetadata, anonymous);
    msgDb.removeCards(std::vector<uint64_t>(purge.removedIds.begin(), purge.removedIds.end()));

    // Their forum posts go with their replies.
    for (const auto id : purge.removedIds) forgetForumMessage(static_cast<uint64_t>(id), 0);
    forgetMediaItems(std::vector<uint64_t>(purge.removedIds.begin(), purge.removedIds.end()), 0);

    // Nothing left that names them: their votes and answers go, the counts with them.
    if (removeMetadata) msgDb.removeCardAnswersBy(userId);

    // Pages are everyone's work and stay; they no longer say who wrote them.
    if (removeMetadata) msgDb.anonymizeDocs(userId, anonymous);

    // Nor who pinned, started, followed, solved or changed the rules.
    if (removeMetadata) msgDb.anonymizeMetadata(userId, anonymous);

    // Nothing in a list is theirs to do any more; with their metadata, nothing names them or counts their votes.
    msgDb.anonymizeLists(userId, anonymous, removeMetadata);

    // Nothing they said about going stands; with their metadata, nothing they organised names them.
    msgDb.anonymizeEvents(userId, anonymous, removeMetadata);

    // Nothing they said about when they are free stands; with their metadata, nothing they asked names them.
    msgDb.anonymizeScheduling(userId, anonymous, removeMetadata);
    return purge.channels;
}

uint64_t MessageController::createCard(Message message, const QJsonObject& spec, const QDateTime& closesAt) {
    const uint64_t id = generateSnowflake();
    message.setId(QString::number(id));
    msgDb.createCard(message, id, spec, closesAt);
    message.setCard(cardStates({ id }, 0).value(id));

    // As a message is: brings a thread back to the list, then reaches the channel.
    const uint64_t channel = message.channelId().toULongLong();
    noteThreadActivity(channel, message.userId());
    broadcastToChannel(QJsonObject{ {"message", message.toJsonObject()} }, MAGIC_CHAT_MESSAGE, channel);
    return id;
}

void MessageController::broadcastCardUpdate(uint64_t messageId, uint64_t channelId) {
    const QJsonObject state = cardStates({ messageId }, 0).value(messageId);
    if (state.isEmpty()) return;
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)}, {"messageId", QString::number(messageId)},
                                    {"card", state} }, MAGIC_CARD_UPDATE, channelId);
}

void MessageController::broadcastMessageEdit(const QJsonObject& payload) {
    broadcastToChannel(payload, MAGIC_MSG_EDIT_BROADCAST, payload["channelId"].toString().toULongLong());
}

void MessageController::broadcastMessageDelete(const QJsonObject& payload) {
    const uint64_t channel = payload["channelId"].toString().toULongLong();
    broadcastToChannel(payload, MAGIC_MSG_DELETE_BROADCAST, channel);
    // A thread's count goes down with it, as it went up with each message.
    if (channel != 0 && parentOf(channel) != 0)
        if (const auto thread = this->thread(channel)) broadcastThread(*thread, QStringLiteral("activity"));
}

void MessageController::broadcastTypingStatus(const QJsonObject &payload) {
    const uint64_t channelId = payload["channelId"].toString().toULongLong();
    if (channelId == 0) return;

    // The sessions showing it, collected under the lock and told after it.
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; };
    std::vector<Target> targets;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (client.viewing != channelId || !seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
        }
    }
    if (targets.empty()) return;

    // What a session says it shows is its own word: whether it may see the
    // channel is asked here, as for anything else sent there.
    const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);
    for (const Target& t : targets) {
        if (!canView(t.userId, channelId) || !t.channel->layer) continue;
        t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_TYPING_INDICATOR, 0, json);
    }
}

uint64_t MessageController::getMessageAuthorUserId(const QString& messageId) {
    return msgDb.getMessageAuthorUserId(messageId);
}

QString MessageController::getMessageKind(const QString& messageId) {
    return msgDb.getMessageKind(messageId);
}

void MessageController::broadcastBulkDelete(const QJsonObject& payload) {
    broadcastToChannel(payload, MAGIC_MSG_BULK_DELETE_BROADCAST, payload["channelId"].toString().toULongLong());
}

void MessageController::broadcastBulkMove(const QJsonObject& payload) {
    // Both ends of the move: whoever sees either channel has history to
    // reload. Each is told only the ends they see: moving messages into a
    // hidden channel does not name it to the readers of the other.
    const uint64_t from = payload["sourceChannelId"].toString().toULongLong();
    const uint64_t to   = payload["targetChannelId"].toString().toULongLong();

    QJsonObject onlyFrom = payload;
    onlyFrom.remove(QStringLiteral("targetChannelId"));
    QJsonObject onlyTo = payload;
    onlyTo.remove(QStringLiteral("sourceChannelId"));

    broadcastWhere(payload, MAGIC_MSG_BULK_MOVE_BROADCAST, [this, from, to](uint64_t userId) {
        return canView(userId, from) && canView(userId, to);
    });
    broadcastWhere(onlyFrom, MAGIC_MSG_BULK_MOVE_BROADCAST, [this, from, to](uint64_t userId) {
        return canView(userId, from) && !canView(userId, to);
    });
    broadcastWhere(onlyTo, MAGIC_MSG_BULK_MOVE_BROADCAST, [this, from, to](uint64_t userId) {
        return !canView(userId, from) && canView(userId, to);
    });
}

QString MessageController::getChannelIdForMessage(const QString& messageId) {
    return msgDb.getChannelIdForMessage(messageId);
}

bool MessageController::channelExists(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.contains(channelId);
}

bool MessageController::channelDocumentExists(uint64_t channelId) {
    return channelExists(channelId) || msgDb.holdsChannelDocument(channelId);
}

std::vector<QString> MessageController::bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId) {
    return msgDb.bulkMoveMessages(items, targetChannelId);
}

// --- Rules ---

void MessageController::loadRules() {
    RulesState state;
    if (const auto r = msgDb.rules()) {
        state.channel = r->channelId;
        state.version = r->version;
        state.required = r->requiredVersion;
    }

    // Rules whose channel went while the server was down are gone too; one
    // only failing its seal is not gone, and its rules stay for the operator.
    if (state.channel != 0 && msgDb.rulesChannel() != state.channel && !msgDb.holdsChannelDocument(state.channel)) {
        msgDb.removeRules();
        state = RulesState{};
    }

    // A rules channel made before any rules were saved.
    if (state.channel == 0) state.channel = msgDb.rulesChannel();
    const QHash<uint64_t, int> agreed = state.version > 0 ? msgDb.ruleAgreements() : QHash<uint64_t, int>{};

    std::lock_guard<std::mutex> lock(rulesMutex_);
    rules_ = state;
    agreed_ = agreed;
}

MessageController::RulesState MessageController::rulesState() {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    // A rules channel made since, with nothing saved yet, is where they will be.
    if (rules_.channel == 0 || !channelExists(rules_.channel)) {
        const uint64_t channel = msgDb.rulesChannel();
        if (channel != rules_.channel) rules_ = RulesState{ channel, 0, 0 };
    }
    return rules_;
}

bool MessageController::mustAgreeToRules(uint64_t userId) {
    RulesState state;
    int agreed = 0;
    {
        std::lock_guard<std::mutex> lock(rulesMutex_);
        state = rules_;
        agreed = agreed_.value(userId, 0);
    }

    if (state.required <= 0 || state.channel == 0 || agreed >= state.required || !roles_) return false;

    // Those who run the server are not held back by what they wrote.
    if (roles_->isOwner(userId) || model::hasPermission(roles_->serverPermissions(userId), model::ManageChannels)) return false;
    // Nobody is held to rules they cannot read.
    return model::hasPermission(roles_->channelPermissions(userId, state.channel, categoryOf(state.channel)), model::ViewChannel);
}

quint64 MessageController::gatedByRules(uint64_t userId, quint64 permissions) {
    // Talking and showing count as writing; listening does not, nor does moderating a call.
    constexpr quint64 writes = model::SendMessages | model::AttachFiles | model::MentionEveryone | model::kContentPermissions
                             | (model::kCallPermissions & ~(model::Connect | model::MoveMembers | model::MuteMembers
                                                            | model::DeafenMembers));
    if (!(permissions & writes) || !mustAgreeToRules(userId)) return permissions;
    return permissions & ~(writes | model::Administrator);
}

services::MessageDatabase::RulesRecord MessageController::saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree) {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    const auto saved = msgDb.saveRules(channelId, content, by, reagree);
    if (rules_.channel != channelId) agreed_.clear();
    rules_ = RulesState{ channelId, saved.version, saved.requiredVersion };

    // Whoever saves them has read them.
    if (reagree) {
        msgDb.agreeToRules(by, saved.version);
        agreed_.insert(by, saved.version);
    }
    return saved;
}

void MessageController::agreeToRules(uint64_t userId, int version) {
    msgDb.agreeToRules(userId, version);
    std::lock_guard<std::mutex> lock(rulesMutex_);
    agreed_.insert(userId, std::max(version, agreed_.value(userId, 0)));
}

int MessageController::agreedVersion(uint64_t userId) {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    return agreed_.value(userId, 0);
}

int MessageController::agreedCount() {
    std::lock_guard<std::mutex> lock(rulesMutex_);
    int n = 0;
    for (int v : std::as_const(agreed_)) n += v >= rules_.required && rules_.required > 0 ? 1 : 0;
    return n;
}

void MessageController::forgetRuleAgreement(uint64_t userId) {
    msgDb.removeRuleAgreement(userId);
    std::lock_guard<std::mutex> lock(rulesMutex_);
    agreed_.remove(userId);
}

void MessageController::broadcastRulesUpdate() {
    // Everyone learns the versions; only those who see the rules channel
    // learn which it is: to anyone else it is not even an id.
    const RulesState state = rulesState();
    const QJsonObject versions{ {"version", state.version}, {"requiredVersion", state.required} };

    QJsonObject named = versions;
    named["channelId"] = QString::number(state.channel);
    QJsonObject unnamed = versions;
    unnamed["channelId"] = QStringLiteral("0");

    const uint64_t channel = state.channel;
    broadcastWhere(named, MAGIC_RULES_UPDATE, [this, channel](uint64_t userId) { return channel != 0 && canView(userId, channel); });
    broadcastWhere(unnamed, MAGIC_RULES_UPDATE, [this, channel](uint64_t userId) { return channel == 0 || !canView(userId, channel); });
}

void MessageController::sendChannelStructureToUser(uint64_t userId) {
    std::vector<std::shared_ptr<model::ClientChannel>> targets;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (static_cast<uint64_t>(client.user.userId()) != userId || !seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
        }
    }

    for (const auto& channel : targets) sendChannelStructureTo(channel->socket(), channel->layer.get(), userId);
}

services::MessageDatabase::PinResult MessageController::setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId) {
    QString where;
    const auto result = msgDb.setPinned(messageId, pin, by, &where);
    if (channelId) *channelId = where;

    // A forum's pinned posts head its list.
    if (result == services::MessageDatabase::PinResult::Done && channelType(where.toULongLong()) == model::ChannelType::Forum
        && parentOf(where.toULongLong()) == 0) {
        msgDb.setForumPinned(messageId.toULongLong(), pin);
        broadcastForumUpdate(messageId.toULongLong());
    }
    return result;
}

// --- Forums ---

void MessageController::noteThreadActivity(uint64_t channel, uint64_t authorId) {
    if (parentOf(channel) == 0) return;
    const auto thread = msgDb.noteThreadMessage(channel, authorId);
    if (!thread) return;
    broadcastThread(*thread, QStringLiteral("activity"));

    // A reply to a forum post: the forum's list sorts by how many there are, and by the latest.
    if (channelType(channel) == model::ChannelType::Forum)
        if (const auto post = msgDb.noteForumReplies(channel, thread->messageCount, true, 0)) broadcastForumState(*post);
}

void MessageController::forgetForumMessage(uint64_t id, uint64_t channel) {
    // Without a channel, as when an author's messages are purged: whichever it was.
    if (channel != 0 && channelType(channel) != model::ChannelType::Forum) return;
    if (channel == 0 || parentOf(channel) == 0) {
        // A post: its replies go with it.
        const auto post = msgDb.forumPost(id);
        if (!post) return;
        msgDb.removeForumPosts({ id });
        if (post->state.threadId != 0 && deleteThread(post->state.threadId))
            broadcastThreadDeleted(post->state.threadId, post->channelId);
        return;
    }

    // A reply: one fewer, its votes gone, and no longer what solved its post, if it was.
    msgDb.removeForumVotes({ id });
    const auto thread = msgDb.thread(channel);
    if (const auto post = msgDb.noteForumReplies(channel, thread ? thread->messageCount : 0, false, id)) broadcastForumState(*post);
}

std::vector<model::Thread> MessageController::threadsGoingWith(uint64_t messageId, uint64_t channelId) {
    std::vector<model::Thread> threads;
    if (messageId == 0 || channelId == 0 || parentOf(channelId) != 0) return threads;

    // As forgetForumMessage() and forgetMediaItems() take them.
    const model::ChannelType type = channelType(channelId);
    if (type == model::ChannelType::Forum) {
        if (const auto post = msgDb.forumPost(messageId); post && post->state.threadId != 0)
            if (auto t = msgDb.thread(post->state.threadId)) threads.push_back(std::move(*t));
    } else if (type == model::ChannelType::Media) {
        for (model::Thread& t : msgDb.threadsStartedFrom({ messageId }))
            if (t.channelId == channelId) threads.push_back(std::move(t));
    }
    return threads;
}

bool MessageController::othersWroteIn(const std::vector<model::Thread>& threads, uint64_t author) {
    std::vector<uint64_t> ids;
    ids.reserve(threads.size());
    for (const model::Thread& t : threads) ids.push_back(t.id);
    return msgDb.othersWroteIn(ids, author);
}

void MessageController::forgetMediaItems(const std::vector<uint64_t>& ids, uint64_t channel) {
    // Only an item's comments: not from inside a thread, and not anywhere but a media channel.
    if (ids.empty()) return;
    if (channel != 0 && (parentOf(channel) != 0 || channelType(channel) != model::ChannelType::Media)) return;

    // A Watch together session showing one ends.
    if (mediaItemsGone_) mediaItemsGone_(ids);

    // And the albums they were in: those looking at one ask for it again.
    if (mediaAlbums_)
        for (const services::MediaAlbums::Album& a : mediaAlbums_->removeItems(ids))
            broadcastToChannel(QJsonObject{ {"channelId", QString::number(a.channelId)}, {"albumId", QString::number(a.id)} },
                               MAGIC_MEDIA_ALBUM_UPDATE, a.channelId);

    for (const model::Thread& t : msgDb.threadsStartedFrom(ids)) {
        if (parentOf(t.channelId) != 0 || channelType(t.channelId) != model::ChannelType::Media) continue;
        if (deleteThread(t.id)) broadcastThreadDeleted(t.id, t.channelId);
    }
}

MessageController::ForumPostResult MessageController::createForumPost(Message message, const QVector<QString>& attachmentIds,
                                                                      const QStringList& tags, const QString& threadName,
                                                                      uint64_t* id) {
    const uint64_t msgId = generateSnowflake();
    message.setId(QString::number(msgId));
    const uint64_t channel = message.channelId().toULongLong();

    // The files first, each claimed for this post alone, as a message's are.
    if (!attachmentDb.bindToMessage(attachmentIds, message.userId(), msgId)) {
        attachmentDb.removeForMessages({ msgId });
        return ForumPostResult::AttachmentInvalid;
    }
    if (!msgDb.insertMessageWithId(message, msgId)) {
        attachmentDb.removeForMessages({ msgId });
        return ForumPostResult::AttachmentInvalid;
    }

    model::Thread made;
    if (createThread(channel, threadName, msgId, message.userId(), &made) != services::MessageDatabase::ThreadStart::Done) {
        // No post without somewhere for its replies: taken back, files and all.
        msgDb.deleteMessage(message.id(), message.userId(), true);
        attachmentDb.removeForMessages({ msgId });
        return ForumPostResult::ThreadLimit;
    }

    msgDb.createForumPost(msgId, channel, made.id, message.userId(), tags);
    if (id) *id = msgId;

    // Its thread first, so the post arrives knowing where its replies go.
    broadcastThread(made, QStringLiteral("created"));
    message.setThreadId(QString::number(made.id));
    message.setCard(msgDb.forumStates({ msgId }).value(msgId));
    broadcastToChannel(QJsonObject{ {"message", message.toJsonObject()} }, MAGIC_CHAT_MESSAGE, channel);
    return ForumPostResult::Done;
}

bool MessageController::setForumSolution(uint64_t postId, uint64_t solutionId, uint64_t solvedBy) {
    if (!msgDb.setForumSolution(postId, solutionId, solvedBy)) return false;
    broadcastForumUpdate(postId);
    return true;
}

bool MessageController::setForumTags(uint64_t postId, const QStringList& tags) {
    if (!msgDb.setForumTags(postId, tags)) return false;
    broadcastForumUpdate(postId);
    return true;
}

void MessageController::saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, bool qa, uint64_t by) {
    msgDb.saveForumSettings(channelId, content, tagIds, qa, by);
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)} }, MAGIC_FORUM_SETTINGS_UPDATE, channelId);
}

bool MessageController::forumQa(uint64_t channelId) {
    const auto settings = msgDb.forumSettings(channelId);
    return settings && settings->qa;
}

bool MessageController::setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf) {
    if (!msgDb.setForumLock(postId, locked, duplicateOf)) return false;
    broadcastForumUpdate(postId);
    return true;
}

std::optional<int> MessageController::setForumVote(const services::MessageDatabase::ForumPostRecord& post, uint64_t replyId,
                                                   uint64_t voter, bool on) {
    const auto votes = msgDb.setForumVote(replyId, post.id, post.channelId, voter, on);
    if (!votes) return std::nullopt;

    // Only the count: who gave them is nobody's business.
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(post.channelId)}, {"postId", QString::number(post.id)},
                                    {"replyId", QString::number(replyId)}, {"votes", *votes} }, MAGIC_FORUM_VOTES, post.channelId);
    return votes;
}

MessageController::ForumMergeResult MessageController::mergeForumPost(const services::MessageDatabase::ForumPostRecord& from,
                                                                      const services::MessageDatabase::ForumPostRecord& into,
                                                                      bool hardDelete, int* moved) {
    if (moved) *moved = 0;

    // One merge at a time in a forum: two at once, A into B and B into A, would each move replies into a post the
    // other then deletes. The second finds its post gone, or the one it goes into, and is refused.
    const std::shared_ptr<std::mutex> forumLock = forumMerges_.of(from.channelId);
    std::lock_guard<std::mutex> guard(*forumLock);
    if (!msgDb.forumPost(from.id) || !msgDb.forumPost(into.id)) return ForumMergeResult::Failed;

    const auto source = msgDb.thread(from.state.threadId);
    const auto target = msgDb.thread(into.state.threadId);
    if (!source || !target) return ForumMergeResult::Failed;

    // Closed to new replies while it is read and emptied, and as it was if the merge does not go through.
    msgDb.setForumLock(from.id, true, std::nullopt);
    const auto reopen = [&]() { msgDb.setForumLock(from.id, from.state.locked, std::nullopt); };

    uint32_t fromKey = 0, toKey = 0;
    try {
        fromKey = channelKey(source->id);
        toKey = channelKey(target->id);
    } catch (const std::exception&) {
        reopen();
        return ForumMergeResult::Failed;
    }

    // Every reply, oldest first, a page at a time; past the ceiling it is not merged at all. Read again after each
    // move: a reply that was on its way in when the post closed is moved with the rest, not deleted with the post.
    const QString sourceId = QString::number(source->id);
    std::vector<QString> movedIds;
    for (int round = 0; round < 3; ++round) {
        std::vector<Message> replies;
        QString before;
        while (true) {
            std::vector<Message> page = msgDb.fetchMessagesByChannel(sourceId, before, 100);
            if (page.empty()) break;
            before = page.front().id();
            replies.insert(replies.begin(), page.begin(), page.end());
            if (static_cast<int>(replies.size()) > model::forum::kMaxMergeReplies) {
                reopen();
                return ForumMergeResult::TooLarge;
            }
            if (page.size() < 100) break;
        }

        // Encoded again under the other thread's key, all of them before any moves: none is left behind.
        // A notice stays and goes with its post, as a move leaves one.
        QVector<QPair<QString, QString>> items;
        for (const Message& m : replies) {
            if (m.deleted() || !m.kind().isEmpty()) continue;
            try {
                const std::string plain = NCCrypt(fromKey).msgDecrypt(m.content().toStdString());
                items.push_back({ m.id(), QString::fromStdString(NCCrypt(toKey).msgEncrypt(plain)) });
            } catch (const std::exception&) {
                if (round == 0) {
                    reopen();
                    return ForumMergeResult::Failed;
                }
            }
        }
        if (items.isEmpty()) break;

        const std::vector<QString> done = msgDb.bulkMoveMessages(items, QString::number(target->id));
        movedIds.insert(movedIds.end(), done.begin(), done.end());
        if (done.empty()) break;
    }

    msgDb.moveForumVotes(from.id, into.id);
    msgDb.addThreadFollowers(target->id, source->followers);
    if (moved) *moved = static_cast<int>(movedIds.size());

    // The other post as it is now: its count, and active if anything came.
    if (const auto after = msgDb.thread(target->id)) {
        broadcastThread(*after, QStringLiteral("activity"));
        if (const auto post = msgDb.noteForumReplies(target->id, after->messageCount, !movedIds.empty(), 0)) broadcastForumState(*post);
    }
    if (!movedIds.empty())
        broadcastBulkMove(QJsonObject{ {"sourceChannelId", sourceId}, {"targetChannelId", QString::number(target->id)} });

    // Then the post itself goes, with its thread and what was left in it.
    const QString postId = QString::number(from.id);
    if (deleteMessage(postId, from.authorId, hardDelete, QString::number(from.channelId)))
        broadcastMessageDelete(QJsonObject{ {"messageId", postId}, {"channelId", QString::number(from.channelId)}, {"hard", hardDelete} });
    return ForumMergeResult::Done;
}

void MessageController::broadcastForumUpdate(uint64_t postId) {
    if (const auto post = msgDb.forumPost(postId)) broadcastForumState(*post);
}

void MessageController::broadcastForumState(const services::MessageDatabase::ForumPostRecord& post) {
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(post.channelId)}, {"postId", QString::number(post.id)},
                                    {"card", post.state.toJson()} }, MAGIC_FORUM_UPDATE, post.channelId);
}

std::vector<uint64_t> MessageController::forumChannels() {
    std::vector<uint64_t> out;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->type == model::ChannelType::Forum && it->parent == 0) out.push_back(it.key());
    return out;
}

// --- Docs ---

namespace {
    qint64 steadyNowMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    /** @brief A docs channel's tree, by page, for working out where a page may go. */
    struct DocTree {
        QHash<uint64_t, model::docs::PageInfo> pages;
        QHash<uint64_t, QVector<uint64_t>> children;   ///< By parent, 0 for the top, in order.

        explicit DocTree(const std::vector<model::docs::PageInfo>& list) {
            for (const auto& p : list) pages.insert(p.id, p);

            // A parent that is gone leaves its pages at the top rather than nowhere.
            for (const auto& p : list) {
                const uint64_t parent = pages.contains(p.parentId) ? p.parentId : 0;
                children[parent].append(p.id);
            }
            for (auto it = children.begin(); it != children.end(); ++it)
                std::sort(it->begin(), it->end(), [this](uint64_t a, uint64_t b) {
                    const int pa = pages.value(a).position, pb = pages.value(b).position;
                    return pa != pb ? pa < pb : a < b;
                });
        }

        /** @return How deep @p id sits: 1 at the top; 0 for the top itself. Bounded, so a loop cannot hang it. */
        int depthOf(uint64_t id) const {
            int depth = 0;
            for (uint64_t at = id; at != 0 && pages.contains(at) && depth <= model::docs::kMaxPages; ++depth)
                at = pages.value(at).parentId;
            return depth;
        }

        /**
         * @return Every row a page placed under @p parent follows: its own rows and its ancestors', as {role, read, edit},
         *         in an order that does not depend on where each sits. Bounded, so a loop cannot hang it.
         */
        std::vector<std::array<quint64, 3>> rowsUnder(uint64_t parent) const {
            std::vector<std::array<quint64, 3>> rows;
            int steps = 0;
            for (uint64_t at = parent; at != 0 && pages.contains(at) && steps <= model::docs::kMaxPages; ++steps) {
                const model::docs::PageInfo& page = pages[at];
                for (const model::docs::AccessRow& r : page.access)
                    rows.push_back({ r.roleId, static_cast<quint64>(r.read), static_cast<quint64>(r.edit) });
                at = page.parentId;
            }
            std::sort(rows.begin(), rows.end());
            return rows;
        }

        /** @return @p id and every page inside it. */
        std::vector<uint64_t> subtree(uint64_t id) const {
            std::vector<uint64_t> out{ id };
            QSet<uint64_t> seen{ id };
            for (size_t i = 0; i < out.size(); ++i)
                for (uint64_t child : children.value(out[i]))
                    if (!seen.contains(child)) {
                        seen.insert(child);
                        out.push_back(child);
                    }
            return out;
        }

        /**
         * @return How many levels @p id and what is inside it take: 1 for a page with nothing inside.
         *         Stops counting past the deepest a tree may be, so a loop cannot hang it.
         */
        int heightOf(uint64_t id, int level = 1) const {
            if (level > model::docs::kMaxDepth) return level;

            int height = level;
            for (uint64_t child : children.value(id)) height = std::max(height, heightOf(child, level + 1));
            return height;
        }
    };
}

uint64_t MessageController::docLockHolder(uint64_t pageId) const {
    std::lock_guard<std::mutex> lock(docLocksMutex_);

    const auto it = docLocks_.constFind(pageId);
    if (it == docLocks_.constEnd() || it->untilMs < steadyNowMs()) return 0;
    return it->userId;
}

bool MessageController::holdsDocPage(uint64_t pageId, uint64_t userId, SocketType socket, bool renew) {
    std::lock_guard<std::mutex> lock(docLocksMutex_);

    const auto it = docLocks_.find(pageId);
    if (it == docLocks_.end() || it->userId != userId || it->socket != socket) return false;

    if (renew) it->untilMs = steadyNowMs() + model::docs::kLockSeconds * 1000LL;
    return true;
}

std::vector<model::docs::PageInfo> MessageController::docPages(uint64_t channelId, bool withTitles) {
    std::vector<model::docs::PageInfo> pages = msgDb.docPages(channelId, withTitles);
    for (auto& p : pages) p.lockedBy = docLockHolder(p.id);
    return pages;
}

std::optional<services::MessageDatabase::DocPageRecord> MessageController::docPage(uint64_t id, bool withContent) {
    auto page = msgDb.docPage(id, withContent);
    if (!page) return page;

    page->info.lockedBy = docLockHolder(id);
    return page;
}

MessageController::DocsResult MessageController::createDocPage(uint64_t channelId, uint64_t parentId, const QString& title,
                                                               const QString& content, const QVector<QString>& attachmentIds,
                                                               uint64_t by, uint64_t* id) {
    const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    const DocTree tree(msgDb.docPages(channelId, false));
    if (tree.pages.size() >= model::docs::kMaxPages) return DocsResult::TooMany;
    if (parentId != 0 && !tree.pages.contains(parentId)) return DocsResult::ParentInvalid;
    if (tree.depthOf(parentId) + 1 > model::docs::kMaxDepth) return DocsResult::TooDeep;

    const uint64_t pageId = generateSnowflake();

    // The files first, each claimed for this page alone, as a message's are.
    if (!attachmentDb.bindToMessage(attachmentIds, by, pageId)) {
        attachmentDb.removeForMessages({ pageId });
        return DocsResult::AttachmentInvalid;
    }

    services::MessageDatabase::DocPlace place;
    place.id = pageId;
    place.parentId = parentId;
    place.position = static_cast<int>(tree.children.value(parentId).size());
    msgDb.createDocPage(pageId, channelId, place, title, content, by);
    lock.unlock();

    if (id) *id = pageId;
    if (const auto made = msgDb.docPage(pageId, false))
        broadcastDocs(channelId, QStringLiteral("created"), QJsonObject{ {"page", made->info.toJson()} });
    return DocsResult::Done;
}

MessageController::DocsResult MessageController::lockDocPage(uint64_t pageId, uint64_t userId, SocketType socket, bool on,
                                                             uint64_t* lockedBy) {
    const uint64_t channelId = msgDb.docPageChannel(pageId);
    if (channelId == 0) return DocsResult::NotFound;

    std::unique_lock<std::mutex> lock(docLocksMutex_);
    const auto it = docLocks_.constFind(pageId);
    const bool held = it != docLocks_.constEnd() && it->untilMs >= steadyNowMs();
    const bool mine = held && it->userId == userId && it->socket == socket;

    if (!on) {
        // Only the connection holding it lets it go.
        if (!mine) return DocsResult::Done;
        docLocks_.remove(pageId);
        lock.unlock();

        broadcastDocs(channelId, QStringLiteral("unlocked"), QJsonObject{ {"pageId", QString::number(pageId)} });
        return DocsResult::Done;
    }

    if (held && !mine) {
        if (lockedBy) *lockedBy = it->userId;
        return DocsResult::Locked;
    }

    // A new hold, while this connection has room for one; the ones it let run out count no more.
    if (!mine) {
        const qint64 now = steadyNowMs();
        int holding = 0;
        for (const DocLock& l : std::as_const(docLocks_)) holding += l.socket == socket && l.untilMs >= now ? 1 : 0;
        if (holding >= model::docs::kMaxHeldPages) return DocsResult::HoldLimit;
    }

    docLocks_.insert(pageId, DocLock{ userId, socket, channelId, steadyNowMs() + model::docs::kLockSeconds * 1000LL });
    lock.unlock();

    // Renewing says nothing new.
    if (!mine)
        broadcastDocs(channelId, QStringLiteral("locked"),
                      QJsonObject{ {"pageId", QString::number(pageId)}, {"lockedBy", QString::number(userId)} });
    return DocsResult::Done;
}

std::vector<std::pair<uint64_t, uint64_t>> MessageController::releaseDocLocks(SocketType socket) {
    std::vector<std::pair<uint64_t, uint64_t>> released;

    std::lock_guard<std::mutex> lock(docLocksMutex_);
    for (auto it = docLocks_.begin(); it != docLocks_.end();) {
        if (it->socket == socket) {
            released.emplace_back(it->channelId, it.key());
            it = docLocks_.erase(it);
        } else {
            ++it;
        }
    }
    return released;
}

void MessageController::announceDocUnlocks(const std::vector<std::pair<uint64_t, uint64_t>>& pages) {
    for (const auto& [channelId, pageId] : pages)
        broadcastDocs(channelId, QStringLiteral("unlocked"), QJsonObject{ {"pageId", QString::number(pageId)} });
}

MessageController::DocsResult MessageController::saveDocPage(uint64_t pageId, int baseVersion, const QString& title,
                                                             const QString& content, const QVector<QString>& attachmentIds,
                                                             uint64_t by, SocketType socket, int* version) {
    const uint64_t channelId = msgDb.docPageChannel(pageId);
    if (channelId == 0) return DocsResult::NotFound;

    const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    const auto page = msgDb.docPage(pageId, false);
    if (!page) return DocsResult::NotFound;

    // Only by the connection holding it; saving is editing, so the hold runs from now.
    if (!holdsDocPage(pageId, by, socket, true)) return DocsResult::NotHeld;
    if (page->info.version != baseVersion) return DocsResult::VersionChanged;

    if (!attachmentDb.bindToMessage(attachmentIds, by, pageId)) return DocsResult::AttachmentInvalid;

    const int saved = msgDb.saveDocPage(pageId, baseVersion, title, content, by, 0);
    if (saved == 0) return DocsResult::VersionChanged;
    lock.unlock();

    if (version) *version = saved;
    if (auto after = docPage(pageId, false))
        broadcastDocs(page->channelId, QStringLiteral("saved"), QJsonObject{ {"page", after->info.toJson()} });
    return DocsResult::Done;
}

MessageController::DocsResult MessageController::restoreDocPage(uint64_t pageId, int version, int baseVersion, uint64_t by,
                                                                SocketType socket, int* newVersion) {
    const uint64_t channelId = msgDb.docPageChannel(pageId);
    if (channelId == 0) return DocsResult::NotFound;

    const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    const auto page = msgDb.docPage(pageId, false);
    if (!page) return DocsResult::NotFound;

    const uint64_t holder = docLockHolder(pageId);
    if (holder != 0 && !holdsDocPage(pageId, by, socket, false)) return DocsResult::Locked;
    if (page->info.version != baseVersion) return DocsResult::VersionChanged;

    const auto old = msgDb.docVersion(pageId, version);
    if (!old || version >= page->info.version) return DocsResult::NotFound;

    const int saved = msgDb.saveDocPage(pageId, baseVersion, old->title, old->content, by, version);
    if (saved == 0) return DocsResult::VersionChanged;
    lock.unlock();

    if (newVersion) *newVersion = saved;
    if (auto after = docPage(pageId, false))
        broadcastDocs(page->channelId, QStringLiteral("saved"), QJsonObject{ {"page", after->info.toJson()} });
    return DocsResult::Done;
}

MessageController::DocsResult MessageController::moveDocPage(uint64_t pageId, uint64_t parentId, int index, bool mayChangeAudience) {
    const uint64_t channelId = msgDb.docPageChannel(pageId);
    if (channelId == 0) return DocsResult::NotFound;

    const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    DocTree tree(msgDb.docPages(channelId, false));
    if (!tree.pages.contains(pageId)) return DocsResult::NotFound;

    // Not under a page of another channel, nor under itself or what is inside it.
    if (parentId != 0) {
        if (!tree.pages.contains(parentId)) return DocsResult::ParentInvalid;
        const std::vector<uint64_t> inside = tree.subtree(pageId);
        if (std::find(inside.begin(), inside.end(), parentId) != inside.end()) return DocsResult::ParentInvalid;
    }
    if (tree.depthOf(parentId) + tree.heightOf(pageId) > model::docs::kMaxDepth) return DocsResult::TooDeep;

    // Out of where it was, into where it goes; both rows numbered again from 0.
    const uint64_t oldParent = tree.pages.contains(tree.pages.value(pageId).parentId) ? tree.pages.value(pageId).parentId : 0;

    // Moving under other rows changes who reads the page, its versions and its files: setting rows is
    // Manage Channels' to do, so this move is too. Worked out under the lock, from the tree as it is.
    const bool audienceChanges = tree.rowsUnder(oldParent) != tree.rowsUnder(parentId);
    if (audienceChanges && !mayChangeAudience) return DocsResult::NotOwned;

    tree.children[oldParent].removeAll(pageId);

    QVector<uint64_t>& into = tree.children[parentId];
    into.insert(std::clamp(index, 0, static_cast<int>(into.size())), pageId);
    tree.pages[pageId].parentId = parentId;

    std::vector<services::MessageDatabase::DocPlace> changed;
    QJsonArray places;
    for (uint64_t row : { oldParent, parentId }) {
        const QVector<uint64_t>& siblings = tree.children.value(row);
        for (int i = 0; i < siblings.size(); ++i) {
            const model::docs::PageInfo& p = tree.pages.value(siblings[i]);
            if (p.position == i && siblings[i] != pageId) continue;

            changed.push_back({ siblings[i], row, i });
            places.append(QJsonObject{ {"id", QString::number(siblings[i])}, {"parentId", QString::number(row)}, {"position", i} });
        }
        if (oldParent == parentId) break;
    }
    msgDb.setDocPlaces(changed);
    lock.unlock();

    broadcastDocs(channelId, QStringLiteral("moved"), QJsonObject{ {"places", places} });

    // Whoever read it before may not now, or the other way round: everyone asks for the tree again.
    if (audienceChanges) broadcastDocs(channelId, QStringLiteral("access"), QJsonObject{});
    return DocsResult::Done;
}

MessageController::DocsResult MessageController::deleteDocPage(uint64_t pageId, int* removed, std::optional<uint64_t> onlyBy,
                                                               bool* others, uint64_t actor,
                                                               const std::function<bool(const model::docs::PageInfo&)>& mayTake) {
    const uint64_t channelId = msgDb.docPageChannel(pageId);
    if (channelId == 0) return DocsResult::NotFound;

    const std::shared_ptr<std::mutex> channelLock = docsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    const std::vector<model::docs::PageInfo> before = msgDb.docPages(channelId, false);
    const DocTree tree(before);
    const std::vector<uint64_t> gone = tree.subtree(pageId);

    // Whose work goes with it, worked out under the same lock as the delete:
    // a page moved in meanwhile is counted.
    bool someoneElses = false;
    for (uint64_t id : gone) {
        const model::docs::PageInfo& page = tree.pages.value(id);
        const uint64_t by = page.createdBy;
        if (onlyBy && by != *onlyBy) return DocsResult::NotOwned;
        if (mayTake && !mayTake(page)) return DocsResult::NotOwned;
        someoneElses = someoneElses || by != actor;
    }

    // Pages they made can still hold others' writing: any kept version
    // saved by someone else is their work, and it goes with the page.
    if (!someoneElses && msgDb.docsEditedByOthers(gone, onlyBy.value_or(actor))) {
        if (onlyBy) return DocsResult::NotOwned;
        someoneElses = true;
    }
    if (others) *others = someoneElses;

    msgDb.removeDocPages(gone);
    attachmentDb.removeForMessages(QVector<uint64_t>(gone.begin(), gone.end()));
    lock.unlock();

    {
        std::lock_guard<std::mutex> holds(docLocksMutex_);
        for (uint64_t id : gone) docLocks_.remove(id);
    }

    if (removed) *removed = static_cast<int>(gone.size());

    QJsonArray ids;
    for (uint64_t id : gone) ids.append(QString::number(id));
    broadcastDocs(channelId, QStringLiteral("deleted"), QJsonObject{ {"pageIds", ids} }, before);
    dropDocsNarrowed(channelId);
    return DocsResult::Done;
}

MessageController::DocGrants MessageController::docGrants(uint64_t channelId, uint64_t userId) {
    DocGrants grants;
    if (!roles_) return grants;

    const quint64 perms = gatedByRules(userId, model::permissionsIn(channelType(channelId),
                                       roles_->channelPermissions(userId, permissionsFrom(channelId), categoryOf(channelId))));

    grants.held = QSet<quint64>{ model::kEveryoneRoleId };
    for (quint64 role : roles_->rolesOf(userId)) grants.held.insert(role);
    grants.view = model::hasPermission(perms, model::ViewChannel);
    grants.create = model::hasPermission(perms, model::CreatePages);
    grants.manage = model::hasPermission(perms, model::ManageChannels);
    return grants;
}

QHash<quint64, model::docs::Rights> MessageController::docRights(uint64_t channelId, uint64_t userId,
                                                                const std::vector<model::docs::PageInfo>& pages) {
    if (!roles_) return {};

    const DocGrants grants = docGrants(channelId, userId);
    return model::docs::rightsFor(pages, grants.held, model::kEveryoneRoleId, grants.view, grants.create, grants.manage);
}

void MessageController::setDocAccess(uint64_t pageId, uint64_t channelId, const QVector<model::docs::AccessRow>& rows) {
    msgDb.setDocPageAccess(pageId, rows);
    dropDocsNarrowed(channelId);

    // Who sees which pages changed: everyone who sees the channel asks for its tree again.
    broadcastDocs(channelId, QStringLiteral("access"), QJsonObject{});
}

bool MessageController::docsNarrowed(uint64_t channelId) {
    uint64_t at = 0;
    {
        std::lock_guard<std::mutex> lock(docsNarrowedMutex_);
        const auto it = docsNarrowed_.constFind(channelId);
        if (it != docsNarrowed_.constEnd()) return *it;
        at = docsNarrowedGeneration_;
    }

    const std::vector<model::docs::PageInfo> pages = msgDb.docPages(channelId, false);
    const bool narrowed = std::any_of(pages.begin(), pages.end(), [](const model::docs::PageInfo& p) { return !p.access.isEmpty(); });

    // Not kept if rows were set while this read: it may have missed them.
    std::lock_guard<std::mutex> lock(docsNarrowedMutex_);
    if (docsNarrowedGeneration_ == at) docsNarrowed_.insert(channelId, narrowed);
    return narrowed;
}

void MessageController::dropDocsNarrowed(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(docsNarrowedMutex_);
    docsNarrowed_.remove(channelId);
    ++docsNarrowedGeneration_;
}

MessageController::CommentResult MessageController::addDocComment(model::docs::Comment& comment, uint64_t channelId) {
    {
        std::lock_guard<std::mutex> lock(docCommentsMutex_);

        comment.id = generateSnowflake();
        if (comment.threadId == 0) {
            if (msgDb.docOpenThreads(comment.pageId) >= model::docs::kMaxOpenThreads) return CommentResult::ThreadLimit;
            comment.threadId = comment.id;
        } else {
            // A reply: to an open thread of the same page.
            const auto thread = msgDb.docComment(comment.threadId);
            if (!thread || !thread->isThread() || thread->pageId != comment.pageId || thread->resolved) return CommentResult::NotFound;
            if (msgDb.docReplies(comment.threadId) >= model::docs::kMaxReplies) return CommentResult::ReplyLimit;
            comment.kind = model::docs::Comment::Note;
        }

        // The count caps bound how many, this how much: what a page keeps has to fit its answer's pages.
        if (msgDb.docCommentBytes(comment.pageId) + comment.content.size() > model::docs::kMaxCommentBytesPerPage)
            return CommentResult::SizeLimit;

        comment.state = model::docs::Comment::Open;
        msgDb.addDocComment(comment, channelId);
    }

    broadcastDocs(channelId, QStringLiteral("comments"), QJsonObject{ {"pageId", QString::number(comment.pageId)} });
    return CommentResult::Done;
}

MessageController::CommentResult MessageController::resolveDocThread(const model::docs::Comment& thread, bool resolved, uint64_t by,
                                                                     uint64_t channelId, bool pruneAll) {
    {
        // Opening one again counts against the open ones, as starting one does.
        std::lock_guard<std::mutex> lock(docCommentsMutex_);
        if (!resolved && thread.resolved && msgDb.docOpenThreads(thread.pageId) >= model::docs::kMaxOpenThreads) return CommentResult::ThreadLimit;
        if (!msgDb.setDocThreadResolved(thread.id, resolved, by)) return CommentResult::NotFound;
    }

    // The resolved ones kept are the newest: the page's history of talk, not all of it. Not an editor's to clear
    // for somebody else: theirs alone go, when it is a thread of their own that resolves.
    if (resolved)
        msgDb.pruneResolvedDocThreads(thread.pageId, model::docs::kMaxResolvedThreads,
                                      pruneAll ? std::nullopt : std::optional<uint64_t>(thread.authorId));
    broadcastDocs(channelId, QStringLiteral("comments"), QJsonObject{ {"pageId", QString::number(thread.pageId)} });
    return CommentResult::Done;
}

bool MessageController::settleDocSuggestion(const model::docs::Comment& suggestion, bool accepted, uint64_t by, uint64_t channelId) {
    const int state = accepted ? model::docs::Comment::Accepted : model::docs::Comment::Rejected;
    if (!msgDb.settleDocSuggestion(suggestion.id, state, by)) return false;

    msgDb.pruneResolvedDocThreads(suggestion.pageId, model::docs::kMaxResolvedThreads);
    broadcastDocs(channelId, QStringLiteral("comments"), QJsonObject{ {"pageId", QString::number(suggestion.pageId)} });
    return true;
}

void MessageController::removeDocComment(const model::docs::Comment& comment, uint64_t channelId) {
    msgDb.removeDocComment(comment.id, comment.isThread());
    broadcastDocs(channelId, QStringLiteral("comments"), QJsonObject{ {"pageId", QString::number(comment.pageId)} });
}

void MessageController::broadcastDocs(uint64_t channelId, const QString& change, QJsonObject payload,
                                      const std::vector<model::docs::PageInfo>& given) {
    payload["channelId"] = QString::number(channelId);
    payload["change"] = change;

    // About one page, or a list of them: only to whoever may read what it says, when any page here narrows who may.
    const quint64 pageId = payload.contains("page") ? payload["page"].toObject()["id"].toString().toULongLong()
                                                    : payload["pageId"].toString().toULongLong();
    const bool listed = payload.contains("places") || payload.contains("pageIds");
    if (pageId == 0 && !listed) {
        broadcastToChannel(payload, MAGIC_DOCS_UPDATE, channelId);
        return;
    }

    const bool narrowed = !given.empty() ? std::any_of(given.begin(), given.end(), [](const model::docs::PageInfo& p) { return !p.access.isEmpty(); })
                                         : docsNarrowed(channelId);
    if (!narrowed) {
        broadcastToChannel(payload, MAGIC_DOCS_UPDATE, channelId);
        return;
    }

    const std::vector<model::docs::PageInfo> pages = !given.empty() ? given : msgDb.docPages(channelId, false);

    broadcastToEach(MAGIC_DOCS_UPDATE, [this, channelId, pageId, listed, &payload, &pages](const std::vector<uint64_t>& users) {
        // What a member may read depends on the roles they hold and three permissions, nothing else of them: worked
        // out once for each such set, with what it makes of this payload.
        QHash<QByteArray, QByteArray> answers;
        QHash<uint64_t, QByteArray> out;

        for (uint64_t user : viewersAmong(users, channelId)) {
            const DocGrants grants = docGrants(channelId, user);

            QList<quint64> held(grants.held.begin(), grants.held.end());
            std::sort(held.begin(), held.end());
            QByteArray key;
            key.append(static_cast<char>((grants.view ? 1 : 0) | (grants.create ? 2 : 0) | (grants.manage ? 4 : 0)));
            for (quint64 role : held) key.append(reinterpret_cast<const char*>(&role), sizeof(role));

            auto kept = answers.constFind(key);
            if (kept == answers.constEnd()) {
                const QHash<quint64, model::docs::Rights> rights =
                    model::docs::rightsFor(pages, grants.held, model::kEveryoneRoleId, grants.view, grants.create, grants.manage);
                const auto reads = [&rights](const QString& id) { return rights.value(id.toULongLong()).read; };

                QByteArray body;
                if (!listed) {
                    if (rights.value(pageId).read) body = QJsonDocument(payload).toJson(QJsonDocument::Compact);
                } else {
                    // Each member gets the pages of the list they may read, and nothing if there are none.
                    QJsonObject mine = payload;
                    QJsonArray places;
                    for (const QJsonValue& v : payload["places"].toArray())
                        if (reads(v.toObject()["id"].toString())) places.append(v);
                    QJsonArray ids;
                    for (const QJsonValue& v : payload["pageIds"].toArray())
                        if (reads(v.toString())) ids.append(v);

                    if (payload.contains("places")) mine["places"] = places;
                    if (payload.contains("pageIds")) mine["pageIds"] = ids;
                    if (!places.isEmpty() || !ids.isEmpty()) body = QJsonDocument(mine).toJson(QJsonDocument::Compact);
                }
                kept = answers.insert(key, body);
            }
            if (!kept->isEmpty()) out.insert(user, *kept);
        }
        return out;
    });
}

// --- Lists ---

namespace {
    namespace lists = synapsys::model::lists;

    qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    lists::Activity activity(uint64_t by, const QString& kind, const QString& from = {}, const QString& to = {}) {
        lists::Activity a;
        a.atMs = nowMs();
        a.by = by;
        a.kind = kind;
        a.from = from;
        a.to = to;
        return a;
    }
}

QStringList MessageController::listColumns(uint64_t channelId) {
    const auto settings = msgDb.listSettings(channelId);
    return settings && !settings->columnIds.isEmpty() ? settings->columnIds : lists::defaultColumnIds();
}

QStringList MessageController::listLabels(uint64_t channelId) {
    const auto settings = msgDb.listSettings(channelId);
    return settings ? settings->labelIds : QStringList();
}

std::vector<lists::ItemInfo> MessageController::listItems(uint64_t channelId, uint64_t viewer) {
    std::vector<services::MessageDatabase::ListItemRecord> records = msgDb.listItems(channelId);

    // How many comments each has, in one look at their threads.
    std::vector<uint64_t> threads;
    for (const auto& r : records)
        if (r.info.threadId != 0) threads.push_back(r.info.threadId);
    // A page of threads at a time: one lookup takes at most that many, and a list has more items.
    QHash<uint64_t, int> comments;
    for (size_t from = 0; from < threads.size(); from += model::kThreadPageSize) {
        const auto first = threads.begin() + static_cast<std::ptrdiff_t>(from);
        const auto last = threads.begin() + static_cast<std::ptrdiff_t>(std::min(threads.size(), from + model::kThreadPageSize));
        for (const model::Thread& t : msgDb.threadsByIds(channelId, std::vector<uint64_t>(first, last)))
            comments.insert(t.id, t.messageCount);
    }

    std::vector<lists::ItemInfo> items;
    items.reserve(records.size());
    for (auto& r : records) {
        r.info.voted = r.voters.contains(viewer);
        r.info.comments = comments.value(r.info.threadId);
        items.push_back(std::move(r.info));
    }
    return items;
}

std::optional<services::MessageDatabase::ListItemRecord> MessageController::listItem(uint64_t id, bool full, uint64_t viewer) {
    auto item = msgDb.listItem(id, full);
    if (!item) return item;

    item->info.voted = item->voters.contains(viewer);
    if (item->info.threadId != 0)
        if (const auto t = msgDb.thread(item->info.threadId)) item->info.comments = t->messageCount;
    return item;
}

MessageController::ListResult MessageController::createListItem(uint64_t channelId, const lists::ItemInfo& item,
                                                                 const QString& content, uint64_t by, uint64_t* id) {
    if (!item.label.isEmpty() && !listLabels(channelId).contains(item.label)) return ListResult::LabelInvalid;
    if (item.assignee != 0 && !canView(item.assignee, channelId)) return ListResult::AssigneeInvalid;

    const std::shared_ptr<std::mutex> channelLock = listsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);
    if (!listColumns(channelId).contains(item.column)) return ListResult::ColumnInvalid;

    const std::vector<services::MessageDatabase::ListItemRecord> existing = msgDb.listItems(channelId, false);
    if (static_cast<int>(existing.size()) >= lists::kMaxItems) return ListResult::TooMany;

    // At the end of its column.
    int position = 0;
    for (const auto& r : existing)
        if (r.info.column == item.column) position = std::max(position, r.info.position + 1);

    services::MessageDatabase::ListItemRecord record;
    record.info = item;
    record.info.id = generateSnowflake();
    record.info.position = position;
    record.info.createdBy = by;
    record.channelId = channelId;
    record.content = content;
    record.activity = { activity(by, QStringLiteral("created"), QString(), item.column) };
    msgDb.createListItem(record);
    lock.unlock();

    if (id) *id = record.info.id;
    broadcastListItem(record.info.id);
    return ListResult::Done;
}

MessageController::ListResult MessageController::editListItem(uint64_t id, const services::MessageDatabase::ListEdit& asked,
                                                               const QString& threadName, uint64_t by) {
    const auto before = msgDb.listItem(id, false);
    if (!before) return ListResult::NotFound;
    const uint64_t channelId = before->channelId;

    // A repeat counts from the due date: one taken away takes the repeat with it, and a repeat needs one.
    services::MessageDatabase::ListEdit edit = asked;
    const QString due = edit.due ? *edit.due : before->info.due;
    if (edit.due && due.isEmpty() && !edit.repeat && before->info.repeat != lists::NoRepeat) edit.repeat = lists::NoRepeat;
    if ((edit.repeat ? *edit.repeat : before->info.repeat) != lists::NoRepeat && due.isEmpty()) return ListResult::DueRequired;

    if (edit.label && !edit.label->isEmpty() && !listLabels(channelId).contains(*edit.label)) return ListResult::LabelInvalid;
    if (edit.assignee && *edit.assignee != 0 && !canView(*edit.assignee, channelId)) return ListResult::AssigneeInvalid;
    if (edit.checks && edit.checks->size() > lists::kMaxChecklist) return ListResult::IndexInvalid;

    // Each change that means something to its readers, in its activity.
    QVector<lists::Activity> logged;
    if (edit.title || edit.content) logged << activity(by, QStringLiteral("edited"));
    if (edit.assignee && *edit.assignee != before->info.assignee)
        logged << activity(by, QStringLiteral("assigned"), QString(), QString::number(*edit.assignee));
    if (edit.due && *edit.due != before->info.due) logged << activity(by, QStringLiteral("due"), QString(), *edit.due);
    if (edit.label && *edit.label != before->info.label) logged << activity(by, QStringLiteral("label"), QString(), *edit.label);
    if (edit.repeat && *edit.repeat != before->info.repeat)
        logged << activity(by, QStringLiteral("repeat"), QString(), QString::number(*edit.repeat));

    if (!msgDb.editListItem(id, edit, logged)) return ListResult::NotFound;

    // Its comments are named for it.
    if (!threadName.isEmpty() && before->info.threadId != 0 && renameThread(before->info.threadId, threadName))
        if (const auto t = msgDb.thread(before->info.threadId)) broadcastThread(*t, QStringLiteral("activity"));

    broadcastListItem(id);
    return ListResult::Done;
}

MessageController::ListResult MessageController::moveListItem(uint64_t id, const QString& column, int index, uint64_t by) {
    // Its list first, to take that list's lock alone; the item is read again under it.
    const auto asked = msgDb.listItem(id, false);
    if (!asked) return ListResult::NotFound;
    const uint64_t channelId = asked->channelId;

    const std::shared_ptr<std::mutex> channelLock = listsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);

    const auto item = msgDb.listItem(id, false);
    if (!item || item->channelId != channelId) return ListResult::NotFound;

    const QStringList columns = listColumns(channelId);
    if (!columns.contains(column)) return ListResult::ColumnInvalid;

    // Each column in order, without the item; then the item where it goes; both numbered again from 0.
    // Only where each sits is needed, so the titles stay sealed.
    QHash<QString, QVector<services::MessageDatabase::ListItemRecord>> byColumn;
    for (auto& r : msgDb.listItems(channelId, false))
        if (r.info.id != id) byColumn[r.info.column].append(std::move(r));
    for (auto it = byColumn.begin(); it != byColumn.end(); ++it)
        std::sort(it->begin(), it->end(), [](const auto& a, const auto& b) {
            return a.info.position != b.info.position ? a.info.position < b.info.position : a.info.id < b.info.id;
        });

    QVector<services::MessageDatabase::ListItemRecord>& into = byColumn[column];
    into.insert(std::clamp(index, 0, static_cast<int>(into.size())), *item);

    std::vector<services::MessageDatabase::ListPlace> changed;
    QJsonArray places;
    const QString from = item->info.column;
    for (const QString& row : { from, column }) {
        const auto& entries = byColumn.value(row);
        for (int i = 0; i < entries.size(); ++i) {
            const auto& e = entries[i];
            if (e.info.column == row && e.info.position == i && e.info.id != id) continue;

            changed.push_back({ e.info.id, row, i });
            places.append(QJsonObject{ {"id", QString::number(e.info.id)}, {"column", row}, {"position", i} });
        }
        if (from == column) break;
    }

    QVector<lists::Activity> logged;
    if (from != column) logged << activity(by, QStringLiteral("moved"), from, column);
    msgDb.setListPlaces(changed, id, logged);

    // A repeating item done: its next copy, at the end of the first column, due again and nothing ticked.
    // The repeat goes with it, so there is only ever one copy to come.
    uint64_t next = 0;
    if (item->info.repeat != lists::NoRepeat && from != column && column == columns.last() && columns.first() != column) {
        int total = 0;
        int end = 0;
        for (auto it = byColumn.constBegin(); it != byColumn.constEnd(); ++it) {
            total += static_cast<int>(it->size());
            if (it.key() == columns.first())
                for (const auto& r : *it) end = std::max(end, r.info.position + 1);
        }

        const auto full = msgDb.listItem(id, true);
        const QString due = lists::nextDue(item->info.due, item->info.repeat, QDateTime::currentDateTimeUtc().date());
        if (full && !due.isEmpty() && total < lists::kMaxItems) {
            services::MessageDatabase::ListItemRecord copy;
            copy.info = full->info;
            copy.info.id = generateSnowflake();
            copy.info.column = columns.first();
            copy.info.position = end;
            copy.info.due = due;
            copy.info.checks = QVector<bool>(full->info.checks.size(), false);
            copy.info.votes = 0;
            copy.info.threadId = 0;
            copy.channelId = channelId;
            copy.content = full->content;
            copy.activity = { activity(by, QStringLiteral("created"), QString(), columns.first()) };
            msgDb.createListItem(copy);

            services::MessageDatabase::ListEdit done;
            done.repeat = lists::NoRepeat;
            msgDb.editListItem(id, done, { activity(by, QStringLiteral("repeated"), QString(), due) });
            next = copy.info.id;
        }
    }
    lock.unlock();

    broadcastList(channelId, QStringLiteral("moved"), QJsonObject{ {"places", places} });
    if (next != 0) {
        broadcastListItem(next);
        broadcastListItem(id);
    }
    return ListResult::Done;
}

MessageController::ListResult MessageController::checkListItem(uint64_t id, int index, bool done, uint64_t by) {
    if (!msgDb.setListCheck(id, index, done, activity(by, done ? QStringLiteral("checked") : QStringLiteral("unchecked"),
                                                      QString(), QString::number(index))))
        return msgDb.listItem(id, false) ? ListResult::IndexInvalid : ListResult::NotFound;

    broadcastListItem(id);
    return ListResult::Done;
}

MessageController::ListResult MessageController::voteListItem(uint64_t id, uint64_t userId, bool on, int* count) {
    const auto item = msgDb.listItem(id, false);
    if (!item) return ListResult::NotFound;

    const auto votes = msgDb.setListVote(id, userId, on);
    if (!votes) return ListResult::NotFound;
    const uint64_t channelId = item->channelId;
    if (count) *count = *votes;

    // The count, not who: whether each reader voted is theirs to know, and
    // the voter learns theirs from the answer.
    broadcastList(channelId, QStringLiteral("vote"), QJsonObject{ {"itemId", QString::number(id)}, {"votes", *votes} });
    return ListResult::Done;
}

MessageController::ListResult MessageController::deleteListItem(uint64_t id) {
    const auto item = msgDb.listItem(id, false);
    if (!item) return ListResult::NotFound;

    msgDb.removeListItems({ id });

    // Its comments go with it.
    if (item->info.threadId != 0 && deleteThread(item->info.threadId))
        broadcastThreadDeleted(item->info.threadId, item->channelId);

    broadcastList(item->channelId, QStringLiteral("deleted"), QJsonObject{ {"itemId", QString::number(id)} });
    return ListResult::Done;
}

MessageController::ListResult MessageController::listItemThread(uint64_t id, const QString& name, uint64_t by, uint64_t* threadId) {
    const auto item = msgDb.listItem(id, false);
    if (!item) return ListResult::NotFound;

    if (item->info.threadId != 0) {
        if (threadId) *threadId = item->info.threadId;
        return ListResult::Done;
    }

    model::Thread made;
    if (createThread(item->channelId, name, 0, by, &made) != services::MessageDatabase::ThreadStart::Done) return ListResult::TooMany;

    // Two asking at once: the first to give the item its thread wins, and the other's goes again.
    const uint64_t kept = msgDb.setListThread(id, made.id);
    if (kept != made.id) {
        deleteThread(made.id);
        if (kept == 0) return ListResult::NotFound;
    } else {
        broadcastThread(made, QStringLiteral("created"));
        broadcastListItem(id);
    }

    if (threadId) *threadId = kept;
    return ListResult::Done;
}

void MessageController::detachListThread(uint64_t threadId) {
    const uint64_t item = msgDb.clearListThread(threadId);
    if (item != 0) broadcastListItem(item);
}

void MessageController::saveListSettings(uint64_t channelId, const services::MessageDatabase::ListSettingsRecord& settings, uint64_t by) {
    const std::shared_ptr<std::mutex> channelLock = listsMutex_.of(channelId);
    std::unique_lock<std::mutex> lock(*channelLock);
    msgDb.saveListSettings(channelId, settings, by);

    // What sat in a column that is gone, at the end of the first, in the order it was in.
    const QString first = settings.columnIds.value(0);
    std::vector<services::MessageDatabase::ListItemRecord> items = msgDb.listItems(channelId, false);
    int end = 0;
    for (const auto& r : items)
        if (r.info.column == first) end = std::max(end, r.info.position + 1);

    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
        return a.info.column != b.info.column ? a.info.column < b.info.column
             : a.info.position != b.info.position ? a.info.position < b.info.position : a.info.id < b.info.id;
    });
    std::vector<services::MessageDatabase::ListPlace> moved;
    for (const auto& r : items)
        if (!settings.columnIds.contains(r.info.column)) moved.push_back({ r.info.id, first, end++ });
    msgDb.setListPlaces(moved, 0, {});
    lock.unlock();

    broadcastList(channelId, QStringLiteral("settings"), QJsonObject{});
}

MessageController::ListResult MessageController::applyListTemplate(uint64_t channelId,
                                                                    const services::MessageDatabase::ListSettingsRecord& settings,
                                                                    const std::vector<TemplateItem>& items, uint64_t by) {
    // Room for every sample first: a template half applied is worse than none.
    if (static_cast<int>(msgDb.listItems(channelId, false).size() + items.size()) > lists::kMaxItems) return ListResult::TooMany;
    for (const TemplateItem& t : items)
        if (!settings.columnIds.contains(t.info.column) || (!t.info.label.isEmpty() && !settings.labelIds.contains(t.info.label)))
            return ListResult::ColumnInvalid;

    saveListSettings(channelId, settings, by);
    for (const TemplateItem& t : items) createListItem(channelId, t.info, t.content, by, nullptr);
    return ListResult::Done;
}

std::vector<uint64_t> MessageController::listChannels() {
    std::vector<uint64_t> out;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->type == model::ChannelType::List && it->parent == 0) out.push_back(it.key());
    return out;
}

std::vector<model::events::EventInfo> MessageController::eventsBetween(uint64_t channelId, qint64 fromMs, qint64 toMs, int limit) {
    return msgDb.eventsBetween(channelId, fromMs, toMs, limit);
}

std::optional<services::MessageDatabase::EventRecord> MessageController::event(uint64_t id) {
    return msgDb.event(id);
}

uint64_t MessageController::createEvent(services::MessageDatabase::EventRecord record) {
    std::lock_guard<std::mutex> lock(eventsMutex_);
    if (msgDb.eventCount(record.info.channelId) >= model::events::kMaxEvents) return 0;

    record.info.id = generateSnowflake();
    msgDb.createEvent(record);
    return record.info.id;
}

bool MessageController::editEvent(const services::MessageDatabase::EventRecord& record) {
    return msgDb.editEvent(record);
}

bool MessageController::removeEvent(uint64_t id) {
    const auto was = msgDb.event(id);
    if (!msgDb.removeEvent(id)) return false;

    // Its discussion goes with it.
    if (was && was->info.threadId != 0 && deleteThread(was->info.threadId))
        broadcastThreadDeleted(was->info.threadId, was->info.channelId);
    return true;
}

MessageController::EventThreadResult MessageController::eventThread(uint64_t id, const QString& name, uint64_t by, uint64_t* threadId) {
    const auto event = msgDb.event(id);
    if (!event) return EventThreadResult::NotFound;

    if (event->info.threadId != 0) {
        if (threadId) *threadId = event->info.threadId;
        return EventThreadResult::Done;
    }

    model::Thread made;
    if (createThread(event->info.channelId, name, 0, by, &made) != services::MessageDatabase::ThreadStart::Done)
        return EventThreadResult::TooMany;

    // Two asking at once: the first to give the event its thread wins, and the other's goes again.
    const uint64_t kept = msgDb.setEventThread(id, made.id);
    if (kept != made.id) {
        deleteThread(made.id);
        if (kept == 0) return EventThreadResult::NotFound;
    } else {
        broadcastThread(made, QStringLiteral("created"));
        if (auto now = msgDb.event(id)) broadcastEvent(now->info);
    }

    if (threadId) *threadId = kept;
    return EventThreadResult::Done;
}

void MessageController::detachEventThread(uint64_t threadId) {
    const uint64_t event = msgDb.clearEventThread(threadId);
    if (event == 0) return;
    if (auto now = msgDb.event(event)) broadcastEvent(now->info);
}

std::vector<services::MessageDatabase::RsvpCount> MessageController::rsvpCounts(const std::vector<uint64_t>& eventIds,
                                                                                qint64 fromMs, qint64 toMs) {
    return msgDb.rsvpCounts(eventIds, fromMs, toMs);
}

std::vector<services::MessageDatabase::RsvpRecord> MessageController::rsvpsBy(uint64_t userId, const std::vector<uint64_t>& eventIds,
                                                                              qint64 fromMs, qint64 toMs) {
    return msgDb.rsvpsBy(userId, eventIds, fromMs, toMs);
}

std::vector<services::MessageDatabase::RsvpRecord> MessageController::rsvpsOf(uint64_t eventId, qint64 occurrence, int offset,
                                                                              int limit, bool withAnswers, int* total) {
    return msgDb.rsvpsOf(eventId, occurrence, offset, limit, withAnswers, total);
}

void MessageController::setRsvp(uint64_t eventId, uint64_t channelId, qint64 occurrence, uint64_t userId, const QString& status,
                                const QJsonArray& answers) {
    msgDb.setRsvp(eventId, channelId, occurrence, userId, status, answers);
}

void MessageController::broadcastEvents(uint64_t channelId, const QString& change, QJsonObject payload) {
    payload["channelId"] = QString::number(channelId);
    payload["change"] = change;
    broadcastToChannel(payload, MAGIC_EVENT_UPDATE, channelId);
}

void MessageController::broadcastEvent(const model::events::EventInfo& info) {
    const uint64_t channel = info.channelId;
    const uint64_t place = info.placeChannelId;
    QJsonObject event = info.toJson();
    if (place == 0) {
        broadcastEvents(channel, QStringLiteral("event"), QJsonObject{ {"event", event} });
        return;
    }

    const QJsonObject named{ {"channelId", QString::number(channel)}, {"change", QStringLiteral("event")}, {"event", event} };
    event.remove(QStringLiteral("placeChannelId"));
    event.remove(QStringLiteral("placeRoomId"));
    const QJsonObject unnamed{ {"channelId", QString::number(channel)}, {"change", QStringLiteral("event")}, {"event", event} };

    broadcastToSome(named, MAGIC_EVENT_UPDATE, [this, channel, place](const std::vector<uint64_t>& users) {
        return viewersAmong(users, channel).intersect(viewersAmong(users, place));
    });
    broadcastToSome(unnamed, MAGIC_EVENT_UPDATE, [this, channel, place](const std::vector<uint64_t>& users) {
        return viewersAmong(users, channel).subtract(viewersAmong(users, place));
    });
}

std::optional<model::scheduling::PollInfo> MessageController::currentPoll(uint64_t channelId) {
    return msgDb.currentPoll(channelId);
}

std::optional<model::scheduling::PollInfo> MessageController::poll(uint64_t id) {
    return msgDb.poll(id);
}

uint64_t MessageController::startPoll(model::scheduling::PollInfo poll,
                                      const std::function<bool(const model::scheduling::PollInfo&)>& mayReplace,
                                      std::optional<model::scheduling::PollInfo>* replaced) {
    namespace sc = model::scheduling;
    std::lock_guard<std::mutex> lock(pollsMutex_);

    // The one it replaces, as it is now, and what it found.
    const std::optional<sc::PollInfo> current = msgDb.currentPoll(poll.channelId);
    if (current && !mayReplace(*current)) return 0;

    QVector<sc::Best> best;
    int answered = 0;
    if (current) {
        QVector<int> counts(sc::slotCount(current->runs), 0);
        for (const auto& a : msgDb.pollAnswers(current->id)) {
            ++answered;
            for (int i = 0; i < counts.size(); ++i)
                if (sc::isSet(a.free, i)) ++counts[i];
        }
        best = sc::bestTimes(current->runs, counts);
    }

    poll.id = generateSnowflake();
    msgDb.startPoll(poll, current ? current->id : 0, best, answered);
    if (replaced) *replaced = current;
    return poll.id;
}

bool MessageController::closePoll(uint64_t id) {
    return msgDb.closePoll(id);
}

bool MessageController::markPollReminded(uint64_t id, qint64 nowMs, qint64 everyMs) {
    return msgDb.markPollReminded(id, nowMs, everyMs);
}

std::vector<model::scheduling::PastPoll> MessageController::pastPolls(uint64_t channelId) {
    return msgDb.pastPolls(channelId);
}

std::vector<services::MessageDatabase::PollAnswer> MessageController::pollAnswers(uint64_t pollId) {
    return msgDb.pollAnswers(pollId);
}

void MessageController::setPollAnswer(uint64_t pollId, uint64_t channelId, uint64_t userId, const QByteArray& free) {
    msgDb.setPollAnswer(pollId, channelId, userId, free);
}

void MessageController::broadcastScheduling(uint64_t channelId, const QString& change, QJsonObject payload) {
    payload["channelId"] = QString::number(channelId);
    payload["change"] = change;
    broadcastToChannel(payload, MAGIC_SCHED_UPDATE, channelId);
}

void MessageController::remindAboutPoll(uint64_t channelId, const QJsonObject& payload, const QSet<uint64_t>& answered) {
    QHash<uint64_t, bool> decided;
    broadcastWhere(payload, MAGIC_SCHED_REMINDED, [this, channelId, &answered, &decided](uint64_t userId) {
        auto it = decided.constFind(userId);
        if (it != decided.constEnd()) return *it;
        const bool wanted = !answered.contains(userId) && canSendIn(userId, channelId);
        decided.insert(userId, wanted);
        return wanted;
    });
}

std::vector<Message> MessageController::mediaItems(uint64_t channelId, const QString& kind, uint64_t before, int limit, bool& more) {
    return msgDb.mediaItems(channelId, kind, before, limit, more);
}

std::vector<uint64_t> MessageController::mediaChannels() {
    std::vector<uint64_t> out;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->type == model::ChannelType::Media && it->parent == 0) out.push_back(it.key());
    return out;
}

void MessageController::broadcastList(uint64_t channelId, const QString& change, QJsonObject payload) {
    payload["channelId"] = QString::number(channelId);
    payload["change"] = change;
    broadcastToChannel(payload, MAGIC_LIST_UPDATE, channelId);
}

void MessageController::broadcastListItem(uint64_t itemId) {
    const auto item = listItem(itemId, false, 0);
    if (!item) return;

    // Whether each reader voted is theirs to know: it is left out, and kept from what they had.
    QJsonObject info = item->info.toJson();
    info.remove(QStringLiteral("voted"));
    broadcastList(item->channelId, QStringLiteral("item"), QJsonObject{ {"item", info} });
}
