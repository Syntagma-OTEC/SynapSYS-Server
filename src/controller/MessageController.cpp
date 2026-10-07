#include "MessageController.h"
#include "../model/Message.h"
#include "../network/SecureProtocol.h"
#include <iostream>
#include <unordered_set>
#include <sys/socket.h>
#include <QJsonArray>

#include "src/utils/CoreUtils.h"
#include "src/services/RoleService.h"
#include "handlers/HandlerSupport.h"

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
    purgeOrphanedMessages();
    loadRules();
    // After the purge, so what it removed is never read.
    msgDb.startIndexing();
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
    std::cout << "[INFO] Removed " << messages.size() << " message(s) left behind by "
              << orphans.size() << " channel(s) deleted while the server stopped\n";
}

void MessageController::refreshChannelCache() {
    QHash<uint64_t, services::MessageDatabase::ChannelPlace> fresh = msgDb.channelPlaces();
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    channels_ = std::move(fresh);
}

uint64_t MessageController::categoryOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).category;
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

std::vector<uint64_t> MessageController::channelsIn(uint64_t categoryId) {
    std::vector<uint64_t> channels;
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    for (auto it = channels_.constBegin(); it != channels_.constEnd(); ++it)
        if (it->category == categoryId) channels.push_back(it.key());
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
    if (!roles_) return false;
    uint64_t category = 0, from = channelId;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        auto it = channels_.constFind(channelId);
        if (it == channels_.constEnd()) return false;
        category = it->category;
        // A thread is seen by whoever sees its channel.
        if (it->parent != 0) from = it->parent;
    }
    return hasPermission(roles_->channelPermissions(userId, from, category), ViewChannel);
}

// Broadcast a message to all connected clients (now encrypted)
void MessageController::broadcastMessage(const std::string& message) {
    QJsonObject payload;
    payload["message"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_SYSTEM_MESSAGE);
}

// Handle a new chat message from a client (now encrypted broadcast)
bool MessageController::handleClientMessage(const Message& incoming, const QVector<QString>& attachmentIds) {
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
    msgDb.insertMessageWithId(msg, msgId);

    // A message in a thread brings it back to the channel list, its author
    // following it: said first, so a thread gone quiet is known again, with
    // its channel's key, by the time its message arrives.
    const uint64_t channel = msg.channelId().toULongLong();
    noteThreadActivity(channel, msg.userId());

    QJsonObject payload;
    payload["message"] = msg.toJsonObject();
    broadcastToChannel(payload, MAGIC_CHAT_MESSAGE, channel);
    return true;
}

// Handle a login notification message from a client (now encrypted broadcast)
void MessageController::handleClientLoginMessage(const std::string& message) {
    QJsonObject payload;
    payload["event"] = "login";
    payload["username"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_USER_STATUS_UPDATE);
}

bool MessageController::applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError,
                                          std::vector<model::AuditEntry>* applied) {
    outTempToReal.clear();
    outError.clear();
    std::vector<model::AuditEntry> local;
    std::vector<model::AuditEntry>& done = applied ? *applied : local;

    try {
        for (const QJsonValue& v : ops) {
            if (!v.isObject()) continue;

            QJsonObject op = v.toObject();
            QString type = op["type"].toString();

            ChannelOpType opType = toChannelOpType(type);

            switch (opType) {
            case ChannelOpType::CreateCategory:
                if (!applyCreateCategory(op, outTempToReal, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::CreateChannel:
                if (!applyCreateChannel(op, outTempToReal, outError, done)) {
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
                if (!applyPermissionOp(op, outTempToReal, opType == ChannelOpType::ClearPermissions, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::SetLayout:
                if (!applySetLayout(op, outTempToReal, outError, done)) {
                    return false;
                }
                break;

            case ChannelOpType::Unknown:
                outError = "Unknown operation type: " + type;
                return false;
            }
        }

        refreshChannelCache();
        return true;
    }
    catch (const std::exception& e) {
        refreshChannelCache();
        // The driver's words stay in the log; they can name the database host.
        qWarning() << "Channel batch failed:" << e.what();
        outError = QStringLiteral("SERVER_ERROR");
        return false;
    }
}

bool MessageController::applyPermissionOp(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, bool clear, QString& error,
                                          std::vector<model::AuditEntry>& done) {
    if (!roles_) { error = "Roles are not available"; return false; }

    QString idStr    = op["id"].toString();
    QString clientId = op["client_id"].toString();
    uint64_t id = 0;
    if (!clientId.isEmpty()) {
        if (!mappings.contains(clientId)) { error = QString("Cannot set permissions: client_id %1 not resolved").arg(clientId); return false; }
        id = mappings[clientId];
    } else {
        bool ok = false;
        id = idStr.toULongLong(&ok);
        if (!ok || id == 0) { error = "Invalid or zero id in permission operation"; return false; }
    }

    const QString kind = op["kind"].toString();
    if (kind != QLatin1String("channel") && kind != QLatin1String("category")) { error = "Permission operation needs kind channel or category"; return false; }
    const bool category = kind == QLatin1String("category");

    bool ok = false;
    const quint64 roleId = op["roleId"].toString().toULongLong(&ok);
    if (!ok || roleId == 0) { error = "Invalid roleId in permission operation"; return false; }

    // What it was, for the entry: from what to what.
    quint64 beforeAllow = 0, beforeDeny = 0;
    for (const Overwrite& w : roles_->overwrites(id, category))
        if (w.roleId == roleId) { beforeAllow = w.allow; beforeDeny = w.deny; }

    QString result;
    quint64 afterAllow = 0, afterDeny = 0;
    if (clear) {
        result = roles_->clearOverwrite(id, category, roleId);
    } else {
        Overwrite w;
        w.roleId = roleId;
        w.allow = op["allow"].toString().toULongLong() & kChannelPermissions;
        w.deny  = op["deny"].toString().toULongLong() & kChannelPermissions;
        afterAllow = w.allow;
        afterDeny = w.deny;
        result = roles_->setOverwrite(id, category, w);
    }
    if (!result.isEmpty()) { error = QString("Permission operation failed: %1").arg(result); return false; }

    const auto role = roles_->role(roleId);
    note(done, clear ? model::audit::OverwriteClear : model::audit::OverwriteSet,
         category ? model::AuditTarget::Category : model::AuditTarget::Channel, id, {
             {"name", msgDb.itemName(id, category)},
             {"role", QJsonObject{ {"id", QString::number(roleId)}, {"name", role ? role->name : QString()} }},
             {"allowBefore", QString::number(beforeAllow)}, {"denyBefore", QString::number(beforeDeny)},
             {"allow", QString::number(afterAllow)}, {"deny", QString::number(afterDeny)},
         });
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

bool MessageController::applyCreateChannel(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error,
                                           std::vector<model::AuditEntry>& done) {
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
    uint64_t newId = msgDb.createChannel(catId, name.toStdString(), type);
    mappings[clientId] = newId;
    // Announcements are posted by those let to: nobody, until someone is.
    if (type == model::ChannelType::Announcements && roles_) {
        model::Overwrite everyone;
        everyone.roleId = model::kEveryoneRoleId;
        everyone.deny = model::CreatePosts;
        roles_->setOverwrite(newId, false, everyone);
    }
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
    msgDb.removeForums(removedChannels);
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

    QJsonObject details{ {"name", name} };
    if (isCategory) details["channels"] = static_cast<int>(removedChannels.size());
    note(done, isCategory ? model::audit::CategoryDelete : model::audit::ChannelDelete,
         isCategory ? model::AuditTarget::Category : model::AuditTarget::Channel, id, details);
    return true;
}

bool MessageController::applySetLayout(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error,
                                       std::vector<model::AuditEntry>& done) {
    if (!op["layout"].isArray()) {
        error = "Missing layout in set_layout";
        return false;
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

    // A move between categories is a change of who may see the channel, so
    // each has an entry of its own. A plain reorder is one entry, and only
    // when nothing moved: the moves already say what happened.
    for (const auto& move : moves)
        note(done, model::audit::ChannelMove, model::AuditTarget::Channel, move.channel, {
            {"name", msgDb.itemName(move.channel, false)},
            {"fromCategory", itemRef(move.from, msgDb.itemName(move.from, true))},
            {"toCategory", itemRef(move.to, msgDb.itemName(move.to, true))},
        });
    if (reordered && moves.empty())
        note(done, model::audit::ChannelReorder, model::AuditTarget::None, 0, {});
    return true;
}


QJsonArray MessageController::returnChannelStructure() {
    return msgDb.getChannelStructure();
}

QJsonArray MessageController::structureFor(uint64_t userId) {
    const QJsonArray whole = msgDb.getChannelStructure();
    if (!roles_) return whole;

    // The threads the channel list shows them, under their channels; a forum's posts are in the forum.
    QHash<uint64_t, QJsonArray> threads;
    for (const model::Thread& t : msgDb.threadsShownTo(userId, forumChannels())) threads[t.channelId].append(t.toJson());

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
            if (const auto it = threads.constFind(chId); it != threads.constEnd()) ch["threads"] = *it;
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

    // Who may see it is decided after the lock is dropped. It is a permission
    // check per recipient, and the accept thread and every connection ending
    // need this mutex in the meantime.
    for (const Target& t : targets) {
        if (wanted && !wanted(t.userId)) continue;
        const auto& channel = t.channel;
        if (!sendSecure(channel->socket(), channel->layer.get(), magic, 0, payload)) {
            std::cerr << "Failed sending message to socket " << channel->socket() << std::endl;
        }
    }
}

void MessageController::broadcastToChannel(const QJsonObject& payload, quint32 magic, uint64_t channelId) {
    if (channelId == 0) { broadcastPayload(payload, magic); return; }
    // Decided once per recipient, from memory: the roster's worth of users
    // times a message each is the hot path of the whole server.
    QHash<uint64_t, bool> decided;
    broadcastWhere(payload, magic, [this, channelId, &decided](uint64_t userId) {
        auto it = decided.constFind(userId);
        if (it != decided.constEnd()) return *it;
        const bool ok = canView(userId, channelId);
        decided.insert(userId, ok);
        return ok;
    });
}

void MessageController::sendChannelStructureTo(SocketType clientSocket, SecureLayer* secureLayer, uint64_t userId) {
    sendSecure(clientSocket, secureLayer, MAGIC_CHANNEL_STRUCTURE, 0, QJsonObject{ {"channels", structureFor(userId)} });
}

void MessageController::broadcastChannelStructure() {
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
    for (const Target& t : targets)
        sendChannelStructureTo(t.channel->socket(), t.channel->layer.get(), t.userId);
}

void MessageController::saveMessage(const std::string& message) {
    QByteArray jsonBytes = QByteArray::fromStdString(message);

    Message msg = Message::fromJson(jsonBytes);

    if (msg.username().isEmpty() || msg.content().isEmpty()) {
        std::cerr << "Failed to parse message for MongoDB storage: " << message << std::endl;
        return;
    }

    msgDb.insertMessage(msg);
}

bool MessageController::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    return msgDb.editMessage(messageId, newContent, authorUserId);
}

bool MessageController::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete) {
    const QString channelId = msgDb.getChannelIdForMessage(messageId);
    if (!msgDb.deleteMessage(messageId, authorUserId, hardDelete)) return false;
    // A soft delete keeps the tombstone, not what it showed: no files, no card.
    attachmentDb.removeForMessages({ messageId.toULongLong() });
    msgDb.removeCards({ messageId.toULongLong() });
    // A notice about a message that is gone points at nothing: it goes too.
    for (const QString& notice : msgDb.removeNoticesAbout(messageId))
        broadcastMessageDelete(QJsonObject{ {"messageId", notice}, {"channelId", channelId}, {"hard", true} });
    forgetForumMessage(messageId.toULongLong(), channelId.toULongLong());
    return true;
}

uint64_t MessageController::parentOf(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.value(channelId).parent;
}

services::MessageDatabase::ThreadStart MessageController::createThread(uint64_t channelId, const QString& name,
                                                                       uint64_t starterMessageId, uint64_t by, model::Thread* made) {
    const auto started = msgDb.createThread(channelId, name, starterMessageId, by, made);
    if (started == services::MessageDatabase::ThreadStart::Done) {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        const services::MessageDatabase::ChannelPlace parent = channels_.value(channelId);
        channels_.insert(made->id, { parent.category, parent.type, channelId });
    }
    return started;
}

std::optional<model::Thread> MessageController::deleteThread(uint64_t id) {
    const auto gone = msgDb.deleteThread(id);
    if (!gone) return gone;
    {
        std::lock_guard<std::mutex> lock(channelCacheMutex_);
        channels_.remove(id);
    }
    // What was said in it goes with it, files included.
    const std::vector<uint64_t> messages = msgDb.deleteMessagesInChannels({ id });
    attachmentDb.removeForMessages(QVector<uint64_t>(messages.begin(), messages.end()));
    msgDb.removeCards(messages);
    return gone;
}

void MessageController::broadcastThread(const model::Thread& thread, const QString& op) {
    broadcastToChannel(QJsonObject{ {"op", op}, {"thread", thread.toJson()} }, MAGIC_THREAD_UPDATE, thread.channelId);
}

void MessageController::broadcastThreadDeleted(uint64_t id, uint64_t channelId) {
    broadcastToChannel(QJsonObject{ {"op", "deleted"}, {"threadId", QString::number(id)}, {"channelId", QString::number(channelId)} },
                       MAGIC_THREAD_UPDATE, channelId);
}

void MessageController::postPinNotice(const QString& channelId, uint64_t pinner, const QString& pinnerName,
                                      const QString& messageId) {
    // No text: what it says is the client's to write, from who and which.
    Message notice(pinnerName, QString(), channelId);
    notice.setUserId(pinner);
    notice.setKind(QStringLiteral("pin"), messageId);
    const uint64_t id = generateSnowflake();
    notice.setId(QString::number(id));
    msgDb.insertMessageWithId(notice, id);
    broadcastToChannel(QJsonObject{ {"message", notice.toJsonObject()} }, MAGIC_CHAT_MESSAGE, channelId.toULongLong());
}

QSet<QString> MessageController::purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata, bool hardDelete) {
    const uint64_t anonymous = static_cast<uint64_t>(model::User::kDeletedUserId);
    const auto purge = msgDb.purgeAuthor(userId, removeMessages, removeMetadata, hardDelete, anonymous);

    QVector<uint64_t> removed(purge.removedIds.begin(), purge.removedIds.end());
    attachmentDb.removeForMessages(removed);
    attachmentDb.purgeOwner(userId, removeMetadata, anonymous);
    msgDb.removeCards(std::vector<uint64_t>(purge.removedIds.begin(), purge.removedIds.end()));
    // Their forum posts go with their replies.
    for (const auto id : purge.removedIds) forgetForumMessage(static_cast<uint64_t>(id), 0);
    // Nothing left that names them: their votes and answers go, the counts with them.
    if (removeMetadata) msgDb.removeCardAnswersBy(userId);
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
        if (const auto thread = this->thread(channel)) broadcastThread(*thread, QStringLiteral("updated"));
}

void MessageController::broadcastTypingStatus(const QJsonObject &payload) {
    broadcastToChannel(payload, MAGIC_TYPING_INDICATOR, payload["channelId"].toString().toULongLong());
}

uint64_t MessageController::getMessageAuthorUserId(const QString& messageId) {
    return msgDb.getMessageAuthorUserId(messageId);
}

void MessageController::broadcastBulkDelete(const QJsonObject& payload) {
    broadcastToChannel(payload, MAGIC_MSG_BULK_DELETE_BROADCAST, payload["channelId"].toString().toULongLong());
}

void MessageController::broadcastBulkMove(const QJsonObject& payload) {
    // Both ends of the move: whoever sees either channel has history to reload.
    const uint64_t from = payload["sourceChannelId"].toString().toULongLong();
    const uint64_t to   = payload["targetChannelId"].toString().toULongLong();
    broadcastWhere(payload, MAGIC_MSG_BULK_MOVE_BROADCAST, [this, from, to](uint64_t userId) {
        return canView(userId, from) || canView(userId, to);
    });
}

QString MessageController::getChannelIdForMessage(const QString& messageId) {
    return msgDb.getChannelIdForMessage(messageId);
}

bool MessageController::channelExists(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(channelCacheMutex_);
    return channels_.contains(channelId);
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
    // Rules whose channel went while the server was down are gone too.
    if (state.channel != 0 && msgDb.rulesChannel() != state.channel) {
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
    constexpr quint64 writes = model::SendMessages | model::AttachFiles | model::MentionEveryone | model::CreatePosts;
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
    const RulesState state = rulesState();
    broadcastWhere(QJsonObject{ {"channelId", QString::number(state.channel)}, {"version", state.version},
                                {"requiredVersion", state.required} }, MAGIC_RULES_UPDATE, nullptr);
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
    broadcastThread(*thread, QStringLiteral("updated"));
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
    // A reply: one fewer, and no longer what solved its post, if it was.
    const auto thread = msgDb.thread(channel);
    if (const auto post = msgDb.noteForumReplies(channel, thread ? thread->messageCount : 0, false, id)) broadcastForumState(*post);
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
    msgDb.insertMessageWithId(message, msgId);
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

void MessageController::saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, uint64_t by) {
    msgDb.saveForumSettings(channelId, content, tagIds, by);
    broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)} }, MAGIC_FORUM_SETTINGS_UPDATE, channelId);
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
