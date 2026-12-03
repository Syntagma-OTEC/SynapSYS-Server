#include "src/handlers/channels/ListsHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Lists.h"
#include "src/model/Role.h"
#include "src/model/Thread.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using ListResult = MessageController::ListResult;

namespace {
    using synapsys::json::idFrom;

    /** @return Whether @p channel is a list: a channel of that kind, not a thread. */
    bool isList(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::List;
    }

    bool isSealed(const QJsonValue& v, int max) {
        return v.isString() && !v.toString().isEmpty() && v.toString().size() <= max;
    }

    /** @return Which checklist entries are done, if @p v is a list of at most as many as an item has; nothing otherwise. */
    std::optional<QVector<bool>> checksFrom(const QJsonValue& v) {
        if (!v.isArray() || v.toArray().size() > lists::kMaxChecklist) return std::nullopt;

        QVector<bool> out;
        for (const QJsonValue& c : v.toArray()) {
            if (!c.isBool()) return std::nullopt;
            out.append(c.toBool());
        }
        return out;
    }

    /** @return A label given as text: an id, or "" for none; nothing for anything else. */
    std::optional<QString> labelFrom(const QJsonValue& v) {
        if (!v.isString()) return std::nullopt;
        const QString label = v.toString();
        if (!label.isEmpty() && !lists::isId(label)) return std::nullopt;
        return label;
    }

    /** @return An assignee given as text: an account that exists, or "0" for nobody; nothing for anything else. */
    std::optional<uint64_t> assigneeFrom(ServerContext& ctx, const QJsonValue& v) {
        if (!v.isString()) return std::nullopt;
        if (v.toString() == QLatin1String("0")) return 0;

        const uint64_t id = idFrom(v);
        if (id == 0 || !ctx.userDatabase.userExists(id)) return std::nullopt;
        return id;
    }

    /** @return The error a refused change answers with. */
    const char* errorFor(ListResult result) {
        switch (result) {
            case ListResult::Done:            break;
            case ListResult::NotFound:        return "ITEM_NOT_FOUND";
            case ListResult::ColumnInvalid:   return "COLUMN_NOT_FOUND";
            case ListResult::LabelInvalid:    return "LABEL_NOT_FOUND";
            case ListResult::AssigneeInvalid: return "ASSIGNEE_INVALID";
            case ListResult::IndexInvalid:    return "INVALID_FORMAT";
            case ListResult::TooMany:         return "ITEM_LIMIT";
            case ListResult::DueRequired:     return "DUE_REQUIRED";
        }
        return "INVALID_FORMAT";
    }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("lists:") + QString::number(userId);
    }

    /** @brief An item as one account finds it: what it is, what they may do in its list, and whether it is theirs to change. */
    struct Access {
        std::optional<services::MessageDatabase::ListItemRecord> item;
        quint64 perms = 0;
        bool mayChange = false;
    };

    Access accessTo(ServerContext& ctx, uint64_t itemId, uint64_t userId) {
        Access a;
        a.item = ctx.messageController.listItem(itemId, false, userId);
        if (!a.item || !isList(ctx, a.item->channelId)) {
            a.item.reset();
            return a;
        }
        a.perms = channelPermissions(ctx, userId, QString::number(a.item->channelId));

        // Its maker or the one it is assigned to, while they write here; or whoever manages list items
        // here and outranks its maker.
        const bool own = a.item->info.createdBy == userId || a.item->info.assignee == userId;
        const bool writes = hasPermission(a.perms, CreateListItems) || hasPermission(a.perms, SendMessages);
        const bool manages = hasPermission(a.perms, ManageListItems) && mayModerateAuthor(ctx, userId, a.item->info.createdBy);
        a.mayChange = manages || (own && writes);
        return a;
    }
}

ListsHandler::ListsHandler(ServerContext& context) : ctx(context) {}

void ListsHandler::handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_GET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_GET_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_LIST_GET_RESPONSE)) return;

    if (!isList(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    const auto settings = ctx.messageController.listSettings(channel);
    QJsonArray items;
    for (const lists::ItemInfo& i : ctx.messageController.listItems(channel, userId)) items.append(i.toJson());

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_GET_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"settings", settings ? settings->content : QString()},
        {"columnIds", QJsonArray::fromStringList(ctx.messageController.listColumns(channel))},
        {"labelIds", QJsonArray::fromStringList(settings ? settings->labelIds : QStringList())},
        {"items", items}
    });
}

void ListsHandler::handleItem(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_ITEM_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_ITEM_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };
    if (itemId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_LIST_ITEM_RESPONSE)) return;

    // One answer for an item that is not there and one this account may not see.
    const auto item = ctx.messageController.listItem(itemId, true, userId);
    if (!item || !isList(ctx, item->channelId)
        || !hasChannelPermission(ctx, userId, QString::number(item->channelId), ViewChannel)) {
        fail("ITEM_NOT_FOUND");
        return;
    }

    QJsonArray activity;
    for (const lists::Activity& a : item->activity) activity.append(a.toJson());

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_ITEM_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(item->channelId)}, {"item", item->info.toJson()},
        {"content", item->content}, {"activity", activity}
    });
}

void ListsHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_CREATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_CREATE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // No column given: the list's first, wherever that is now.
    const QString column = obj["column"].toString().isEmpty() && channel != 0 && isList(ctx, channel)
                         ? ctx.messageController.listColumns(channel).value(0) : obj["column"].toString();
    const auto checks = checksFrom(obj["checks"]);
    const auto label = obj.contains("label") ? labelFrom(obj["label"]) : std::optional<QString>(QString());
    const auto assignee = obj.contains("assignee") ? assigneeFrom(ctx, obj["assignee"]) : std::optional<uint64_t>(0);
    const QString due = obj["due"].toString();
    const int repeat = obj["repeat"].toInt(lists::NoRepeat);
    if (repeat < lists::NoRepeat || repeat >= lists::kRepeats) { fail("INVALID_FORMAT"); return; }
    if (repeat != lists::NoRepeat && due.isEmpty()) { fail("DUE_REQUIRED"); return; }
    if (channel == 0 || !lists::isId(column) || !checks || !label || !lists::isDue(due)
        || !isSealed(obj["title"], lists::kMaxSealedTitleChars) || !isSealed(obj["content"], lists::kMaxSealedContentChars)) {
        fail("INVALID_FORMAT");
        return;
    }
    if (!assignee) { fail("ASSIGNEE_INVALID"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_CREATE_RESPONSE)) return;

    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, CreateListItems)) { fail("FORBIDDEN"); return; }

    lists::ItemInfo item;
    item.column = column;
    item.title = obj["title"].toString();
    item.checks = *checks;
    item.label = *label;
    item.assignee = *assignee;
    item.due = due;
    item.repeat = repeat;

    uint64_t itemId = 0;
    const ListResult result = ctx.messageController.createListItem(channel, item, obj["content"].toString(), userId, &itemId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_CREATE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"itemId", QString::number(itemId)}
    });

    // Added by hand: what reflexes listen for. One a reflex adds sets nothing off.
    if (ctx.reflexes) ctx.reflexes->listItem(model::reflex::Trigger::ListItemAdded, userId, channel, itemId, column);
}

void ListsHandler::handleEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_EDIT_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_EDIT_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };
    if (itemId == 0) { fail("INVALID_FORMAT"); return; }

    // Only what is given changes; what is given must be whole and well formed.
    services::MessageDatabase::ListEdit edit;
    bool ok = true;
    if (obj.contains("title")) {
        ok = ok && isSealed(obj["title"], lists::kMaxSealedTitleChars);
        edit.title = obj["title"].toString();
    }
    if (obj.contains("content") || obj.contains("checks")) {
        const auto checks = checksFrom(obj["checks"]);
        ok = ok && isSealed(obj["content"], lists::kMaxSealedContentChars) && checks.has_value();
        edit.content = obj["content"].toString();
        if (checks) edit.checks = *checks;
    }
    if (obj.contains("label")) {
        edit.label = labelFrom(obj["label"]);
        ok = ok && edit.label.has_value();
    }
    if (obj.contains("due")) {
        ok = ok && obj["due"].isString() && lists::isDue(obj["due"].toString());
        edit.due = obj["due"].toString();
    }
    if (obj.contains("repeat")) {
        const int repeat = obj["repeat"].toInt(-1);
        ok = ok && obj["repeat"].isDouble() && repeat >= lists::NoRepeat && repeat < lists::kRepeats;
        edit.repeat = repeat;
    }
    const QString threadName = cleanName(obj["threadName"].toString());
    ok = ok && threadName.size() <= kThreadNameMax;
    if (!ok) { fail("INVALID_FORMAT"); return; }

    if (obj.contains("assignee")) {
        edit.assignee = assigneeFrom(ctx, obj["assignee"]);
        if (!edit.assignee) { fail("ASSIGNEE_INVALID"); return; }
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_EDIT_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }

    const ListResult result = ctx.messageController.editListItem(itemId, edit, threadName, userId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_EDIT_RESPONSE, 0, {{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Somebody else's words, rewritten by a manager: on the record. Moving
    // and ticking items is a board's daily work and is not.
    if (access.item->info.createdBy != userId && access.item->info.assignee != userId)
        recordAudit(ctx, userId, audit::MessageItemEdit, AuditTarget::Channel, access.item->channelId,
                    { {"name", ctx.messageController.itemName(access.item->channelId, false)}, {"itemId", QString::number(itemId)} });
}

void ListsHandler::handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_MOVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_MOVE_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };

    const QString column = obj["column"].toString();
    const int index = obj["index"].toInt(-1);
    if (itemId == 0 || !lists::isId(column) || index < 0 || index > lists::kMaxItems) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_MOVE_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }

    const ListResult result = ctx.messageController.moveListItem(itemId, column, index, userId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_MOVE_RESPONSE, 0, {{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Into another column by hand, and done when that is the last.
    if (ctx.reflexes && access.item->info.column != column) {
        ctx.reflexes->listItem(model::reflex::Trigger::ListItemMoved, userId, access.item->channelId, itemId, column);
        if (column == ctx.messageController.listColumns(access.item->channelId).last())
            ctx.reflexes->listItem(model::reflex::Trigger::ListItemDone, userId, access.item->channelId, itemId, column);
    }
}

void ListsHandler::handleCheck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_CHECK_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_CHECK_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };

    const int index = obj["index"].toInt(-1);
    if (itemId == 0 || index < 0 || index >= lists::kMaxChecklist || !obj["done"].isBool()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_CHECK_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }

    const ListResult result = ctx.messageController.checkListItem(itemId, index, obj["done"].toBool(), userId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_CHECK_RESPONSE, 0, {{"status", "success"}, {"itemId", QString::number(itemId)}});
}

void ListsHandler::handleVote(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_VOTE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_VOTE_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };
    if (itemId == 0 || !obj["on"].isBool()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_VOTE_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(access.perms, SendMessages)) { fail("FORBIDDEN"); return; }

    const bool on = obj["on"].toBool();
    int votes = 0;
    const ListResult result = ctx.messageController.voteListItem(itemId, userId, on, &votes);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_VOTE_RESPONSE, 0, {
        {"status", "success"}, {"itemId", QString::number(itemId)}, {"votes", votes}, {"on", on}
    });
}

void ListsHandler::handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_DELETE_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };
    if (itemId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_DELETE_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }

    // Deleting is its maker's, not its assignee's: being given an item to do
    // is not being given it to throw away. Its comments go with it, so its
    // maker deletes it alone only while every comment is theirs too; past
    // either, it is moderation, and goes on the record.
    const bool moderator = hasPermission(access.perms, ManageListItems)
                        && mayModerateAuthor(ctx, userId, access.item->info.createdBy);
    const bool maker = access.item->info.createdBy == userId;
    const uint64_t threadId = access.item->info.threadId;
    std::vector<model::Thread> comments;
    if (threadId != 0)
        if (auto t = ctx.messageController.thread(threadId)) comments.push_back(std::move(*t));
    const bool othersComments = ctx.messageController.othersWroteIn(comments, userId);
    if (!moderator && (!maker || othersComments)) { fail("FORBIDDEN"); return; }

    // The comments go with it: only if the deleter outranks every author in
    // them. Whoever only opened the thread and wrote nothing has nothing in it.
    if (!comments.empty()) {
        for (const uint64_t writer : ctx.messageController.authorsIn(threadId))
            if (!mayModerateAuthor(ctx, userId, writer)) { fail("FORBIDDEN"); return; }
    }

    const ListResult result = ctx.messageController.deleteListItem(itemId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_DELETE_RESPONSE, 0, {{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Somebody else's item, or others' comments, gone: on the record.
    if (!maker || othersComments)
        recordAudit(ctx, userId, audit::MessageItemDelete, AuditTarget::Channel, access.item->channelId,
                    { {"name", ctx.messageController.itemName(access.item->channelId, false)} });
}

void ListsHandler::handleThread(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_THREAD_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t itemId = idFrom(obj["itemId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_THREAD_RESPONSE, 1, {{"itemId", QString::number(itemId)}, {"error", error}});
    };

    const QString name = cleanName(obj["name"].toString());
    if (itemId == 0 || name.isEmpty() || name.size() > kThreadNameMax) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_THREAD_RESPONSE)) return;

    const Access access = accessTo(ctx, itemId, userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) { fail("ITEM_NOT_FOUND"); return; }

    // One that has comments is read by everyone; the first is written by whoever may write in it.
    uint64_t threadId = access.item->info.threadId;
    if (threadId == 0) {
        if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
        if (!hasPermission(access.perms, SendMessages)) { fail("FORBIDDEN"); return; }

        const ListResult result = ctx.messageController.listItemThread(itemId, name, userId, &threadId);
        if (result == ListResult::TooMany) { fail("THREAD_LIMIT"); return; }
        if (result != ListResult::Done) { fail(errorFor(result)); return; }
    }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_THREAD_RESPONSE, 0, {
        {"status", "success"}, {"itemId", QString::number(itemId)}, {"threadId", QString::number(threadId)}
    });
}

void ListsHandler::handleSettingsSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_SETTINGS_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_SETTINGS_SAVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // At least one column, for what is in the list to be somewhere.
    const auto columnIds = lists::idsFrom(obj.value("columnIds"), 1, lists::kMaxColumns);
    const auto labelIds = lists::idsFrom(obj.value("labelIds"), 0, lists::kMaxLabels);
    if (channel == 0 || !columnIds || !labelIds || !isSealed(obj["content"], lists::kMaxSealedSettingsChars)) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(actorId), clientSocket, secureLayer, MAGIC_LIST_SETTINGS_SAVE_RESPONSE)) return;

    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    services::MessageDatabase::ListSettingsRecord settings;
    settings.content = obj["content"].toString();
    settings.columnIds = *columnIds;
    settings.labelIds = *labelIds;
    ctx.messageController.saveListSettings(channel, settings, actorId);

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_SETTINGS_SAVE_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    recordAudit(ctx, actorId, audit::ChannelList, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"columns", static_cast<int>(columnIds->size())},
                  {"labels", static_cast<int>(labelIds->size())} });
}


// --- Templates --------------------------------------------------------------------------

void ListsHandler::handleTemplates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_TEMPLATES_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATES_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_LIST_TEMPLATES_RESPONSE)) return;

    // For whoever may set a list up: they are what it is set up from.
    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    QJsonArray templates;
    for (const auto& t : ctx.messageController.listTemplates()) {
        const auto content = lists::templateFrom(QJsonDocument::fromJson(t.content.toUtf8()).object());
        if (!content) continue;
        templates.append(QJsonObject{ {"id", QString::number(t.id)}, {"template", *content}, {"createdBy", QString::number(t.createdBy)} });
    }
    secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATES_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templates", templates}
    });
}

void ListsHandler::handleTemplateSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_SAVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // Whole and well formed, and no longer than one is kept.
    const auto content = lists::templateFrom(obj["template"].toObject());
    const QString written = content ? QString::fromUtf8(QJsonDocument(*content).toJson(QJsonDocument::Compact)) : QString();
    if (channel == 0 || !content || written.size() > lists::kMaxTemplateChars) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_SAVE_RESPONSE)) return;

    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    services::MessageDatabase::ListTemplateRecord record{ generateSnowflake(), written, userId };
    if (!ctx.messageController.addListTemplate(record)) { fail("TEMPLATE_LIMIT"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_SAVE_RESPONSE, 0, {
        {"status", "success"}, {"templateId", QString::number(record.id)}
    });
    recordAudit(ctx, userId, audit::ListTemplateSave, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"template", (*content)["name"].toString()} });
}

void ListsHandler::handleTemplateDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const uint64_t templateId = idFrom(obj["templateId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_DELETE_RESPONSE, 1, {{"templateId", QString::number(templateId)}, {"error", error}});
    };
    if (channel == 0 || templateId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_DELETE_RESPONSE)) return;

    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    // The whole server's: its maker, or whoever manages channels across the server.
    const auto kept = ctx.messageController.listTemplate(templateId);
    if (!kept) { fail("TEMPLATE_NOT_FOUND"); return; }
    if (kept->createdBy != userId && !hasPermission(ctx.roles.serverPermissions(userId), ManageChannels)) { fail("FORBIDDEN"); return; }
    if (!ctx.messageController.removeListTemplate(templateId)) { fail("TEMPLATE_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"templateId", QString::number(templateId)}
    });
    const auto content = lists::templateFrom(QJsonDocument::fromJson(kept->content.toUtf8()).object());
    recordAudit(ctx, userId, audit::ListTemplateDelete, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"template", content ? (*content)["name"].toString() : QString()} });
}

void ListsHandler::handleTemplateApply(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_APPLY_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_APPLY_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // The settings as a settings save takes them; each sample as a new item, at most a template's worth.
    const auto columnIds = lists::idsFrom(obj.value("columnIds"), 1, lists::kMaxColumns);
    const auto labelIds = lists::idsFrom(obj.value("labelIds"), 0, lists::kMaxLabels);
    const QJsonArray samples = obj["items"].toArray();
    if (channel == 0 || !columnIds || !labelIds || !isSealed(obj["content"], lists::kMaxSealedSettingsChars)
        || !obj["items"].isArray() || samples.size() > lists::kMaxTemplateItems) {
        fail("INVALID_FORMAT");
        return;
    }

    std::vector<MessageController::TemplateItem> items;
    for (const QJsonValue& v : samples) {
        const QJsonObject o = v.toObject();
        const auto checks = checksFrom(o["checks"]);
        const auto label = o.contains("label") ? labelFrom(o["label"]) : std::optional<QString>(QString());
        if (!lists::isId(o["column"].toString()) || !checks || !label || !isSealed(o["title"], lists::kMaxSealedTitleChars)
            || !isSealed(o["content"], lists::kMaxSealedContentChars)) {
            fail("INVALID_FORMAT");
            return;
        }
        MessageController::TemplateItem t;
        t.info.column = o["column"].toString();
        t.info.label = *label;
        t.info.title = o["title"].toString();
        t.info.checks = *checks;
        t.content = o["content"].toString();
        items.push_back(t);
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_LIST_TEMPLATE_APPLY_RESPONSE)) return;

    const quint64 perms = isList(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, ManageChannels) || (!items.empty() && !hasPermission(perms, CreateListItems))) { fail("FORBIDDEN"); return; }

    services::MessageDatabase::ListSettingsRecord settings;
    settings.content = obj["content"].toString();
    settings.columnIds = *columnIds;
    settings.labelIds = *labelIds;
    const ListResult result = ctx.messageController.applyListTemplate(channel, settings, items, userId);
    if (result != ListResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_LIST_TEMPLATE_APPLY_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    recordAudit(ctx, userId, audit::ChannelListTemplateApply, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"columns", static_cast<int>(columnIds->size())},
                  {"items", static_cast<int>(items.size())} });
}

}
