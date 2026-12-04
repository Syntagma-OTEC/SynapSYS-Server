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
    using synapsys::json::textIn;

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
    ErrorCode errorFor(ListResult result) {
        switch (result) {
            case ListResult::Done:            break;
            case ListResult::NotFound:        return ErrorCode::ItemNotFound;
            case ListResult::ColumnInvalid:   return ErrorCode::ColumnNotFound;
            case ListResult::LabelInvalid:    return ErrorCode::LabelNotFound;
            case ListResult::AssigneeInvalid: return ErrorCode::AssigneeInvalid;
            case ListResult::IndexInvalid:    return ErrorCode::InvalidFormat;
            case ListResult::TooMany:         return ErrorCode::ItemLimit;
            case ListResult::DueRequired:     return ErrorCode::DueRequired;
        }
        return ErrorCode::InvalidFormat;
    }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("lists:") + QString::number(userId);
    }

    /** @brief An item as one account finds it: what it is, what they may do in its list, and whether it is theirs to change. */
    struct ItemAccess {
        std::optional<services::MessageDatabase::ListItemRecord> item;
        quint64 perms = 0;
        bool mayChange = false;
    };

    ItemAccess accessTo(ServerContext& ctx, uint64_t itemId, uint64_t userId) {
        ItemAccess a;
        a.item = ctx.messageController.listItem(itemId, false, userId);
        if (!a.item || !ctx.messageController.channelOfType(a.item->channelId, ChannelType::List)) {
            a.item.reset();
            return a;
        }
        a.perms = channelPermissions(ctx, userId, QString::number(a.item->channelId));

        // Its maker or assignee, while they write here; or whoever manages list items here and outranks its maker.
        const bool own = a.item->info.createdBy == userId || a.item->info.assignee == userId;
        const bool writes = hasPermission(a.perms, CreateListItems) || hasPermission(a.perms, SendMessages);
        const bool manages = hasPermission(a.perms, ManageListItems) && mayModerateAuthor(ctx, userId, a.item->info.createdBy);
        a.mayChange = manages || (own && writes);
        return a;
    }
}

void ListsHandler::handleGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!ctx.messageController.channelOfType(channel, ChannelType::List) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    const auto settings = ctx.messageController.listSettings(channel);
    QJsonArray items;
    for (const lists::ItemInfo& i : ctx.messageController.listItems(channel, r.userId)) items.append(i.toJson());

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"settings", settings ? settings->content : QString()},
        {"columnIds", QJsonArray::fromStringList(ctx.messageController.listColumns(channel))},
        {"labelIds", QJsonArray::fromStringList(settings ? settings->labelIds : QStringList())},
        {"items", items}
    });
}

void ListsHandler::handleItem(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");
    if (itemId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for an item that is not there and one this account may not see.
    const auto item = ctx.messageController.listItem(itemId, true, r.userId);
    if (!item || !ctx.messageController.channelOfType(item->channelId, ChannelType::List)
        || !hasChannelPermission(ctx, r.userId, QString::number(item->channelId), ViewChannel))
        return r.fail(ErrorCode::ItemNotFound);

    QJsonArray activity;
    for (const lists::Activity& a : item->activity) activity.append(a.toJson());

    r.ok({
        {"status", "success"}, {"channelId", QString::number(item->channelId)}, {"item", item->info.toJson()},
        {"content", item->content}, {"activity", activity}
    });
}

void ListsHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // No column given: the list's first, wherever that is now.
    const QString column = r.body["column"].toString().isEmpty() && channel != 0 && ctx.messageController.channelOfType(channel, ChannelType::List)
                         ? ctx.messageController.listColumns(channel).value(0) : r.body["column"].toString();
    const auto checks = checksFrom(r.body["checks"]);
    const auto label = r.body.contains("label") ? labelFrom(r.body["label"]) : std::optional<QString>(QString());
    const auto assignee = r.body.contains("assignee") ? assigneeFrom(ctx, r.body["assignee"]) : std::optional<uint64_t>(0);
    const QString due = r.body["due"].toString();
    const int repeat = r.body["repeat"].toInt(lists::NoRepeat);
    if (repeat < lists::NoRepeat || repeat >= lists::kRepeats) return r.fail(ErrorCode::InvalidFormat);
    if (repeat != lists::NoRepeat && due.isEmpty()) return r.fail(ErrorCode::DueRequired);
    if (channel == 0 || !lists::isId(column) || !checks || !label || !lists::isDue(due)
        || !textIn(r.body["title"], lists::kMaxSealedTitleChars) || !textIn(r.body["content"], lists::kMaxSealedContentChars))
        return r.fail(ErrorCode::InvalidFormat);
    if (!assignee) return r.fail(ErrorCode::AssigneeInvalid);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!hasPermission(perms, CreateListItems)) return r.fail(ErrorCode::Forbidden);

    lists::ItemInfo item;
    item.column = column;
    item.title = r.body["title"].toString();
    item.checks = *checks;
    item.label = *label;
    item.assignee = *assignee;
    item.due = due;
    item.repeat = repeat;

    uint64_t itemId = 0;
    const ListResult result = ctx.messageController.createListItem(channel, item, r.body["content"].toString(), r.userId, &itemId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"itemId", QString::number(itemId)}
    });

    // Added by hand: what reflexes listen for. One a reflex adds sets nothing off.
    if (ctx.reflexes) ctx.reflexes->listItem(model::reflex::Trigger::ListItemAdded, r.userId, channel, itemId, column);
}

void ListsHandler::handleEdit(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");
    if (itemId == 0) return r.fail(ErrorCode::InvalidFormat);

    // Only what is given changes; what is given must be whole and well formed.
    services::MessageDatabase::ListEdit edit;
    bool ok = true;
    if (r.body.contains("title")) {
        ok = ok && textIn(r.body["title"], lists::kMaxSealedTitleChars);
        edit.title = r.body["title"].toString();
    }
    if (r.body.contains("content") || r.body.contains("checks")) {
        const auto checks = checksFrom(r.body["checks"]);
        ok = ok && textIn(r.body["content"], lists::kMaxSealedContentChars) && checks.has_value();
        edit.content = r.body["content"].toString();
        if (checks) edit.checks = *checks;
    }
    if (r.body.contains("label")) {
        edit.label = labelFrom(r.body["label"]);
        ok = ok && edit.label.has_value();
    }
    if (r.body.contains("due")) {
        ok = ok && r.body["due"].isString() && lists::isDue(r.body["due"].toString());
        edit.due = r.body["due"].toString();
    }
    if (r.body.contains("repeat")) {
        const int repeat = r.body["repeat"].toInt(-1);
        ok = ok && r.body["repeat"].isDouble() && repeat >= lists::NoRepeat && repeat < lists::kRepeats;
        edit.repeat = repeat;
    }
    const QString threadName = cleanName(r.body["threadName"].toString());
    ok = ok && threadName.size() <= kThreadNameMax;
    if (!ok) return r.fail(ErrorCode::InvalidFormat);

    if (r.body.contains("assignee")) {
        edit.assignee = assigneeFrom(ctx, r.body["assignee"]);
        if (!edit.assignee) return r.fail(ErrorCode::AssigneeInvalid);
    }

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!access.mayChange) return r.fail(ErrorCode::Forbidden);

    const ListResult result = ctx.messageController.editListItem(itemId, edit, threadName, r.userId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Somebody else's words, rewritten by a manager, go on the record; moving and ticking items do not.
    if (access.item->info.createdBy != r.userId && access.item->info.assignee != r.userId)
        recordAudit(ctx, r.userId, AuditAction::MessageItemEdit, AuditTarget::Channel, access.item->channelId,
                    { {"name", ctx.messageController.itemName(access.item->channelId, false)}, {"itemId", QString::number(itemId)} });
}

void ListsHandler::handleMove(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");

    const QString column = r.body["column"].toString();
    const int index = r.body["index"].toInt(-1);
    if (itemId == 0 || !lists::isId(column) || index < 0 || index > lists::kMaxItems) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!access.mayChange) return r.fail(ErrorCode::Forbidden);

    const ListResult result = ctx.messageController.moveListItem(itemId, column, index, r.userId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Into another column by hand, and done when that is the last.
    if (ctx.reflexes && access.item->info.column != column) {
        ctx.reflexes->listItem(model::reflex::Trigger::ListItemMoved, r.userId, access.item->channelId, itemId, column);
        if (column == ctx.messageController.listColumns(access.item->channelId).last())
            ctx.reflexes->listItem(model::reflex::Trigger::ListItemDone, r.userId, access.item->channelId, itemId, column);
    }
}

void ListsHandler::handleCheck(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");

    const int index = r.body["index"].toInt(-1);
    if (itemId == 0 || index < 0 || index >= lists::kMaxChecklist || !r.body["done"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!access.mayChange) return r.fail(ErrorCode::Forbidden);

    const ListResult result = ctx.messageController.checkListItem(itemId, index, r.body["done"].toBool(), r.userId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"itemId", QString::number(itemId)}});
}

void ListsHandler::handleVote(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");
    if (itemId == 0 || !r.body["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!hasPermission(access.perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    const bool on = r.body["on"].toBool();
    int votes = 0;
    const ListResult result = ctx.messageController.voteListItem(itemId, r.userId, on, &votes);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"itemId", QString::number(itemId)}, {"votes", votes}, {"on", on}
    });
}

void ListsHandler::handleDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");
    if (itemId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);
    if (!access.mayChange) return r.fail(ErrorCode::Forbidden);

    // Deleting is its maker's, not its assignee's: being given an item to do
    // is not being given it to throw away. Its comments go with it, so its
    // maker deletes it alone only while every comment is theirs too; past
    // either, it is moderation, and goes on the record.
    const bool moderator = hasPermission(access.perms, ManageListItems)
                        && mayModerateAuthor(ctx, r.userId, access.item->info.createdBy);
    const bool maker = access.item->info.createdBy == r.userId;
    const uint64_t threadId = access.item->info.threadId;
    std::vector<model::Thread> comments;
    if (threadId != 0)
        if (auto t = ctx.messageController.thread(threadId)) comments.push_back(std::move(*t));
    const bool othersComments = ctx.messageController.othersWroteIn(comments, r.userId);
    if (!moderator && (!maker || othersComments)) return r.fail(ErrorCode::Forbidden);

    // The comments go with it: only if the deleter outranks every author in
    // them. Whoever only opened the thread and wrote nothing has nothing in it.
    if (!comments.empty()) {
        for (const uint64_t writer : ctx.messageController.authorsIn(threadId))
            if (!mayModerateAuthor(ctx, r.userId, writer)) return r.fail(ErrorCode::Forbidden);
    }

    const ListResult result = ctx.messageController.deleteListItem(itemId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"itemId", QString::number(itemId)}});

    // Somebody else's item, or others' comments, gone: on the record.
    if (!maker || othersComments)
        recordAudit(ctx, r.userId, AuditAction::MessageItemDelete, AuditTarget::Channel, access.item->channelId,
                    { {"name", ctx.messageController.itemName(access.item->channelId, false)} });
}

void ListsHandler::handleThread(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t itemId = r.named("itemId");

    const QString name = cleanName(r.body["name"].toString());
    if (itemId == 0 || name.isEmpty() || name.size() > kThreadNameMax) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const ItemAccess access = accessTo(ctx, itemId, r.userId);
    if (!access.item || !hasPermission(access.perms, ViewChannel)) return r.fail(ErrorCode::ItemNotFound);

    // One that has comments is read by everyone; the first is written by whoever may write in it.
    uint64_t threadId = access.item->info.threadId;
    if (threadId == 0) {
        if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
        if (!hasPermission(access.perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

        const ListResult result = ctx.messageController.listItemThread(itemId, name, r.userId, &threadId);
        if (result == ListResult::TooMany) return r.fail(ErrorCode::ThreadLimit);
        if (result != ListResult::Done) return r.fail(errorFor(result));
    }

    r.ok({
        {"status", "success"}, {"itemId", QString::number(itemId)}, {"threadId", QString::number(threadId)}
    });
}

void ListsHandler::handleSettingsSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // At least one column, for what is in the list to be somewhere.
    const auto columnIds = lists::idsFrom(r.body.value("columnIds"), 1, lists::kMaxColumns);
    const auto labelIds = lists::idsFrom(r.body.value("labelIds"), 0, lists::kMaxLabels);
    if (channel == 0 || !columnIds || !labelIds || !textIn(r.body["content"], lists::kMaxSealedSettingsChars))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    services::MessageDatabase::ListSettingsRecord settings;
    settings.content = r.body["content"].toString();
    settings.columnIds = *columnIds;
    settings.labelIds = *labelIds;
    ctx.messageController.saveListSettings(channel, settings, r.userId);

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}});
    recordAudit(ctx, r.userId, AuditAction::ChannelList, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"columns", static_cast<int>(columnIds->size())},
                  {"labels", static_cast<int>(labelIds->size())} });
}

// --- Templates --------------------------------------------------------------------------

void ListsHandler::handleTemplates(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // For whoever may set a list up: they are what it is set up from.
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    QJsonArray templates;
    for (const auto& t : ctx.messageController.listTemplates()) {
        const auto content = lists::templateFrom(QJsonDocument::fromJson(t.content.toUtf8()).object());
        if (!content) continue;
        templates.append(QJsonObject{ {"id", QString::number(t.id)}, {"template", *content}, {"createdBy", QString::number(t.createdBy)} });
    }
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templates", templates}
    });
}

void ListsHandler::handleTemplateSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // Whole and well formed, and no longer than one is kept.
    const auto content = lists::templateFrom(r.body["template"].toObject());
    const QString written = content ? QString::fromUtf8(QJsonDocument(*content).toJson(QJsonDocument::Compact)) : QString();
    if (channel == 0 || !content || written.size() > lists::kMaxTemplateChars) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    services::MessageDatabase::ListTemplateRecord record{ generateSnowflake(), written, r.userId };
    if (!ctx.messageController.addListTemplate(record)) return r.fail(ErrorCode::TemplateLimit);

    r.ok({
        {"status", "success"}, {"templateId", QString::number(record.id)}
    });
    recordAudit(ctx, r.userId, AuditAction::ListTemplateSave, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"template", (*content)["name"].toString()} });
}

void ListsHandler::handleTemplateDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = idFrom(r.body["channelId"]);
    const uint64_t templateId = r.named("templateId");
    if (channel == 0 || templateId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    // The whole server's: its maker, or whoever manages channels across the server.
    const auto kept = ctx.messageController.listTemplate(templateId);
    if (!kept) return r.fail(ErrorCode::TemplateNotFound);
    if (kept->createdBy != r.userId && !hasPermission(ctx.roles.serverPermissions(r.userId), ManageChannels)) return r.fail(ErrorCode::Forbidden);
    if (!ctx.messageController.removeListTemplate(templateId)) return r.fail(ErrorCode::TemplateNotFound);

    r.ok({
        {"status", "success"}, {"templateId", QString::number(templateId)}
    });
    const auto content = lists::templateFrom(QJsonDocument::fromJson(kept->content.toUtf8()).object());
    recordAudit(ctx, r.userId, AuditAction::ListTemplateDelete, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"template", content ? (*content)["name"].toString() : QString()} });
}

void ListsHandler::handleTemplateApply(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // The settings as a settings save takes them; each sample as a new item, at most a template's worth.
    const auto columnIds = lists::idsFrom(r.body.value("columnIds"), 1, lists::kMaxColumns);
    const auto labelIds = lists::idsFrom(r.body.value("labelIds"), 0, lists::kMaxLabels);
    const QJsonArray samples = r.body["items"].toArray();
    if (channel == 0 || !columnIds || !labelIds || !textIn(r.body["content"], lists::kMaxSealedSettingsChars)
        || !r.body["items"].isArray() || samples.size() > lists::kMaxTemplateItems)
        return r.fail(ErrorCode::InvalidFormat);

    std::vector<MessageController::TemplateItem> items;
    for (const QJsonValue& v : samples) {
        const QJsonObject o = v.toObject();
        const auto checks = checksFrom(o["checks"]);
        const auto label = o.contains("label") ? labelFrom(o["label"]) : std::optional<QString>(QString());
        if (!lists::isId(o["column"].toString()) || !checks || !label || !textIn(o["title"], lists::kMaxSealedTitleChars)
            || !textIn(o["content"], lists::kMaxSealedContentChars))
            return r.fail(ErrorCode::InvalidFormat);
        MessageController::TemplateItem t;
        t.info.column = o["column"].toString();
        t.info.label = *label;
        t.info.title = o["title"].toString();
        t.info.checks = *checks;
        t.content = o["content"].toString();
        items.push_back(t);
    }

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::List) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (!hasPermission(perms, ManageChannels) || (!items.empty() && !hasPermission(perms, CreateListItems))) return r.fail(ErrorCode::Forbidden);

    services::MessageDatabase::ListSettingsRecord settings;
    settings.content = r.body["content"].toString();
    settings.columnIds = *columnIds;
    settings.labelIds = *labelIds;
    const ListResult result = ctx.messageController.applyListTemplate(channel, settings, items, r.userId);
    if (result != ListResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}});
    recordAudit(ctx, r.userId, AuditAction::ChannelListTemplateApply, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"columns", static_cast<int>(columnIds->size())},
                  {"items", static_cast<int>(items.size())} });
}

}
