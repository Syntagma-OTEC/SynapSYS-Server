#include "src/handlers/channels/DocsHandler.h"

#include "src/handlers/chat/AttachmentHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/utils/CoreUtils.h"
#include "src/model/ChannelType.h"
#include "src/model/Docs.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <functional>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using DocsResult = MessageController::DocsResult;

namespace {
    using synapsys::json::idFrom;
    using synapsys::json::textIn;

    /** @return A parent given as text: a page's id, or 0 for the top; nothing for anything else. */
    std::optional<uint64_t> parentFrom(const QJsonValue& v) {
        if (v.toString() == QLatin1String("0")) return 0;

        const uint64_t id = idFrom(v);
        if (id == 0) return std::nullopt;
        return id;
    }

    /** @brief How many versions a page's answer carries, for the panel beside it. */
    constexpr int kNewestVersions = 3;

    /**
     * @brief The new files a page names, by id only: their keys are inside its sealed words.
     * @return Them, distinct and well formed, at most kMaxNewAttachments; nothing for anything else.
     */
    std::optional<QVector<QString>> attachmentsFrom(const QJsonValue& v) {
        if (v.isUndefined() || v.isNull()) return QVector<QString>();
        if (!v.isArray() || v.toArray().size() > docs::kMaxNewAttachments) return std::nullopt;

        QVector<QString> ids;
        for (const QJsonValue& item : v.toArray()) {
            const QString id = item.toString();
            if (!AttachmentHandler::isAttachmentId(id) || ids.contains(id)) return std::nullopt;
            ids.append(id);
        }
        return ids;
    }

    /** @return The error a refused change answers with. */
    ErrorCode errorFor(DocsResult result) {
        switch (result) {
            case DocsResult::Done:              break;
            case DocsResult::NotFound:          return ErrorCode::PageNotFound;
            case DocsResult::ParentInvalid:     return ErrorCode::ParentNotFound;
            case DocsResult::TooDeep:           return ErrorCode::TooDeep;
            case DocsResult::TooMany:           return ErrorCode::PageLimit;
            case DocsResult::AttachmentInvalid: return ErrorCode::AttachmentInvalid;
            case DocsResult::NotHeld:           return ErrorCode::NotLocked;
            case DocsResult::Locked:            return ErrorCode::Locked;
            case DocsResult::HoldLimit:         return ErrorCode::HoldLimit;
            case DocsResult::VersionChanged:    return ErrorCode::VersionChanged;
            case DocsResult::NotOwned:          return ErrorCode::Forbidden;
        }
        return ErrorCode::InvalidFormat;
    }

    /**
     * @brief How much an account may write into pages in an hour, in characters of title and content.
     *
     * Every save is a whole new version, kept until the page has
     * docs::kMaxVersions newer ones: counted by the request alone, a member
     * could store a megabyte a save, three saves a second. Far past what
     * anyone typing writes; a restore counts as a page at its largest.
     */
    constexpr int kDocWriteCharsPerHour = 32 * 1024 * 1024;

    services::RateLimiter& docWrites() {
        static services::RateLimiter budget = services::RateLimiter::refilling(kDocWriteCharsPerHour, 3600);
        return budget;
    }

    /** @return Whether the account's page budget holds @p chars more; refused as RATE_LIMITED if not. */
    bool withinDocWrites(ClientRequest& r, qsizetype chars) {
        int retryAfter = 0;
        if (docWrites().trySpend(QString::number(r.userId), static_cast<double>(chars), &retryAfter)) return true;
        r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", retryAfter}});
        return false;
    }

    /**
     * @brief The pages a page links to, as sent with it: other pages of its channel, distinct, at most
     *        docs::kMaxLinks. Nothing when it sent none (the ones kept stay), and for anything malformed.
     */
    std::optional<QVector<quint64>> linksFrom(const QJsonValue& v, const std::vector<docs::PageInfo>& pages, uint64_t self) {
        if (!v.isArray() || v.toArray().size() > docs::kMaxLinks) return std::nullopt;

        QSet<quint64> here;
        for (const docs::PageInfo& p : pages) here.insert(p.id);

        QVector<quint64> links;
        for (const QJsonValue& item : v.toArray()) {
            const quint64 id = idFrom(item);
            if (id == 0 || id == self || !here.contains(id) || links.contains(id)) continue;
            links.append(id);
        }
        return links;
    }

    /** @return Why a timed-out or locked-out account may not write here; nothing if it may. */
    std::optional<ErrorCode> writeRefusal(ServerContext& ctx, uint64_t userId, uint64_t channel) {
        const QString refused = interactionRefusal(ctx, userId, QString::number(channel));
        if (refused.isEmpty()) return std::nullopt;
        return refused == text(ErrorCode::TimedOut) ? ErrorCode::TimedOut : ErrorCode::ChannelLocked;
    }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("docs:") + QString::number(userId);
    }

    struct Writable {
        uint64_t channel;
        quint64 perms;
    };

    /** @brief A write onto @p pageId, refused over budget, unseen, before the rules, while held or without page rights. @return Its channel and the writer's rights there. */
    std::optional<Writable> writable(ClientRequest& r, uint64_t pageId) {
        if (!r.budget(r.ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return std::nullopt;

        const uint64_t channel = r.ctx.messageController.docPageChannel(pageId);
        const quint64 perms = r.ctx.messageController.channelOfType(channel, ChannelType::Docs)
                            ? channelPermissions(r.ctx, r.userId, QString::number(channel)) : 0;
        if (!hasPermission(perms, ViewChannel)) { r.fail(ErrorCode::PageNotFound); return std::nullopt; }
        if (r.ctx.messageController.mustAgreeToRules(r.userId)) { r.fail(ErrorCode::RulesNotAgreed); return std::nullopt; }
        if (const auto refused = writeRefusal(r.ctx, r.userId, channel)) { r.fail(*refused); return std::nullopt; }
        if (!hasPermission(perms, CreatePages)) { r.fail(ErrorCode::Forbidden); return std::nullopt; }
        return Writable{ channel, perms };
    }

}

model::docs::Rights DocsHandler::rightsOn(uint64_t channel, uint64_t userId, uint64_t pageId,
                                          std::vector<model::docs::PageInfo>* pagesOut) {
    // Rights come from the tree alone: no title is opened for them.
    std::vector<docs::PageInfo> pages = ctx.messageController.docPages(channel, false);
    const docs::Rights rights = ctx.messageController.docRights(channel, userId, pages).value(pageId);
    if (pagesOut) *pagesOut = std::move(pages);
    return rights;
}

void DocsHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!ctx.messageController.channelOfType(channel, ChannelType::Docs) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    // Only the pages this account may read: the rest are not in its tree at all.
    std::vector<docs::PageInfo> all = ctx.messageController.docPages(channel);
    const QHash<quint64, docs::Rights> rights = ctx.messageController.docRights(channel, r.userId, all);
    QJsonArray pages;
    for (docs::PageInfo& p : all) {
        const docs::Rights own = rights.value(p.id);
        if (!own.read) continue;
        p.readOnly = !own.edit;
        pages.append(p.toJson());
    }

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"pages", pages},
        {"editors", rolesAllowedIn(ctx, channel, CreatePages)}
    });
}

void DocsHandler::handlePage(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");
    if (pageId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for a page that is not there and one this account may not see.
    auto page = ctx.messageController.docPage(pageId, true);
    const quint64 perms = page && ctx.messageController.channelOfType(page->channelId, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(page->channelId)) : 0;
    std::vector<docs::PageInfo> all;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(page->channelId, r.userId, pageId, &all) : docs::Rights{};
    if (!rights.read) return r.fail(ErrorCode::PageNotFound);
    page->info.readOnly = !rights.edit;

    // The pages that link here, of those this account may read.
    const QHash<quint64, docs::Rights> readable = ctx.messageController.docRights(page->channelId, r.userId, all);
    QJsonArray backlinks;
    for (const docs::PageInfo& p : all)
        if (p.id != pageId && p.links.contains(pageId) && readable.value(p.id).read) backlinks.append(QString::number(p.id));

    bool more = false;
    int64_t total = 0;
    QJsonArray versions;
    for (const docs::VersionInfo& v : ctx.messageController.docVersions(pageId, 0, kNewestVersions, &more, &total))
        versions.append(v.toJson());

    QJsonObject answer{
        {"status", "success"}, {"channelId", QString::number(page->channelId)}, {"page", page->info.toJson()},
        {"content", page->content}, {"versions", versions}, {"versionCount", static_cast<qint64>(total)}, {"backlinks", backlinks}
    };

    // Its own rows, for whoever may change them.
    if (hasPermission(perms, ManageChannels)) {
        QJsonArray rows;
        for (const docs::PageInfo& p : all)
            if (p.id == pageId)
                for (const docs::AccessRow& row : p.access) rows.append(row.toJson());
        answer["access"] = rows;
    }
    r.ok(answer);
}

void DocsHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    const auto parent = parentFrom(r.body["parentId"]);
    const auto attachments = attachmentsFrom(r.body["attachments"]);
    if (channel == 0 || !parent || !attachments || !textIn(r.body["title"], docs::kMaxSealedTitleChars)
        || !textIn(r.body["content"], docs::kMaxSealedContentChars))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (const auto refused = writeRefusal(ctx, r.userId, channel)) return r.fail(*refused);
    if (!hasPermission(perms, CreatePages)) return r.fail(ErrorCode::Forbidden);
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) return r.fail(ErrorCode::Forbidden);

    // Under a page only by whoever may edit it: what is made there follows its rows.
    std::vector<docs::PageInfo> all;
    if (*parent != 0) {
        const docs::Rights above = rightsOn(channel, r.userId, *parent, &all);
        if (!above.read) return r.fail(ErrorCode::ParentNotFound);
        if (!above.edit) return r.fail(ErrorCode::Forbidden);
    } else {
        all = ctx.messageController.docPages(channel, false);
    }
    const auto links = r.body.contains("links") ? linksFrom(r.body["links"], all, 0) : std::optional<QVector<quint64>>(QVector<quint64>());
    if (!links) return r.fail(ErrorCode::InvalidFormat);

    if (!withinDocWrites(r, r.body["title"].toString().size() + r.body["content"].toString().size())) return;

    uint64_t pageId = 0;
    const DocsResult result = ctx.messageController.createDocPage(channel, *parent, r.body["title"].toString(),
                                                                  r.body["content"].toString(), *attachments, r.userId, &pageId);
    if (result != DocsResult::Done) return r.fail(errorFor(result));
    if (!links->isEmpty()) ctx.messageController.setDocLinks(pageId, *links);

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"pageId", QString::number(pageId)}
    });
}

void DocsHandler::handleSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    const int baseVersion = r.body["baseVersion"].toInt(0);
    const auto attachments = attachmentsFrom(r.body["attachments"]);
    if (pageId == 0 || baseVersion <= 0 || !attachments || !textIn(r.body["title"], docs::kMaxSealedTitleChars)
        || !textIn(r.body["content"], docs::kMaxSealedContentChars))
        return r.fail(ErrorCode::InvalidFormat);

    const auto target = writable(r, pageId);
    if (!target) return;
    const uint64_t channel = target->channel;
    const quint64 perms = target->perms;
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) return r.fail(ErrorCode::Forbidden);

    std::vector<docs::PageInfo> all;
    const docs::Rights rights = rightsOn(channel, r.userId, pageId, &all);
    if (!rights.read) return r.fail(ErrorCode::PageNotFound);
    if (!rights.edit) return r.fail(ErrorCode::Forbidden);
    const auto links = r.body.contains("links") ? linksFrom(r.body["links"], all, pageId) : std::optional<QVector<quint64>>();
    if (r.body.contains("links") && !links) return r.fail(ErrorCode::InvalidFormat);

    if (!withinDocWrites(r, r.body["title"].toString().size() + r.body["content"].toString().size())) return;

    int version = 0;
    const DocsResult result = ctx.messageController.saveDocPage(pageId, baseVersion, r.body["title"].toString(),
                                                                r.body["content"].toString(), *attachments, r.userId,
                                                                r.socket, &version);
    if (result != DocsResult::Done) return r.fail(errorFor(result));
    if (links) ctx.messageController.setDocLinks(pageId, *links);

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", version}
    });
}

void DocsHandler::handleLock(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");
    if (pageId == 0 || !r.body["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool on = r.body["on"].toBool();

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::PageNotFound);

    // Letting go needs no right: whoever lost theirs since still gives the page back.
    if (on) {
        if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
        if (const auto refused = writeRefusal(ctx, r.userId, channel)) return r.fail(*refused);
        if (!hasPermission(perms, CreatePages)) return r.fail(ErrorCode::Forbidden);

        const docs::Rights rights = rightsOn(channel, r.userId, pageId);
        if (!rights.read) return r.fail(ErrorCode::PageNotFound);
        if (!rights.edit) return r.fail(ErrorCode::Forbidden);
    }

    uint64_t lockedBy = 0;
    const DocsResult result = ctx.messageController.lockDocPage(pageId, r.userId, r.socket, on, &lockedBy);
    if (result == DocsResult::Locked) return r.fail(ErrorCode::Locked, QJsonObject{ {"lockedBy", QString::number(lockedBy)} });
    if (result != DocsResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"on", on}, {"seconds", docs::kLockSeconds}
    });
}

void DocsHandler::handleMove(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    const auto parent = parentFrom(r.body["parentId"]);
    const int index = r.body["index"].toInt(-1);
    if (pageId == 0 || !parent || index < 0 || index > docs::kMaxPages) return r.fail(ErrorCode::InvalidFormat);

    const auto target = writable(r, pageId);
    if (!target) return;
    const uint64_t channel = target->channel;
    const quint64 perms = target->perms;

    // The page, and where it goes, both this account's to edit.
    std::vector<docs::PageInfo> all;
    const docs::Rights rights = rightsOn(channel, r.userId, pageId, &all);
    if (!rights.read) return r.fail(ErrorCode::PageNotFound);
    if (!rights.edit) return r.fail(ErrorCode::Forbidden);
    if (*parent != 0) {
        const docs::Rights above = ctx.messageController.docRights(channel, r.userId, all).value(*parent);
        if (!above.read) return r.fail(ErrorCode::ParentNotFound);
        if (!above.edit) return r.fail(ErrorCode::Forbidden);
    }

    // Under other rows, or out from under some, changes who reads the page: that is setting rows, a manager's.
    const DocsResult result = ctx.messageController.moveDocPage(pageId, *parent, index, hasPermission(perms, ManageChannels));
    if (result != DocsResult::Done) return r.fail(errorFor(result));

    r.ok({{"status", "success"}, {"pageId", QString::number(pageId)}});
}

void DocsHandler::handleHistory(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    const int offset = r.body["offset"].toInt(0);
    if (pageId == 0 || offset < 0 || offset > docs::kMaxVersions) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!ctx.messageController.channelOfType(channel, ChannelType::Docs) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel)
        || !rightsOn(channel, r.userId, pageId).read)
        return r.fail(ErrorCode::PageNotFound);

    bool more = false;
    int64_t total = 0;
    QJsonArray versions;
    for (const docs::VersionInfo& v : ctx.messageController.docVersions(pageId, offset, docs::kHistoryPageSize, &more, &total))
        versions.append(v.toJson());

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"offset", offset}, {"versions", versions},
        {"more", more}, {"total", static_cast<qint64>(total)}
    });
}

void DocsHandler::handleVersion(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = idFrom(r.body["pageId"]);
    const int version = r.body["version"].toInt(0);
    r.echo("pageId", QString::number(pageId));
    r.echo("version", version);
    if (pageId == 0 || version <= 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!ctx.messageController.channelOfType(channel, ChannelType::Docs) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel)
        || !rightsOn(channel, r.userId, pageId).read)
        return r.fail(ErrorCode::PageNotFound);

    const auto kept = ctx.messageController.docVersion(pageId, version);
    if (!kept) return r.fail(ErrorCode::VersionNotFound);

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", kept->info.toJson()},
        {"title", kept->title}, {"content", kept->content}
    });
}

void DocsHandler::handleRestore(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    const int version = r.body["version"].toInt(0);
    const int baseVersion = r.body["baseVersion"].toInt(0);
    if (pageId == 0 || version <= 0 || baseVersion <= 0) return r.fail(ErrorCode::InvalidFormat);

    const auto target = writable(r, pageId);
    if (!target) return;

    const docs::Rights rights = rightsOn(target->channel, r.userId, pageId);
    if (!rights.read) return r.fail(ErrorCode::PageNotFound);
    if (!rights.edit) return r.fail(ErrorCode::Forbidden);

    if (!withinDocWrites(r, model::docs::kMaxSealedTitleChars + model::docs::kMaxSealedContentChars)) return;

    int newVersion = 0;
    const DocsResult result = ctx.messageController.restoreDocPage(pageId, version, baseVersion, r.userId, r.socket, &newVersion);
    if (result == DocsResult::NotFound) return r.fail(ErrorCode::VersionNotFound);
    if (result != DocsResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", newVersion}
    });
}

void DocsHandler::handleDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");
    if (pageId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const auto page = ctx.messageController.docPage(pageId, false);
    const quint64 perms = page && ctx.messageController.channelOfType(page->channelId, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(page->channelId)) : 0;
    std::vector<docs::PageInfo> all;
    const docs::Rights top = hasPermission(perms, ViewChannel) ? rightsOn(page->channelId, r.userId, pageId, &all) : docs::Rights{};
    if (!top.read) return r.fail(ErrorCode::PageNotFound);

    // Its creator, while they write here and everything inside it is theirs; or whoever manages pages here.
    const bool creator = page->info.createdBy == r.userId && hasPermission(perms, CreatePages);
    const bool moderator = hasPermission(perms, ManagePages);
    if (!creator && !moderator) return r.fail(ErrorCode::Forbidden);

    int removed = 0;
    bool othersWork = false;
    const std::optional<uint64_t> onlyBy = moderator ? std::nullopt : std::optional<uint64_t>(r.userId);
    // A moderator takes only pages whose authors they outrank, the ones inside it included, and only ones they
    // may see: a page hidden from them is not theirs to destroy with its parent. Rights as of now; a page moved
    // in since is not among them, so it is refused.
    const QHash<quint64, docs::Rights> readable = moderator ? ctx.messageController.docRights(page->channelId, r.userId, all)
                                                           : QHash<quint64, docs::Rights>();
    const bool manager = hasPermission(perms, ManageChannels);
    const auto mayTake = [this, userId = r.userId, readable, manager](const docs::PageInfo& inside) {
        const docs::Rights own = readable.value(inside.id);
        return mayModerateAuthor(ctx, userId, inside.createdBy) && own.read && (manager || own.edit);
    };
    const DocsResult result = ctx.messageController.deleteDocPage(pageId, &removed, onlyBy, &othersWork, r.userId,
                                                                  moderator ? mayTake : std::function<bool(const docs::PageInfo&)>());
    if (result != DocsResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"removed", removed}
    });

    // Someone else's work, gone: on the record.
    if (othersWork)
        recordAudit(ctx, r.userId, AuditAction::MessagePageDelete, AuditTarget::Channel, page->channelId,
                    { {"name", ctx.messageController.itemName(page->channelId, false)}, {"pages", removed} });
}


void DocsHandler::handleAccess(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    const auto rows = docs::accessFrom(r.body["rows"]);
    if (pageId == 0 || !rows) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::PageNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    // Every row names a role there is, the owner's never: it holds everything wherever it is.
    for (const docs::AccessRow& row : *rows)
        if (row.roleId == kOwnerRoleId || !ctx.roles.role(row.roleId)) return r.fail(ErrorCode::RoleNotFound);

    ctx.messageController.setDocAccess(pageId, channel, *rows);
    r.ok({{"status", "success"}, {"pageId", QString::number(pageId)}});

    recordAudit(ctx, r.userId, AuditAction::MessagePageAccess, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"rows", static_cast<int>(rows->size())} });
}

void DocsHandler::handleTemplates(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // For starting pages from: whoever may write them.
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, CreatePages)) return r.fail(ErrorCode::Forbidden);

    QJsonArray templates;
    for (const docs::Template& t : ctx.messageController.docTemplates(channel)) templates.append(t.toJson());
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templates", templates}
    });
}

void DocsHandler::handleTemplateSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0 || !textIn(r.body["title"], docs::kMaxSealedTitleChars) || !textIn(r.body["content"], docs::kMaxSealedContentChars))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    if (!withinDocWrites(r, r.body["title"].toString().size() + r.body["content"].toString().size())) return;

    const uint64_t templateId = generateSnowflake();
    if (!ctx.messageController.addDocTemplate(templateId, channel, r.body["title"].toString(), r.body["content"].toString(), r.userId))
        return r.fail(ErrorCode::TemplateLimit);

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templateId", QString::number(templateId)}
    });
    recordAudit(ctx, r.userId, AuditAction::MessagePageTemplate, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)} });
}

void DocsHandler::handleTemplateDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t templateId = r.named("templateId");
    if (templateId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const uint64_t channel = ctx.messageController.docTemplateChannel(templateId);
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::TemplateNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);
    if (!ctx.messageController.removeDocTemplate(templateId)) return r.fail(ErrorCode::TemplateNotFound);

    r.ok({
        {"status", "success"}, {"templateId", QString::number(templateId)}
    });
    recordAudit(ctx, r.userId, AuditAction::MessagePageTemplateDelete, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)} });
}

// --- Comments and suggestions -----------------------------------------------------------

namespace {
    using CommentResult = MessageController::CommentResult;

    ErrorCode errorFor(CommentResult result) {
        switch (result) {
            case CommentResult::Done:        break;
            case CommentResult::NotFound:    return ErrorCode::CommentNotFound;
            case CommentResult::ThreadLimit: return ErrorCode::CommentLimit;
            case CommentResult::ReplyLimit:  return ErrorCode::ReplyLimit;
            case CommentResult::SizeLimit:   return ErrorCode::CommentLimit;
        }
        return ErrorCode::InvalidFormat;
    }
}

void DocsHandler::handleComments(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");
    // A page of the threads after "after" (a thread's id, none for the first), whole ones, as many as one answer takes.
    const auto afterThread = r.body.contains("after") ? parentFrom(r.body["after"]) : std::optional<uint64_t>(0);
    if (pageId == 0 || !afterThread) return r.fail(ErrorCode::InvalidFormat);
    const uint64_t after = *afterThread;

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Whoever reads the page reads what is said about it.
    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, r.userId, pageId).read) return r.fail(ErrorCode::PageNotFound);

    // Well under a frame, the whole answer sealed with it: the rest comes when the client asks from "after".
    constexpr qsizetype kMaxAnswerBytes = network::kMaxFrameBody / 2;
    bool more = false;
    uint64_t last = after;
    QJsonArray comments;
    for (const docs::Comment& c : ctx.messageController.docComments(pageId, after, kMaxAnswerBytes, &more, &last))
        comments.append(c.toJson());
    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"comments", comments}, {"more", more},
        {"after", QString::number(last)}
    });
}

void DocsHandler::handleCommentAdd(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pageId = r.named("pageId");

    // A new thread ("0", or none) or a reply; a suggestion only starts one.
    const auto thread = r.body.contains("threadId") ? parentFrom(r.body["threadId"]) : std::optional<uint64_t>(0);
    const int kind = r.body["kind"].toInt(-1);
    if (pageId == 0 || !thread || (kind != docs::Comment::Note && kind != docs::Comment::Suggestion)
        || (kind == docs::Comment::Suggestion && *thread != 0) || !textIn(r.body["content"], docs::kMaxSealedCommentChars))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, r.userId, pageId).read) return r.fail(ErrorCode::PageNotFound);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    if (const auto refused = writeRefusal(ctx, r.userId, channel)) return r.fail(*refused);
    if (!hasPermission(perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    if (!withinDocWrites(r, r.body["content"].toString().size())) return;

    docs::Comment comment;
    comment.pageId = pageId;
    comment.threadId = *thread;
    comment.authorId = r.userId;
    comment.kind = kind;
    comment.content = r.body["content"].toString();
    const CommentResult result = ctx.messageController.addDocComment(comment, channel);
    if (result != CommentResult::Done) return r.fail(errorFor(result));

    r.ok({
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"commentId", QString::number(comment.id)}
    });
}

void DocsHandler::handleCommentResolve(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t commentId = r.named("commentId");
    if (commentId == 0 || !r.body["resolved"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    // A thread of a page this account reads; one answer for one not there and one not seen.
    const auto thread = ctx.messageController.docComment(commentId);
    const uint64_t channel = thread ? ctx.messageController.docPageChannel(thread->pageId) : 0;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(channel, r.userId, thread->pageId) : docs::Rights{};
    if (!rights.read || !thread->isThread()) return r.fail(ErrorCode::CommentNotFound);

    // A suggestion is settled, not resolved.
    if (thread->kind == docs::Comment::Suggestion) return r.fail(ErrorCode::InvalidFormat);
    if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);

    const bool author = thread->authorId == r.userId;
    if (!author && !rights.edit) return r.fail(ErrorCode::Forbidden);
    const CommentResult resolvedResult = ctx.messageController.resolveDocThread(*thread, r.body["resolved"].toBool(), r.userId, channel, rights.edit);
    if (resolvedResult != CommentResult::Done) return r.fail(errorFor(resolvedResult));

    r.ok({
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });

    // Someone else's thread, closed or opened by an editor: on the record.
    if (!author)
        recordAudit(ctx, r.userId, r.body["resolved"].toBool() ? AuditAction::MessagePageCommentResolve : AuditAction::MessagePageCommentReopen,
                    AuditTarget::Channel, channel, { {"name", ctx.messageController.itemName(channel, false)} });
}

void DocsHandler::handleCommentDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t commentId = r.named("commentId");
    if (commentId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const auto comment = ctx.messageController.docComment(commentId);
    const uint64_t channel = comment ? ctx.messageController.docPageChannel(comment->pageId) : 0;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, r.userId, comment->pageId).read) return r.fail(ErrorCode::CommentNotFound);

    // Its author; or whoever manages pages here, over someone they outrank. A thread goes with its replies, and
    // with them the words of everyone who replied: so it is the starter's alone to take only while all the
    // replies are theirs, and a moderator's only over every one of those authors.
    const bool author = comment->authorId == r.userId;
    const bool managesPages = hasPermission(perms, ManagePages);
    bool moderator = managesPages && mayModerateAuthor(ctx, r.userId, comment->authorId);
    bool mayTakeReplies = true;
    if (comment->isThread()) {
        for (uint64_t by : ctx.messageController.docReplyAuthors(comment->id)) {
            if (by == r.userId) continue;
            if (!managesPages || !mayModerateAuthor(ctx, r.userId, by)) { mayTakeReplies = false; break; }
        }
    }
    if ((!author && !moderator) || !mayTakeReplies) return r.fail(ErrorCode::Forbidden);
    ctx.messageController.removeDocComment(*comment, channel);

    r.ok({
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });
    if (!author)
        recordAudit(ctx, r.userId, AuditAction::MessagePageCommentDelete, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)}, {"thread", comment->isThread()} });
}

void DocsHandler::handleSuggestionSettle(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t commentId = r.named("commentId");
    if (commentId == 0 || !r.body["accepted"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    const auto suggestion = ctx.messageController.docComment(commentId);
    const uint64_t channel = suggestion ? ctx.messageController.docPageChannel(suggestion->pageId) : 0;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Docs) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(channel, r.userId, suggestion->pageId) : docs::Rights{};
    if (!rights.read || !suggestion->isThread() || suggestion->kind != docs::Comment::Suggestion) return r.fail(ErrorCode::CommentNotFound);

    // Whoever may write the page decides; accepting, they have saved it with the change already.
    if (!rights.edit) return r.fail(ErrorCode::Forbidden);
    if (!ctx.messageController.settleDocSuggestion(*suggestion, r.body["accepted"].toBool(), r.userId, channel))
        return r.fail(ErrorCode::SuggestionSettled);

    r.ok({
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });
}
}
