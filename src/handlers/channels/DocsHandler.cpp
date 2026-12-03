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

    /** @return A parent given as text: a page's id, or 0 for the top; nothing for anything else. */
    std::optional<uint64_t> parentFrom(const QJsonValue& v) {
        if (v.toString() == QLatin1String("0")) return 0;

        const uint64_t id = idFrom(v);
        if (id == 0) return std::nullopt;
        return id;
    }

    /** @brief How many versions a page's answer carries, for the panel beside it. */
    constexpr int kNewestVersions = 3;

    /** @return Whether @p channel is a docs channel: one of that kind, not a thread. */
    bool isDocs(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Docs;
    }

    /** @return A sealed title: text, not empty, not longer than one can be. */
    bool isSealedTitle(const QJsonValue& v) {
        return v.isString() && !v.toString().isEmpty() && v.toString().size() <= docs::kMaxSealedTitleChars;
    }

    /** @return Sealed words: text, not empty, not longer than they can be. */
    bool isSealedContent(const QJsonValue& v) {
        return v.isString() && !v.toString().isEmpty() && v.toString().size() <= docs::kMaxSealedContentChars;
    }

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
    const char* errorFor(DocsResult result) {
        switch (result) {
            case DocsResult::Done:              break;
            case DocsResult::NotFound:          return "PAGE_NOT_FOUND";
            case DocsResult::ParentInvalid:     return "PARENT_NOT_FOUND";
            case DocsResult::TooDeep:           return "TOO_DEEP";
            case DocsResult::TooMany:           return "PAGE_LIMIT";
            case DocsResult::AttachmentInvalid: return "ATTACHMENT_INVALID";
            case DocsResult::NotHeld:           return "NOT_LOCKED";
            case DocsResult::Locked:            return "LOCKED";
            case DocsResult::HoldLimit:         return "HOLD_LIMIT";
            case DocsResult::VersionChanged:    return "VERSION_CHANGED";
            case DocsResult::NotOwned:          return "FORBIDDEN";
        }
        return "INVALID_FORMAT";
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
    bool withinDocWrites(uint64_t userId, qsizetype chars, const std::function<void(int)>& refuse) {
        int retryAfter = 0;
        if (docWrites().trySpend(QString::number(userId), static_cast<double>(chars), &retryAfter)) return true;
        refuse(retryAfter);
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

    /** @return Why a timed-out or locked-out account may not write here; nullptr if it may. */
    const char* writeRefusal(ServerContext& ctx, uint64_t userId, uint64_t channel) {
        const QString refused = interactionRefusal(ctx, userId, QString::number(channel));
        if (refused.isEmpty()) return nullptr;
        return refused == QLatin1String("TIMED_OUT") ? "TIMED_OUT" : "CHANNEL_LOCKED";
    }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("docs:") + QString::number(userId);
    }
}

DocsHandler::DocsHandler(ServerContext& context) : ctx(context) {}

model::docs::Rights DocsHandler::rightsOn(uint64_t channel, uint64_t userId, uint64_t pageId,
                                          std::vector<model::docs::PageInfo>* pagesOut) {
    // Rights come from the tree alone: no title is opened for them.
    std::vector<docs::PageInfo> pages = ctx.messageController.docPages(channel, false);
    const docs::Rights rights = ctx.messageController.docRights(channel, userId, pages).value(pageId);
    if (pagesOut) *pagesOut = std::move(pages);
    return rights;
}

void DocsHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_LIST_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_LIST_RESPONSE)) return;

    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    // Only the pages this account may read: the rest are not in its tree at all.
    std::vector<docs::PageInfo> all = ctx.messageController.docPages(channel);
    const QHash<quint64, docs::Rights> rights = ctx.messageController.docRights(channel, userId, all);
    QJsonArray pages;
    for (docs::PageInfo& p : all) {
        const docs::Rights r = rights.value(p.id);
        if (!r.read) continue;
        p.readOnly = !r.edit;
        pages.append(p.toJson());
    }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_LIST_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"pages", pages},
        {"editors", rolesAllowedIn(ctx, channel, CreatePages)}
    });
}

void DocsHandler::handlePage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_PAGE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_PAGE_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };
    if (pageId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_PAGE_RESPONSE)) return;

    // One answer for a page that is not there and one this account may not see.
    auto page = ctx.messageController.docPage(pageId, true);
    const quint64 perms = page && isDocs(ctx, page->channelId) ? channelPermissions(ctx, userId, QString::number(page->channelId)) : 0;
    std::vector<docs::PageInfo> all;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(page->channelId, userId, pageId, &all) : docs::Rights{};
    if (!rights.read) {
        fail("PAGE_NOT_FOUND");
        return;
    }
    page->info.readOnly = !rights.edit;

    // The pages that link here, of those this account may read.
    const QHash<quint64, docs::Rights> readable = ctx.messageController.docRights(page->channelId, userId, all);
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
                for (const docs::AccessRow& r : p.access) rows.append(r.toJson());
        answer["access"] = rows;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_PAGE_RESPONSE, 0, answer);
}

void DocsHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_CREATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_CREATE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const auto parent = parentFrom(obj["parentId"]);
    const auto attachments = attachmentsFrom(obj["attachments"]);
    if (channel == 0 || !parent || !attachments || !isSealedTitle(obj["title"]) || !isSealedContent(obj["content"])) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_CREATE_RESPONSE)) return;

    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) { fail("FORBIDDEN"); return; }

    // Under a page only by whoever may edit it: what is made there follows its rows.
    std::vector<docs::PageInfo> all;
    if (*parent != 0) {
        const docs::Rights above = rightsOn(channel, userId, *parent, &all);
        if (!above.read) { fail("PARENT_NOT_FOUND"); return; }
        if (!above.edit) { fail("FORBIDDEN"); return; }
    } else {
        all = ctx.messageController.docPages(channel, false);
    }
    const auto links = obj.contains("links") ? linksFrom(obj["links"], all, 0) : std::optional<QVector<quint64>>(QVector<quint64>());
    if (!links) { fail("INVALID_FORMAT"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_CREATE_RESPONSE, 1,
            {{"channelId", QString::number(channel)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, obj["title"].toString().size() + obj["content"].toString().size(), refuse)) return;

    uint64_t pageId = 0;
    const DocsResult result = ctx.messageController.createDocPage(channel, *parent, obj["title"].toString(),
                                                                  obj["content"].toString(), *attachments, userId, &pageId);
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }
    if (!links->isEmpty()) ctx.messageController.setDocLinks(pageId, *links);

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_CREATE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"pageId", QString::number(pageId)}
    });
}

void DocsHandler::handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_SAVE_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    const int baseVersion = obj["baseVersion"].toInt(0);
    const auto attachments = attachmentsFrom(obj["attachments"]);
    if (pageId == 0 || baseVersion <= 0 || !attachments || !isSealedTitle(obj["title"]) || !isSealedContent(obj["content"])) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_SAVE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) { fail("FORBIDDEN"); return; }

    std::vector<docs::PageInfo> all;
    const docs::Rights rights = rightsOn(channel, userId, pageId, &all);
    if (!rights.read) { fail("PAGE_NOT_FOUND"); return; }
    if (!rights.edit) { fail("FORBIDDEN"); return; }
    const auto links = obj.contains("links") ? linksFrom(obj["links"], all, pageId) : std::optional<QVector<quint64>>();
    if (obj.contains("links") && !links) { fail("INVALID_FORMAT"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_SAVE_RESPONSE, 1,
            {{"pageId", QString::number(pageId)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, obj["title"].toString().size() + obj["content"].toString().size(), refuse)) return;

    int version = 0;
    const DocsResult result = ctx.messageController.saveDocPage(pageId, baseVersion, obj["title"].toString(),
                                                                obj["content"].toString(), *attachments, userId,
                                                                clientSocket, &version);
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }
    if (links) ctx.messageController.setDocLinks(pageId, *links);

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_SAVE_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", version}
    });
}

void DocsHandler::handleLock(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_LOCK_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["pageId"] = QString::number(pageId);
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_LOCK_RESPONSE, 1, extra);
    };
    if (pageId == 0 || !obj["on"].isBool()) { fail("INVALID_FORMAT"); return; }
    const bool on = obj["on"].toBool();

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_LOCK_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }

    // Letting go needs no right: whoever lost theirs since still gives the page back.
    if (on) {
        if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
        if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
        if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

        const docs::Rights rights = rightsOn(channel, userId, pageId);
        if (!rights.read) { fail("PAGE_NOT_FOUND"); return; }
        if (!rights.edit) { fail("FORBIDDEN"); return; }
    }

    uint64_t lockedBy = 0;
    const DocsResult result = ctx.messageController.lockDocPage(pageId, userId, clientSocket, on, &lockedBy);
    if (result == DocsResult::Locked) { fail("LOCKED", QJsonObject{ {"lockedBy", QString::number(lockedBy)} }); return; }
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_LOCK_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"on", on}, {"seconds", docs::kLockSeconds}
    });
}

void DocsHandler::handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_MOVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_MOVE_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    const auto parent = parentFrom(obj["parentId"]);
    const int index = obj["index"].toInt(-1);
    if (pageId == 0 || !parent || index < 0 || index > docs::kMaxPages) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_MOVE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

    // The page, and where it goes, both this account's to edit.
    std::vector<docs::PageInfo> all;
    const docs::Rights rights = rightsOn(channel, userId, pageId, &all);
    if (!rights.read) { fail("PAGE_NOT_FOUND"); return; }
    if (!rights.edit) { fail("FORBIDDEN"); return; }
    if (*parent != 0) {
        const docs::Rights above = ctx.messageController.docRights(channel, userId, all).value(*parent);
        if (!above.read) { fail("PARENT_NOT_FOUND"); return; }
        if (!above.edit) { fail("FORBIDDEN"); return; }
    }

    // Under other rows, or out from under some, changes who reads the page: that is setting rows, a manager's.
    const DocsResult result = ctx.messageController.moveDocPage(pageId, *parent, index, hasPermission(perms, ManageChannels));
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_MOVE_RESPONSE, 0, {{"status", "success"}, {"pageId", QString::number(pageId)}});
}

void DocsHandler::handleHistory(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_HISTORY_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_HISTORY_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    const int offset = obj["offset"].toInt(0);
    if (pageId == 0 || offset < 0 || offset > docs::kMaxVersions) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_HISTORY_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)
        || !rightsOn(channel, userId, pageId).read) {
        fail("PAGE_NOT_FOUND");
        return;
    }

    bool more = false;
    int64_t total = 0;
    QJsonArray versions;
    for (const docs::VersionInfo& v : ctx.messageController.docVersions(pageId, offset, docs::kHistoryPageSize, &more, &total))
        versions.append(v.toJson());

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_HISTORY_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"offset", offset}, {"versions", versions},
        {"more", more}, {"total", static_cast<qint64>(total)}
    });
}

void DocsHandler::handleVersion(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_VERSION_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    const int version = obj["version"].toInt(0);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_VERSION_RESPONSE, 1,
                                {{"pageId", QString::number(pageId)}, {"version", version}, {"error", error}});
    };
    if (pageId == 0 || version <= 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_VERSION_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)
        || !rightsOn(channel, userId, pageId).read) {
        fail("PAGE_NOT_FOUND");
        return;
    }

    const auto kept = ctx.messageController.docVersion(pageId, version);
    if (!kept) { fail("VERSION_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_VERSION_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", kept->info.toJson()},
        {"title", kept->title}, {"content", kept->content}
    });
}

void DocsHandler::handleRestore(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_RESTORE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_RESTORE_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    const int version = obj["version"].toInt(0);
    const int baseVersion = obj["baseVersion"].toInt(0);
    if (pageId == 0 || version <= 0 || baseVersion <= 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_RESTORE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

    const docs::Rights rights = rightsOn(channel, userId, pageId);
    if (!rights.read) { fail("PAGE_NOT_FOUND"); return; }
    if (!rights.edit) { fail("FORBIDDEN"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_RESTORE_RESPONSE, 1,
            {{"pageId", QString::number(pageId)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, model::docs::kMaxSealedTitleChars + model::docs::kMaxSealedContentChars, refuse)) return;

    int newVersion = 0;
    const DocsResult result = ctx.messageController.restoreDocPage(pageId, version, baseVersion, userId, clientSocket, &newVersion);
    if (result == DocsResult::NotFound) { fail("VERSION_NOT_FOUND"); return; }
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_RESTORE_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"version", newVersion}
    });
}

void DocsHandler::handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_DELETE_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };
    if (pageId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_DELETE_RESPONSE)) return;

    const auto page = ctx.messageController.docPage(pageId, false);
    const quint64 perms = page && isDocs(ctx, page->channelId) ? channelPermissions(ctx, userId, QString::number(page->channelId)) : 0;
    std::vector<docs::PageInfo> all;
    const docs::Rights top = hasPermission(perms, ViewChannel) ? rightsOn(page->channelId, userId, pageId, &all) : docs::Rights{};
    if (!top.read) { fail("PAGE_NOT_FOUND"); return; }

    // Its creator, while they still write here, when everything inside it is
    // theirs too; or whoever manages pages here.
    const bool creator = page->info.createdBy == userId && hasPermission(perms, CreatePages);
    const bool moderator = hasPermission(perms, ManagePages);
    if (!creator && !moderator) { fail("FORBIDDEN"); return; }

    int removed = 0;
    bool othersWork = false;
    const std::optional<uint64_t> onlyBy = moderator ? std::nullopt : std::optional<uint64_t>(userId);
    // A moderator takes only pages whose authors they outrank, the ones inside it included, and only ones they
    // may see: a page hidden from them is not theirs to destroy with its parent. Rights as of now; a page moved
    // in since is not among them, so it is refused.
    const QHash<quint64, docs::Rights> readable = moderator ? ctx.messageController.docRights(page->channelId, userId, all)
                                                           : QHash<quint64, docs::Rights>();
    const bool manager = hasPermission(perms, ManageChannels);
    const auto mayTake = [this, userId, readable, manager](const docs::PageInfo& inside) {
        const docs::Rights r = readable.value(inside.id);
        return mayModerateAuthor(ctx, userId, inside.createdBy) && r.read && (manager || r.edit);
    };
    const DocsResult result = ctx.messageController.deleteDocPage(pageId, &removed, onlyBy, &othersWork, userId,
                                                                  moderator ? mayTake : std::function<bool(const docs::PageInfo&)>());
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"removed", removed}
    });

    // Someone else's work, gone: on the record.
    if (othersWork)
        recordAudit(ctx, userId, audit::MessagePageDelete, AuditTarget::Channel, page->channelId,
                    { {"name", ctx.messageController.itemName(page->channelId, false)}, {"pages", removed} });
}


void DocsHandler::handleAccess(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_ACCESS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_ACCESS_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    const auto rows = docs::accessFrom(obj["rows"]);
    if (pageId == 0 || !rows) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_ACCESS_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    // Every row names a role there is, the owner's never: it holds everything wherever it is.
    for (const docs::AccessRow& row : *rows)
        if (row.roleId == kOwnerRoleId || !ctx.roles.role(row.roleId)) { fail("ROLE_NOT_FOUND"); return; }

    ctx.messageController.setDocAccess(pageId, channel, *rows);
    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_ACCESS_RESPONSE, 0, {{"status", "success"}, {"pageId", QString::number(pageId)}});

    recordAudit(ctx, userId, audit::MessagePageAccess, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"rows", static_cast<int>(rows->size())} });
}

void DocsHandler::handleTemplates(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_TEMPLATES_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATES_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_TEMPLATES_RESPONSE)) return;

    // For starting pages from: whoever may write them.
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

    QJsonArray templates;
    for (const docs::Template& t : ctx.messageController.docTemplates(channel)) templates.append(t.toJson());
    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATES_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templates", templates}
    });
}

void DocsHandler::handleTemplateSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0 || !isSealedTitle(obj["title"]) || !isSealedContent(obj["content"])) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE)) return;

    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE, 1,
            {{"channelId", QString::number(channel)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, obj["title"].toString().size() + obj["content"].toString().size(), refuse)) return;

    const uint64_t templateId = generateSnowflake();
    if (!ctx.messageController.addDocTemplate(templateId, channel, obj["title"].toString(), obj["content"].toString(), userId)) {
        fail("TEMPLATE_LIMIT");
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"templateId", QString::number(templateId)}
    });
    recordAudit(ctx, userId, audit::MessagePageTemplate, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)} });
}

void DocsHandler::handleTemplateDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t templateId = idFrom(obj["templateId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE, 1, {{"templateId", QString::number(templateId)}, {"error", error}});
    };
    if (templateId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docTemplateChannel(templateId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("TEMPLATE_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }
    if (!ctx.messageController.removeDocTemplate(templateId)) { fail("TEMPLATE_NOT_FOUND"); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"templateId", QString::number(templateId)}
    });
    recordAudit(ctx, userId, audit::MessagePageTemplateDelete, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)} });
}

// --- Comments and suggestions -----------------------------------------------------------

namespace {
    using CommentResult = MessageController::CommentResult;

    /** @return Sealed comment words: text, not empty, not longer than one can be. */
    bool isSealedComment(const QJsonValue& v) {
        return v.isString() && !v.toString().isEmpty() && v.toString().size() <= docs::kMaxSealedCommentChars;
    }

    const char* errorFor(CommentResult result) {
        switch (result) {
            case CommentResult::Done:        break;
            case CommentResult::NotFound:    return "COMMENT_NOT_FOUND";
            case CommentResult::ThreadLimit: return "COMMENT_LIMIT";
            case CommentResult::ReplyLimit:  return "REPLY_LIMIT";
            case CommentResult::SizeLimit:   return "COMMENT_LIMIT";
        }
        return "INVALID_FORMAT";
    }
}

void DocsHandler::handleComments(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_COMMENTS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENTS_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };
    // A page of the threads after "after" (a thread's id, none for the first), whole ones, as many as one answer takes.
    const auto afterThread = obj.contains("after") ? parentFrom(obj["after"]) : std::optional<uint64_t>(0);
    if (pageId == 0 || !afterThread) { fail("INVALID_FORMAT"); return; }
    const uint64_t after = *afterThread;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_COMMENTS_RESPONSE)) return;

    // Whoever reads the page reads what is said about it.
    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, userId, pageId).read) { fail("PAGE_NOT_FOUND"); return; }

    // Well under a frame, the whole answer sealed with it: the rest comes when the client asks from "after".
    constexpr qsizetype kMaxAnswerBytes = network::kMaxFrameBody / 2;
    bool more = false;
    uint64_t last = after;
    QJsonArray comments;
    for (const docs::Comment& c : ctx.messageController.docComments(pageId, after, kMaxAnswerBytes, &more, &last))
        comments.append(c.toJson());
    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENTS_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"comments", comments}, {"more", more},
        {"after", QString::number(last)}
    });
}

void DocsHandler::handleCommentAdd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_COMMENT_ADD_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pageId = idFrom(obj["pageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_ADD_RESPONSE, 1, {{"pageId", QString::number(pageId)}, {"error", error}});
    };

    // A new thread ("0", or none) or a reply; a suggestion only starts one.
    const auto thread = obj.contains("threadId") ? parentFrom(obj["threadId"]) : std::optional<uint64_t>(0);
    const int kind = obj["kind"].toInt(-1);
    if (pageId == 0 || !thread || (kind != docs::Comment::Note && kind != docs::Comment::Suggestion)
        || (kind == docs::Comment::Suggestion && *thread != 0) || !isSealedComment(obj["content"])) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_COMMENT_ADD_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, userId, pageId).read) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (const char* refused = writeRefusal(ctx, userId, channel)) { fail(refused); return; }
    if (!hasPermission(perms, SendMessages)) { fail("FORBIDDEN"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_ADD_RESPONSE, 1,
            {{"pageId", QString::number(pageId)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, obj["content"].toString().size(), refuse)) return;

    docs::Comment comment;
    comment.pageId = pageId;
    comment.threadId = *thread;
    comment.authorId = userId;
    comment.kind = kind;
    comment.content = obj["content"].toString();
    const CommentResult result = ctx.messageController.addDocComment(comment, channel);
    if (result != CommentResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_ADD_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"commentId", QString::number(comment.id)}
    });
}

void DocsHandler::handleCommentResolve(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t commentId = idFrom(obj["commentId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE, 1, {{"commentId", QString::number(commentId)}, {"error", error}});
    };
    if (commentId == 0 || !obj["resolved"].isBool()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE)) return;

    // A thread of a page this account reads; one answer for one not there and one not seen.
    const auto thread = ctx.messageController.docComment(commentId);
    const uint64_t channel = thread ? ctx.messageController.docPageChannel(thread->pageId) : 0;
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(channel, userId, thread->pageId) : docs::Rights{};
    if (!rights.read || !thread->isThread()) { fail("COMMENT_NOT_FOUND"); return; }

    // A suggestion is settled, not resolved.
    if (thread->kind == docs::Comment::Suggestion) { fail("INVALID_FORMAT"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }

    const bool author = thread->authorId == userId;
    if (!author && !rights.edit) { fail("FORBIDDEN"); return; }
    const CommentResult resolvedResult = ctx.messageController.resolveDocThread(*thread, obj["resolved"].toBool(), userId, channel, rights.edit);
    if (resolvedResult != CommentResult::Done) { fail(errorFor(resolvedResult)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE, 0, {
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });

    // Someone else's thread, closed or opened by an editor: on the record.
    if (!author)
        recordAudit(ctx, userId, obj["resolved"].toBool() ? audit::MessagePageCommentResolve : audit::MessagePageCommentReopen,
                    AuditTarget::Channel, channel, { {"name", ctx.messageController.itemName(channel, false)} });
}

void DocsHandler::handleCommentDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_COMMENT_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t commentId = idFrom(obj["commentId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_DELETE_RESPONSE, 1, {{"commentId", QString::number(commentId)}, {"error", error}});
    };
    if (commentId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_COMMENT_DELETE_RESPONSE)) return;

    const auto comment = ctx.messageController.docComment(commentId);
    const uint64_t channel = comment ? ctx.messageController.docPageChannel(comment->pageId) : 0;
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel) || !rightsOn(channel, userId, comment->pageId).read) { fail("COMMENT_NOT_FOUND"); return; }

    // Its author; or whoever manages pages here, over someone they outrank. A thread goes with its replies, and
    // with them the words of everyone who replied: so it is the starter's alone to take only while all the
    // replies are theirs, and a moderator's only over every one of those authors.
    const bool author = comment->authorId == userId;
    const bool managesPages = hasPermission(perms, ManagePages);
    bool moderator = managesPages && mayModerateAuthor(ctx, userId, comment->authorId);
    bool mayTakeReplies = true;
    if (comment->isThread()) {
        for (uint64_t by : ctx.messageController.docReplyAuthors(comment->id)) {
            if (by == userId) continue;
            if (!managesPages || !mayModerateAuthor(ctx, userId, by)) { mayTakeReplies = false; break; }
        }
    }
    if ((!author && !moderator) || !mayTakeReplies) { fail("FORBIDDEN"); return; }
    ctx.messageController.removeDocComment(*comment, channel);

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_COMMENT_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });
    if (!author)
        recordAudit(ctx, userId, audit::MessagePageCommentDelete, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)}, {"thread", comment->isThread()} });
}

void DocsHandler::handleSuggestionSettle(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t commentId = idFrom(obj["commentId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE, 1, {{"commentId", QString::number(commentId)}, {"error", error}});
    };
    if (commentId == 0 || !obj["accepted"].isBool()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE)) return;

    const auto suggestion = ctx.messageController.docComment(commentId);
    const uint64_t channel = suggestion ? ctx.messageController.docPageChannel(suggestion->pageId) : 0;
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    const docs::Rights rights = hasPermission(perms, ViewChannel) ? rightsOn(channel, userId, suggestion->pageId) : docs::Rights{};
    if (!rights.read || !suggestion->isThread() || suggestion->kind != docs::Comment::Suggestion) { fail("COMMENT_NOT_FOUND"); return; }

    // Whoever may write the page decides; accepting, they have saved it with the change already.
    if (!rights.edit) { fail("FORBIDDEN"); return; }
    if (!ctx.messageController.settleDocSuggestion(*suggestion, obj["accepted"].toBool(), userId, channel)) {
        fail("SUGGESTION_SETTLED");
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE, 0, {
        {"status", "success"}, {"commentId", QString::number(commentId)}
    });
}
}
