#include "DocsHandler.h"

#include "AttachmentHandler.h"
#include "HandlerSupport.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Docs.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <functional>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using DocsResult = MessageController::DocsResult;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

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

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("docs:") + QString::number(userId);
    }
}

DocsHandler::DocsHandler(ServerContext& context) : ctx(context) {}

void DocsHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DOCS_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_LIST_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_LIST_RESPONSE)) return;

    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    QJsonArray pages;
    for (const docs::PageInfo& p : ctx.messageController.docPages(channel)) pages.append(p.toJson());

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
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_PAGE_RESPONSE)) return;

    // One answer for a page that is not there and one this account may not see.
    const auto page = ctx.messageController.docPage(pageId, true);
    if (!page || !isDocs(ctx, page->channelId)
        || !hasChannelPermission(ctx, userId, QString::number(page->channelId), ViewChannel)) {
        fail("PAGE_NOT_FOUND");
        return;
    }

    bool more = false;
    int64_t total = 0;
    QJsonArray versions;
    for (const docs::VersionInfo& v : ctx.messageController.docVersions(pageId, 0, kNewestVersions, &more, &total))
        versions.append(v.toJson());

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_PAGE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(page->channelId)}, {"page", page->info.toJson()},
        {"content", page->content}, {"versions", versions}, {"versionCount", static_cast<qint64>(total)}
    });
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
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_CREATE_RESPONSE)) return;

    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) { fail("FORBIDDEN"); return; }

    const auto refuse = [&](int retryAfter) {
        secureLayer->sendSecure(clientSocket, MAGIC_DOCS_CREATE_RESPONSE, 1,
            {{"channelId", QString::number(channel)}, {"error", "RATE_LIMITED"}, {"retryAfterSeconds", retryAfter}});
    };
    if (!withinDocWrites(userId, obj["title"].toString().size() + obj["content"].toString().size(), refuse)) return;

    uint64_t pageId = 0;
    const DocsResult result = ctx.messageController.createDocPage(channel, *parent, obj["title"].toString(),
                                                                  obj["content"].toString(), *attachments, userId, &pageId);
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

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
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_SAVE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }
    if (!attachments->isEmpty() && !hasPermission(perms, AttachFiles)) { fail("FORBIDDEN"); return; }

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
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_LOCK_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }

    // Letting go needs no right: whoever lost theirs since still gives the page back.
    if (on) {
        if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
        if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }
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
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_MOVE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

    const DocsResult result = ctx.messageController.moveDocPage(pageId, *parent, index);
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
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_HISTORY_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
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
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_DOCS_VERSION_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    if (!isDocs(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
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
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_RESTORE_RESPONSE)) return;

    const uint64_t channel = ctx.messageController.docPageChannel(pageId);
    const quint64 perms = isDocs(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }
    if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
    if (!hasPermission(perms, CreatePages)) { fail("FORBIDDEN"); return; }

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
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_DOCS_DELETE_RESPONSE)) return;

    const auto page = ctx.messageController.docPage(pageId, false);
    const quint64 perms = page && isDocs(ctx, page->channelId) ? channelPermissions(ctx, userId, QString::number(page->channelId)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("PAGE_NOT_FOUND"); return; }

    // Its creator, while they still write here, when everything inside it is
    // theirs too; or whoever manages pages here.
    const bool creator = page->info.createdBy == userId && hasPermission(perms, CreatePages);
    const bool moderator = hasPermission(perms, ManagePages);
    if (!creator && !moderator) { fail("FORBIDDEN"); return; }

    int removed = 0;
    bool othersWork = false;
    const std::optional<uint64_t> onlyBy = moderator ? std::nullopt : std::optional<uint64_t>(userId);
    // A moderator takes only pages whose authors they outrank, the ones inside it included.
    const auto mayTake = [this, userId](uint64_t author) { return mayModerateAuthor(ctx, userId, author); };
    const DocsResult result = ctx.messageController.deleteDocPage(pageId, &removed, onlyBy, &othersWork, userId,
                                                                  moderator ? mayTake : std::function<bool(uint64_t)>());
    if (result != DocsResult::Done) { fail(errorFor(result)); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_DOCS_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"pageId", QString::number(pageId)}, {"removed", removed}
    });

    // Someone else's work, gone: on the record.
    if (othersWork)
        recordAudit(ctx, userId, audit::MessagePageDelete, AuditTarget::Channel, page->channelId,
                    { {"name", ctx.messageController.itemName(page->channelId, false)}, {"pages", removed} });
}

}
