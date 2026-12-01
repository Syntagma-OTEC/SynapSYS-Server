#include "src/controller/handlers/RulesHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/model/Rules.h"
#include "src/shared/SecureProtocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }
}

RulesHandler::RulesHandler(ServerContext& context) : ctx(context) {}

void RulesHandler::handleGet(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_RULES_GET_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_RULES_GET_RESPONSE)) return;

    const auto state = ctx.messageController.rulesState();

    // No rules channel, or one this account cannot see: no rules for it.
    if (state.channel == 0 || !hasChannelPermission(ctx, userId, QString::number(state.channel), ViewChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RULES_GET_RESPONSE, 1, {{"error", "NO_RULES"}});
        return;
    }

    const auto rules = ctx.messageController.rules();
    QJsonObject answer{
        {"status", "success"},
        {"channelId", QString::number(state.channel)},
        {"version", state.version},
        {"requiredVersion", state.required},
        {"agreedVersion", ctx.messageController.agreedVersion(userId)},
        {"mustAgree", ctx.messageController.mustAgreeToRules(userId)},
        {"agreed", ctx.messageController.agreedCount()},
    };

    if (rules && rules->channelId == state.channel) {
        answer["content"] = rules->content;
        answer["updatedBy"] = QString::number(rules->updatedBy);
        answer["updatedAt"] = rules->updatedAt.toUTC().toString(Qt::ISODateWithMs);
        answer["history"] = rules->history;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_RULES_GET_RESPONSE, 0, answer);
}

void RulesHandler::handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_RULES_SAVE_RESPONSE)) return;

    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_RULES_SAVE_RESPONSE, 1, {{"error", error}});
    };

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_RULES_SAVE_RESPONSE)) return;

    const uint64_t channel = idFrom(obj["channelId"]);
    const QString content = obj["content"].toString();
    // Sealed words: the transform keeps two code points of its own.
    if (channel == 0 || !obj["content"].isString() || !obj["reagree"].isBool()
        || content.size() > rules::kMaxContentChars || content.toUcs4().size() < 3) {
        fail("INVALID_FORMAT");
        return;
    }

    const auto state = ctx.messageController.rulesState();
    const quint64 perms = channelPermissions(ctx, actorId, QString::number(channel));
    if (state.channel != channel || !hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, ManageChannels)) { fail("FORBIDDEN"); return; }

    const bool reagree = obj["reagree"].toBool();
    const auto saved = ctx.messageController.saveRules(channel, content, actorId, reagree);
    secureLayer->sendSecure(clientSocket, MAGIC_RULES_SAVE_RESPONSE, 0, {{"status", "success"}, {"version", saved.version}});

    recordAudit(ctx, actorId, audit::ChannelRules, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"version", saved.version}, {"reagree", reagree} });

    ctx.messageController.broadcastRulesUpdate();

    // Everyone who has not agreed to this version writes nowhere now.
    if (reagree) ctx.messageController.broadcastChannelStructure();
}

void RulesHandler::handleAgree(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_RULES_AGREE_RESPONSE)) return;

    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_RULES_AGREE_RESPONSE, 1, {{"error", error}});
    };

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_RULES_AGREE_RESPONSE)) return;

    const auto state = ctx.messageController.rulesState();
    if (state.channel == 0 || state.version == 0
        || !hasChannelPermission(ctx, userId, QString::number(state.channel), ViewChannel)) {
        fail("NO_RULES");
        return;
    }

    // To what is there now, which the asker has in front of them; not to a version gone by.
    if (!obj["version"].isDouble() || obj["version"].toInt(-1) != state.version) { fail("RULES_CHANGED"); return; }

    const bool wasHeld = ctx.messageController.mustAgreeToRules(userId);
    ctx.messageController.agreeToRules(userId, state.version);
    secureLayer->sendSecure(clientSocket, MAGIC_RULES_AGREE_RESPONSE, 0, {{"status", "success"}, {"version", state.version}});

    // What they may do now, in every session they have.
    if (wasHeld) ctx.messageController.sendChannelStructureToUser(userId);
}

void RulesHandler::handleArchive(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_POST_ARCHIVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_POST_ARCHIVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_POST_ARCHIVE_RESPONSE)) return;

    if (!ctx.messageController.channelExists(channel) || ctx.messageController.parentOf(channel) != 0
        || ctx.messageController.channelType(channel) != ChannelType::Announcements
        || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    // Who may post here.
    const QJsonArray posters = rolesAllowedIn(ctx, channel, CreateAnnouncements);
    secureLayer->sendSecure(clientSocket, MAGIC_POST_ARCHIVE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"months", ctx.messageController.postArchive(channel)},
        {"posters", posters}
    });
}

}
