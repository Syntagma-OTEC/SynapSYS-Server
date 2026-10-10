#include "ReflexHandler.h"

#include "HandlerSupport.h"
#include "../reflexes/ReflexEngine.h"
#include "../../model/Reflex.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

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

    QJsonObject parsed(const std::string& message) {
        const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
        return doc.isObject() ? doc.object() : QJsonObject();
    }
}

ReflexHandler::ReflexHandler(ServerContext& context) : ctx(context) {}

bool ReflexHandler::allowed(SocketType clientSocket, Client& client, SecureLayer* secureLayer, quint32 responseMagic, bool write) {
    if (!requireLogin(ctx, clientSocket, secureLayer, responseMagic)) return false;

    // Read live: a role taken away a moment ago still shows on the connection's copy.
    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.reflexes || !hasPermission(ctx.roles.serverPermissions(actorId), ManageReflexes)) {
        secureLayer->sendSecure(clientSocket, responseMagic, 1, {{"error", "FORBIDDEN"}});
        return false;
    }

    // Reading is a query; a change is checked and written, and told to every manager.
    return requestBudget(write ? ctx.services.chatLimiter : ctx.services.queryLimiter, QString::number(actorId),
                         clientSocket, secureLayer, responseMagic);
}

void ReflexHandler::handleList(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_LIST_RESPONSE, false)) return;
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_LIST_RESPONSE, 0,
                            {{"status", "success"}, {"reflexes", ctx.reflexes->summaries()},
                             {"pausedAll", ctx.reflexes->pausedAll()}, {"limit", reflex::kMaxReflexes}});
}

void ReflexHandler::handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_GET_RESPONSE, false)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const auto found = id != 0 ? ctx.reflexes->get(id) : std::nullopt;
    if (!found) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_GET_RESPONSE, 1, {{"error", "NOT_FOUND"}, {"id", obj.value("id").toString()}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_GET_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"definition", found->first},
                             {"summary", found->second}});
}

void ReflexHandler::handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_SAVE_RESPONSE, true)) return;

    const QJsonObject obj = parsed(message);
    const auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 1, {{"error", error}});
    };

    // value(), not []: on a QJsonObject that is not const, [] adds the key it looks for.
    const QJsonValue idValue = obj.value("id");
    const uint64_t id = idValue.isUndefined() ? 0 : idFrom(idValue);
    if (!idValue.isUndefined() && id == 0) { fail("NOT_FOUND"); return; }
    if (!obj.value("definition").isObject() || !obj.value("enabled").isBool()) { fail("INVALID_FORMAT"); return; }

    const QJsonValue pictureValue = obj.value("picture");
    if (!pictureValue.isUndefined() && !pictureValue.isString()) { fail("INVALID_FORMAT"); return; }
    const std::optional<QString> picture = pictureValue.isUndefined() ? std::nullopt : std::optional<QString>(pictureValue.toString());

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    const ReflexEngine::SaveResult saved = ctx.reflexes->save(actorId, id, obj.value("definition").toObject(),
                                                              obj.value("enabled").toBool(), picture,
                                                              obj.value("confirmEveryone").toBool(false));
    if (!saved.error.isEmpty()) {
        QJsonObject body = saved.details;
        body["error"] = saved.error;
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 1, body);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(saved.id)}});
}

void ReflexHandler::handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_DELETE_RESPONSE, true)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const QString error = id != 0 ? ctx.reflexes->remove(static_cast<uint64_t>(client.user.userId()), id)
                                  : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_DELETE_RESPONSE, 1, {{"error", error}, {"id", obj.value("id").toString()}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_DELETE_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleEnable(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_ENABLE_RESPONSE, true)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    if (!obj.value("enabled").isBool()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ENABLE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}, {"id", obj.value("id").toString()}});
        return;
    }
    const bool enabled = obj.value("enabled").toBool();
    const QString error = id != 0 ? ctx.reflexes->setEnabled(static_cast<uint64_t>(client.user.userId()), id, enabled)
                                  : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ENABLE_RESPONSE, 1, {{"error", error}, {"id", obj.value("id").toString()}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ENABLE_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"enabled", enabled}});
}

void ReflexHandler::handlePauseAll(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_PAUSE_ALL_RESPONSE, true)) return;

    const QJsonObject obj = parsed(message);
    if (!obj.value("paused").isBool()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_PAUSE_ALL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    const bool paused = obj.value("paused").toBool();
    ctx.reflexes->setPausedAll(static_cast<uint64_t>(client.user.userId()), paused);
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_PAUSE_ALL_RESPONSE, 0, {{"status", "success"}, {"paused", paused}});
}

// --- Commands and actions: for anyone, checked by the engine on every use ---

void ReflexHandler::handleCommands(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_COMMANDS_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_COMMANDS_RESPONSE)) return;

    // A channel they cannot see has no commands, as one with none.
    const QJsonObject obj = parsed(message);
    const uint64_t channelId = idFrom(obj.value("channelId"));
    const QJsonArray commands = ctx.reflexes && channelId != 0
        ? ctx.reflexes->commandsFor(static_cast<uint64_t>(client.user.userId()), channelId) : QJsonArray();
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_COMMANDS_RESPONSE, 0,
                            {{"status", "success"}, {"channelId", obj.value("channelId").toString()}, {"commands", commands}});
}

void ReflexHandler::handleCommand(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_COMMAND_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_COMMAND_RESPONSE)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t channelId = idFrom(obj.value("channelId"));
    const QString name = obj.value("name").toString();
    const auto fail = [&](const QString& error, const QJsonObject& more = {}) {
        QJsonObject body = more;
        body["error"] = error;
        body["name"] = name.left(reflex::kMaxCommandName);
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_COMMAND_RESPONSE, 1, body);
    };
    if (!ctx.reflexes || channelId == 0 || !reflex::isCommandName(name)
        || (!obj.value("options").isUndefined() && !obj.value("options").isObject())) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const ReflexEngine::UseResult used = ctx.reflexes->runCommand(static_cast<uint64_t>(client.user.userId()), channelId, name,
                                                                  obj.value("options").toObject());
    if (!used.error.isEmpty()) {
        QJsonObject more;
        if (!used.option.isEmpty()) more["option"] = used.option;
        if (used.retryAfterSeconds > 0) more["retryAfter"] = used.retryAfterSeconds;
        fail(used.error, more);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_COMMAND_RESPONSE, 0, {{"status", "success"}, {"name", name}});
}

void ReflexHandler::handleActions(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_ACTIONS_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_ACTIONS_RESPONSE)) return;

    QJsonObject body = ctx.reflexes ? ctx.reflexes->actionsFor(static_cast<uint64_t>(client.user.userId()))
                                    : QJsonObject{ {"messages", QJsonArray()}, {"members", QJsonArray()} };
    body["status"] = QStringLiteral("success");
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ACTIONS_RESPONSE, 0, body);
}

void ReflexHandler::handleAction(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_ACTION_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_ACTION_RESPONSE)) return;

    // One of a message or a member, never both.
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const uint64_t messageId = obj.contains("messageId") ? idFrom(obj.value("messageId")) : 0;
    const uint64_t userId = obj.contains("userId") ? idFrom(obj.value("userId")) : 0;
    const auto fail = [&](const QString& error, int retryAfter = 0) {
        QJsonObject body{ {"error", error}, {"id", obj.value("id").toString()} };
        if (retryAfter > 0) body["retryAfter"] = retryAfter;
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ACTION_RESPONSE, 1, body);
    };
    if (!ctx.reflexes || id == 0 || (messageId == 0) == (userId == 0)) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const ReflexEngine::UseResult used = ctx.reflexes->runAction(static_cast<uint64_t>(client.user.userId()), id, messageId, userId);
    if (!used.error.isEmpty()) {
        fail(used.error, used.retryAfterSeconds);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ACTION_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

} // namespace synapsys::controller
