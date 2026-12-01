#include "src/controller/handlers/ReflexHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Reflex.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <cmath>
#include <limits>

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

    /** @brief Puts the client's own name for a request into its answer: a short string, or nothing. */
    QJsonObject withRef(QJsonObject answer, const QJsonObject& request) {
        const QJsonValue ref = request.value("ref");
        if (ref.isString() && !ref.toString().isEmpty() && ref.toString().size() <= 64) answer["ref"] = ref;
        return answer;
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
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 1, withRef({{"error", error}}, obj));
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
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 1, withRef(body, obj));
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_SAVE_RESPONSE, 0,
                            withRef({{"status", "success"}, {"id", QString::number(saved.id)}}, obj));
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
    const ReflexEngine::SaveResult switched = id != 0
        ? ctx.reflexes->setEnabled(static_cast<uint64_t>(client.user.userId()), id, enabled, obj.value("confirmEveryone").toBool(false))
        : ReflexEngine::SaveResult{ 0, QStringLiteral("NOT_FOUND"), {} };
    if (!switched.error.isEmpty()) {
        QJsonObject body = switched.details;
        body["error"] = switched.error;
        body["id"] = obj.value("id").toString();
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_ENABLE_RESPONSE, 1, body);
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

void ReflexHandler::handleButton(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_BUTTON_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_BUTTON_RESPONSE)) return;

    // A post and which of its buttons: everything else about it is the server's to know.
    const QJsonObject obj = parsed(message);
    const uint64_t messageId = idFrom(obj.value("messageId"));
    const double button = obj.value("button").toDouble(-1);
    const auto fail = [&](const QString& error, int retryAfter = 0) {
        QJsonObject body{ {"error", error}, {"messageId", obj.value("messageId").toString()} };
        if (retryAfter > 0) body["retryAfterSeconds"] = retryAfter;
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_BUTTON_RESPONSE, 1, body);
    };
    if (!ctx.reflexes || messageId == 0 || !obj.value("button").isDouble() || button < 0 || button >= reflex::kMaxButtons
        || button != std::floor(button)) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const ReflexEngine::UseResult used = ctx.reflexes->press(static_cast<uint64_t>(client.user.userId()), messageId, static_cast<int>(button));
    if (!used.error.isEmpty()) {
        fail(used.error, used.retryAfterSeconds);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_BUTTON_RESPONSE, 0, {{"status", "success"}, {"messageId", QString::number(messageId)}});
}

void ReflexHandler::handlePick(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_PICK_RESPONSE)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, actor, clientSocket, secureLayer, MAGIC_REFLEX_PICK_RESPONSE)) return;

    // A post and the roles of its dropdown they want now: no more than it can offer, each an id.
    const QJsonObject obj = parsed(message);
    const uint64_t messageId = idFrom(obj.value("messageId"));
    const auto fail = [&](const QString& error, int retryAfter = 0) {
        QJsonObject body{ {"error", error}, {"messageId", obj.value("messageId").toString()} };
        if (retryAfter > 0) body["retryAfterSeconds"] = retryAfter;
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_PICK_RESPONSE, 1, body);
    };
    const QJsonValue rolesValue = obj.value("roles");
    if (!ctx.reflexes || messageId == 0 || !rolesValue.isArray() || rolesValue.toArray().size() > reflex::kMaxMenuRoles) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    QVector<quint64> roles;
    for (const QJsonValue& v : rolesValue.toArray()) {
        const uint64_t id = idFrom(v);
        if (id == 0) {
            fail(QStringLiteral("INVALID_FORMAT"));
            return;
        }
        roles.append(id);
    }

    const ReflexEngine::UseResult used = ctx.reflexes->pick(static_cast<uint64_t>(client.user.userId()), messageId, roles);
    if (!used.error.isEmpty()) {
        fail(used.error, used.retryAfterSeconds);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_PICK_RESPONSE, 0, {{"status", "success"}, {"messageId", QString::number(messageId)}});
}

void ReflexHandler::handleTakeOver(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE)) return;
    const uint64_t actor = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actor), clientSocket, secureLayer, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE)) return;

    // A channel, by its id; the engine decides whether they may and whether it is one a reflex holds.
    const QJsonObject obj = parsed(message);
    const uint64_t channelId = idFrom(obj.value("channelId"));
    if (!ctx.reflexes || channelId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const QString error = ctx.reflexes->takeOver(actor, channelId);
    if (!error.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE, 1, {{"error", error}, {"channelId", QString::number(channelId)}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channelId)}});
}

void ReflexHandler::handleForm(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool answered) {
    const quint32 answer = answered ? MAGIC_REFLEX_FORM_ANSWER_RESPONSE : MAGIC_REFLEX_FORM_CANCEL_RESPONSE;
    if (!requireLogin(ctx, clientSocket, secureLayer, answer)) return;
    const QString actor = QString::number(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, actor, clientSocket, secureLayer, answer)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t runId = idFrom(obj.value("runId"));
    if (!ctx.reflexes || runId == 0 || (answered && !obj.value("answers").isArray())) {
        secureLayer->sendSecure(clientSocket, answer, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QString error = answered ? ctx.reflexes->answerForm(userId, runId, obj.value("answers").toArray())
                                   : ctx.reflexes->cancelForm(userId, runId);
    if (!error.isEmpty()) {
        secureLayer->sendSecure(clientSocket, answer, 1, {{"error", error}, {"runId", QString::number(runId)}});
        return;
    }
    secureLayer->sendSecure(clientSocket, answer, 0, {{"status", "success"}, {"runId", QString::number(runId)}});
}

// --- Test runs, history, schedules, versions and saved values ---

namespace {
    /** @brief A refusal as the engine gave it, its details beside the code. */
    void sendRefusal(SecureLayer* secureLayer, SocketType socket, quint32 magic, const QString& error, QJsonObject details = {}) {
        details["error"] = error;
        secureLayer->sendSecure(socket, magic, 1, details);
    }
}

void ReflexHandler::handleTest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_TEST_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    if (!obj.value("definition").isObject() || (obj.contains("pretend") && !obj.value("pretend").isObject())) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_TEST_RESPONSE, QStringLiteral("INVALID_FORMAT"));
        return;
    }

    ReflexEngine::SaveResult refused;
    const QJsonArray results = ctx.reflexes->test(static_cast<uint64_t>(client.user.userId()), idFrom(obj.value("id")),
                                                  obj.value("definition").toObject(), obj.value("pretend").toObject(), refused);
    if (!refused.error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_TEST_RESPONSE, refused.error, refused.details);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_TEST_RESPONSE, 0, {{"status", "success"}, {"results", results}});
}

void ReflexHandler::handleHistory(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_HISTORY_RESPONSE, false)) return;
    // One reflex's, or with no id the last runs of them all.
    const uint64_t id = idFrom(parsed(message).value("id"));
    if (id != 0 && !ctx.reflexes->get(id)) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_HISTORY_RESPONSE, QStringLiteral("NOT_FOUND"));
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_HISTORY_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"runs", ctx.reflexes->history(id)}});
}

void ReflexHandler::handleStopRun(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_STOP_RUN_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id")), runId = idFrom(obj.value("runId"));
    const QString error = id && runId ? ctx.reflexes->stopRun(static_cast<uint64_t>(client.user.userId()), id, runId) : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_STOP_RUN_RESPONSE, error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_STOP_RUN_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"runId", QString::number(runId)}});
}

void ReflexHandler::handleRunAgain(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_RUN_AGAIN_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id")), runId = idFrom(obj.value("runId"));
    const QString error = id && runId ? ctx.reflexes->runAgain(static_cast<uint64_t>(client.user.userId()), id, runId) : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_RUN_AGAIN_RESPONSE, error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_RUN_AGAIN_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleRunNow(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_RUN_NOW_RESPONSE, true)) return;
    const uint64_t id = idFrom(parsed(message).value("id"));
    const QString error = id ? ctx.reflexes->runNow(static_cast<uint64_t>(client.user.userId()), id) : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_RUN_NOW_RESPONSE, error, {{"id", QString::number(id)}});
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_RUN_NOW_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleVersions(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VERSIONS_RESPONSE, false)) return;
    const uint64_t id = idFrom(parsed(message).value("id"));
    if (id == 0 || !ctx.reflexes->get(id)) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VERSIONS_RESPONSE, QStringLiteral("NOT_FOUND"));
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VERSIONS_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"versions", ctx.reflexes->versions(id)}});
}

void ReflexHandler::handleVersion(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VERSION_RESPONSE, false)) return;
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const int n = obj.value("n").toInt(0);
    const auto found = id && n > 0 && ctx.reflexes->get(id) ? ctx.reflexes->version(id, n) : std::nullopt;
    if (!found) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VERSION_RESPONSE, QStringLiteral("NOT_FOUND"));
        return;
    }
    QJsonObject body = *found;
    body["status"] = QStringLiteral("success");
    body["id"] = QString::number(id);
    body["n"] = n;
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VERSION_RESPONSE, 0, body);
}

void ReflexHandler::handleRestore(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_RESTORE_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const int n = obj.value("n").toInt(0);
    if (id == 0 || n <= 0) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_RESTORE_RESPONSE, QStringLiteral("NOT_FOUND"));
        return;
    }
    const ReflexEngine::SaveResult saved = ctx.reflexes->restore(static_cast<uint64_t>(client.user.userId()), id, n,
                                                                 obj.value("confirmEveryone").toBool(false));
    if (!saved.error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_RESTORE_RESPONSE, saved.error, saved.details);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_RESTORE_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleValues(const std::string&, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VALUES_RESPONSE, false)) return;
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VALUES_RESPONSE, 0,
                            {{"status", "success"}, {"values", ctx.reflexes->savedValues()}, {"limit", reflex::kMaxSavedValues}});
}

void ReflexHandler::handleValueEntries(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE, false)) return;
    const uint64_t id = idFrom(parsed(message).value("id"));
    const auto entries = id ? ctx.reflexes->valueEntries(id) : std::nullopt;
    if (!entries) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE, QStringLiteral("NOT_FOUND"));
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"entries", *entries}});
}

void ReflexHandler::handleValueSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VALUE_SAVE_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    const QJsonValue idValue = obj.value("id");
    const uint64_t id = idValue.isUndefined() ? 0 : idFrom(idValue);
    if (!idValue.isUndefined() && id == 0) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VALUE_SAVE_RESPONSE, QStringLiteral("NOT_FOUND"), withRef({}, obj));
        return;
    }
    const ReflexEngine::SaveResult saved = ctx.reflexes->saveValue(static_cast<uint64_t>(client.user.userId()), id, obj);
    if (!saved.error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VALUE_SAVE_RESPONSE, saved.error, withRef(saved.details, obj));
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VALUE_SAVE_RESPONSE, 0,
                            withRef({{"status", "success"}, {"id", QString::number(saved.id)}}, obj));
}

void ReflexHandler::handleEvents(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_EVENTS_RESPONSE, false)) return;

    const QJsonObject obj = parsed(message);
    const uint64_t channelId = idFrom(obj.value("channelId"));
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_EVENTS_RESPONSE, 1,
                                {{"error", error}, {"channelId", QString::number(channelId)}});
    };

    // A calendar they see: another channel, or one hidden from them, is as good as none.
    if (channelId == 0 || !ctx.messageController.channelExists(channelId) || ctx.messageController.parentOf(channelId) != 0
        || ctx.messageController.channelType(channelId) != ChannelType::Calendar
        || !hasChannelPermission(ctx, userId, QString::number(channelId), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    // Only what the picker needs: no form, no place, no maker.
    const auto brief = [](const events::EventInfo& e) {
        return QJsonObject{ {"id", QString::number(e.id)}, {"title", e.title}, {"start", e.startMs}, {"end", e.endMs},
                            {"allDay", e.allDay}, {"repeat", events::repeatKey(e.repeat)}, {"until", e.untilMs}, {"zone", e.zone} };
    };

    QJsonArray listed, missing;
    QJsonObject answer{ {"status", "success"}, {"channelId", QString::number(channelId)} };
    const QJsonValue ids = obj.value("ids");
    if (ids.isUndefined()) {
        // Those not over, the earliest first; one more than shown says there are more.
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        const auto found = ctx.messageController.eventsBetween(channelId, now, std::numeric_limits<qint64>::max() / 2,
                                                               reflex::kMaxEventChoices + 1);
        for (size_t i = 0; i < found.size() && i < static_cast<size_t>(reflex::kMaxEventChoices); ++i) listed.append(brief(found[i]));
        answer["more"] = found.size() > static_cast<size_t>(reflex::kMaxEventChoices);
    } else {
        const auto wanted = reflex::detail::idsOf(ids, reflex::kMaxPickedEvents);
        if (!wanted) {
            fail("INVALID_FORMAT");
            return;
        }

        // Each is read once; one from another calendar is told no more than one that is gone.
        for (const quint64 id : *wanted) {
            const auto record = ctx.messageController.event(id);
            if (record && record->info.channelId == channelId) listed.append(brief(record->info));
            else missing.append(QString::number(id));
        }
        answer["missing"] = missing;
    }

    answer["events"] = listed;
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_EVENTS_RESPONSE, 0, answer);
}

void ReflexHandler::handleValueDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VALUE_DELETE_RESPONSE, true)) return;
    const uint64_t id = idFrom(parsed(message).value("id"));
    const ReflexEngine::SaveResult done = id ? ctx.reflexes->deleteValue(static_cast<uint64_t>(client.user.userId()), id)
                                             : ReflexEngine::SaveResult{ 0, QStringLiteral("NOT_FOUND"), {} };
    if (!done.error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VALUE_DELETE_RESPONSE, done.error, done.details);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VALUE_DELETE_RESPONSE, 0, {{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleValueSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!allowed(clientSocket, client, secureLayer, MAGIC_REFLEX_VALUE_SET_RESPONSE, true)) return;
    const QJsonObject obj = parsed(message);
    const uint64_t id = idFrom(obj.value("id"));
    const uint64_t member = obj.value("user").toString().toULongLong();
    const QString error = id ? ctx.reflexes->setValue(static_cast<uint64_t>(client.user.userId()), id, member, obj) : QStringLiteral("NOT_FOUND");
    if (!error.isEmpty()) {
        sendRefusal(secureLayer, clientSocket, MAGIC_REFLEX_VALUE_SET_RESPONSE, error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_REFLEX_VALUE_SET_RESPONSE, 0,
                            {{"status", "success"}, {"id", QString::number(id)}, {"user", QString::number(member)}});
}

} // namespace synapsys::controller
