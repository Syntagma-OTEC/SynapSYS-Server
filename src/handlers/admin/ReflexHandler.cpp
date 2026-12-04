#include "src/handlers/admin/ReflexHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Reflex.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <cmath>
#include <limits>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    using synapsys::json::idFrom;

    /** @brief Puts the client's own name for a request into its answer: a short string, or nothing. */
    QJsonObject withRef(QJsonObject answer, const QJsonObject& request) {
        const QJsonValue ref = request.value("ref");
        if (ref.isString() && !ref.toString().isEmpty() && ref.toString().size() <= 64) answer["ref"] = ref;
        return answer;
    }

    /** @brief The wait a refusal names under @p key, when there is one. */
    QJsonObject waitOf(const char* key, int seconds) { return seconds > 0 ? QJsonObject{ {key, seconds} } : QJsonObject(); }
}

bool ReflexHandler::allowed(ClientRequest& r, bool write) {
    if (!r.loggedIn()) return false;

    // Read live: a role taken away a moment ago still shows on the connection's copy.
    if (!ctx.reflexes || !hasPermission(ctx.roles.serverPermissions(r.userId), ManageReflexes)) {
        r.fail(ErrorCode::Forbidden);
        return false;
    }

    // Reading is a query; a change is checked and written, and told to every manager.
    return r.budget(write ? ctx.services.limiters[app::Limit::Chat] : ctx.services.limiters[app::Limit::Query]);
}

void ReflexHandler::handleList(ClientRequest& r) {
    if (!allowed(r, false)) return;
    r.ok({{"status", "success"}, {"reflexes", ctx.reflexes->summaries()},
          {"pausedAll", ctx.reflexes->pausedAll()}, {"limit", reflex::kMaxReflexes}});
}

void ReflexHandler::handleGet(ClientRequest& r) {
    if (!allowed(r, false)) return;

    r.echoed("id");
    const uint64_t id = idFrom(r.body["id"]);
    const auto found = id != 0 ? ctx.reflexes->get(id) : std::nullopt;
    if (!found) return r.fail(ErrorCode::NotFound);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"definition", found->first}, {"summary", found->second}});
}

void ReflexHandler::handleSave(ClientRequest& r) {
    if (!allowed(r, true)) return;

    const QJsonValue idValue = r.body["id"];
    const uint64_t id = idValue.isUndefined() ? 0 : idFrom(idValue);
    if (!idValue.isUndefined() && id == 0) return r.fail(ErrorCode::NotFound, withRef({}, r.body));
    if (!r.body["definition"].isObject() || !r.body["enabled"].isBool()) return r.fail(ErrorCode::InvalidFormat, withRef({}, r.body));

    const QJsonValue pictureValue = r.body["picture"];
    if (!pictureValue.isUndefined() && !pictureValue.isString()) return r.fail(ErrorCode::InvalidFormat, withRef({}, r.body));
    const std::optional<QString> picture = pictureValue.isUndefined() ? std::nullopt : std::optional<QString>(pictureValue.toString());

    const ReflexEngine::SaveResult saved = ctx.reflexes->save(r.userId, id, r.body["definition"].toObject(),
                                                              r.body["enabled"].toBool(), picture,
                                                              r.body["confirmEveryone"].toBool(false));
    if (!saved.error.isEmpty()) return r.fail(saved.error, withRef(saved.details, r.body));
    r.ok(withRef({{"status", "success"}, {"id", QString::number(saved.id)}}, r.body));
}

void ReflexHandler::handleDelete(ClientRequest& r) {
    if (!allowed(r, true)) return;

    r.echoed("id");
    const uint64_t id = idFrom(r.body["id"]);
    const QString error = id != 0 ? ctx.reflexes->remove(r.userId, id) : text(ErrorCode::NotFound);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleEnable(ClientRequest& r) {
    if (!allowed(r, true)) return;

    r.echoed("id");
    const uint64_t id = idFrom(r.body["id"]);
    if (!r.body["enabled"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    const bool enabled = r.body["enabled"].toBool();
    const ReflexEngine::SaveResult switched = id != 0
        ? ctx.reflexes->setEnabled(r.userId, id, enabled, r.body["confirmEveryone"].toBool(false))
        : ReflexEngine::SaveResult{ 0, text(ErrorCode::NotFound), {} };
    if (!switched.error.isEmpty()) return r.fail(switched.error, switched.details);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"enabled", enabled}});
}

void ReflexHandler::handlePauseAll(ClientRequest& r) {
    if (!allowed(r, true)) return;

    if (!r.body["paused"].isBool()) return r.fail(ErrorCode::InvalidFormat);
    const bool paused = r.body["paused"].toBool();
    ctx.reflexes->setPausedAll(r.userId, paused);
    r.ok({{"status", "success"}, {"paused", paused}});
}

// --- Commands and actions: for anyone, checked by the engine on every use ---

void ReflexHandler::handleCommands(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // A channel they cannot see has no commands, as one with none.
    const uint64_t channelId = idFrom(r.body["channelId"]);
    const QJsonArray commands = ctx.reflexes && channelId != 0 ? ctx.reflexes->commandsFor(r.userId, channelId) : QJsonArray();
    r.ok({{"status", "success"}, {"channelId", r.body["channelId"].toString()}, {"commands", commands}});
}

void ReflexHandler::handleCommand(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t channelId = idFrom(r.body["channelId"]);
    const QString name = r.body["name"].toString();
    r.echo("name", name.left(reflex::kMaxCommandName));
    if (!ctx.reflexes || channelId == 0 || !reflex::isCommandName(name)
        || (!r.body["options"].isUndefined() && !r.body["options"].isObject()))
        return r.fail(ErrorCode::InvalidFormat);

    const ReflexEngine::UseResult used = ctx.reflexes->runCommand(r.userId, channelId, name, r.body["options"].toObject());
    if (!used.error.isEmpty()) {
        QJsonObject more = waitOf("retryAfter", used.retryAfterSeconds);
        if (!used.option.isEmpty()) more["option"] = used.option;
        return r.fail(used.error, more);
    }
    r.ok({{"status", "success"}, {"name", name}});
}

void ReflexHandler::handleActions(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    QJsonObject body = ctx.reflexes ? ctx.reflexes->actionsFor(r.userId)
                                    : QJsonObject{ {"messages", QJsonArray()}, {"members", QJsonArray()} };
    body["status"] = QStringLiteral("success");
    r.ok(body);
}

void ReflexHandler::handleAction(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // One of a message or a member, never both.
    r.echoed("id");
    const uint64_t id = idFrom(r.body["id"]);
    const uint64_t messageId = r.body.contains("messageId") ? idFrom(r.body["messageId"]) : 0;
    const uint64_t userId = r.body.contains("userId") ? idFrom(r.body["userId"]) : 0;
    if (!ctx.reflexes || id == 0 || (messageId == 0) == (userId == 0)) return r.fail(ErrorCode::InvalidFormat);

    const ReflexEngine::UseResult used = ctx.reflexes->runAction(r.userId, id, messageId, userId);
    if (!used.error.isEmpty()) return r.fail(used.error, waitOf("retryAfter", used.retryAfterSeconds));
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleButton(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A post and which of its buttons: everything else about it is the server's to know.
    r.echoed("messageId");
    const uint64_t messageId = idFrom(r.body["messageId"]);
    const double button = r.body["button"].toDouble(-1);
    if (!ctx.reflexes || messageId == 0 || !r.body["button"].isDouble() || button < 0 || button >= reflex::kMaxButtons
        || button != std::floor(button))
        return r.fail(ErrorCode::InvalidFormat);

    const ReflexEngine::UseResult used = ctx.reflexes->press(r.userId, messageId, static_cast<int>(button));
    if (!used.error.isEmpty()) return r.fail(used.error, waitOf("retryAfterSeconds", used.retryAfterSeconds));
    r.ok({{"status", "success"}, {"messageId", QString::number(messageId)}});
}

void ReflexHandler::handlePick(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A post and the roles of its dropdown they want now: no more than it can offer, each an id.
    r.echoed("messageId");
    const uint64_t messageId = idFrom(r.body["messageId"]);
    const QJsonValue rolesValue = r.body["roles"];
    if (!ctx.reflexes || messageId == 0 || !rolesValue.isArray() || rolesValue.toArray().size() > reflex::kMaxMenuRoles)
        return r.fail(ErrorCode::InvalidFormat);
    QVector<quint64> roles;
    for (const QJsonValue& v : rolesValue.toArray()) {
        const uint64_t id = idFrom(v);
        if (id == 0) return r.fail(ErrorCode::InvalidFormat);
        roles.append(id);
    }

    const ReflexEngine::UseResult used = ctx.reflexes->pick(r.userId, messageId, roles);
    if (!used.error.isEmpty()) return r.fail(used.error, waitOf("retryAfterSeconds", used.retryAfterSeconds));
    r.ok({{"status", "success"}, {"messageId", QString::number(messageId)}});
}

void ReflexHandler::handleTakeOver(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // A channel, by its id; the engine decides whether they may and whether it is one a reflex holds.
    const uint64_t channelId = idFrom(r.body["channelId"]);
    if (!ctx.reflexes || channelId == 0) return r.fail(ErrorCode::InvalidFormat);
    r.echo("channelId", QString::number(channelId));

    const QString error = ctx.reflexes->takeOver(r.userId, channelId);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"channelId", QString::number(channelId)}});
}

void ReflexHandler::handleForm(ClientRequest& r, bool answered) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t runId = idFrom(r.body["runId"]);
    if (!ctx.reflexes || runId == 0 || (answered && !r.body["answers"].isArray())) return r.fail(ErrorCode::InvalidFormat);
    r.echo("runId", QString::number(runId));

    const QString error = answered ? ctx.reflexes->answerForm(r.userId, runId, r.body["answers"].toArray())
                                   : ctx.reflexes->cancelForm(r.userId, runId);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"runId", QString::number(runId)}});
}

// --- Test runs, history, schedules, versions and saved values ---

void ReflexHandler::handleTest(ClientRequest& r) {
    if (!allowed(r, true)) return;
    if (!r.body["definition"].isObject() || (r.body.contains("pretend") && !r.body["pretend"].isObject()))
        return r.fail(ErrorCode::InvalidFormat);

    ReflexEngine::SaveResult refused;
    const QJsonArray results = ctx.reflexes->test(r.userId, idFrom(r.body["id"]), r.body["definition"].toObject(),
                                                  r.body["pretend"].toObject(), refused);
    if (!refused.error.isEmpty()) return r.fail(refused.error, refused.details);
    r.ok({{"status", "success"}, {"results", results}});
}

void ReflexHandler::handleHistory(ClientRequest& r) {
    if (!allowed(r, false)) return;
    // One reflex's, or with no id the last runs of them all.
    const uint64_t id = idFrom(r.body["id"]);
    if (id != 0 && !ctx.reflexes->get(id)) return r.fail(ErrorCode::NotFound);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"runs", ctx.reflexes->history(id)}});
}

void ReflexHandler::handleStopRun(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = idFrom(r.body["id"]), runId = idFrom(r.body["runId"]);
    const QString error = id && runId ? ctx.reflexes->stopRun(r.userId, id, runId) : text(ErrorCode::NotFound);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"runId", QString::number(runId)}});
}

void ReflexHandler::handleRunAgain(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = idFrom(r.body["id"]), runId = idFrom(r.body["runId"]);
    const QString error = id && runId ? ctx.reflexes->runAgain(r.userId, id, runId) : text(ErrorCode::NotFound);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleRunNow(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = r.named("id");
    const QString error = id ? ctx.reflexes->runNow(r.userId, id) : text(ErrorCode::NotFound);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleVersions(ClientRequest& r) {
    if (!allowed(r, false)) return;
    const uint64_t id = idFrom(r.body["id"]);
    if (id == 0 || !ctx.reflexes->get(id)) return r.fail(ErrorCode::NotFound);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"versions", ctx.reflexes->versions(id)}});
}

void ReflexHandler::handleVersion(ClientRequest& r) {
    if (!allowed(r, false)) return;
    const uint64_t id = idFrom(r.body["id"]);
    const int n = r.body["n"].toInt(0);
    const auto found = id && n > 0 && ctx.reflexes->get(id) ? ctx.reflexes->version(id, n) : std::nullopt;
    if (!found) return r.fail(ErrorCode::NotFound);
    QJsonObject body = *found;
    body["status"] = QStringLiteral("success");
    body["id"] = QString::number(id);
    body["n"] = n;
    r.ok(body);
}

void ReflexHandler::handleRestore(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = idFrom(r.body["id"]);
    const int n = r.body["n"].toInt(0);
    if (id == 0 || n <= 0) return r.fail(ErrorCode::NotFound);
    const ReflexEngine::SaveResult saved = ctx.reflexes->restore(r.userId, id, n, r.body["confirmEveryone"].toBool(false));
    if (!saved.error.isEmpty()) return r.fail(saved.error, saved.details);
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleValues(ClientRequest& r) {
    if (!allowed(r, false)) return;
    r.ok({{"status", "success"}, {"values", ctx.reflexes->savedValues()}, {"limit", reflex::kMaxSavedValues}});
}

void ReflexHandler::handleValueEntries(ClientRequest& r) {
    if (!allowed(r, false)) return;
    const uint64_t id = idFrom(r.body["id"]);
    const auto entries = id ? ctx.reflexes->valueEntries(id) : std::nullopt;
    if (!entries) return r.fail(ErrorCode::NotFound);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"entries", *entries}});
}

void ReflexHandler::handleValueSave(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const QJsonValue idValue = r.body["id"];
    const uint64_t id = idValue.isUndefined() ? 0 : idFrom(idValue);
    if (!idValue.isUndefined() && id == 0) return r.fail(ErrorCode::NotFound, withRef({}, r.body));
    const ReflexEngine::SaveResult saved = ctx.reflexes->saveValue(r.userId, id, r.body);
    if (!saved.error.isEmpty()) return r.fail(saved.error, withRef(saved.details, r.body));
    r.ok(withRef({{"status", "success"}, {"id", QString::number(saved.id)}}, r.body));
}

void ReflexHandler::handleEvents(ClientRequest& r) {
    if (!allowed(r, false)) return;

    const uint64_t channelId = r.named("channelId");

    // A calendar they see: another channel, or one hidden from them, is as good as none.
    if (channelId == 0 || !ctx.messageController.channelExists(channelId) || ctx.messageController.parentOf(channelId) != 0
        || ctx.messageController.channelType(channelId) != ChannelType::Calendar
        || !hasChannelPermission(ctx, r.userId, QString::number(channelId), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    // Only what the picker needs: no form, no place, no maker.
    const auto brief = [](const events::EventInfo& e) {
        return QJsonObject{ {"id", QString::number(e.id)}, {"title", e.title}, {"start", e.startMs}, {"end", e.endMs},
                            {"allDay", e.allDay}, {"repeat", events::repeatKey(e.repeat)}, {"until", e.untilMs}, {"zone", e.zone} };
    };

    QJsonArray listed, missing;
    QJsonObject answer{ {"status", "success"}, {"channelId", QString::number(channelId)} };
    const QJsonValue ids = r.body["ids"];
    if (ids.isUndefined()) {
        // Those not over, the earliest first; one more than shown says there are more.
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        const auto found = ctx.messageController.eventsBetween(channelId, now, std::numeric_limits<qint64>::max() / 2,
                                                               reflex::kMaxEventChoices + 1);
        for (size_t i = 0; i < found.size() && i < static_cast<size_t>(reflex::kMaxEventChoices); ++i) listed.append(brief(found[i]));
        answer["more"] = found.size() > static_cast<size_t>(reflex::kMaxEventChoices);
    } else {
        const auto wanted = reflex::detail::idsOf(ids, reflex::kMaxPickedEvents);
        if (!wanted) return r.fail(ErrorCode::InvalidFormat);

        // Each is read once; one from another calendar is told no more than one that is gone.
        for (const quint64 id : *wanted) {
            const auto record = ctx.messageController.event(id);
            if (record && record->info.channelId == channelId) listed.append(brief(record->info));
            else missing.append(QString::number(id));
        }
        answer["missing"] = missing;
    }

    answer["events"] = listed;
    r.ok(answer);
}

void ReflexHandler::handleValueDelete(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = idFrom(r.body["id"]);
    const ReflexEngine::SaveResult done = id ? ctx.reflexes->deleteValue(r.userId, id)
                                             : ReflexEngine::SaveResult{ 0, text(ErrorCode::NotFound), {} };
    if (!done.error.isEmpty()) return r.fail(done.error, done.details);
    r.ok({{"status", "success"}, {"id", QString::number(id)}});
}

void ReflexHandler::handleValueSet(ClientRequest& r) {
    if (!allowed(r, true)) return;
    const uint64_t id = idFrom(r.body["id"]);
    const uint64_t member = r.body["user"].toString().toULongLong();
    const QString error = id ? ctx.reflexes->setValue(r.userId, id, member, r.body) : text(ErrorCode::NotFound);
    if (!error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"id", QString::number(id)}, {"user", QString::number(member)}});
}

} // namespace synapsys::controller
