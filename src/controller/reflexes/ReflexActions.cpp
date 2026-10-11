/**
 * @file ReflexActions.cpp
 * @brief What reflexes do beyond posting and roles: buttons and forms, moderation, the other kinds of channel,
 *        and the triggers that watch for floods, raids and calendar events.
 * @author SashexSRB
 *
 * A post with buttons keeps, beside its message, the definition it was posted
 * with and what set it off, sealed. A press runs the button's steps from that,
 * as whoever pressed, so a reflex changed since still answers its old posts as
 * they were. A form is a wait for answers: the run is put by, the question goes
 * to whoever used it, and their answers bring it back. Everything checks the
 * saver's permissions as it is done, the way a member doing it by hand would be
 * checked, and ends on its own when it is meant to.
 */
#include "ReflexEngine.h"
#include "ReflexRun.h"
#include "ReflexSupport.h"

#include "../handlers/HandlerSupport.h"
#include "../../model/AuditEntry.h"
#include "../../model/Card.h"
#include "../../model/Events.h"
#include "../../model/Forum.h"
#include "../../model/Lists.h"
#include "../../model/Message.h"
#include "../../model/Post.h"
#include "../../model/Role.h"
#include "../../model/ServerContext.h"
#include "../../model/Thread.h"
#include "../../network/SecureProtocol.h"
#include "../../utils/CoreUtils.h"
#include "../../utils/NCCrypt.h"

#include <QJsonDocument>
#include <QRegularExpression>
#include <QRunnable>
#include <QTimeZone>

#include <algorithm>
#include <mutex>

namespace synapsys::controller {

    using namespace synapsys::model;
    using namespace synapsys::controller::reflexes::detail;
    using services::MessageDatabase;
    using Rows = services::MessageDatabase::ReflexRows;

    namespace {
        QJsonArray pathOf(const QVector<int>& position) {
            QJsonArray out;
            for (int i : position) out.append(i);
            return out;
        }

        /** @return The step a path names: an index in each list, and the branch of each If on the way. */
        const rx::Step* stepAt(const std::vector<rx::Step>& steps, const QJsonArray& path, int at = 0) {
            if (at >= path.size()) return nullptr;
            const int i = path.at(at).toInt(-1);
            if (i < 0 || i >= static_cast<int>(steps.size())) return nullptr;
            const rx::Step& step = steps[static_cast<size_t>(i)];
            if (at + 1 == path.size()) return &step;
            const int branch = path.at(at + 1).toInt(-1);
            if (step.kind != rx::StepKind::If || (branch != 0 && branch != 1)) return nullptr;
            return stepAt(branch == 0 ? step.then : step.otherwise, path, at + 2);
        }

        /** @return Text sealed with a channel's key, as every word in a channel is; empty when it can't be. */
        QString sealFor(ServerContext& ctx, uint64_t channelId, const QString& text) {
            try {
                return QString::fromStdString(NCCrypt(ctx.messageController.channelKey(channelId)).msgEncrypt(text.toStdString()));
            } catch (const std::exception&) {
                return {};
            }
        }

        QString unsealFor(ServerContext& ctx, uint64_t channelId, const QString& sealed) {
            try {
                return QString::fromStdString(NCCrypt(ctx.messageController.channelKey(channelId)).msgDecrypt(sealed.toStdString()));
            } catch (const std::exception&) {
                return {};
            }
        }

        QString compact(const QJsonObject& o) { return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)); }

        /** @return Whether a channel is one of the server's own, at the top, of a kind: not a thread. */
        bool topOfType(ServerContext& ctx, uint64_t channel, ChannelType type) {
            return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
                && ctx.messageController.channelType(channel) == type;
        }

        /** @return The chat channels at the top, for a step that names none. */
        QVector<quint64> chatChannels(ServerContext& ctx) {
            QVector<quint64> out;
            for (uint64_t id : ctx.messageController.allChannels())
                if (ctx.messageController.parentOf(id) == 0 && takesChat(ctx.messageController.channelType(id))) out.append(id);
            return out;
        }

        /** @return How many people and roles a message pings. */
        int mentionsIn(const QString& plain) {
            static const QRegularExpression mention(QStringLiteral("<@([0-9]{1,20}|everyone|here)>|<@&[0-9]{1,20}>"));
            int n = 0;
            for (auto it = mention.globalMatch(plain); it.hasNext(); it.next()) ++n;
            return n;
        }

        bool hasLink(const QString& plain) {
            static const QRegularExpression link(QStringLiteral("(https?://|\\bwww\\.)\\S"), QRegularExpression::CaseInsensitiveOption);
            return link.match(plain).hasMatch();
        }

        /** @return People as one value: their names in words, their mentions when the step pings. */
        rx::Value peopleValue(ServerContext& ctx, const QVector<uint64_t>& ids) {
            QStringList names, mentions;
            for (uint64_t id : ids) {
                const User u = ctx.userDatabase.getUserAnyStatus(id);
                if (u.userId() == 0) continue;
                names << shownName(u);
                mentions << QStringLiteral("<@%1>").arg(id);
            }
            return rx::Value{ names.join(QStringLiteral(", ")), mentions.join(QLatin1Char(' ')), {}, static_cast<qint64>(names.size()), {} };
        }

        /** @return A form's answers as values: each by its place, and all of them as lines. */
        rx::Values formValues(const QJsonObject& form, const QJsonArray& answers) {
            const QJsonArray questions = form.value("questions").toArray();
            QHash<int, QString> given;
            for (const QJsonValue& v : answers) {
                const QJsonObject a = v.toObject();
                const int q = a.value("q").toInt(-1);
                const QJsonObject question = questions.at(q).toObject();

                QString text;
                if (a.contains("text")) {
                    text = a.value("text").toString().simplified();
                } else if (a.contains("picks")) {
                    QStringList picked;
                    const QJsonArray choices = question.value("choices").toArray();
                    for (const QJsonValue& p : a.value("picks").toArray()) picked << choices.at(p.toInt()).toString();
                    text = picked.join(QStringLiteral(", "));
                } else if (a.contains("number")) {
                    text = QString::number(a.value("number").toDouble(), 'g', 15);
                } else if (a.contains("date")) {
                    text = a.value("date").toString();
                } else if (a.contains("scale")) {
                    text = QString::number(a.value("scale").toInt());
                }
                given.insert(q, text);
            }

            rx::Values out;
            QStringList lines;
            for (int q = 0; q < questions.size(); ++q) {
                const QString answer = given.value(q);
                out.insert(QStringLiteral("form.%1").arg(q + 1), rx::Value{ answer, {}, {}, {}, {} });
                lines << QStringLiteral("%1: %2").arg(questions.at(q).toObject().value("label").toString(),
                                                      answer.isEmpty() ? QStringLiteral("–") : answer);
            }
            rx::Value all{ lines.join(QLatin1Char('\n')), {}, {}, {}, {} };
            out.insert(QStringLiteral("form.answers"), all);
            return out;
        }
    }

    // --- A run's account, its failures, and a reason to pause ---

    void ReflexEngine::noteRun(Run& r, const char* what, const QJsonObject& args, const QString& text, bool ok) {
        if (!r.dry) return;
        QJsonObject line{ {"where", "step"}, {"step", pathOf(r.position)}, {"what", what}, {"args", args}, {"ok", ok} };
        if (!text.isNull()) line["text"] = text;
        r.report.append(line);
    }

    ReflexEngine::Flow ReflexEngine::failRun(Run& r, const QString& reason, const QJsonObject& args) {
        r.failed = true;
        r.failReason = reason;
        r.failArgs = args;
        r.failStep = pathOf(r.position);
        QJsonObject shown = args;
        shown["reason"] = reason;
        noteRun(r, "fail", shown, QString(), false);
        return Flow::Go;
    }

    ReflexEngine::Flow ReflexEngine::haltRun(Run& r, const QString& reason, const QJsonObject& args) {
        if (r.dry) return failRun(r, reason, args);
        r.failReason = reason;
        r.failArgs = args;
        r.failStep = pathOf(r.position);
        pause(r.id, reason, args, 0);
        return Flow::Stop;
    }

    // --- Posts with a look: a card, buttons ---

    bool ReflexEngine::postLook(Run& r, const rx::Step& step, uint64_t channelId, const QString& text, bool answer) {
        // Words filled now; a part that comes out empty is left out.
        const auto filled = [&](const QString& tmpl) {
            if (tmpl.isEmpty()) return QString();
            return renderFor(tmpl, r, false).value_or(QString());
        };
        QJsonObject words{ {"style", step.card ? QStringLiteral("card") : QStringLiteral("plain")}, {"text", text} };
        if (step.card) {
            words["title"] = filled(step.title);
            QJsonArray fields;
            for (const rx::CardField& f : step.fields) {
                const QString value = filled(f.value);
                fields.append(QJsonObject{ {"name", f.name}, {"value", value.isEmpty() ? QStringLiteral("–") : value} });
            }
            words["fields"] = fields;
            words["footer"] = filled(step.footer);
            words["color"] = step.color;

            // A bar for a number out of another, both as they are now.
            if (!step.progressValue.isEmpty()) {
                const auto number = [&](const QString& keyOrNumber) -> std::optional<qint64> {
                    bool ok = false;
                    const qint64 n = keyOrNumber.toLongLong(&ok);
                    if (ok) return n;
                    fillSaved(keyOrNumber, r);
                    const rx::Value v = r.values.value(keyOrNumber);
                    if (v.number) return *v.number;
                    const qint64 parsed = v.text.toLongLong(&ok);
                    return ok ? std::optional<qint64>(parsed) : std::nullopt;
                };

                const auto value = number(step.progressValue);
                const auto max = number(step.progressMax);
                if (value && max && *max > 0)
                    words["progress"] = QJsonObject{ {"value", static_cast<double>(std::clamp<qint64>(*value, 0, *max))},
                                                     {"max", static_cast<double>(*max)} };
            }
        }

        // A dropdown: its roles by id, named by each client as it names roles; who may pick it.
        if (step.menu) {
            QJsonArray roles, who;
            for (quint64 role : step.menu->roles) roles.append(QString::number(role));
            for (quint64 role : step.menu->who) who.append(QString::number(role));
            words["menu"] = QJsonObject{ {"placeholder", step.menu->placeholder}, {"multiple", step.menu->multiple},
                                         {"roles", roles}, {"who", who} };
        }

        if (!step.buttons.empty()) {
            QJsonArray buttons;
            for (const rx::Button& b : step.buttons) {
                QJsonArray roles;
                for (quint64 role : b.roles) roles.append(QString::number(role));
                buttons.append(QJsonObject{ {"label", b.label}, {"style", b.style}, {"roles", roles}, {"again", b.again} });
            }
            words["buttons"] = buttons;
        }

        // Plain words without buttons or a dropdown are an ordinary message; anything more is the reflex's own kind.
        const bool plain = !step.card && step.buttons.empty() && !step.menu;
        const QString sealed = sealFor(ctx_, channelId, plain ? text : compact(words));
        if (sealed.isEmpty() || !isAcceptableChatContent(sealed)) return false;
        QString sealedArgs;
        if (answer && !r.event.invocationArgs.isEmpty()) sealedArgs = sealFor(ctx_, channelId, r.event.invocationArgs);

        Message msg(r.persona, sealed, QString::number(channelId));
        msg.setUserId(Message::kReflexAuthorId);
        msg.setReflex(QString::number(r.id), r.persona, r.picture);
        if (!plain) msg.setKind(QStringLiteral("rcard"), QString());
        if (answer && rx::isUsed(r.event.trigger))
            msg.setInvocation(r.event.actorId, r.event.trigger == rx::Trigger::Command ? QStringLiteral("command") : QStringLiteral("action"),
                              r.event.invocationName, sealedArgs);
        uint64_t made = 0;
        if (!ctx_.messageController.handleClientMessage(msg, {}, &made)) return false;
        recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, channelId),
                    QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(channelId)} });

        // What a press needs, kept beside the post: the steps as they were, where the post is, what set it off.
        if ((!step.buttons.empty() || step.menu) && made != 0) {
            const QJsonObject data{ {"channel", QString::number(channelId)}, {"definition", rx::toJson(r.def)},
                                    {"path", pathOf(r.position)}, {"event", r.event.toJson()} };
            ctx_.messageController.reflexStore().saveReflexRow(Rows::Posts, MessageDatabase::ReflexRow{ made, r.id, nowMs(), sealRow(data, made) });
        }
        return true;
    }

    void ReflexEngine::pushPostState(uint64_t channelId, uint64_t messageId, const QJsonObject& state) {
        ctx_.messageController.broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)},
                                                               {"messageId", QString::number(messageId)}, {"card", state} },
                                                  MAGIC_REFLEX_POST_UPDATE, channelId);
    }

    QHash<uint64_t, QJsonObject> ReflexEngine::postStates(const std::vector<uint64_t>& messageIds) const {
        QHash<uint64_t, QJsonObject> out;
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRowsById(Rows::Posts, messageIds)) {
            const QJsonObject data = openRow(row.data, row.id);
            if (data.contains("decided")) out.insert(row.id, QJsonObject{ {"decided", data.value("decided")} });
        }
        return out;
    }

    // --- Presses ---

    ReflexEngine::UseResult ReflexEngine::press(uint64_t userId, uint64_t messageId, int button) {
        UseResult result;
        const auto refuse = [&](const char* why) {
            result.error = QString::fromLatin1(why);
            return result;
        };

        // A post still there: one deleted takes its buttons with it.
        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Posts, messageId);
        const auto message = row ? ctx_.messageController.message(messageId) : std::nullopt;
        if (!row || !message || message->deleted()) return refuse("NOT_FOUND");
        const QJsonObject posted = openRow(row->data, messageId);
        const uint64_t channel = posted.value("channel").toString().toULongLong();

        // Only on a post they see, where they may act now: rules agreed to, not timed out, not locked out.
        if (channel == 0 || !ctx_.messageController.channelExists(channel)
            || !hasPermission(channelPermissions(ctx_, userId, QString::number(channel)), ViewChannel))
            return refuse("NOT_FOUND");
        if (ctx_.messageController.mustAgreeToRules(userId)) return refuse("RULES_NOT_AGREED");
        if (const QString held = interactionRefusal(ctx_, userId, QString::number(channel)); !held.isEmpty()) {
            result.error = held;
            return result;
        }

        // The button as it was posted, and whether they hold a role it asks for.
        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(posted.value("definition").toObject(), error, where, &catalog);
        const rx::Step* post = def ? stepAt(def->steps, posted.value("path").toArray()) : nullptr;
        if (!post || button < 0 || button >= static_cast<int>(post->buttons.size())) return refuse("NOT_FOUND");
        const rx::Button& b = post->buttons[static_cast<size_t>(button)];
        if (!b.roles.isEmpty() && !ctx_.roles.isOwner(userId) && !hasPermission(ctx_.roles.serverPermissions(userId), Administrator)) {
            const QVector<quint64> held = ctx_.roles.rolesOf(userId);
            bool may = false;
            for (quint64 role : b.roles) may = may || held.contains(role);
            if (!may) return refuse("FORBIDDEN");
        }

        // Decided once, by the first press that decides; each presser at most every few seconds; and only
        // then the reflex's budget, so presses refused cost it nothing. The row is read again under the
        // lock: what another press decided a moment ago counts.
        const User presser = ctx_.userDatabase.getUserAnyStatus(userId);
        QJsonObject data;
        bool decided = false;
        {
            std::lock_guard lock(pressMutex_);
            const qint64 now = nowMs();
            const auto current = store.reflexRow(Rows::Posts, messageId);
            if (!current) return refuse("NOT_FOUND");
            data = openRow(current->data, messageId);
            if (data.contains("decided")) return refuse("DECIDED");

            const QPair<uint64_t, uint64_t> key{ messageId, userId };
            if (const qint64 last = lastPress_.value(key, 0); last != 0 && now - last < 3000) {
                result.error = QStringLiteral("COOLDOWN");
                result.retryAfterSeconds = 3;
                return result;
            }
            if (const UseResult admitted = admit(row->owner, userId, true); !admitted.error.isEmpty()) return admitted;

            lastPress_.insert(key, now);
            if (lastPress_.size() > 4096)
                for (auto it = lastPress_.begin(); it != lastPress_.end();) it = now - it.value() >= 3000 ? lastPress_.erase(it) : std::next(it);

            if (!b.again) {
                data["decided"] = QJsonObject{ {"by", QString::number(userId)}, {"button", button}, {"at", static_cast<double>(now)} };
                store.saveReflexRow(Rows::Posts, MessageDatabase::ReflexRow{ current->id, current->owner, current->at, sealRow(data, current->id) });
                decided = true;
            }

            // Queued while still under the lock, so a post is never decided with nothing run for it.
            Event e = Event::fromJson(data.value("event").toObject());
            e.actorId = userId;
            e.actorUsername = presser.username();
            e.actorDisplay = presser.displayName();
            e.pressed = true;
            e.postChannelId = channel;
            e.postMessageId = messageId;
            ++queued_;
            pool_.start(QRunnable::create([this, messageId, button, e] {
                --queued_;
                if (!stopping_) runPress(messageId, button, e);
            }));
        }
        if (decided) pushPostState(channel, messageId, QJsonObject{ {"decided", data.value("decided")} });
        recordAudit(ctx_, userId, audit::ReflexPress, AuditTarget::Channel, auditPlaceOf(ctx_, channel),
                    QJsonObject{ {"reflex", reflexDetail(row->owner, def->name)}, {"button", b.label} });
        return result;
    }

    ReflexEngine::UseResult ReflexEngine::pick(uint64_t userId, uint64_t messageId, const QVector<quint64>& roles) {
        UseResult result;
        const auto refuse = [&](const char* why) {
            result.error = QString::fromLatin1(why);
            return result;
        };

        // A post still there, seen where they may act now, as for a press.
        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Posts, messageId);
        const auto message = row ? ctx_.messageController.message(messageId) : std::nullopt;
        if (!row || !message || message->deleted()) return refuse("NOT_FOUND");
        const QJsonObject posted = openRow(row->data, messageId);
        const uint64_t channel = posted.value("channel").toString().toULongLong();
        if (channel == 0 || !ctx_.messageController.channelExists(channel)
            || !hasPermission(channelPermissions(ctx_, userId, QString::number(channel)), ViewChannel))
            return refuse("NOT_FOUND");
        if (ctx_.messageController.mustAgreeToRules(userId)) return refuse("RULES_NOT_AGREED");
        if (const QString held = interactionRefusal(ctx_, userId, QString::number(channel)); !held.isEmpty()) {
            result.error = held;
            return result;
        }

        // The dropdown as it was posted, and whether they may pick from it.
        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(posted.value("definition").toObject(), error, where, &catalog);
        const rx::Step* post = def ? stepAt(def->steps, posted.value("path").toArray()) : nullptr;
        if (!post || !post->menu) return refuse("NOT_FOUND");
        const rx::Menu& menu = *post->menu;
        const QVector<quint64> heldRoles = ctx_.roles.rolesOf(userId);
        if (!menu.who.isEmpty() && !menu.who.contains(kEveryoneRoleId) && !ctx_.roles.isOwner(userId)
            && !hasPermission(ctx_.roles.serverPermissions(userId), Administrator)) {
            bool may = false;
            for (quint64 role : menu.who) may = may || heldRoles.contains(role);
            if (!may) return refuse("FORBIDDEN");
        }

        // Only its roles, each once; one at most when it offers one at a time.
        QVector<quint64> wanted;
        for (quint64 role : roles) {
            if (!menu.roles.contains(role)) return refuse("INVALID_FORMAT");
            if (!wanted.contains(role)) wanted.append(role);
        }
        if (!menu.multiple && wanted.size() > 1) return refuse("INVALID_FORMAT");

        // What changes: one at a time, picking none keeps what they hold; the rest of its roles go either way.
        std::vector<rx::Step> steps;
        const bool keep = !menu.multiple && wanted.isEmpty();
        for (quint64 role : menu.roles) {
            const bool has = heldRoles.contains(role);
            const bool wants = keep ? has : wanted.contains(role);
            if (has == wants) continue;
            rx::Step step;
            step.kind = wants ? rx::StepKind::GiveRole : rx::StepKind::TakeRole;
            step.role = role;
            step.target = QStringLiteral("user");
            steps.push_back(step);
        }
        if (steps.empty()) return result;

        // Each picker at most every few seconds, then the reflex's budget, as for a press.
        {
            std::lock_guard lock(pressMutex_);
            const qint64 now = nowMs();
            const QPair<uint64_t, uint64_t> key{ messageId, userId };
            if (const qint64 last = lastPress_.value(key, 0); last != 0 && now - last < 3000) {
                result.error = QStringLiteral("COOLDOWN");
                result.retryAfterSeconds = 3;
                return result;
            }
            if (const UseResult admitted = admit(row->owner, userId, true); !admitted.error.isEmpty()) return admitted;
            lastPress_.insert(key, now);
        }

        const User picker = ctx_.userDatabase.getUserAnyStatus(userId);
        Event e = Event::fromJson(posted.value("event").toObject());
        e.actorId = userId;
        e.actorUsername = picker.username();
        e.actorDisplay = picker.displayName();
        e.pressed = true;
        e.postChannelId = channel;
        e.postMessageId = messageId;
        ++queued_;
        pool_.start(QRunnable::create([this, messageId, steps, e] {
            --queued_;
            if (!stopping_) runPick(messageId, steps, e);
        }));
        return result;
    }

    void ReflexEngine::runPick(uint64_t messageId, std::vector<rx::Step> steps, Event event) {
        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Posts, messageId);
        if (!row) return;
        const QJsonObject data = openRow(row->data, messageId);

        Run r;
        r.id = row->owner;
        r.runId = generateSnowflake();
        r.startedMs = nowMs();
        r.event = event;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(r.id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled) return;
            r.saver = it->rec.saver;
            r.persona = it->personaName;
            r.picture = it->pictureHash;
        }

        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(data.value("definition").toObject(), error, where, &catalog);
        if (!def) return;
        r.def = *def;
        r.reflexJson = reflexDetail(r.id, r.def.name);

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(r.id, refusal, args, 0);
            return;
        }

        // The role steps the pick comes to, as the saver may take them now.
        r.values = valuesFor(r.event);
        r.position = { -1 };
        const Flow flow = runList(steps, r, 1, {});
        recordRun(r, flow == Flow::Stop || r.failed ? QStringLiteral("failed") : QStringLiteral("done"));
    }

    void ReflexEngine::runPress(uint64_t messageId, int button, Event event) {
        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Posts, messageId);
        if (!row) return;
        QJsonObject data = openRow(row->data, messageId);

        Run r;
        r.id = row->owner;
        r.runId = generateSnowflake();
        r.startedMs = nowMs();
        r.event = event;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(r.id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled) return;
            r.saver = it->rec.saver;
            r.persona = it->personaName;
            r.picture = it->pictureHash;
        }

        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(data.value("definition").toObject(), error, where, &catalog);
        const rx::Step* post = def ? stepAt(def->steps, data.value("path").toArray()) : nullptr;
        if (!post || button >= static_cast<int>(post->buttons.size())) return;
        r.def = *def;
        r.reflexJson = reflexDetail(r.id, r.def.name);

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(r.id, refusal, args, 0);
            return;
        }

        r.values = valuesFor(r.event);
        r.position = { -1 };
        const Flow flow = runList(post->buttons[static_cast<size_t>(button)].steps, r, 1, {});
        recordRun(r, flow == Flow::Stop || r.failed ? QStringLiteral("failed") : QStringLiteral("done"));

        // What a mark step said of the decision, under the post for everyone.
        if (r.marked) {
            std::lock_guard lock(pressMutex_);
            const auto now = store.reflexRow(Rows::Posts, messageId);
            if (!now) return;
            data = openRow(now->data, messageId);
            QJsonObject decided = data.value("decided").toObject();
            if (decided.isEmpty()) decided = QJsonObject{ {"by", QString::number(event.actorId)}, {"at", static_cast<double>(nowMs())} };
            decided["note"] = sealFor(ctx_, event.postChannelId, r.markNote);
            data["decided"] = decided;
            store.saveReflexRow(Rows::Posts, MessageDatabase::ReflexRow{ now->id, now->owner, now->at, sealRow(data, now->id) });
            pushPostState(event.postChannelId, messageId, QJsonObject{ {"decided", decided} });
        }
    }

    // --- Forms ---

    QString ReflexEngine::answerForm(uint64_t userId, uint64_t runId, const QJsonArray& answers) { return form(userId, runId, answers); }

    QString ReflexEngine::cancelForm(uint64_t userId, uint64_t runId) { return form(userId, runId, std::nullopt); }

    QString ReflexEngine::form(uint64_t userId, uint64_t runId, const std::optional<QJsonArray>& answers) {
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Waiting, runId);
        if (!row) return QStringLiteral("NOT_FOUND");
        const QJsonObject data = openRow(row->data, runId);
        if (!data.contains("form") || data.value("asked").toString().toULongLong() != userId) return QStringLiteral("NOT_FOUND");

        // Nothing runs while every reflex is paused: answers now would only be thrown away.
        if (pausedAll_) return QStringLiteral("PAUSED");

        // Answers that fit the form: its own words plain here, each within its length; the rest as any form checks them.
        std::optional<rx::Values> values;
        if (answers) {
            const QJsonObject form = data.value("form").toObject();
            cards::FormSpec spec;
            for (const QJsonValue& v : form.value("questions").toArray()) {
                const QJsonObject q = v.toObject();
                cards::Question question;
                question.type = cards::questionTypeFrom(q.value("type").toString(), nullptr);
                question.required = q.value("required").toBool();
                question.choices = static_cast<int>(q.value("choices").toArray().size());
                spec.questions.append(question);
            }

            // Their own words only need to fit here: the check below sees a stand-in for each.
            QJsonArray shaped;
            for (const QJsonValue& v : *answers) {
                QJsonObject a = v.toObject();
                if (a.contains("text")) {
                    const int q = a.value("q").toInt(-1);
                    const bool shortAnswer = q >= 0 && q < spec.questions.size() && spec.questions[q].type == cards::QuestionType::Short;
                    const QString text = a.value("text").toString();
                    if (!a.value("text").isString() || text.trimmed().isEmpty()
                        || text.size() > (shortAnswer ? cards::kMaxShortAnswerChars : cards::kMaxParagraphChars))
                        return QStringLiteral("ANSWER_TOO_LONG");
                    a["text"] = QStringLiteral("ok.");
                }
                shaped.append(a);
            }

            QString why;
            if (!cards::checkResponse(spec, shaped, &why)) return why;
            values = formValues(form, *answers);
        }

        // Theirs to answer once: whoever takes it from the waiting first carries it on.
        {
            std::shared_lock lock(mutex_);
            if (!waiting_.contains(runId)) return QStringLiteral("NOT_FOUND");
        }
        ctx_.services.scheduler.cancel(QStringLiteral("reflex-run:") + QString::number(runId));
        ++queued_;
        pool_.start(QRunnable::create([this, runId, values] {
            --queued_;
            if (!stopping_) resume(runId, values ? values : std::optional<rx::Values>());
        }));
        return {};
    }

    // --- The steps added with buttons and forms ---

    ReflexEngine::Flow ReflexEngine::runMore(const rx::Step& step, Run& r, int depth) {
        Q_UNUSED(depth);
        const QJsonObject none;

        // As the saver may do it in a channel now; a lost permission pauses the reflex.
        const auto mayIn = [&](uint64_t channel, Permission permission) -> std::optional<Flow> {
            const QJsonObject where{ {"channel", QString::number(channel)} };
            if (!ctx_.messageController.channelExists(channel)) return haltRun(r, QStringLiteral("CHANNEL_GONE"), where);
            const quint64 perms = channelPermissions(ctx_, r.saver, QString::number(channel));
            if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, permission)) {
                // A lock that keeps the saver out for now fails this run only, as it does a post.
                if (ctx_.roles.lockedOut(r.saver, ctx_.messageController.permissionsFrom(channel)))
                    return failRun(r, QStringLiteral("CHANNEL_LOCKED"), where);
                QJsonObject args = where;
                args["permission"] = permissionKey(permission);
                return haltRun(r, QStringLiteral("SAVER_LOST"), args);
            }
            return std::nullopt;
        };
        const auto filled = [&](const QString& tmpl) { return tmpl.isEmpty() ? QString() : renderFor(tmpl, r, false).value_or(QString()); };

        switch (step.kind) {
            case rx::StepKind::Mark: {
                const QString note = filled(step.text).left(rx::kMaxMarkText);
                noteRun(r, "mark", none, note);
                r.markNote = note;
                r.marked = true;
                return Flow::Go;
            }

            case rx::StepKind::AskForm: {
                const uint64_t whom = r.event.actorId;
                const int questions = static_cast<int>(step.form.value("questions").toArray().size());
                if (r.dry) {
                    noteRun(r, "ask_form", QJsonObject{ {"questions", questions} }, step.form.value("title").toString());
                    const rx::Values pretend = formValues(step.form, QJsonArray());
                    for (auto it = pretend.constBegin(); it != pretend.constEnd(); ++it) {
                        r.event.extra.insert(it.key(), it.value());
                        r.values.insert(it.key(), it.value());
                    }
                    return Flow::Go;
                }

                if (whom == 0) return failRun(r, QStringLiteral("NO_MEMBER"));

                // A reflex keeps only so many runs waiting at once.
                {
                    std::shared_lock lock(mutex_);
                    int waitingHere = 0;
                    for (const Waiting& w : waiting_) waitingHere += w.reflex == r.id ? 1 : 0;
                    if (waitingHere >= rx::kMaxWaitingRuns) {
                        lock.unlock();
                        return failRun(r, QStringLiteral("TOO_MANY_WAITING"));
                    }
                }

                // Put by as a wait is, with the form and whom it asks; an hour to answer.
                r.dueMs = nowMs() + static_cast<qint64>(rx::kFormWaitSeconds) * 1000;
                r.waitStep = pathOf(r.position);
                const QJsonObject data{ {"definition", rx::toJson(r.def)}, {"event", r.event.toJson()}, {"position", pathOf(r.position)},
                                        {"taken", r.taken}, {"startedMs", static_cast<double>(r.startedMs)}, {"form", step.form},
                                        {"asked", QString::number(whom)} };
                ctx_.messageController.reflexStore().saveReflexRow(Rows::Waiting,
                                                                   MessageDatabase::ReflexRow{ r.runId, r.id, r.dueMs, sealRow(data, r.runId) });
                {
                    std::unique_lock lock(mutex_);
                    waiting_.insert(r.runId, Waiting{ r.id, r.dueMs });
                }
                armRun(r.runId, r.dueMs);
                sendToUser(ctx_, whom, MAGIC_REFLEX_FORM,
                           QJsonObject{ {"runId", QString::number(r.runId)},
                                        {"reflex", QJsonObject{ {"id", QString::number(r.id)}, {"name", r.persona}, {"picture", r.picture} }},
                                        {"form", step.form}, {"until", static_cast<double>(r.dueMs)} });
                return Flow::Waited;
            }

            case rx::StepKind::SlowMode: {
                // Channels named must all be the saver's to manage; "every chat channel" is every one of those they manage.
                QVector<quint64> channels = step.channels;
                if (channels.isEmpty()) {
                    for (quint64 channel : chatChannels(ctx_)) {
                        const quint64 perms = channelPermissions(ctx_, r.saver, QString::number(channel));
                        if (hasPermission(perms, ViewChannel) && hasPermission(perms, ManageChannels)) channels.append(channel);
                    }
                }
                for (quint64 channel : channels)
                    if (const auto stop = mayIn(channel, ManageChannels)) return *stop;
                if (r.dry) {
                    noteRun(r, "slow_mode", QJsonObject{ {"seconds", step.seconds}, {"minutes", step.minutes},
                                                         {"channels", static_cast<int>(channels.size())} });
                    return Flow::Go;
                }

                for (quint64 channel : channels) {
                    const int was = ctx_.roles.moderation(channel).slowSeconds;
                    if (was == step.seconds) continue;
                    if (const QString result = ctx_.roles.setSlowMode(channel, step.seconds); !result.isEmpty())
                        return failRun(r, result, QJsonObject{ {"channel", QString::number(channel)} });
                    recordAudit(ctx_, r.saver, audit::ChannelSlowMode, AuditTarget::Channel, channel,
                                QJsonObject{ {"name", ctx_.messageController.itemName(channel, false)}, {"from", was}, {"to", step.seconds},
                                             {"reflex", r.reflexJson} });

                    // Back to what it was when the time is up, unless someone has changed it since. What a reflex
                    // set a moment ago and would put back counts as never set: this one puts back what was before it.
                    int before = was;
                    auto& undoRows = ctx_.messageController.reflexStore();
                    for (const MessageDatabase::ReflexRow& pending : undoRows.reflexRows(Rows::Undo)) {
                        const QJsonObject earlier = openRow(pending.data, pending.id);
                        if (earlier.value("kind").toString() != QLatin1String("slow") || earlier.value("channel").toString().toULongLong() != channel
                            || earlier.value("set").toInt() != was)
                            continue;
                        before = earlier.value("was").toInt();
                        ctx_.services.scheduler.cancel(QStringLiteral("reflex-undo:") + QString::number(pending.id));
                        undoRows.removeReflexRow(Rows::Undo, pending.id);
                    }

                    if (step.seconds > 0 && step.minutes > 0) {
                        const uint64_t rowId = generateSnowflake();
                        const qint64 due = nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
                        const QJsonObject data{ {"kind", "slow"}, {"channel", QString::number(channel)}, {"was", before}, {"set", step.seconds},
                                                {"reflex", QString::number(r.id)} };
                        ctx_.messageController.reflexStore().saveReflexRow(Rows::Undo,
                                                                           MessageDatabase::ReflexRow{ rowId, r.id, due, sealRow(data, rowId) });
                        armUndo(rowId, due);
                    }
                }
                ctx_.messageController.broadcastChannelStructure();
                return Flow::Go;
            }

            case rx::StepKind::Lock: {
                for (quint64 channel : step.channels) {
                    if (const auto stop = mayIn(channel, ManageChannels)) return *stop;
                    if (ctx_.messageController.parentOf(channel) != 0)
                        return failRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(channel)} });
                }
                if (r.dry) {
                    noteRun(r, step.on ? "lock" : "unlock", QJsonObject{ {"minutes", step.minutes},
                                                                         {"channels", static_cast<int>(step.channels.size())} });
                    return Flow::Go;
                }

                for (quint64 channel : step.channels) {
                    const QString name = ctx_.messageController.itemName(channel, false);
                    if (!step.on) {
                        if (const QString result = ctx_.roles.setLock(channel, false, 0, r.saver, {}); !result.isEmpty())
                            return failRun(r, result, QJsonObject{ {"channel", QString::number(channel)} });
                        ctx_.services.scheduler.cancel(QStringLiteral("lock:") + QString::number(channel));
                        recordAudit(ctx_, r.saver, audit::ChannelUnlock, AuditTarget::Channel, channel,
                                    QJsonObject{ {"name", name}, {"reflex", r.reflexJson} });
                        continue;
                    }

                    // A lock already set to last longer, or until lifted by hand, is left as it is.
                    const qint64 until = nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
                    if (const auto held = ctx_.roles.moderation(channel);
                        held.lockActive(nowMs()) && (held.lockUntilMs == 0 || held.lockUntilMs >= until))
                        continue;
                    if (const QString result = ctx_.roles.setLock(channel, true, until, r.saver, step.roles); !result.isEmpty())
                        return failRun(r, result, QJsonObject{ {"channel", QString::number(channel)} });
                    scheduleLockEnd(ctx_, channel, until);

                    QJsonArray exempt;
                    for (quint64 role : step.roles) {
                        const auto found = ctx_.roles.role(role);
                        exempt.append(QJsonObject{ {"id", QString::number(role)}, {"name", found ? found->name : QString()} });
                    }
                    recordAudit(ctx_, r.saver, audit::ChannelLock, AuditTarget::Channel, channel,
                                QJsonObject{ {"name", name}, {"minutes", step.minutes}, {"until", QString::number(until)},
                                             {"exempt", exempt}, {"reflex", r.reflexJson} });
                }
                ctx_.messageController.broadcastChannelStructure();
                return Flow::Go;
            }

            case rx::StepKind::PauseInvites: {
                if (!hasPermission(ctx_.roles.serverPermissions(r.saver), BanMembers))
                    return haltRun(r, QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(BanMembers)} });
                if (r.dry) {
                    noteRun(r, "pause_invites", QJsonObject{ {"minutes", step.minutes} });
                    return Flow::Go;
                }

                if (step.minutes == 0) {
                    ctx_.services.invitePause.resume();
                    ctx_.services.scheduler.cancel(QStringLiteral("invite-pause"));
                    recordAudit(ctx_, r.saver, audit::InviteResume, AuditTarget::None, 0, QJsonObject{ {"reflex", r.reflexJson} });
                } else {
                    // A pause already set to last longer, or until resumed by hand, is left as it is.
                    const qint64 until = nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
                    if (const auto held = ctx_.services.invitePause.state(); held.active(nowMs()) && (held.indefinite || held.untilMs >= until))
                        return Flow::Go;
                    if (const QString result = ctx_.services.invitePause.pause(until, false, r.saver); !result.isEmpty()) return failRun(r, result);
                    scheduleInvitePauseEnd(ctx_, until);
                    recordAudit(ctx_, r.saver, audit::InvitePause, AuditTarget::None, 0,
                                QJsonObject{ {"minutes", step.minutes}, {"until", QString::number(until)}, {"reflex", r.reflexJson} });
                }
                broadcastInvitePause(ctx_);
                return Flow::Go;
            }

            case rx::StepKind::Delete: {
                // The message it is about, or the member's last ones where it happened.
                QVector<QString> ids;
                uint64_t author = 0;
                if (step.what == QLatin1String("message")) {
                    if (r.event.messageId == 0) return failRun(r, QStringLiteral("MESSAGE_NOT_FOUND"));

                    // A test's message is only said to be there: it would be the one.
                    if (r.dry) {
                        noteRun(r, "delete", QJsonObject{ {"count", 1}, {"member", QString::number(r.event.memberId)} });
                        return Flow::Go;
                    }
                    ids.append(QString::number(r.event.messageId));
                    author = ctx_.messageController.getMessageAuthorUserId(ids.first());
                    if (author == 0) return failRun(r, QStringLiteral("MESSAGE_NOT_FOUND"));
                } else {
                    author = subjectOf(step.target, r.event);
                    if (author == 0 || r.event.channelId == 0) return failRun(r, QStringLiteral("NO_MEMBER"));
                    services::SearchIndex::Query query;
                    query.channels = { r.event.channelId };
                    query.authors = { author };
                    query.limit = step.count;
                    const auto found = ctx_.messageController.searchIndex().search(query);
                    if (!found) return failRun(r, QStringLiteral("SERVER_BUSY"));
                    for (uint64_t id : found->ids) ids.append(QString::number(id));
                }

                const QJsonObject args{ {"count", static_cast<int>(ids.size())}, {"member", QString::number(author)} };
                for (const QString& id : ids) {
                    const QString channel = ctx_.messageController.getChannelIdForMessage(id);
                    const quint64 perms = channelPermissions(ctx_, r.saver, channel);
                    const Permission moderates = moderationFor(ctx_.messageController.getMessageKind(id));
                    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, moderates))
                        return haltRun(r, QStringLiteral("SAVER_LOST"),
                                       QJsonObject{ {"permission", permissionKey(moderates)}, {"channel", channel} });
                    if (!mayModerateAuthor(ctx_, r.saver, author)) return failRun(r, QStringLiteral("INSUFFICIENT_RANK"), args);
                }
                if (r.dry) {
                    noteRun(r, "delete", args);
                    return Flow::Go;
                }

                for (const QString& id : ids) {
                    const QString channel = ctx_.messageController.getChannelIdForMessage(id);
                    if (!ctx_.messageController.deleteMessage(id, author, ctx_.state.hardDelete)) continue;
                    const uint64_t place = auditPlaceOf(ctx_, channel.toULongLong());
                    recordAudit(ctx_, r.saver, audit::MessageDelete, AuditTarget::User, author,
                                QJsonObject{ {"inChannel", QJsonObject{ {"id", QString::number(place)},
                                                                        {"name", ctx_.messageController.itemName(place, false)} }},
                                             {"reflex", r.reflexJson} });
                    ctx_.messageController.broadcastMessageDelete(QJsonObject{ {"messageId", id}, {"channelId", channel},
                                                                               {"hard", ctx_.state.hardDelete} });
                }
                return Flow::Go;
            }

            case rx::StepKind::CreateThread: {
                // On the message it is about, or a new one in a channel that holds messages.
                const uint64_t starter = step.channel == 0 ? r.event.messageId : 0;
                const uint64_t channel = step.channel != 0 ? step.channel : r.event.channelId;
                if (const auto stop = mayIn(channel, SendMessages)) return *stop;
                const ChannelType type = ctx_.messageController.channelType(channel);
                if (ctx_.messageController.parentOf(channel) != 0 || !holdsMessages(type) || type == ChannelType::Forum
                    || ((type == ChannelType::Announcements || type == ChannelType::Media) && starter == 0))
                    return failRun(r, QStringLiteral("FORBIDDEN"), QJsonObject{ {"channel", QString::number(channel)} });
                const QString name = cleanName(filled(step.title)).left(rx::kMaxThreadName);
                if (name.isEmpty()) return failRun(r, QStringLiteral("TEXT_EMPTY"));
                if (r.dry) {
                    noteRun(r, "create_thread", QJsonObject{ {"channel", QString::number(channel)} }, name);
                    return Flow::Go;
                }

                Thread made;
                switch (ctx_.messageController.createThread(channel, name, starter, r.saver, &made)) {
                    case MessageDatabase::ThreadStart::NoStarter: return failRun(r, QStringLiteral("MESSAGE_NOT_FOUND"));
                    case MessageDatabase::ThreadStart::Taken:     return failRun(r, QStringLiteral("THREAD_EXISTS"));
                    case MessageDatabase::ThreadStart::Full:      return failRun(r, QStringLiteral("THREAD_LIMIT"));
                    case MessageDatabase::ThreadStart::Done:      break;
                }
                ctx_.messageController.broadcastThread(made, QStringLiteral("created"));

                // Its first message, from the reflex.
                if (!step.text.isEmpty()) {
                    const QString text = filled(step.text);
                    rx::Step plain;
                    if (!text.isEmpty() && !postLook(r, plain, made.id, text, false)) return failRun(r, QStringLiteral("POST_FAILED"));
                }
                return Flow::Go;
            }

            case rx::StepKind::CreatePoll: {
                if (const auto stop = mayIn(step.channel, SendMessages)) return *stop;
                if (!takesChat(ctx_.messageController.channelType(step.channel)) && ctx_.messageController.parentOf(step.channel) == 0)
                    return failRun(r, QStringLiteral("FORBIDDEN"), QJsonObject{ {"channel", QString::number(step.channel)} });
                cards::PollText words;
                words.question = filled(step.title).left(cards::kMaxQuestionChars);
                for (const QString& choice : step.choices) {
                    const QString option = filled(choice).left(cards::kMaxOptionChars);
                    words.options << (option.isEmpty() ? QStringLiteral("–") : option);
                }
                if (words.question.trimmed().isEmpty()) return failRun(r, QStringLiteral("TEXT_EMPTY"));
                if (r.dry) {
                    noteRun(r, "create_poll", QJsonObject{ {"channel", QString::number(step.channel)} }, words.question);
                    return Flow::Go;
                }

                const QString sealed = sealFor(ctx_, step.channel, compact(words.toJson()));
                if (sealed.isEmpty() || !isAcceptableChatContent(sealed)) return failRun(r, QStringLiteral("POST_FAILED"));
                Message card(r.persona, sealed, QString::number(step.channel));
                card.setUserId(Message::kReflexAuthorId);
                card.setReflex(QString::number(r.id), r.persona, r.picture);
                card.setKind(cards::kPoll, QString());
                cards::PollSpec spec;
                spec.options = static_cast<int>(words.options.size());
                spec.multiple = step.on;
                const QDateTime closesAt = step.duration > 0 ? QDateTime::currentDateTimeUtc().addSecs(step.duration) : QDateTime();
                ctx_.messageController.createCard(card, spec.toJson(), closesAt);
                recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, step.channel),
                            QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(step.channel)}, {"made", "poll"} });
                return Flow::Go;
            }

            case rx::StepKind::CreateEvent: {
                if (!topOfType(ctx_, step.channel, ChannelType::Calendar))
                    return haltRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(step.channel)} });
                if (const auto stop = mayIn(step.channel, CreateEvents)) return *stop;
                const QString title = filled(step.title).left(events::kMaxTitleChars);
                if (title.trimmed().isEmpty()) return failRun(r, QStringLiteral("TEXT_EMPTY"));
                if (r.dry) {
                    noteRun(r, "create_event", QJsonObject{ {"channel", QString::number(step.channel)}, {"minutes", step.minutes} }, title);
                    return Flow::Go;
                }

                // From the next whole minute on, in UTC, for as long as the step says.
                const qint64 start = (nowMs() / 60000 + 1 + step.minutes) * 60000;
                MessageDatabase::EventRecord record;
                record.info.title = sealFor(ctx_, step.channel, title);
                record.content = sealFor(ctx_, step.channel, compact(events::EventText{}.toJson()));
                record.info.startMs = start;
                record.info.endMs = start + static_cast<qint64>(step.duration) * 60000;
                record.info.zone = QStringLiteral("UTC");
                record.info.channelId = step.channel;
                record.info.organizerId = r.saver;
                record.info.createdAtMs = record.info.updatedAtMs = nowMs();
                if (record.info.title.isEmpty() || record.content.isEmpty()) return failRun(r, QStringLiteral("POST_FAILED"));

                const uint64_t id = ctx_.messageController.createEvent(record);
                if (id == 0) return failRun(r, QStringLiteral("EVENT_LIMIT"));
                record.info.id = id;
                ctx_.messageController.broadcastEvents(step.channel, QStringLiteral("event"), QJsonObject{ {"event", record.info.toJson()} });
                recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, step.channel,
                            QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(step.channel)}, {"made", "event"} });
                eventsChanged();
                return Flow::Go;
            }

            case rx::StepKind::CreateListItem: {
                if (!topOfType(ctx_, step.channel, ChannelType::List))
                    return haltRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(step.channel)} });
                if (const auto stop = mayIn(step.channel, CreateListItems)) return *stop;
                const QString title = filled(step.title).left(lists::kMaxTitleChars);
                const QStringList columns = ctx_.messageController.listColumns(step.channel);
                if (title.trimmed().isEmpty()) return failRun(r, QStringLiteral("TEXT_EMPTY"));
                if (columns.isEmpty()) return failRun(r, QStringLiteral("NOT_FOUND"));
                if (r.dry) {
                    noteRun(r, "create_list_item", QJsonObject{ {"channel", QString::number(step.channel)} }, title);
                    return Flow::Go;
                }

                lists::ItemInfo item;
                item.column = columns.first();
                item.title = sealFor(ctx_, step.channel, title);
                const QString content = sealFor(ctx_, step.channel, compact(lists::ItemText{}.toJson()));
                uint64_t made = 0;
                if (item.title.isEmpty() || content.isEmpty()
                    || ctx_.messageController.createListItem(step.channel, item, content, r.saver, &made) != MessageController::ListResult::Done)
                    return failRun(r, QStringLiteral("POST_FAILED"));
                recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, step.channel,
                            QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(step.channel)}, {"made", "list_item"} });
                return Flow::Go;
            }

            case rx::StepKind::CreateForumPost: {
                if (!topOfType(ctx_, step.channel, ChannelType::Forum))
                    return haltRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(step.channel)} });
                if (const auto stop = mayIn(step.channel, CreateForumPosts)) return *stop;
                if (const auto settings = ctx_.messageController.forumSettings(step.channel); settings && !settings->tagIds.isEmpty())
                    return failRun(r, QStringLiteral("TAGS_REQUIRED"), QJsonObject{ {"channel", QString::number(step.channel)} });
                const QString title = cleanName(filled(step.title)).left(rx::kMaxThreadName);
                const QString body = filled(step.text);
                if (title.isEmpty() || body.trimmed().isEmpty()) return failRun(r, QStringLiteral("TEXT_EMPTY"));
                if (r.dry) {
                    noteRun(r, "create_forum_post", QJsonObject{ {"channel", QString::number(step.channel)} }, title);
                    return Flow::Go;
                }

                posts::PostText words;
                words.title = title;
                words.body = body;
                const QString sealed = sealFor(ctx_, step.channel, compact(words.toJson()));
                if (sealed.isEmpty() || !isAcceptableChatContent(sealed)) return failRun(r, QStringLiteral("POST_FAILED"));
                Message msg(r.persona, sealed, QString::number(step.channel));
                msg.setUserId(Message::kReflexAuthorId);
                msg.setReflex(QString::number(r.id), r.persona, r.picture);
                msg.setKind(forum::kForum, QString());
                uint64_t made = 0;
                if (ctx_.messageController.createForumPost(msg, {}, {}, title, &made) != MessageController::ForumPostResult::Done)
                    return failRun(r, QStringLiteral("THREAD_LIMIT"));
                recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, step.channel,
                            QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(step.channel)}, {"made", "forum_post"} });
                return Flow::Go;
            }

            default:
                break;
        }
        return failRun(r, QStringLiteral("INVALID_STEP"));
    }

    // --- Floods, mentions, links, join waves ---

    void ReflexEngine::protect(uint64_t id, const Event& message, const QString& plain) {
        std::optional<rx::Definition> def;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) return;
            def = *it->def;
        }
        if (!def->channels.isEmpty() && !def->channels.contains(message.channelId)) return;

        // Moderators are not counted: they are who it calls for.
        if (hasPermission(channelPermissions(ctx_, message.actorId, QString::number(message.channelId)), ManageMessages)) return;

        Event e = message;
        e.trigger = def->trigger;
        int count = 0;

        switch (def->trigger) {
            case rx::Trigger::Flood: {
                // So many of theirs within so long: here, or anywhere; counted once, then counted afresh.
                const QString key = QStringLiteral("%1:%2:%3").arg(id).arg(message.actorId).arg(def->wholeServer ? 0 : message.channelId);
                const qint64 now = nowMs();
                std::lock_guard lock(windowsMutex_);
                std::deque<qint64>& times = floodWindows_[key];
                times.push_back(now);
                while (!times.empty() && now - times.front() > static_cast<qint64>(def->windowSeconds) * 1000) times.pop_front();
                count = static_cast<int>(times.size());
                if (count >= def->count) floodWindows_.remove(key);
                if (floodWindows_.size() > 10000)
                    for (auto it = floodWindows_.begin(); it != floodWindows_.end();)
                        it = it->empty() || now - it->back() > rx::kMaxFloodSeconds * 1000LL ? floodWindows_.erase(it) : std::next(it);
                if (count < def->count) return;
                break;
            }

            case rx::Trigger::Mentions:
                count = mentionsIn(plain);
                if (count <= def->count) return;
                break;

            case rx::Trigger::NewLinks: {
                if (!hasLink(plain)) return;
                const User author = ctx_.userDatabase.getUserAnyStatus(message.actorId);
                if (!author.createdAt().isValid()
                    || author.createdAt().secsTo(QDateTime::currentDateTimeUtc()) >= def->windowSeconds)
                    return;
                break;
            }
            default:
                return;
        }

        if (def->trigger != rx::Trigger::NewLinks)
            e.extra.insert(QStringLiteral("trigger.count"), rx::Value{ QString::number(count), {}, {}, count, {} });
        if (saverSees(id, message.channelId) && admit(id, message.actorId).error.isEmpty()) run(id, e);
    }

    void ReflexEngine::joinWave(const Event& join) {
        QVector<QPair<uint64_t, rx::Definition>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::JoinWave) watching.append({ e.rec.id, *e.def });
        }

        const qint64 now = nowMs();
        for (const auto& [id, def] : watching) {
            QVector<uint64_t> joined;
            {
                std::lock_guard lock(windowsMutex_);
                auto& window = joinWindows_[id];
                window.push_back({ now, join.memberId });
                while (!window.empty() && now - window.front().first > static_cast<qint64>(def.windowSeconds) * 1000) window.pop_front();
                if (static_cast<int>(window.size()) < def.count) continue;
                for (const auto& [at, who] : window) joined.append(who);
                window.clear();
            }

            // Who joined, named: the newest last, at most so many.
            Event e;
            e.trigger = rx::Trigger::JoinWave;
            e.extra.insert(QStringLiteral("trigger.count"), rx::Value{ QString::number(joined.size()), {}, {}, joined.size(), {} });
            e.extra.insert(QStringLiteral("trigger.joined"),
                           peopleValue(ctx_, joined.mid(std::max(0, static_cast<int>(joined.size()) - rx::kMaxJoinedNamed))));
            if (admit(id, 0).error.isEmpty()) queue(id, e);
        }
    }

    // --- Putting back what a step set for a while ---

    void ReflexEngine::forgetNames(uint64_t userId) {
        // The names a set-off kept of them, and the words they wrote; their id alone says nothing.
        const QString id = QString::number(userId);
        const auto scrub = [&](QJsonObject& event) {
            bool changed = false;
            if (event.value("member").toString() == id) {
                event["memberUsername"] = QString();
                event["memberDisplay"] = QString();
                event["messageText"] = QString();
                changed = true;
            }
            if (event.value("actor").toString() == id) {
                event["actorUsername"] = QString();
                event["actorDisplay"] = QString();
                changed = true;
            }
            return changed;
        };

        auto& store = ctx_.messageController.reflexStore();
        for (const MessageDatabase::ReflexRow& row : store.reflexRows(Rows::Runs)) {
            QJsonObject data = QJsonDocument::fromJson(row.data.toUtf8()).object();
            QJsonObject event = openRow(data.value("event").toString(), row.id);
            if (!scrub(event)) continue;
            data["event"] = sealRow(event, row.id);
            store.saveReflexRow(Rows::Runs, MessageDatabase::ReflexRow{ row.id, row.owner, row.at,
                                                                        QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Compact)) });
        }
        for (const Rows where : { Rows::Waiting, Rows::Posts })
            for (const MessageDatabase::ReflexRow& row : store.reflexRows(where)) {
                QJsonObject data = openRow(row.data, row.id);
                QJsonObject event = data.value("event").toObject();
                if (!scrub(event)) continue;
                data["event"] = event;
                store.saveReflexRow(where, MessageDatabase::ReflexRow{ row.id, row.owner, row.at, sealRow(data, row.id) });
            }
    }

    void ReflexEngine::armUndo(uint64_t rowId, qint64 dueMs) {
        ctx_.services.scheduler.at(dueMs, QStringLiteral("reflex-undo:") + QString::number(rowId), [this, rowId] {
            if (stopping_) return;
            pool_.start(QRunnable::create([this, rowId] {
                if (!stopping_) undo(rowId);
            }));
        });
    }

    void ReflexEngine::undo(uint64_t rowId) {
        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Undo, rowId);
        if (!row) return;
        store.removeReflexRow(Rows::Undo, rowId);
        const QJsonObject data = openRow(row->data, rowId);
        if (data.value("kind").toString() != QLatin1String("slow")) return;

        // Only what the step set: someone who changed it since meant it.
        const uint64_t channel = data.value("channel").toString().toULongLong();
        if (!ctx_.messageController.channelExists(channel) || ctx_.roles.moderation(channel).slowSeconds != data.value("set").toInt()) return;
        const int was = data.value("was").toInt();
        if (!ctx_.roles.setSlowMode(channel, was).isEmpty()) return;

        QString name;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(row->owner);
            if (it != entries_.constEnd() && it->def) name = it->def->name;
        }
        recordAudit(ctx_, 0, audit::ChannelSlowMode, AuditTarget::Channel, channel,
                    QJsonObject{ {"name", ctx_.messageController.itemName(channel, false)}, {"from", data.value("set").toInt()}, {"to", was},
                                 {"reflex", reflexDetail(row->owner, name)} });
        ctx_.messageController.broadcastChannelStructure();
    }

    // --- Before a calendar event starts ---

    void ReflexEngine::eventsChanged() {
        // However many changes come at once, one look at the calendars after them.
        if (stopping_ || eventsLookQueued_.exchange(true)) return;
        pool_.start(QRunnable::create([this] {
            eventsLookQueued_ = false;
            if (!stopping_) armEvents();
        }));
    }

    void ReflexEngine::rememberFiredEvents() {
        // The occurrences reminded of before a restart, from the runs that did it: each once, however often the server starts.
        QVector<uint64_t> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.def && e.def->trigger == rx::Trigger::EventSoon) watching.append(e.rec.id);
        }
        QSet<QString> fired;
        for (uint64_t id : watching)
            for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Runs, id, rx::kMaxHistory)) {
                const QJsonObject data = QJsonDocument::fromJson(row.data.toUtf8()).object();
                const Event event = Event::fromJson(openRow(data.value("event").toString(), row.id));
                if (const QString key = event.extra.value(QStringLiteral("event.occurrence")).text; !key.isEmpty()) fired.insert(key);
            }
        std::lock_guard lock(eventsMutex_);
        firedOccurrences_.unite(fired);
    }

    void ReflexEngine::armEvents() {
        // The earliest moment a reflex is due before an occurrence, over the next two days; looked at again in six hours anyway.
        const qint64 now = nowMs();
        qint64 next = now + 6LL * 3600 * 1000;
        QVector<QPair<uint64_t, rx::Definition>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::EventSoon) watching.append({ e.rec.id, *e.def });
        }
        if (watching.isEmpty()) {
            ctx_.services.scheduler.cancel(QStringLiteral("reflex-events"));
            return;
        }

        QVector<quint64> calendars;
        for (uint64_t id : ctx_.messageController.allChannels())
            if (topOfType(ctx_, id, ChannelType::Calendar)) calendars.append(id);
        for (const auto& [id, def] : watching) {
            const qint64 lead = static_cast<qint64>(def.leadMinutes) * 60 * 1000;
            // Only what eventsDue() would run: calendars the saver sees, occurrences not yet begun.
            for (quint64 calendar : def.channels.isEmpty() ? calendars : def.channels) {
                if (!calendars.contains(calendar) || !saverSees(id, calendar)) continue;
                for (const events::EventInfo& info : ctx_.messageController.eventsBetween(calendar, now, now + lead + 2LL * 24 * 3600 * 1000))
                    for (qint64 start : events::occurrences(info, now, now + lead + 2LL * 24 * 3600 * 1000, 50)) {
                        if (start < now) continue;

                        // Made or moved inside its lead time: due now, if not already run for it.
                        const qint64 due = std::max(start - lead, now);
                        if (due == now) {
                            std::lock_guard lock(eventsMutex_);
                            if (firedOccurrences_.contains(QStringLiteral("%1:%2:%3").arg(id).arg(info.id).arg(start))) continue;
                        }
                        next = std::min(next, due);
                    }
            }
        }
        ctx_.services.scheduler.at(next, QStringLiteral("reflex-events"), [this] {
            if (stopping_) return;
            pool_.start(QRunnable::create([this] {
                if (!stopping_) eventsDue();
            }));
        });
    }

    void ReflexEngine::eventsDue() {
        const qint64 now = nowMs();
        QVector<QPair<uint64_t, rx::Definition>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::EventSoon) watching.append({ e.rec.id, *e.def });
        }

        QVector<quint64> calendars;
        for (uint64_t id : ctx_.messageController.allChannels())
            if (topOfType(ctx_, id, ChannelType::Calendar)) calendars.append(id);
        for (const auto& [id, def] : watching) {
            // Occurrences starting within its lead from now that haven't begun: each once.
            const qint64 lead = static_cast<qint64>(def.leadMinutes) * 60 * 1000;
            for (quint64 calendar : def.channels.isEmpty() ? calendars : def.channels) {
                if (!calendars.contains(calendar) || !saverSees(id, calendar)) continue;
                for (const events::EventInfo& info : ctx_.messageController.eventsBetween(calendar, now, now + lead + 60000))
                    for (qint64 start : events::occurrences(info, now, now + lead + 60000, 10)) {
                        if (start < now || start - lead > now + 1000) continue;
                        const QString key = QStringLiteral("%1:%2:%3").arg(id).arg(info.id).arg(start);
                        {
                            std::lock_guard lock(eventsMutex_);
                            if (firedOccurrences_.contains(key)) continue;
                            if (firedOccurrences_.size() > 10000) firedOccurrences_.clear();
                            firedOccurrences_.insert(key);
                        }

                        // Its title, when it starts, and who said they're going.
                        Event e;
                        e.trigger = rx::Trigger::EventSoon;
                        const QString title = unsealFor(ctx_, calendar, info.title);
                        e.extra.insert(QStringLiteral("event.title"), rx::Value{ title, {}, {}, {}, {} });
                        e.extra.insert(QStringLiteral("event.start"),
                                       rx::Value{ QDateTime::fromMSecsSinceEpoch(start, QTimeZone::utc()).toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                                                      + QStringLiteral(" UTC"),
                                                  {}, {}, {}, {} });
                        int total = 0;
                        QVector<uint64_t> going;
                        for (const MessageDatabase::RsvpRecord& rsvp
                             : ctx_.messageController.rsvpsOf(info.id, start, 0, rx::kMaxJoinedNamed, false, &total))
                            if (rsvp.status == QLatin1String("going")) going << rsvp.userId;
                        e.extra.insert(QStringLiteral("event.going"), peopleValue(ctx_, going));

                        // Kept with the run, so a restart knows it was run for: no template can name it.
                        e.extra.insert(QStringLiteral("event.occurrence"), rx::Value{ key, {}, {}, {}, {} });
                        if (admit(id, 0).error.isEmpty()) queue(id, e);
                    }
            }
        }
        armEvents();
    }
}
