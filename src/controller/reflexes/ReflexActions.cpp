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
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/controller/reflexes/ReflexRun.h"
#include "src/controller/reflexes/ReflexSupport.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/PresenceController.h"
#include "src/model/AuditEntry.h"
#include "src/model/Card.h"
#include "src/model/Events.h"
#include "src/model/Forum.h"
#include "src/model/Lists.h"
#include "src/model/Message.h"
#include "src/model/Post.h"
#include "src/model/Role.h"
#include "src/model/ServerContext.h"
#include "src/model/Thread.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/shared/NCCrypt.h"

#include <QJsonDocument>
#include <QRegularExpression>
#include <QRunnable>
#include <QTimeZone>

#include <sodium.h>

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

        /**
         * @return When the occurrences of an event start, from @p fromMs on, before @p toMs: those already under way
         *         are passed over, however many there are (a daily event lasts up to two weeks), so the next to
         *         start is always reached. The same for arming and for running, so both see the same ones.
         */
        QVector<qint64> startsBetween(const events::EventInfo& info, qint64 fromMs, qint64 toMs, int limit) {
            constexpr int kUnderWay = static_cast<int>(events::kMaxDurationMs / (24LL * 3600 * 1000)) + 2;
            QVector<qint64> out;
            for (qint64 start : events::occurrences(info, fromMs, toMs, limit + kUnderWay)) {
                if (start < fromMs) continue;
                out.append(start);
                if (out.size() >= limit) break;
            }
            return out;
        }

        /** @brief How many occurrences of one event are looked at, ahead, at a time. */
        constexpr int kOccurrencesLooked = 50;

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

        /** @return People as one value: their names in words, their mentions when the step pings. From the members in memory. */
        rx::Value peopleValue(ServerContext& ctx, const QVector<uint64_t>& ids) {
            QStringList names, mentions;
            const QHash<uint64_t, User> known = ctx.userDatabase.getUsersByIds(QSet<uint64_t>(ids.cbegin(), ids.cend()));
            for (uint64_t id : ids) {
                const auto u = known.constFind(id);
                if (u == known.constEnd()) continue;
                names << shownName(*u);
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
                    text = cleanName(a.value("text").toString());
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
        // A press or a pick runs a post's steps as they were posted: what they meet fails that run only, so no
        // member can switch a reflex off by pressing an old post.
        if (r.dry || r.fromPost) return failRun(r, reason, args);
        r.failReason = reason;
        r.failArgs = args;
        r.failStep = pathOf(r.position);
        pause(r.id, reason, args, 0);
        return Flow::Stop;
    }

    // --- Posts with a look: a card, buttons ---

    bool ReflexEngine::postLook(Run& r, const rx::Step& step, uint64_t channelId, const QString& text, bool answer) {
        // Words filled now, on one line each, without what changes how they read; a part that comes out empty is left out.
        const auto filled = [&](const QString& tmpl) {
            if (tmpl.isEmpty()) return QString();
            return cleanName(renderFor(tmpl, r, false).value_or(QString()));
        };
        // Its pictures and videos go before its words, as in any message; the client reads them from there.
        const QString shown = rx::mediaTokens(step.media) + text;
        QJsonObject words{ {"style", step.card ? QStringLiteral("card") : QStringLiteral("plain")}, {"text", shown} };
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
        const QString sealed = sealFor(ctx_, channelId, plain ? shown : compact(words));
        if (sealed.isEmpty() || !isAcceptableChatContent(sealed)) return false;
        QString sealedArgs;
        if (answer && !r.event.invocationArgs.isEmpty()) sealedArgs = sealFor(ctx_, channelId, r.event.invocationArgs);

        // What a press needs is kept beside the post: the definition once for all the posts made with it, and the
        // post's own row small, so a page of history reads only who decided each.
        const bool pressable = !step.buttons.empty() || step.menu;
        const uint64_t defId = pressable ? keepPostDefinition(r.id, rx::toJson(r.def)) : 0;
        if (pressable && defId == 0) return false;

        Message msg(r.persona, sealed, QString::number(channelId));
        msg.setUserId(Message::kReflexAuthorId);
        msg.setReflex(QString::number(r.id), r.persona, r.picture);
        if (!plain) msg.setKind(QStringLiteral("rcard"), QString());
        if (answer && rx::isUsed(r.event.trigger))
            msg.setInvocation(r.event.actorId, r.event.trigger == rx::Trigger::Command ? QStringLiteral("command") : QStringLiteral("action"),
                              r.event.invocationName, sealedArgs);
        uint64_t made = 0;
        const QSet<QString> media = rx::mediaIdsOf(step);
        if (!ctx_.messageController.handleClientMessage(msg, {}, &made, QVector<QString>(media.begin(), media.end()))) return false;
        recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, channelId),
                    QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(channelId)} });

        if (pressable && made != 0) {
            const QJsonObject event = r.event.toJson();
            const QJsonObject data{ {"channel", QString::number(channelId)}, {"path", pathOf(r.position)}, {"event", event} };
            MessageDatabase::ReflexRow row{ made, r.id, nowMs(), sealRow(data, made) };
            row.people = peopleOf(event);
            row.v = 2;
            row.def = defId;
            ctx_.messageController.reflexStore().saveReflexRow(Rows::Posts, row);
        }
        return true;
    }

    uint64_t ReflexEngine::keepPostDefinition(uint64_t reflex, const QJsonObject& definition) {
        // By a keyed hash of what it says: the same definition is kept once, however many posts it made.
        const QByteArray json = QJsonDocument(definition).toJson(QJsonDocument::Compact);
        const QByteArray input = QByteArrayLiteral("def|") + QByteArray::number(static_cast<qulonglong>(reflex)) + '|' + json;
        unsigned char out[8];
        {
            std::shared_lock keys(keysMutex_);
            if (defKey_.size() != crypto_generichash_KEYBYTES
                || crypto_generichash(out, sizeof(out), reinterpret_cast<const unsigned char*>(input.constData()), static_cast<unsigned long long>(input.size()),
                                      defKey_.data(), defKey_.size()) != 0)
                return 0;
        }
        uint64_t id = 0;
        for (unsigned char byte : out) id = (id << 8) | byte;
        id &= 0x7FFFFFFFFFFFFFFFULL;
        if (id == 0) id = 1;

        // Written again only once in a while: its time tells the daily sweep it is still in use.
        const qint64 now = nowMs();
        {
            std::lock_guard lock(postDefsMutex_);
            if (const qint64 written = postDefsWritten_.value(id, 0); written != 0 && now - written < 30LL * 60 * 1000) return id;
        }
        ctx_.messageController.reflexStore().saveReflexRow(Rows::PostDefs, MessageDatabase::ReflexRow{ id, reflex, now,
                                                                                                         sealRow(definition, id) });
        std::lock_guard lock(postDefsMutex_);
        if (postDefsWritten_.size() > 4096) postDefsWritten_.clear();
        postDefsWritten_.insert(id, now);
        return id;
    }

    ReflexEngine::Def ReflexEngine::postDefinition(uint64_t defId, uint64_t reflex) const {
        {
            std::lock_guard lock(postDefsMutex_);
            if (const auto it = postDefs_.constFind(defId); it != postDefs_.constEnd()) return *it;
        }

        // Read and checked once, then kept: every press on a busy post needs the same one.
        const auto row = defId ? ctx_.messageController.reflexStore().reflexRow(Rows::PostDefs, defId) : std::nullopt;
        if (!row || row->owner != reflex) return nullptr;
        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        auto read = rx::parse(openRow(row->data, defId), error, where, &catalog);
        if (!read) return nullptr;
        Def def = std::make_shared<const rx::Definition>(std::move(*read));

        std::lock_guard lock(postDefsMutex_);
        if (postDefs_.size() >= 128) postDefs_.clear();
        postDefs_.insert(defId, def);
        return def;
    }

    QString ReflexEngine::sealDecided(const QJsonObject& decided, uint64_t messageId) const {
        return decided.isEmpty() ? QString()
                                 : ctx_.userDatabase.sealField(compact(decided), kDecidedColumn, messageId);
    }

    QJsonObject ReflexEngine::openDecided(const QString& sealed, uint64_t messageId) const {
        if (sealed.isEmpty()) return {};
        const auto plain = ctx_.userDatabase.openField(sealed, kDecidedColumn, messageId);
        return plain ? QJsonDocument::fromJson(plain->toUtf8()).object() : QJsonObject();
    }

    std::optional<ReflexEngine::Posted> ReflexEngine::readPost(uint64_t messageId) const {
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Posts, messageId);
        if (!row) return std::nullopt;

        Posted p;
        p.row = *row;
        const QJsonObject data = openRow(row->data, messageId);
        p.channel = data.value("channel").toString().toULongLong();
        p.path = data.value("path").toArray();
        p.event = data.value("event").toObject();
        p.decided = openDecided(row->decided, messageId);

        // Kept since 1.0 with its definition apart; before, whole, its decision inside.
        if (row->v >= 2) {
            p.def = postDefinition(row->def, row->owner);
        } else {
            QString error, where;
            const rx::Catalog catalog = values_.catalog();
            if (auto read = rx::parse(data.value("definition").toObject(), error, where, &catalog))
                p.def = std::make_shared<const rx::Definition>(std::move(*read));
            if (p.decided.isEmpty()) p.decided = data.value("decided").toObject();
        }
        return p;
    }

    void ReflexEngine::pushPostState(uint64_t channelId, uint64_t messageId, const QJsonObject& state) {
        ctx_.messageController.broadcastToChannel(QJsonObject{ {"channelId", QString::number(channelId)},
                                                               {"messageId", QString::number(messageId)}, {"card", state} },
                                                  MAGIC_REFLEX_POST_UPDATE, channelId);
    }

    void ReflexEngine::undecide(uint64_t channelId, uint64_t messageId) {
        {
            std::lock_guard lock(postLock(messageId));
            ctx_.messageController.reflexStore().setReflexPostDecided(messageId, QString());
        }

        // The channel's pages kept by clients are out of date: they are asked for afresh.
        pushPostState(channelId, messageId, QJsonObject{});
    }

    QHash<uint64_t, QJsonObject> ReflexEngine::postStates(const std::vector<uint64_t>& messageIds) const {
        // Only who decided each, from a field of its own: the definitions and events stay where they are.
        QHash<uint64_t, QJsonObject> out;
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexPostDecisions(messageIds)) {
            QJsonObject decided = openDecided(row.decided, row.id);
            if (decided.isEmpty() && row.v == 0) decided = openRow(row.data, row.id).value("decided").toObject();
            if (!decided.isEmpty()) out.insert(row.id, QJsonObject{ {"decided", decided} });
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
        const auto message = ctx_.messageController.message(messageId);
        const auto posted = message && !message->deleted() ? readPost(messageId) : std::nullopt;
        if (!posted) return refuse("NOT_FOUND");
        const uint64_t channel = posted->channel;

        // Only on a post they see, where they may act now: rules agreed to, not timed out, not locked out.
        if (channel == 0 || !ctx_.messageController.channelExists(channel)
            || !hasPermission(channelPermissions(ctx_, userId, QString::number(channel)), ViewChannel))
            return refuse("NOT_FOUND");
        if (ctx_.messageController.mustAgreeToRules(userId)) return refuse("RULES_NOT_AGREED");
        if (const QString held = interactionRefusal(ctx_, userId, QString::number(channel)); !held.isEmpty()) {
            result.error = held;
            return result;
        }

        // The button as it was posted, and whether they hold a role it asks for (@everyone is anyone): the owner and Administrators go past that.
        const rx::Step* post = posted->def ? stepAt(posted->def->steps, posted->path) : nullptr;
        if (!post || button < 0 || button >= static_cast<int>(post->buttons.size())) return refuse("NOT_FOUND");
        const rx::Button& b = post->buttons[static_cast<size_t>(button)];
        if (!b.roles.isEmpty() && !b.roles.contains(kEveryoneRoleId) && !ctx_.roles.isOwner(userId) && !hasPermission(ctx_.roles.serverPermissions(userId), Administrator)) {
            const QVector<quint64> held = ctx_.roles.rolesOf(userId);
            bool may = false;
            for (quint64 role : b.roles) may = may || held.contains(role);
            if (!may) return refuse("FORBIDDEN");
        }

        // As whoever saved the reflex last, as they are now: one who can't act pauses it, a time-out waits. And
        // what the button does checked as a save would check it now: a post from before a save, or by a saver
        // trusted no longer, does only what the one it acts as may do today. A press that fails it is refused,
        // and the post is not decided.
        uint64_t saver = 0;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(posted->row.owner);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled) return refuse("NOT_FOUND");
            saver = it->rec.saver;
        }
        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(posted->row.owner, refusal, args, 0);
            return refuse("PAUSED");
        }
        StepCheck found;
        if (!checkSteps(saver, *posted->def, b.steps, QStringLiteral("press"), found, args).isEmpty()) return refuse("NOT_FOUND");

        // Each presser at most every few seconds and so many a minute, then the server's budget: a press refused
        // costs nothing, and one on a post decided already is refused before it is counted: once decided, none of
        // its buttons is there any more, "again" ones included.
        if (!posted->decided.isEmpty()) return refuse("DECIDED");
        if (const UseResult admitted = admitPress(posted->row.owner, userId, messageId); !admitted.error.isEmpty()) return admitted;

        const User presser = memberOf(userId);
        Event e = Event::fromJson(posted->event);
        e.actorId = userId;
        e.actorUsername = presser.username();
        e.actorDisplay = presser.displayName();
        e.pressed = true;
        e.postChannelId = channel;
        e.postMessageId = messageId;

        // Decided once, by the first press that decides: read again under the post's lock, as another press may
        // have decided it a moment ago. Queued while still under it, so a post is never decided with nothing run for it.
        QJsonObject decided;
        {
            std::unique_lock<std::mutex> decidingLock;
            if (!b.again) {
                decidingLock = std::unique_lock<std::mutex>(postLock(messageId));
                const auto now = ctx_.messageController.reflexStore().reflexRow(Rows::Posts, messageId);
                if (!now) return refuse("NOT_FOUND");
                if (!openDecided(now->decided, messageId).isEmpty()
                    || (now->v == 0 && openRow(now->data, messageId).contains("decided")))
                    return refuse("DECIDED");
                decided = QJsonObject{ {"by", QString::number(userId)}, {"button", button}, {"at", static_cast<double>(nowMs())} };
                ctx_.messageController.reflexStore().setReflexPostDecided(messageId, sealDecided(decided, messageId));
            }

            ++queued_;
            startGuarded(pool_, "press", [this, messageId, button, e, def = posted->def, path = posted->path, deciding = !b.again] {
                --queued_;
                if (!stopping_) runPress(messageId, button, e, def, path, deciding);
            });
        }
        if (!decided.isEmpty()) pushPostState(channel, messageId, QJsonObject{ {"decided", decided} });
        recordAudit(ctx_, userId, audit::ReflexPress, AuditTarget::Channel, auditPlaceOf(ctx_, channel),
                    QJsonObject{ {"reflex", reflexDetail(posted->row.owner, posted->def->name)}, {"button", b.label} });
        return result;
    }

    ReflexEngine::UseResult ReflexEngine::pick(uint64_t userId, uint64_t messageId, const QVector<quint64>& roles) {
        UseResult result;
        const auto refuse = [&](const char* why) {
            result.error = QString::fromLatin1(why);
            return result;
        };

        // A post still there, seen where they may act now, as for a press.
        const auto message = ctx_.messageController.message(messageId);
        const auto posted = message && !message->deleted() ? readPost(messageId) : std::nullopt;
        if (!posted) return refuse("NOT_FOUND");
        const uint64_t channel = posted->channel;
        if (channel == 0 || !ctx_.messageController.channelExists(channel)
            || !hasPermission(channelPermissions(ctx_, userId, QString::number(channel)), ViewChannel))
            return refuse("NOT_FOUND");
        if (ctx_.messageController.mustAgreeToRules(userId)) return refuse("RULES_NOT_AGREED");
        if (const QString held = interactionRefusal(ctx_, userId, QString::number(channel)); !held.isEmpty()) {
            result.error = held;
            return result;
        }

        // The dropdown as it was posted, and whether they may pick from it: the owner and Administrators go past its roles.
        const rx::Step* post = posted->def ? stepAt(posted->def->steps, posted->path) : nullptr;
        if (!post || !post->menu) return refuse("NOT_FOUND");
        const rx::Menu& menu = *post->menu;
        const QVector<quint64> heldRoles = ctx_.roles.rolesOf(userId);
        if (!menu.who.isEmpty() && !menu.who.contains(kEveryoneRoleId) && !ctx_.roles.isOwner(userId)
            && !hasPermission(ctx_.roles.serverPermissions(userId), Administrator)) {
            bool may = false;
            for (quint64 role : menu.who) may = may || heldRoles.contains(role);
            if (!may) return refuse("FORBIDDEN");
        }

        // Only its roles, each once; one at most when it offers one at a time. A role gone since, or one that can
        // no longer be held, is refused here: it never reaches a step.
        QVector<quint64> wanted;
        for (quint64 role : roles) {
            if (!menu.roles.contains(role)) return refuse("INVALID_FORMAT");
            const auto there = ctx_.roles.role(role);
            if (!there || !isAssignable(*there)) return refuse("NOT_FOUND");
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

        // As the saver is now, each role it changes checked as a save checks a dropdown's: a post from before a
        // save, or by a saver trusted no longer, hands out only what the one it acts as may hand out today.
        uint64_t saver = 0;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(posted->row.owner);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled) return refuse("NOT_FOUND");
            saver = it->rec.saver;
        }
        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(posted->row.owner, refusal, args, 0);
            return refuse("PAUSED");
        }
        for (const rx::Step& step : steps)
            if (!checkMenuRole(saver, step.role, args).isEmpty()) return refuse("NOT_FOUND");

        // Each picker at most every few seconds and so many a minute, then the server's budget, as for a press.
        if (const UseResult admitted = admitPress(posted->row.owner, userId, messageId); !admitted.error.isEmpty()) return admitted;

        const User picker = memberOf(userId);
        Event e = Event::fromJson(posted->event);
        e.actorId = userId;
        e.actorUsername = picker.username();
        e.actorDisplay = picker.displayName();
        e.pressed = true;
        e.postChannelId = channel;
        e.postMessageId = messageId;
        ++queued_;
        startGuarded(pool_, "pick", [this, messageId, steps, e, def = posted->def] {
            --queued_;
            if (!stopping_) runPick(messageId, steps, e, def);
        });
        return result;
    }

    void ReflexEngine::runPick(uint64_t messageId, std::vector<rx::Step> steps, Event event, Def def) {
        if (!def) return;
        Run r;
        r.id = 0;
        r.runId = generateSnowflake();
        r.startedMs = nowMs();
        r.event = event;
        r.fromPost = true;
        r.syncLater = true;

        // The post's reflex, still here and on.
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Posts, messageId);
        if (!row) return;
        r.id = row->owner;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(r.id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled) return;
            r.saver = it->rec.saver;
            r.persona = it->personaName;
            r.picture = it->pictureHash;
        }
        r.def = *def;
        r.reflexJson = reflexDetail(r.id, r.def.name);

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(r.id, refusal, args, 0);
            return;
        }

        // The role steps the pick comes to, as the saver may take them now; the member is told once, after them all.
        r.values = valuesFor(r.event);
        r.position = { -1 };
        const Flow flow = runList(steps, r, 1, {});
        for (uint64_t whom : std::as_const(r.rolesChanged)) {
            syncRolesToLiveClients(ctx_, whom);
            ctx_.messageController.sendChannelStructureToUser(whom);
        }
        if (!r.rolesChanged.isEmpty() && ctx_.presence) ctx_.presence->refreshUserList();
        recordRun(r, flow == Flow::Stop || r.failed ? QStringLiteral("failed") : QStringLiteral("done"));
    }

    void ReflexEngine::runPress(uint64_t messageId, int button, Event event, Def def, QJsonArray path, bool deciding) {
        Run r;
        r.runId = generateSnowflake();
        r.startedMs = nowMs();
        r.event = event;
        r.fromPost = true;

        // The steps as they were posted, read once when it was pressed. Nothing run for a deciding press, as the
        // reflex went or was switched off a moment ago, takes its decision off again: it can be pressed later.
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Posts, messageId);
        const rx::Step* post = def ? stepAt(def->steps, path) : nullptr;
        bool going = row && post && button < static_cast<int>(post->buttons.size());
        if (going) {
            r.id = row->owner;
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(r.id);
            going = it != entries_.constEnd() && !it->rec.deleted && it->rec.enabled;
            if (going) {
                r.saver = it->rec.saver;
                r.persona = it->personaName;
                r.picture = it->pictureHash;
            }
        }

        QJsonObject args;
        bool skip = false;
        const QString refusal = going ? saverRefusal(r.saver, args, skip) : QString();
        if (!going || !refusal.isEmpty()) {
            if (!refusal.isEmpty() && !skip) pause(r.id, refusal, args, 0);
            if (deciding && row) undecide(event.postChannelId, messageId);
            return;
        }
        r.def = *def;
        r.reflexJson = reflexDetail(r.id, r.def.name);

        r.values = valuesFor(r.event);
        r.position = { -1 };
        const Flow flow = runList(post->buttons[static_cast<size_t>(button)].steps, r, 1, {});
        recordRun(r, flow == Flow::Stop || r.failed ? QStringLiteral("failed") : QStringLiteral("done"));

        // What a mark step said of the decision, under the post for everyone.
        if (r.marked) {
            QJsonObject decided;
            {
                std::lock_guard lock(postLock(messageId));
                const auto now = readPost(messageId);
                if (!now) return;
                decided = now->decided;
                if (decided.isEmpty()) decided = QJsonObject{ {"by", QString::number(event.actorId)}, {"at", static_cast<double>(nowMs())} };
                decided["note"] = sealFor(ctx_, event.postChannelId, r.markNote);
                ctx_.messageController.reflexStore().setReflexPostDecided(messageId, sealDecided(decided, messageId));
            }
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
        startGuarded(pool_, "form", [this, runId, values] {
            --queued_;
            if (!stopping_) resume(runId, values ? values : std::optional<rx::Values>());
        });
        return {};
    }

    void ReflexEngine::endWaiting(uint64_t runId, const QString& state, const QString& reason, const QJsonObject& args) {
        // Out of the waiting already: its time is not kept, its row goes, and its history says why it ended.
        ctx_.services.scheduler.cancel(QStringLiteral("reflex-run:") + QString::number(runId));
        auto& store = ctx_.messageController.reflexStore();
        store.removeReflexRow(Rows::Waiting, runId);
        if (const auto row = store.reflexRow(Rows::Runs, runId)) {
            QJsonObject data = openRun(*row);
            data["state"] = state;
            data["reason"] = reason;
            data["args"] = args;
            saveRun(row->id, row->owner, row->at, data);
        }
    }

    // --- The steps added with buttons and forms ---

    ReflexEngine::Flow ReflexEngine::runMore(const rx::Step& step, Run& r, int depth) {
        Q_UNUSED(depth);
        const QJsonObject none;

        // As the saver may do it in a channel now; a lost permission pauses the reflex.
        const auto mayIn = [&](uint64_t channel, Permission permission) -> std::optional<Flow> {
            const QJsonObject where{ {"channel", QString::number(channel)} };
            if (!ctx_.messageController.channelExists(channel)) return haltRun(r, QStringLiteral("CHANNEL_GONE"), where);

            // A channel this reflex made is closed to everyone but the member it is for: the saver is judged there by
            // what they hold server-wide, which is what let them make it.
            const bool own = channel == r.made || ctx_.messageController.reflexOf(channel) == r.id;
            if (own) {
                if (hasPermission(ctx_.roles.serverPermissions(r.saver), permission)) return std::nullopt;
                QJsonObject args = where;
                args["permission"] = permissionKey(permission);
                return haltRun(r, QStringLiteral("SAVER_LOST"), args);
            }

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

                // One form open per member and reflex: a new one takes the place of the one they left unanswered,
                // so nobody fills the reflex's waiting runs with forms. Counted and kept under one lock.
                r.dueMs = nowMs() + static_cast<qint64>(rx::kFormWaitSeconds) * 1000;
                uint64_t replaced = 0;
                {
                    std::unique_lock lock(mutex_);
                    int waitingHere = 0;
                    for (auto w = waiting_.constBegin(); w != waiting_.constEnd(); ++w) {
                        if (w->reflex != r.id) continue;
                        ++waitingHere;
                        if (w->form && w->person == whom) replaced = w.key();
                    }
                    if (replaced == 0 && waitingHere >= rx::kMaxWaitingRuns) {
                        lock.unlock();
                        return failRun(r, QStringLiteral("TOO_MANY_WAITING"));
                    }
                    if (replaced != 0) waiting_.remove(replaced);
                    waiting_.insert(r.runId, Waiting{ r.id, r.dueMs, whom, true });
                }
                if (replaced != 0) endWaiting(replaced, QStringLiteral("skipped"), QStringLiteral("FORM_UNANSWERED"));

                // Put by as a wait is, with the form and whom it asks; an hour to answer.
                r.waitStep = pathOf(r.position);
                const QJsonObject event = r.event.toJson();
                const QJsonObject data{ {"definition", rx::toJson(r.def)}, {"event", event}, {"position", pathOf(r.position)},
                                        {"taken", r.taken}, {"startedMs", static_cast<double>(r.startedMs)}, {"form", step.form},
                                        {"asked", QString::number(whom)}, {"made", QString::number(r.made)} };
                MessageDatabase::ReflexRow row{ r.runId, r.id, r.dueMs, sealRow(data, r.runId) };
                row.people = peopleOf(event, whom);
                row.v = 2;

                // The place kept for it is given back when it cannot be written: nothing waits there.
                try {
                    ctx_.messageController.reflexStore().saveReflexRow(Rows::Waiting, row);
                } catch (...) {
                    std::unique_lock lock(mutex_);
                    waiting_.remove(r.runId);
                    throw;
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

                // What is waiting to be put back, opened once for the whole step, by channel: each channel adds a row, so
                // reading them all again for every channel would grow with the square of the channels.
                struct Pending { uint64_t row; int was; int set; };
                QHash<quint64, QVector<Pending>> pendingByChannel;
                auto& undoRows = ctx_.messageController.reflexStore();
                for (const MessageDatabase::ReflexRow& pending : undoRows.reflexRows(Rows::Undo)) {
                    const QJsonObject earlier = openRow(pending.data, pending.id);
                    if (earlier.value("kind").toString() != QLatin1String("slow")) continue;
                    pendingByChannel[earlier.value("channel").toString().toULongLong()].append(
                        { pending.id, earlier.value("was").toInt(), earlier.value("set").toInt() });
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
                    QVector<Pending>& here = pendingByChannel[channel];
                    for (auto pending = here.begin(); pending != here.end();) {
                        if (pending->set != was) {
                            ++pending;
                            continue;
                        }
                        before = pending->was;
                        ctx_.services.scheduler.cancel(QStringLiteral("reflex-undo:") + QString::number(pending->row));
                        undoRows.removeReflexRow(Rows::Undo, pending->row);
                        pending = here.erase(pending);
                    }

                    if (step.seconds > 0 && step.minutes > 0) {
                        const uint64_t rowId = generateSnowflake();
                        const qint64 due = nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
                        const QJsonObject data{ {"kind", "slow"}, {"channel", QString::number(channel)}, {"was", before}, {"set", step.seconds},
                                                {"reflex", QString::number(r.id)} };
                        undoRows.saveReflexRow(Rows::Undo, MessageDatabase::ReflexRow{ rowId, r.id, due, sealRow(data, rowId) });
                        here.append({ rowId, before, step.seconds });
                        armUndo(rowId, due);
                    }
                }
                ctx_.messageController.broadcastChannelStructure();
                return Flow::Go;
            }

            case rx::StepKind::Lock: {
                // By id, or the channel the run is in or made.
                QVector<quint64> lockChannels = step.channels;
                if (!step.place.isEmpty()) {
                    const uint64_t named = placeChannel(step, r);
                    if (named == 0) return failRun(r, QStringLiteral("CHANNEL_GONE"));
                    if (r.dry && named == kDryMade) {
                        noteRun(r, step.on ? "lock" : "unlock", QJsonObject{ {"minutes", step.minutes}, {"channels", 1} });
                        return Flow::Go;
                    }
                    lockChannels = { named };
                }

                for (quint64 channel : lockChannels) {
                    if (const auto stop = mayIn(channel, ManageChannels)) return *stop;
                    if (ctx_.messageController.parentOf(channel) != 0)
                        return failRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(channel)} });
                }
                if (r.dry) {
                    noteRun(r, step.on ? "lock" : "unlock", QJsonObject{ {"minutes", step.minutes},
                                                                         {"channels", static_cast<int>(lockChannels.size())} });
                    return Flow::Go;
                }

                for (quint64 channel : lockChannels) {
                    const QString name = ctx_.messageController.itemName(channel, false);
                    if (!step.on) {
                        if (const QString result = ctx_.roles.setLock(channel, false, 0, r.saver, {}); !result.isEmpty())
                            return failRun(r, result, QJsonObject{ {"channel", QString::number(channel)} });
                        ctx_.services.scheduler.cancel(QStringLiteral("lock:") + QString::number(channel));
                        recordAudit(ctx_, r.saver, audit::ChannelUnlock, AuditTarget::Channel, channel,
                                    QJsonObject{ {"name", name}, {"reflex", r.reflexJson} });
                        continue;
                    }

                    // A lock already set to last longer, or until lifted by hand, is left as it is. No minutes, by place: until lifted.
                    const qint64 until = step.minutes == 0 ? 0 : nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
                    if (const auto held = ctx_.roles.moderation(channel);
                        held.lockActive(nowMs()) && (held.lockUntilMs == 0 || (until != 0 && held.lockUntilMs >= until)))
                        continue;
                    if (const QString result = ctx_.roles.setLock(channel, true, until, r.saver, step.roles); !result.isEmpty())
                        return failRun(r, result, QJsonObject{ {"channel", QString::number(channel)} });
                    if (until != 0) scheduleLockEnd(ctx_, channel, until);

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

                    // A forum post or media item takes its threads with it: the saver must outrank every word in them too.
                    bool mayTake = true;
                    threadsTakenBy(ctx_, r.saver, id, channel.toULongLong(), author, mayTake);
                    if (!mayTake) return failRun(r, QStringLiteral("INSUFFICIENT_RANK"), args);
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

            case rx::StepKind::CreateChannel:
                return runCreateChannel(step, r);

            case rx::StepKind::DeleteChannel:
                return runDeleteChannel(step, r);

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

                // Private: in a chat channel, as one who manages private threads there; its roles still there,
                // and the member it is about put in it.
                MessageDatabase::ThreadAudience audience{ r.saver, {}, {} };
                if (step.privately) {
                    if (!takesChat(type)) return failRun(r, QStringLiteral("FORBIDDEN"), QJsonObject{ {"channel", QString::number(channel)} });
                    if (const auto stop = mayIn(channel, ManagePrivateThreads)) return *stop;
                    for (quint64 role : step.roles)
                        if (ctx_.roles.role(role)) audience.roles.append(role);
                    // The member it is about; a message's, its author.
                    const uint64_t member = r.event.memberId != 0 ? r.event.memberId : r.event.actorId;
                    if (step.withMember && member != 0 && member != r.saver) audience.members.append(member);
                }

                if (r.dry) {
                    noteRun(r, "create_thread", QJsonObject{ {"channel", QString::number(channel)} }, name);
                    return Flow::Go;
                }

                Thread made;
                switch (ctx_.messageController.createThread(channel, name, starter, r.saver, &made, step.privately ? &audience : nullptr)) {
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

                // Made by a run an event soon set off, it sets nothing off in turn: a
                // reflex creating events in a calendar it watches would otherwise
                // run itself, and two such reflexes each other. Made by any other
                // run (a command planning an evening), its reminders go as usual.
                record.info.byReflex = r.def.trigger == rx::Trigger::EventSoon;
                if (record.info.title.isEmpty() || record.content.isEmpty()) return failRun(r, QStringLiteral("POST_FAILED"));

                const uint64_t id = ctx_.messageController.createEvent(record);
                if (id == 0) return failRun(r, QStringLiteral("EVENT_LIMIT"));
                record.info.id = id;
                ctx_.messageController.broadcastEvents(step.channel, QStringLiteral("event"), QJsonObject{ {"event", record.info.toJson()} });
                recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, step.channel,
                            QJsonObject{ {"reflex", r.reflexJson}, {"channel", QString::number(step.channel)}, {"made", "event"} });

                // The calendars are looked at again, for an event soon that may watch this one.
                if (!record.info.byReflex) eventsChanged();
                return Flow::Go;
            }

            case rx::StepKind::LockThread:
            case rx::StepKind::ArchiveThread: {
                // The thread it happened in, of a channel that is not a forum, as one who manages threads there.
                const bool archive = step.kind == rx::StepKind::ArchiveThread;
                const uint64_t thread = r.event.channelId;
                const uint64_t parent = thread != 0 ? ctx_.messageController.parentOf(thread) : 0;
                if (parent == 0) return failRun(r, QStringLiteral("NOT_A_THREAD"));
                if (ctx_.messageController.channelType(parent) == ChannelType::Forum)
                    return failRun(r, QStringLiteral("FORBIDDEN"), QJsonObject{ {"channel", QString::number(parent)} });
                const Permission manages = ctx_.messageController.isPrivateThread(thread) ? ManagePrivateThreads : ManagePublicThreads;
                if (const auto stop = mayIn(parent, manages)) return *stop;
                const auto now = ctx_.messageController.thread(thread);
                if (!now) return failRun(r, QStringLiteral("NOT_A_THREAD"));
                const char* what = archive ? (step.on ? "archive_thread" : "unarchive_thread") : (step.on ? "lock_thread" : "unlock_thread");
                if (r.dry) {
                    noteRun(r, what, QJsonObject{ {"channel", QString::number(parent)} }, now->name);
                    return Flow::Go;
                }

                // A thread that became a forum post stays locked.
                if (!archive && !step.on && now->movedToPost != 0) return Flow::Go;
                const bool done = archive ? ctx_.messageController.setThreadArchive(thread, step.on, true)
                                          : ctx_.messageController.setThreadLock(thread, step.on, true);
                if (!done) return failRun(r, QStringLiteral("NOT_A_THREAD"));
                recordAudit(ctx_, r.saver, archive ? (step.on ? audit::ThreadArchive : audit::ThreadUnarchive)
                                                   : (step.on ? audit::ThreadLock : audit::ThreadUnlock),
                            AuditTarget::Channel, parent,
                            withThread({ {"name", ctx_.messageController.itemName(parent, false)}, {"reflex", r.reflexJson} }, *now));
                return Flow::Go;
            }

            case rx::StepKind::MoveListItem: {
                // The item that set it off, in its list, to a column that list still has: at its end.
                const uint64_t list = r.event.channelId;
                if (!topOfType(ctx_, list, ChannelType::List))
                    return haltRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(list)} });
                if (const auto stop = mayIn(list, ManageListItems)) return *stop;
                if (!ctx_.messageController.listColumns(list).contains(step.column))
                    return failRun(r, QStringLiteral("COLUMN_NOT_FOUND"), QJsonObject{ {"channel", QString::number(list)} });
                if (r.dry) {
                    noteRun(r, "move_list_item", QJsonObject{ {"channel", QString::number(list)}, {"column", step.column} });
                    return Flow::Go;
                }

                const auto item = r.event.itemId != 0 ? ctx_.messageController.listItem(r.event.itemId, false, 0) : std::nullopt;
                if (!item || item->channelId != list) return failRun(r, QStringLiteral("NOT_FOUND"));
                if (item->info.column == step.column) return Flow::Go;
                if (ctx_.messageController.moveListItem(r.event.itemId, step.column, lists::kMaxItems, r.saver)
                    != MessageController::ListResult::Done)
                    return failRun(r, QStringLiteral("NOT_FOUND"));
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
        Def def;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) return;
            def = it->def;
        }

        // A thread counts as the channel it belongs to, so a reflex scoped there sees it and a flood is counted across its threads.
        const uint64_t scope = ctx_.messageController.permissionsFrom(message.channelId);
        if (!def->channels.isEmpty() && !def->channels.contains(scope)) return;

        // Moderators are not counted: they are who it calls for.
        if (hasPermission(channelPermissions(ctx_, message.actorId, QString::number(message.channelId)), ManageMessages)) return;

        Event e = message;
        e.trigger = def->trigger;
        int count = 0;

        switch (def->trigger) {
            case rx::Trigger::Flood: {
                // So many of theirs within so long: here, or anywhere; counted once, then counted afresh.
                const QString key = QStringLiteral("%1:%2:%3").arg(id).arg(message.actorId).arg(def->wholeServer ? 0 : scope);
                const qint64 now = nowMs();
                std::lock_guard lock(windowsMutex_);
                std::deque<qint64>& times = floodWindows_[key];
                times.push_back(now);
                while (!times.empty() && now - times.front() > static_cast<qint64>(def->windowSeconds) * 1000) times.pop_front();
                count = static_cast<int>(times.size());
                if (count >= def->count) floodWindows_.remove(key);

                // Windows nobody wrote in for longer than any flood lasts go; looked through only when they doubled since.
                if (floodWindows_.size() > std::max(10000, 2 * floodWindowsKept_)) {
                    for (auto it = floodWindows_.begin(); it != floodWindows_.end();)
                        it = it->empty() || now - it->back() > rx::kMaxFloodSeconds * 1000LL ? floodWindows_.erase(it) : std::next(it);
                    floodWindowsKept_ = static_cast<int>(floodWindows_.size());
                }
                if (count < def->count) return;
                break;
            }

            case rx::Trigger::Mentions:
                count = mentionsIn(plain);
                if (count <= def->count) return;
                break;

            case rx::Trigger::NewLinks: {
                if (!hasLink(plain)) return;
                const User author = memberOf(message.actorId);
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
        QVector<QPair<uint64_t, Def>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::JoinWave) watching.append({ e.rec.id, e.def });
        }

        const qint64 now = nowMs();
        for (const auto& [id, held] : watching) {
            const rx::Definition& def = *held;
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
        // The rows that name them, found by their tag rather than by opening every row kept.
        const QString id = QString::number(userId);
        const QString tag = tagOf(userId);
        const QString mention = QStringLiteral("<@%1>").arg(userId);

        // Their id, names and words; a command option that named them, and how it was used; what they answered;
        // a list of people that named them no longer names anyone.
        const auto scrub = [&](QJsonObject& event) {
            QJsonObject extra = event.value("extra").toObject();
            if (event.value("member").toString() == id) {
                event["member"] = QStringLiteral("0");
                event["memberUsername"] = QString();
                event["memberDisplay"] = QString();
                event["messageText"] = QString();
            }
            if (event.value("actor").toString() == id) {
                event["actor"] = QStringLiteral("0");
                event["actorUsername"] = QString();
                event["actorDisplay"] = QString();
                event["invocationArgs"] = QString();
                for (auto it = extra.begin(); it != extra.end();)
                    it = it.key().startsWith(QLatin1String("form.")) ? extra.erase(it) : std::next(it);
            }

            QJsonObject members = event.value("optionMembers").toObject();
            QJsonObject options = event.value("options").toObject();
            for (auto m = members.begin(); m != members.end();) {
                if (m.value().toString() != id) {
                    ++m;
                    continue;
                }
                const QString key = m.key();
                for (auto o = options.begin(); o != options.end();)
                    o = o.key() == key || o.key().startsWith(key + QLatin1Char('.')) ? options.erase(o) : std::next(o);
                event["invocationArgs"] = QString();
                m = members.erase(m);
            }
            event["optionMembers"] = members;
            event["options"] = options;

            for (auto it = extra.begin(); it != extra.end(); ++it) {
                const QJsonObject value = it.value().toObject();
                if (!value.value("mention").toString().contains(mention)) continue;
                QJsonObject none{ {"text", QStringLiteral("–")}, {"mention", QString()}, {"token", QString()} };
                if (value.contains("number")) none["number"] = value.value("number");
                it.value() = none;
            }
            event["extra"] = extra;
        };
        const auto without = [&](QStringList people) {
            people.removeAll(tag);
            return people;
        };

        auto& store = ctx_.messageController.reflexStore();
        for (const MessageDatabase::ReflexRow& row : store.reflexRowsNaming(Rows::Runs, tag)) {
            QJsonObject data = openRun(row);
            QJsonObject event = data.value("event").toObject();
            scrub(event);
            data["event"] = event;
            for (const char* who : { "member", "actor" })
                if (data.value(QLatin1String(who)).toString() == id) data[QLatin1String(who)] = QStringLiteral("0");
            if (QJsonObject args = data.value("args").toObject(); args.value("by").toString() == id) {
                args.remove("by");
                data["args"] = args;
            }
            MessageDatabase::ReflexRow kept{ row.id, row.owner, row.at, sealRow(data, row.id) };
            kept.people = without(row.people);
            kept.v = 2;
            store.saveReflexRow(Rows::Runs, kept);
        }

        for (const MessageDatabase::ReflexRow& row : store.reflexRowsNaming(Rows::Waiting, tag)) {
            QJsonObject data = openRow(row.data, row.id);
            QJsonObject event = data.value("event").toObject();
            scrub(event);
            data["event"] = event;
            MessageDatabase::ReflexRow kept{ row.id, row.owner, row.at, sealRow(data, row.id) };
            kept.people = without(row.people);
            kept.v = row.v;
            store.saveReflexRow(Rows::Waiting, kept);
        }

        for (const MessageDatabase::ReflexRow& row : store.reflexRowsNaming(Rows::Posts, tag)) {
            QJsonObject data = openRow(row.data, row.id);
            QJsonObject event = data.value("event").toObject();
            scrub(event);
            data["event"] = event;
            MessageDatabase::ReflexRow kept{ row.id, row.owner, row.at, sealRow(data, row.id) };
            kept.people = without(row.people);
            kept.v = row.v;
            kept.def = row.def;
            store.saveReflexRow(Rows::Posts, kept);

            // Who decided it, by their id, goes too.
            std::lock_guard lock(postLock(row.id));
            const auto now = store.reflexRow(Rows::Posts, row.id);
            QJsonObject decided = now ? openDecided(now->decided, row.id) : QJsonObject();
            if (decided.value("by").toString() == id) {
                decided["by"] = QStringLiteral("0");
                store.setReflexPostDecided(row.id, sealDecided(decided, row.id));
            }
        }

        // A role they were given for a while is no longer to be taken back: nobody is left to take it from.
        for (const MessageDatabase::ReflexWait& wait : store.removeReflexWaitsOf(userId))
            ctx_.services.scheduler.cancel(reflexWaitKey(wait.userId, wait.roleId));

        // A saved value's entries changed by their hand no longer say so.
        values_.forgetHand(userId);
    }

    void ReflexEngine::armUndo(uint64_t rowId, qint64 dueMs) {
        ctx_.services.scheduler.at(dueMs, QStringLiteral("reflex-undo:") + QString::number(rowId), [this, rowId] {
            if (stopping_) return;
            startGuarded(pool_, "undo", [this, rowId] {
                if (!stopping_) undo(rowId);
            });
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
        startGuarded(pool_, "calendar look", [this] {
            eventsLookQueued_ = false;
            if (!stopping_) armEvents();
        });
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
                const Event event = Event::fromJson(openRun(row).value("event").toObject());
                if (const QString key = event.extra.value(QStringLiteral("event.occurrence")).text; !key.isEmpty()) fired.insert(key);
            }
        std::lock_guard lock(eventsMutex_);
        firedOccurrences_.unite(fired);
    }

    void ReflexEngine::armEvents() {
        // The earliest moment a reflex is due before an occurrence, over the next two days; looked at again in six hours anyway.
        const qint64 now = nowMs();
        qint64 next = now + 6LL * 3600 * 1000;
        QVector<QPair<uint64_t, Def>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::EventSoon) watching.append({ e.rec.id, e.def });
        }
        if (watching.isEmpty()) {
            ctx_.services.scheduler.cancel(QStringLiteral("reflex-events"));
            return;
        }

        QVector<quint64> calendars;
        for (uint64_t id : ctx_.messageController.allChannels())
            if (topOfType(ctx_, id, ChannelType::Calendar)) calendars.append(id);

        // Each calendar a reflex watches is read once, for the longest lead among them, and only when each event
        // happens: the reflexes share it, and no title or form is opened to find the next time.
        qint64 widest = 0;
        for (const auto& [id, held] : watching) widest = std::max(widest, static_cast<qint64>(held->leadMinutes) * 60 * 1000);
        QHash<quint64, std::vector<events::EventInfo>> looked;
        for (const auto& [id, held] : watching) {
            const rx::Definition& def = *held;
            const qint64 lead = static_cast<qint64>(def.leadMinutes) * 60 * 1000;
            // Only what eventsDue() would run: calendars the saver sees, occurrences not yet begun, found the same way.
            for (quint64 calendar : def.channels.isEmpty() ? calendars : def.channels) {
                if (!calendars.contains(calendar) || !saverSees(id, calendar)) continue;
                auto read = looked.find(calendar);
                if (read == looked.end())
                    read = looked.insert(calendar, ctx_.messageController.reflexStore().eventTimesBetween(
                                                       calendar, now, now + widest + 2LL * 24 * 3600 * 1000, events::kMaxEvents));
                for (const events::EventInfo& info : read.value()) {
                    // Only the events it names, when it names any.
                    if (!def.eventIds.isEmpty() && !def.eventIds.contains(info.id)) continue;
                    for (qint64 start : startsBetween(info, now, now + lead + 2LL * 24 * 3600 * 1000, kOccurrencesLooked)) {
                        // Made or moved inside its lead time: due now, if not already run for it.
                        const qint64 due = std::max(start - lead, now);
                        qint64 at = due;
                        if (due == now) {
                            const QString key = QStringLiteral("%1:%2:%3").arg(id).arg(info.id).arg(start);
                            std::lock_guard lock(eventsMutex_);
                            if (firedOccurrences_.contains(key)) continue;

                            // One that was refused (paused, busy, cooling down) is looked at again when it may go, not at once.
                            at = std::max(at, eventRetryAt_.value(key, 0));
                        }
                        next = std::min(next, at);
                    }
                }
            }
        }

        // Never at once again: whatever was due now was just run, so another look a moment later is the soonest.
        next = std::max(next, now + 1000);
        ctx_.services.scheduler.at(next, QStringLiteral("reflex-events"), [this] {
            if (stopping_) return;
            startGuarded(pool_, "calendar due", [this] {
                if (!stopping_) eventsDue();
            });
        });
    }

    void ReflexEngine::eventsDue() {
        const qint64 now = nowMs();
        QVector<QPair<uint64_t, Def>> watching;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.rec.enabled && e.def && e.def->trigger == rx::Trigger::EventSoon) watching.append({ e.rec.id, e.def });
        }

        QVector<quint64> calendars;
        for (uint64_t id : ctx_.messageController.allChannels())
            if (topOfType(ctx_, id, ChannelType::Calendar)) calendars.append(id);

        // As armEvents() reads them: once per calendar, by time alone; the title only of what is due.
        qint64 widest = 0;
        for (const auto& [id, held] : watching) widest = std::max(widest, static_cast<qint64>(held->leadMinutes) * 60 * 1000);
        QHash<quint64, std::vector<events::EventInfo>> looked;
        for (const auto& [id, held] : watching) {
            const rx::Definition& def = *held;

            // Occurrences starting within its lead from now that haven't begun: each once. Those already under way
            // are passed over however many there are, as armEvents() passes them over.
            const qint64 lead = static_cast<qint64>(def.leadMinutes) * 60 * 1000;
            for (quint64 calendar : def.channels.isEmpty() ? calendars : def.channels) {
                if (!calendars.contains(calendar) || !saverSees(id, calendar)) continue;
                auto read = looked.find(calendar);
                if (read == looked.end())
                    read = looked.insert(calendar, ctx_.messageController.reflexStore().eventTimesBetween(
                                                       calendar, now, now + widest + 60000, events::kMaxEvents));
                for (const events::EventInfo& info : read.value()) {
                    // Only the events it names, when it names any.
                    if (!def.eventIds.isEmpty() && !def.eventIds.contains(info.id)) continue;
                    for (qint64 start : startsBetween(info, now, now + lead + 60000, kOccurrencesLooked)) {
                        if (start - lead > now + 1000) continue;
                        const QString key = QStringLiteral("%1:%2:%3").arg(id).arg(info.id).arg(start);
                        {
                            std::lock_guard lock(eventsMutex_);
                            if (firedOccurrences_.contains(key)) continue;
                            if (eventRetryAt_.value(key, 0) > now) continue;
                        }

                        // Marked only once the run is queued: one refused or not found is tried again, after a while.
                        const auto later = [&](qint64 ms) {
                            std::lock_guard lock(eventsMutex_);
                            eventRetryAt_.insert(key, now + ms);
                        };

                        // Its title, when it starts, and who said they're going.
                        Event e;
                        e.trigger = rx::Trigger::EventSoon;
                        const auto record = ctx_.messageController.event(info.id);
                        if (!record) {
                            later(30 * 1000);
                            continue;
                        }
                        const QString title = unsealFor(ctx_, calendar, record->info.title);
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
                        const UseResult admitted = admit(id, 0);
                        if (!admitted.error.isEmpty() || !queue(id, e)) {
                            later(std::clamp<qint64>(static_cast<qint64>(admitted.retryAfterSeconds) * 1000, 30 * 1000, 10LL * 60 * 1000));
                            continue;
                        }

                        // The occurrences of the past go when there are many: never the ones still to come, which would repeat.
                        std::lock_guard lock(eventsMutex_);
                        if (firedOccurrences_.size() > 10000) {
                            const auto past = [now](const QString& k) { return k.mid(k.lastIndexOf(QLatin1Char(':')) + 1).toLongLong() < now; };
                            firedOccurrences_.removeIf(past);
                            for (auto r = eventRetryAt_.begin(); r != eventRetryAt_.end();)
                                r = past(r.key()) ? eventRetryAt_.erase(r) : std::next(r);
                        }
                        firedOccurrences_.insert(key);
                        eventRetryAt_.remove(key);
                    }
                }
            }
        }
        armEvents();
    }
}
