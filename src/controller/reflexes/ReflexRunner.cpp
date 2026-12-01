/**
 * @file ReflexRunner.cpp
 * @brief The engine's runs: their steps in order, waits that outlast a restart, history, and dry runs.
 * @author SashexSRB
 *
 * A run walks its steps with a position: the index in each list, and for an
 * If entered which branch. A wait keeps that position with the definition the
 * run started with and what set it off, so it carries on later where it
 * stopped, with the steps it had. A dry run takes the same path and writes
 * nothing: each step says what it would do instead.
 */
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/controller/reflexes/ReflexRun.h"
#include "src/controller/reflexes/ReflexSupport.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/PresenceController.h"
#include "src/model/AuditEntry.h"
#include "src/model/Message.h"
#include "src/model/Role.h"
#include "src/model/ServerContext.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/shared/NCCrypt.h"
#include "src/utils/dotenv.h"

#include <QJsonDocument>
#include <QRandomGenerator>
#include <QRunnable>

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

        QVector<int> positionOf(const QJsonArray& path) {
            QVector<int> out;
            for (const QJsonValue& v : path) out.append(v.toInt(-1));
            return out;
        }

        /** @return Whether a position names steps the definition has: every index in range, every branch an If's. */
        bool fits(const std::vector<rx::Step>& steps, const QVector<int>& position, int at = 0) {
            if (at >= position.size()) return false;
            const int i = position[at];
            if (i < 0 || i >= static_cast<int>(steps.size())) return false;
            if (at + 1 == position.size()) return true;
            const int branch = position[at + 1];
            if (steps[i].kind != rx::StepKind::If || (branch != 0 && branch != 1)) return false;
            return fits(branch == 0 ? steps[i].then : steps[i].otherwise, position, at + 2);
        }
    }

    // --- What set it off, kept with a run ---

    namespace {
        QJsonObject valuesJson(const rx::Values& values) {
            QJsonObject out;
            for (auto it = values.constBegin(); it != values.constEnd(); ++it) {
                QJsonObject v{ {"text", it->text}, {"mention", it->mention}, {"token", it->token} };
                if (it->number) v["number"] = static_cast<double>(*it->number);
                if (!it->lines.isEmpty()) v["lines"] = QJsonArray::fromStringList(it->lines);
                out.insert(it.key(), v);
            }
            return out;
        }

        rx::Values valuesFrom(const QJsonObject& o) {
            rx::Values out;
            for (auto it = o.begin(); it != o.end(); ++it) {
                const QJsonObject v = it.value().toObject();
                rx::Value value{ v.value("text").toString(), v.value("mention").toString(), v.value("token").toString(), {}, {} };
                if (v.contains("number")) value.number = static_cast<qint64>(v.value("number").toDouble());
                for (const QJsonValue& line : v.value("lines").toArray()) value.lines << line.toString();
                out.insert(it.key(), value);
            }
            return out;
        }
    }

    QJsonObject ReflexEngine::Event::toJson() const {
        const QJsonObject options = valuesJson(this->options);
        QJsonObject members;
        for (auto it = optionMembers.constBegin(); it != optionMembers.constEnd(); ++it) members.insert(it.key(), QString::number(it.value()));

        return QJsonObject{
            {"trigger", rx::triggerKey(trigger)}, {"member", QString::number(memberId)}, {"memberUsername", memberUsername},
            {"memberDisplay", memberDisplay}, {"actor", QString::number(actorId)}, {"actorUsername", actorUsername},
            {"actorDisplay", actorDisplay}, {"role", QString::number(roleId)}, {"channel", QString::number(channelId)},
            {"options", options}, {"optionMembers", members}, {"invocationName", invocationName},
            {"invocationArgs", invocationArgs}, {"message", QString::number(messageId)}, {"messageText", messageText},
            {"extra", valuesJson(extra)}, {"pressed", pressed}, {"postChannel", QString::number(postChannelId)},
            {"postMessage", QString::number(postMessageId)}, {"item", QString::number(itemId)}, {"itemColumn", itemColumn} };
    }

    ReflexEngine::Event ReflexEngine::Event::fromJson(const QJsonObject& o) {
        Event e;
        e.trigger = rx::triggerFromKey(o.value("trigger").toString()).value_or(rx::Trigger::MemberJoin);
        e.memberId = o.value("member").toString().toULongLong();
        e.memberUsername = o.value("memberUsername").toString();
        e.memberDisplay = o.value("memberDisplay").toString();
        e.actorId = o.value("actor").toString().toULongLong();
        e.actorUsername = o.value("actorUsername").toString();
        e.actorDisplay = o.value("actorDisplay").toString();
        e.roleId = o.value("role").toString().toULongLong();
        e.channelId = o.value("channel").toString().toULongLong();
        e.options = valuesFrom(o.value("options").toObject());
        e.extra = valuesFrom(o.value("extra").toObject());
        e.pressed = o.value("pressed").toBool();
        e.postChannelId = o.value("postChannel").toString().toULongLong();
        e.postMessageId = o.value("postMessage").toString().toULongLong();
        const QJsonObject members = o.value("optionMembers").toObject();
        for (auto it = members.begin(); it != members.end(); ++it) e.optionMembers.insert(it.key(), it.value().toString().toULongLong());
        e.invocationName = o.value("invocationName").toString();
        e.invocationArgs = o.value("invocationArgs").toString();
        e.messageId = o.value("message").toString().toULongLong();
        e.messageText = o.value("messageText").toString();
        e.itemId = o.value("item").toString().toULongLong();
        e.itemColumn = o.value("itemColumn").toString().left(model::lists::kMaxIdChars);
        return e;
    }

    // --- Values ---

    uint64_t ReflexEngine::subjectOf(const QString& subject, const Event& event) {
        if (subject == QLatin1String("member")) return event.memberId;
        if (subject == QLatin1String("user")) return event.actorId ? event.actorId : event.memberId;
        return event.optionMembers.value(subject, 0);
    }

    rx::Values ReflexEngine::valuesFor(const Event& event) const {
        rx::Values values = event.options;
        addPerson(values, QStringLiteral("member"), event.memberId, event.memberUsername, event.memberDisplay);
        addPerson(values, QStringLiteral("user"), event.actorId ? event.actorId : event.memberId,
                  event.actorId ? event.actorUsername : event.memberUsername,
                  event.actorId ? event.actorDisplay : event.memberDisplay);

        // How many members there are is counted only when a template or a condition names it (fillSaved).
        values.insert(QStringLiteral("server.name"),
                      rx::Value{ ctx_.services.profile.current()->name, {}, {}, {}, {} });
        values.insert(QStringLiteral("date"), rx::Value{ QDateTime::currentDateTimeUtc().date().toString(Qt::ISODate), {}, {}, {}, {} });

        // Here: where it happened, or for a press where the post is.
        if (const uint64_t place = event.postChannelId ? event.postChannelId : event.channelId; place != 0) {
            const QString link = QStringLiteral("<#%1>").arg(place);
            values.insert(QStringLiteral("here"), rx::Value{ ctx_.messageController.itemName(place, false), {}, link, {}, {} });
        }
        if (event.channelId != 0) {
            const QString link = QStringLiteral("<#%1>").arg(event.channelId);
            values.insert(QStringLiteral("message.channel"), rx::Value{ ctx_.messageController.itemName(event.channelId, false), {}, link, {}, {} });
        }
        if (event.messageId != 0) {
            values.insert(QStringLiteral("message.text"), rx::Value{ event.messageText, {}, {}, {}, {} });
            values.insert(QStringLiteral("message.author"), values.value(QStringLiteral("member.mention")));
        }
        for (auto it = event.extra.constBegin(); it != event.extra.constEnd(); ++it) values.insert(it.key(), it.value());
        return values;
    }

    void ReflexEngine::fillSaved(const QString& key, Run& r) const {
        // The member count, from the members kept in memory, once a run.
        if (key == QLatin1String("server.members")) {
            if (!r.values.contains(key)) {
                const int members = static_cast<int>(ctx_.userDatabase.memberIds().size());
                r.values.insert(key, rx::Value{ QString::number(members), {}, {}, members, {} });
            }
            return;
        }

        const QString name = rx::savedValueOf(key);
        if (name.isEmpty()) return;
        const auto saved = values_.byKey(name);
        if (!saved) {
            r.values.remove(key);
            return;
        }
        const uint64_t valueId = saved->id;
        const QStringList parts = key.split(QLatin1Char('.'));

        // How many, and who: the top of a number, written out a line each, names made safe now.
        if (parts.first() == QLatin1String("top")) {
            rx::Value v;
            int place = 0;
            for (const auto& [member, number] : values_.top(valueId, rx::kMaxTop)) {
                // Each member looked up once a run, however many lists name them.
                auto name = r.names.constFind(member);
                if (name == r.names.constEnd())
                    name = r.names.insert(member, rx::escapeValue(shownName(memberOf(member))));
                v.lines.append(QStringLiteral("%1 %2 · %3").arg(rx::ordinal(++place), *name, rx::thousands(number)));
            }
            if (v.lines.isEmpty()) v.lines.append(QStringLiteral("–"));
            r.values.insert(key, v);
            return;
        }

        if (parts.first() == QLatin1String("count")) {
            const qint64 n = values_.entryCount(valueId);
            r.values.insert(key, rx::Value{ QString::number(n), {}, {}, n, {} });
            return;
        }

        // A member's, of the subject before ".value." or ".rank.", or the server's.
        const QString kind = parts.at(parts.size() - 2);
        const QString subject = parts.mid(0, parts.size() - 2).join(QLatin1Char('.'));
        const uint64_t member = subject == QLatin1String("server") ? 0 : subjectOf(subject, r.event);
        if (saved->value.perMember && member == 0) {
            r.values.insert(key, rx::Value{});
            return;
        }

        if (kind == QLatin1String("rank")) {
            const auto rank = values_.rank(valueId, member);
            r.values.insert(key, rank ? rx::Value{ QString::number(*rank), {}, {}, *rank, {} } : rx::Value{});
            return;
        }

        // The number as it is now in this run, or a line of the list at random.
        const auto overlaid = r.overlay.constFind({ valueId, member });
        if (saved->value.number) {
            const qint64 n = overlaid != r.overlay.constEnd() ? overlaid->number : values_.number(valueId, member);
            r.values.insert(key, rx::Value{ QString::number(n), {}, {}, n, {} });
            return;
        }
        const QStringList lines = overlaid != r.overlay.constEnd() ? overlaid->lines : values_.lines(valueId, member);
        const QString line = lines.isEmpty() ? QString()
                                             : lines.at(static_cast<int>(QRandomGenerator::global()->bounded(static_cast<quint32>(lines.size()))));
        r.values.insert(key, rx::Value{ line, {}, {}, {}, {} });
    }

    std::optional<QString> ReflexEngine::renderFor(const QString& text, Run& r, bool ping, bool plain) const {
        QString why;
        const rx::Catalog catalog = values_.catalog();
        rx::detail::Reader reader;
        reader.catalog = &catalog;
        reader.inButton = r.event.pressed;
        reader.madeChannel = r.made != 0;
        for (int i = 1; r.event.extra.contains(QStringLiteral("form.%1").arg(i)); ++i) reader.formQuestions = i;
        if (r.event.extra.contains(QStringLiteral("form.answers"))) reader.formQuestions = std::max(reader.formQuestions, 0);
        const QSet<QString> allowed = reader.keys(r.def);
        const auto parts = rx::parseTemplate(text, why, &allowed);
        if (!parts) return std::nullopt;

        // Saved values as they are at this step, not as they were when the run began; each once, however often named.
        QSet<QString> filled;
        for (const rx::Part& p : *parts)
            if (p.value && !filled.contains(p.text)) {
                filled.insert(p.text);
                fillSaved(p.text, r);
            }
        const QString out = rx::render(*parts, r.values, ping, plain);
        if (out.trimmed().isEmpty() || out.size() > rx::kMaxRenderedLength) return std::nullopt;
        return out;
    }

    bool ReflexEngine::holds(const rx::Condition& c, Run& r) {
        switch (c.kind) {
            case rx::ConditionKind::HasRole:
            case rx::ConditionKind::LacksRole: {
                const uint64_t who = subjectOf(c.subject, r.event);
                const bool has = who != 0 && (c.role == kEveryoneRoleId || ctx_.roles.rolesOf(who).contains(c.role));
                return c.kind == rx::ConditionKind::HasRole ? has : !has;
            }

            case rx::ConditionKind::AccountAge: {
                const User u = memberOf(subjectOf(c.subject, r.event));
                if (u.userId() == 0 || !u.createdAt().isValid()) return false;
                const qint64 age = u.createdAt().secsTo(QDateTime::currentDateTimeUtc());
                return c.op == rx::Op::AtLeast ? age >= c.seconds : age <= c.seconds;
            }

            case rx::ConditionKind::InChannel:
                return r.event.channelId != 0 && c.channels.contains(ctx_.messageController.permissionsFrom(r.event.channelId));

            case rx::ConditionKind::Compare: {
                fillSaved(c.value, r);
                const rx::Value v = r.values.value(c.value);
                switch (c.op) {
                    case rx::Op::Is:       return v.text.compare(c.operand, Qt::CaseInsensitive) == 0;
                    case rx::Op::IsNot:    return v.text.compare(c.operand, Qt::CaseInsensitive) != 0;
                    case rx::Op::Contains: return v.text.contains(c.operand, Qt::CaseInsensitive);
                    case rx::Op::AtLeast:
                    case rx::Op::AtMost: {
                        bool ok = false;
                        const double right = c.operand.toDouble(&ok);
                        if (!ok) return false;
                        const double left = v.number ? static_cast<double>(*v.number) : v.text.toDouble(&ok);
                        if (!ok) return false;
                        return c.op == rx::Op::AtLeast ? left >= right : left <= right;
                    }
                }
                return false;
            }
        }
        return false;
    }

    // --- Runs ---

    void ReflexEngine::run(uint64_t id, const Event& event) {
        if (pausedAll_) return;

        // What happens in a channel a reflex made, or in a thread of one, never sets that reflex off: no loops.
        if (event.channelId != 0 && ctx_.messageController.reflexOf(ctx_.messageController.permissionsFrom(event.channelId)) == id) return;

        Run r;
        r.id = id;
        r.event = event;
        r.runId = generateSnowflake();
        r.startedMs = nowMs();
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) return;
            r.def = *it->def;
            r.saver = it->rec.saver;
            r.persona = it->personaName;
            r.picture = it->pictureHash;
        }

        // Saved again since this was set off: only what it listens to now, where it listens now.
        if (r.def.trigger != event.trigger
            || (event.channelId != 0 && !r.def.channels.isEmpty() && rx::hasPlace(r.def.trigger) && r.def.trigger != rx::Trigger::Command
                && !r.def.channels.contains(ctx_.messageController.permissionsFrom(event.channelId))))
            return;

        // Inside a private thread its saver is not let into, nothing happens: what is said there is not theirs to act on.
        if (event.channelId != 0 && !ctx_.messageController.letsIn(r.saver, event.channelId)) return;

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(id, refusal, args, 0);
            return;
        }

        r.values = valuesFor(event);
        r.reflexJson = reflexDetail(id, r.def.name);
        execute(r, {});
    }

    void ReflexEngine::execute(Run& r, const QVector<int>& resume) {
        // Only if every condition holds; otherwise it was not for this one, and only the history says so.
        if (resume.isEmpty()) {
            for (int i = 0; i < r.def.conditions.size(); ++i) {
                const bool held = holds(r.def.conditions[i], r);
                if (r.dry) r.report.append(QJsonObject{ {"where", "only_if"}, {"index", i}, {"what", "condition"}, {"ok", held} });
                if (held) continue;
                if (r.dry) return;
                r.failReason = QStringLiteral("CONDITION");
                r.failArgs = QJsonObject{ {"index", i} };
                recordRun(r, QStringLiteral("skipped"));
                return;
            }
        }

        const Flow flow = runList(r.def.steps, r, 0, resume);
        if (r.dry) return;
        if (flow == Flow::Waited) {
            recordRun(r, QStringLiteral("waiting"));
            return;
        }
        if (flow == Flow::Stop) {
            recordRun(r, QStringLiteral("failed"));
            return;
        }

        // Counted once, when it began; three failures in a row pause it.
        bool tooManyFailures = false;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(r.id);
            if (it == entries_.end()) return;
            const qint64 now = nowMs();
            it->rec.lastRunMs = now;

            // Runs by the day for the last week: today's goes up by one, older days drop off.
            if (!r.resumed) {
                QJsonArray runs = it->rec.runs;
                const qint64 today = now / (24LL * 3600 * 1000);
                bool counted = false;
                QJsonArray kept;
                for (const QJsonValue& v : runs) {
                    const QJsonArray pair = v.toArray();
                    const qint64 day = static_cast<qint64>(pair.at(0).toDouble());
                    int count = pair.at(1).toInt();
                    if (day <= today - 7) continue;
                    if (day == today) {
                        ++count;
                        counted = true;
                    }
                    kept.append(QJsonArray{ static_cast<double>(day), count });
                }
                if (!counted) kept.append(QJsonArray{ static_cast<double>(today), 1 });
                it->rec.runs = kept;
            }

            it->failures = r.failed ? it->failures + 1 : 0;
            tooManyFailures = it->failures >= rx::kFailuresToPause;
            if (tooManyFailures) it->failures = 0;
        }
        recordRun(r, r.failed ? QStringLiteral("failed") : QStringLiteral("done"));
        if (tooManyFailures) pause(r.id, QStringLiteral("FAILING"), {}, 0);
        else persist(r.id);
    }

    ReflexEngine::Flow ReflexEngine::runList(const std::vector<rx::Step>& steps, Run& r, int depth, const QVector<int>& resume) {
        int i = 0;

        // Carrying on: inside the If it waited in, then after it; or after the wait itself.
        if (!resume.isEmpty()) {
            i = resume[0];
            if (resume.size() > 1) {
                const rx::Step& s = steps[static_cast<size_t>(i)];
                r.position.append(i);
                r.position.append(resume[1]);
                const Flow inner = runList(resume[1] == 0 ? s.then : s.otherwise, r, depth + 1, resume.mid(2));
                r.position.resize(r.position.size() - 2);
                if (inner != Flow::Go) return inner;
            }
            ++i;
        }

        for (; i < static_cast<int>(steps.size()); ++i) {
            if (r.failed) return Flow::Go;
            r.position.append(i);
            const Flow flow = runStep(steps[static_cast<size_t>(i)], r, depth);
            r.position.removeLast();
            if (flow != Flow::Go) return flow;
        }
        return Flow::Go;
    }

    ReflexEngine::Flow ReflexEngine::runStep(const rx::Step& step, Run& r, int depth) {
        // A line of a dry run's account, and a failure that stops this run (not the reflex).
        const auto note = [&](const char* what, const QJsonObject& args, const QString& text = QString(), bool ok = true) {
            if (!r.dry) return;
            QJsonObject line{ {"where", "step"}, {"step", pathOf(r.position)}, {"what", what}, {"args", args}, {"ok", ok} };
            if (!text.isNull()) line["text"] = text;
            r.report.append(line);
        };
        const auto fail = [&](const QString& reason, const QJsonObject& args = {}) {
            r.failed = true;
            r.failReason = reason;
            r.failArgs = args;
            r.failStep = pathOf(r.position);
            QJsonObject shown = args;
            shown["reason"] = reason;
            note("fail", shown, QString(), false);
            return Flow::Go;
        };

        // A reason the reflex itself can't go on: paused, and this run stops there. A dry run only says so, and a
        // press or a pick fails only itself: a post's steps are as they were posted, and no member may switch the
        // reflex off by pressing an old one.
        const auto stopFor = [&](const QString& reason, const QJsonObject& args) {
            if (r.dry || r.fromPost) return fail(reason, args);
            r.failReason = reason;
            r.failArgs = args;
            r.failStep = pathOf(r.position);
            pause(r.id, reason, args, 0);
            return Flow::Stop;
        };

        if (++r.taken > rx::kMaxSteps) return fail(QStringLiteral("TOO_MANY_STEPS"));

        // A post's or a reply's words: its text, or one of its texts at random.
        const auto words = [&]() -> std::optional<QString> {
            const QString chosen = step.choices.isEmpty()
                ? step.text
                : step.choices.at(static_cast<int>(QRandomGenerator::global()->bounded(static_cast<quint32>(step.choices.size()))));
            return renderFor(chosen, r, step.pingMember);
        };

        // Its pictures and videos, as the message names them, and the blobs that are.
        const QString media = rx::mediaTokens(step.media);
        const QSet<QString> mediaSet = rx::mediaIdsOf(step);
        const QVector<QString> mediaIds(mediaSet.begin(), mediaSet.end());

        // Posted as every channel message is: sealed with the channel's key, under the reflex's name.
        const auto post = [&](uint64_t channelId, const QString& text, bool answer) -> bool {
            const QString channel = QString::number(channelId);
            QString sealed, sealedArgs;
            try {
                NCCrypt crypt(ctx_.messageController.channelKey(channelId));
                sealed = QString::fromStdString(crypt.msgEncrypt((media + text).toStdString()));
                if (answer && !r.event.invocationArgs.isEmpty())
                    sealedArgs = QString::fromStdString(crypt.msgEncrypt(r.event.invocationArgs.toStdString()));
            } catch (const std::exception&) {
                return false;
            }
            if (!isAcceptableChatContent(sealed)) return false;

            // Named as the reflex for whoever reads the frame by name; it is never stored.
            Message msg(r.persona, sealed, channel);
            msg.setUserId(Message::kReflexAuthorId);
            msg.setReflex(QString::number(r.id), r.persona, r.picture);
            if (answer && rx::isUsed(r.event.trigger))
                msg.setInvocation(r.event.actorId, r.event.trigger == rx::Trigger::Command ? QStringLiteral("command") : QStringLiteral("action"),
                                  r.event.invocationName, sealedArgs);
            if (!ctx_.messageController.handleClientMessage(msg, {}, nullptr, mediaIds)) return false;
            recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, channelId),
                        QJsonObject{ {"reflex", r.reflexJson}, {"channel", channel} });
            return true;
        };

        // A member a step is about, still here.
        const auto memberFor = [&](const QString& subject) -> uint64_t {
            const uint64_t whom = subjectOf(subject, r.event);
            const User u = whom ? memberOf(whom) : User();
            return u.userId() != 0 && u.isActive() ? whom : 0;
        };

        switch (step.kind) {
            case rx::StepKind::Post: {
                // By id, or the channel the run is in or made.
                const uint64_t target = step.place.isEmpty() ? step.channel : placeChannel(step, r);
                const QJsonObject where{ {"channel", QString::number(target)} };

                // A test run has made nothing: its words are shown, nowhere.
                if (r.dry && target == kDryMade) {
                    const auto shown = (step.card || !step.media.empty()) && step.text.isEmpty() && step.choices.isEmpty() ? std::optional<QString>(QString()) : words();
                    if (!shown) return fail(QStringLiteral("TEXT_EMPTY"));
                    note("post", QJsonObject{ {"into", "new"} }, *shown);
                    return Flow::Go;
                }
                if (target == 0 || !ctx_.messageController.channelExists(target)) return stopFor(QStringLiteral("CHANNEL_GONE"), where);

                // As the saver may write there now. A lock that keeps them out passes, like a time-out. A channel this
                // reflex made is closed to everyone but its member: there the saver is judged by what they hold
                // server-wide, which is what let them make it.
                const bool own = target == r.made || ctx_.messageController.reflexOf(target) == r.id;
                const quint64 perms = own ? ctx_.roles.serverPermissions(r.saver) | ViewChannel
                                          : channelPermissions(ctx_, r.saver, QString::number(target));
                if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
                    if (ctx_.roles.lockedOut(r.saver, ctx_.messageController.permissionsFrom(target)))
                        return fail(QStringLiteral("CHANNEL_LOCKED"), where);
                    QJsonObject args = where;
                    args["permission"] = permissionKey(SendMessages);
                    return stopFor(QStringLiteral("SAVER_LOST"), args);
                }
                if (!step.media.empty() && !hasPermission(perms, AttachFiles)) {
                    QJsonObject args = where;
                    args["permission"] = permissionKey(AttachFiles);
                    return stopFor(QStringLiteral("SAVER_LOST"), args);
                }
                // A thread a moderator closed takes no post from a reflex either: this run only.
                if (!own && threadWriteRefusal(ctx_, target, perms)) return fail(QStringLiteral("CANNOT_POST"), where);

                // A card may say everything in its title and fields.
                const bool look = step.card || !step.buttons.empty() || step.menu;
                const auto text = (step.card || !step.media.empty()) && step.text.isEmpty() && step.choices.isEmpty() ? std::optional<QString>(QString()) : words();
                if (!text) return fail(QStringLiteral("TEXT_EMPTY"));
                if (r.dry) {
                    QJsonObject args = where;
                    if (look) args["buttons"] = static_cast<int>(step.buttons.size());
                    if (!step.media.empty()) args["media"] = static_cast<int>(step.media.size());
                    note("post", args, *text);
                    return Flow::Go;
                }
                if (look ? !postLook(r, step, target, *text, false) : !post(target, *text, false))
                    return fail(QStringLiteral("POST_FAILED"), where);
                return Flow::Go;
            }

            case rx::StepKind::Reply: {
                const bool look = step.card || !step.buttons.empty() || step.menu;
                const auto text = (step.card || !step.media.empty()) && step.text.isEmpty() && step.choices.isEmpty() ? std::optional<QString>(QString()) : words();
                if (!text) return fail(QStringLiteral("TEXT_EMPTY"));

                // Only to them: to each of their sessions, and kept nowhere.
                if (step.toUser) {
                    if (r.dry) {
                        note("reply_user", step.media.empty() ? QJsonObject() : QJsonObject{ {"media", static_cast<int>(step.media.size())} }, *text);
                        return Flow::Go;
                    }

                    // Pictures only where the saver may still attach files: there, or anywhere when it happened nowhere.
                    if (!step.media.empty()) {
                        const uint64_t where = r.event.postChannelId ? r.event.postChannelId : r.event.channelId;
                        const quint64 perms = where ? channelPermissions(ctx_, r.saver, QString::number(where))
                                                    : ctx_.roles.serverPermissions(r.saver);
                        if (!hasPermission(perms, AttachFiles))
                            return fail(QStringLiteral("CANNOT_POST"), QJsonObject{ {"channel", QString::number(where)} });
                    }

                    // Its pictures only they may fetch: nothing keeps them for an answer that is kept nowhere.
                    const uint64_t to = r.event.actorId ? r.event.actorId : r.event.memberId;
                    if (to != 0) ctx_.messageController.attachments().grantTo(mediaIds, to);
                    if (step.card) {
                        // Only to them a card is its words: a title and its fields, each on a line.
                        QStringList lines;
                        if (const auto title = renderFor(step.title, r, false); title && !step.title.isEmpty())
                            lines << QStringLiteral("**%1**").arg(*title);
                        if (!text->isEmpty()) lines << *text;
                        for (const rx::CardField& f : step.fields)
                            if (const auto v = renderFor(f.value, r, false)) lines << QStringLiteral("%1: %2").arg(rx::escapeValue(f.name), *v);
                        const QString joined = media + lines.join(QLatin1Char('\n'));
                        QJsonObject card{ {"channelId", QString::number(r.event.postChannelId ? r.event.postChannelId : r.event.channelId)},
                                          {"reflex", QJsonObject{ {"id", QString::number(r.id)}, {"name", r.persona}, {"picture", r.picture} }},
                                          {"text", joined}, {"at", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)} };
                        if (to != 0 && !joined.trimmed().isEmpty()) sendToUser(ctx_, to, MAGIC_REFLEX_EPHEMERAL, card);
                        return Flow::Go;
                    }

                    QJsonObject body{ {"channelId", QString::number(r.event.postChannelId ? r.event.postChannelId : r.event.channelId)},
                                      {"reflex", QJsonObject{ {"id", QString::number(r.id)}, {"name", r.persona}, {"picture", r.picture} }},
                                      {"text", media + *text}, {"at", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)} };
                    if (!r.event.invocationName.isEmpty())
                        body["invocation"] = QJsonObject{ {"kind", r.event.trigger == rx::Trigger::Command ? "command" : "action"},
                                                          {"name", r.event.invocationName}, {"args", r.event.invocationArgs} };
                    if (to != 0) sendToUser(ctx_, to, MAGIC_REFLEX_EPHEMERAL, body);
                    return Flow::Go;
                }

                // In the channel it happened in, with who used it and how; the saver must be able to write there.
                const uint64_t channel = r.event.postChannelId ? r.event.postChannelId : r.event.channelId;
                const quint64 perms = channel ? channelPermissions(ctx_, r.saver, QString::number(channel)) : 0;
                if (r.dry && channel == 0) {
                    note("reply_channel", {}, *text);
                    return Flow::Go;
                }
                if (channel == 0 || !hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)
                    || (!step.media.empty() && !hasPermission(perms, AttachFiles)) || threadWriteRefusal(ctx_, channel, perms))
                    return fail(QStringLiteral("CANNOT_POST"), QJsonObject{ {"channel", QString::number(channel)} });
                if (r.dry) {
                    QJsonObject args{ {"channel", QString::number(channel)} };
                    if (!step.media.empty()) args["media"] = static_cast<int>(step.media.size());
                    note("reply_channel", args, *text);
                    return Flow::Go;
                }
                if (look ? !postLook(r, step, channel, *text, true) : !post(channel, *text, true)) return fail(QStringLiteral("POST_FAILED"));
                return Flow::Go;
            }

            case rx::StepKind::GiveRole:
            case rx::StepKind::TakeRole: {
                // A role, given or taken: the member the step names, on the saver's terms.
                const bool giving = step.kind == rx::StepKind::GiveRole;
                const uint64_t whom = memberFor(step.target);
                const QJsonObject args{ {"role", QString::number(step.role)}, {"member", QString::number(whom)} };
                if (whom == 0) return fail(QStringLiteral("NO_MEMBER"), args);

                // Checked and changed as the roles stood at the check: a role that gained permissions in between is
                // checked again, a few times at most, rather than handed out on the old check.
                QString result = QStringLiteral("ROLE_CHANGED");
                bool heldBefore = false;
                for (int attempt = 0; attempt < 5 && result == QLatin1String("ROLE_CHANGED"); ++attempt) {
                    const uint64_t checkedAt = ctx_.roles.generation();
                    uint64_t lockedIn = 0;
                    const QString refusal = roleChangeRefusal(ctx_, r.saver, whom, step.role, giving, &lockedIn);

                    // A lock that keeps the saver out lifts by itself: this run fails, as a post does where it holds.
                    if (lockedIn != 0) {
                        QJsonObject where = args;
                        where["channel"] = QString::number(lockedIn);
                        return fail(QStringLiteral("CHANNEL_LOCKED"), where);
                    }
                    if (refusal == QLatin1String("ROLE_NOT_FOUND"))
                        return stopFor(QStringLiteral("ROLE_GONE"), QJsonObject{ {"role", QString::number(step.role)} });
                    if (refusal == QLatin1String("FORBIDDEN") || refusal == QLatin1String("CANNOT_GRANT"))
                        return stopFor(QStringLiteral("SAVER_LOST"), QJsonObject{ {"role", QString::number(step.role)} });
                    if (!refusal.isEmpty()) return fail(refusal, args);   // above the saver, or one that can't be held: this member
                    if (r.dry) {
                        note(giving ? "give_role" : "take_role", args);
                        return Flow::Go;
                    }
                    // Held before this step: a timed give must not take back what was theirs already (by hand, or
                    // longer). Held only for a while, from an earlier timed give, it is given again: the time starts over.
                    heldBefore = giving && ctx_.roles.rolesOf(whom).contains(step.role)
                              && !ctx_.services.scheduler.has(reflexWaitKey(whom, step.role));
                    result = giving ? ctx_.roles.assign(whom, step.role, checkedAt) : ctx_.roles.unassign(whom, step.role, checkedAt);
                }
                if (!result.isEmpty()) return fail(result, args);

                // Nothing was given, so there is nothing to time, tell or take back.
                if (heldBefore && step.seconds > 0) return Flow::Go;

                const auto role = ctx_.roles.role(step.role);
                recordAudit(ctx_, r.saver, giving ? audit::MemberRoleAdd : audit::MemberRoleRemove, AuditTarget::User, whom,
                            QJsonObject{ {"role", QJsonObject{ {"id", QString::number(step.role)}, {"name", role ? role->name : QString()} }},
                                         {"reflex", r.reflexJson} });

                // Told to them now, or once after a pick that changes several.
                if (r.syncLater) {
                    r.rolesChanged.insert(whom);
                } else {
                    syncRolesToLiveClients(ctx_, whom);
                    ctx_.messageController.sendChannelStructureToUser(whom);
                    if (ctx_.presence) ctx_.presence->refreshUserList();
                }

                // Given for a while: taken back when the time is up, restarts or not.
                if (giving && step.seconds > 0) {
                    const MessageDatabase::ReflexWait wait{ generateSnowflake(), r.id, whom, step.role,
                                                            nowMs() + static_cast<qint64>(step.seconds) * 1000 };
                    ctx_.messageController.addReflexWaitRecord(wait);
                    armWait(wait);
                }
                return Flow::Go;
            }

            case rx::StepKind::If: {
                const bool held = holds(step.condition, r);
                note("if", QJsonObject{ {"holds", held} });
                r.position.append(held ? 0 : 1);
                const Flow flow = runList(held ? step.then : step.otherwise, r, depth + 1, {});
                r.position.removeLast();
                return flow;
            }

            case rx::StepKind::Wait: {
                // As long as the step says, or as an option of the command does, within a minute and thirty days.
                qint64 seconds = step.seconds;
                if (!step.option.isEmpty()) {
                    const auto given = r.event.options.value(QStringLiteral("option.") + step.option).number;
                    if (!given || *given <= 0) return fail(QStringLiteral("WAIT_OPTION"), QJsonObject{ {"option", step.option} });
                    seconds = std::clamp<qint64>(*given * step.unit, rx::kMinWaitSeconds, rx::kMaxWaitSeconds);
                }
                if (r.dry) {
                    note("wait", QJsonObject{ {"seconds", static_cast<double>(seconds)} });
                    return Flow::Go;
                }

                // Only so many waiting in a reflex, and only a few of them set off by one person, so nobody fills
                // them all; counted and kept under one lock.
                r.dueMs = nowMs() + seconds * 1000;
                const uint64_t person = r.event.actorId ? r.event.actorId : r.event.memberId;
                {
                    std::unique_lock lock(mutex_);
                    int waitingHere = 0, theirs = 0;
                    for (const Waiting& w : waiting_) {
                        if (w.reflex != r.id) continue;
                        ++waitingHere;
                        theirs += person != 0 && w.person == person ? 1 : 0;
                    }
                    if (waitingHere >= rx::kMaxWaitingRuns || theirs >= kMaxWaitingPerPerson) {
                        lock.unlock();
                        return fail(QStringLiteral("TOO_MANY_WAITING"));
                    }
                    waiting_.insert(r.runId, Waiting{ r.id, r.dueMs, person, false });
                }

                // Kept with the steps it started with, where it stopped and what set it off, sealed; then put by.
                r.waitStep = pathOf(r.position);
                const QJsonObject event = r.event.toJson();
                const QJsonObject data{ {"definition", rx::toJson(r.def)}, {"event", event}, {"position", pathOf(r.position)},
                                        {"taken", r.taken}, {"startedMs", static_cast<double>(r.startedMs)},
                                        {"made", QString::number(r.made)} };
                MessageDatabase::ReflexRow row{ r.runId, r.id, r.dueMs, sealRow(data, r.runId) };
                row.people = peopleOf(event);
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
                return Flow::Waited;
            }

            case rx::StepKind::ChangeValue:
            case rx::StepKind::AddLine: {
                const auto saved = values_.byKey(step.value);
                if (!saved) return fail(QStringLiteral("VALUE_GONE"), QJsonObject{ {"value", step.value} });
                const uint64_t member = saved->value.perMember ? memberFor(step.target) : 0;
                QJsonObject args{ {"value", step.value}, {"member", QString::number(member)} };
                if (saved->value.perMember && member == 0) return fail(QStringLiteral("NO_MEMBER"), args);
                const QPair<uint64_t, uint64_t> where{ saved->id, member };

                if (step.kind == rx::StepKind::ChangeValue) {
                    const auto overlaid = r.overlay.constFind(where);
                    const qint64 from = overlaid != r.overlay.constEnd() ? overlaid->number : values_.number(saved->id, member);
                    qint64 to = 0;
                    if (r.dry) {
                        to = std::clamp(step.setTo ? step.amount : from + step.amount, saved->value.min, saved->value.max);
                        r.overlay[where].number = to;
                    } else {
                        to = values_.change(saved->id, member, step.setTo, step.amount, r.id, 0, nowMs());
                    }
                    args["from"] = static_cast<double>(from);
                    args["to"] = static_cast<double>(to);
                    note("change_value", args);
                    return Flow::Go;
                }

                // A line, in one line, at most as long as a line may be.
                // Kept as its words: it is made safe each time it is shown.
                const auto line = renderFor(step.text, r, false, true);
                if (!line) return fail(QStringLiteral("TEXT_EMPTY"));
                const QString kept = line->simplified().left(rx::kMaxLineLength);
                if (r.dry) {
                    if (!r.overlay.contains(where)) r.overlay[where].lines = values_.lines(saved->id, member);
                    r.overlay[where].lines.append(kept);
                    note("add_line", args, kept);
                    return Flow::Go;
                }
                if (const QString refusal = values_.addLine(saved->id, member, kept, r.id, 0, nowMs()); !refusal.isEmpty())
                    return fail(refusal, args);
                return Flow::Go;
            }

            case rx::StepKind::Timeout: {
                // The time-out, as the saver could give it: the permission, a member below them, never an administrator.
                const uint64_t whom = memberFor(step.target);
                const QJsonObject args{ {"member", QString::number(whom)}, {"seconds", step.seconds} };
                if (whom == 0) return fail(QStringLiteral("NO_MEMBER"), args);
                if (!hasPermission(ctx_.roles.serverPermissions(r.saver), TimeoutMembers))
                    return stopFor(QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(TimeoutMembers)} });
                if (ctx_.roles.isOwner(whom) || hasPermission(ctx_.roles.serverPermissions(whom), Administrator))
                    return fail(QStringLiteral("CANNOT_TIME_OUT_ADMIN"), args);
                if (whom == r.saver || !ctx_.roles.canTarget(r.saver, whom)) return fail(QStringLiteral("INSUFFICIENT_RANK"), args);
                if (r.dry) {
                    note("timeout", args);
                    return Flow::Go;
                }

                // A longer one that stands is kept, as the lock step keeps its own: this one would only cut it short.
                const qint64 until = nowMs() + static_cast<qint64>(step.seconds) * 1000;
                if (ctx_.roles.timedOutUntil(whom) > until) return Flow::Go;
                if (const QString result = ctx_.roles.setTimeout(whom, until, r.saver); !result.isEmpty()) return fail(result, args);
                scheduleTimeoutEnd(ctx_, whom, until);
                recordAudit(ctx_, r.saver, audit::MemberTimeout, AuditTarget::User, whom,
                            QJsonObject{ {"until", QString::number(until)}, {"seconds", step.seconds}, {"reflex", r.reflexJson} });
                announceTimeoutChange(ctx_, whom);
                return Flow::Go;
            }

            default:
                break;
        }
        return runMore(step, r, depth);
    }

    // --- Waits ---

    void ReflexEngine::armRun(uint64_t runId, qint64 dueMs) {
        ctx_.services.scheduler.at(dueMs, QStringLiteral("reflex-run:") + QString::number(runId), [this, runId] {
            if (stopping_) return;
            startGuarded(pool_, "resume", [this, runId] {
                if (!stopping_) resume(runId);
            });
        });
    }

    void ReflexEngine::resume(uint64_t runId, const std::optional<rx::Values>& answers) {
        // Every run waits while everything is paused: they are armed again when it all runs again.
        if (pausedAll_) return;

        auto& store = ctx_.messageController.reflexStore();
        const auto row = store.reflexRow(Rows::Waiting, runId);
        // Carried on once: by its time or by an answer, whichever takes it from the waiting first.
        uint64_t reflex = 0;
        {
            std::unique_lock lock(mutex_);
            if (!waiting_.contains(runId)) return;
            reflex = waiting_.value(runId).reflex;
            waiting_.remove(runId);
        }
        if (!row) return;
        store.removeReflexRow(Rows::Waiting, runId);

        Run r;
        r.id = reflex != 0 ? reflex : row->owner;
        r.runId = runId;
        r.resumed = true;
        const QJsonObject data = openRow(row->data, runId);
        r.event = Event::fromJson(data.value("event").toObject());
        r.taken = data.value("taken").toInt();
        r.startedMs = static_cast<qint64>(data.value("startedMs").toDouble());

        // A form carries on with its answers; one left unanswered ends the run when its hour is up.
        const bool asked = data.contains("form");
        if (answers)
            for (auto it = answers->constBegin(); it != answers->constEnd(); ++it) r.event.extra.insert(it.key(), it.value());

        // Only a reflex still here and on carries on; a run of one switched off, paused or deleted stops.
        bool going = false;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(r.id);
            going = it != entries_.constEnd() && !it->rec.deleted && it->rec.enabled && it->def
                 && !(it->rec.pausedUntil == 0 || it->rec.pausedUntil > nowMs());
            if (it != entries_.constEnd()) {
                r.saver = it->rec.saver;
                r.persona = it->personaName;
                r.picture = it->pictureHash;
                r.reflexJson = reflexDetail(r.id, it->def ? it->def->name : QString());
            }
        }

        // The steps it started with; a saved value they name since deleted stops it.
        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(data.value("definition").toObject(), error, where, &catalog);
        const QVector<int> position = positionOf(data.value("position").toArray());
        if (!going || !def || !fits(def->steps, position)) {
            if (def) r.def = *def;
            r.failReason = going ? QStringLiteral("CHANGED") : QStringLiteral("REFLEX_OFF");
            recordRun(r, QStringLiteral("stopped"));
            return;
        }
        if (asked && !answers) {
            r.def = *def;
            r.failReason = QStringLiteral("FORM_UNANSWERED");
            recordRun(r, QStringLiteral("skipped"));
            return;
        }
        r.def = *def;

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            r.failReason = refusal;
            recordRun(r, QStringLiteral("stopped"));
            if (!skip) pause(r.id, refusal, args, 0);
            return;
        }

        r.values = valuesFor(r.event);
        r.made = data.value("made").toString().toULongLong();
        restoreMade(r);
        execute(r, position);
    }

    // --- History ---

    void ReflexEngine::recordRun(const Run& r, const QString& state) {
        if (r.dry || r.id == 0) return;

        // What happened, by ids, and what set it off, to run it again: all of it sealed, the accounts it names tagged.
        QJsonObject data{ {"trigger", r.event.pressed ? QStringLiteral("button") : rx::triggerKey(r.def.trigger)},
                          {"member", QString::number(r.event.memberId)},
                          {"actor", QString::number(r.event.actorId)}, {"state", state},
                          {"event", r.event.toJson()} };
        if (!r.failReason.isEmpty()) {
            data["reason"] = r.failReason;
            data["args"] = r.failArgs;
            data["step"] = r.failStep;
        }
        if (state == QLatin1String("waiting")) {
            data["due"] = static_cast<double>(r.dueMs);
            data["step"] = r.waitStep;
        }

        saveRun(r.runId, r.id, r.startedMs, data);
        ctx_.messageController.reflexStore().trimReflexRows(Rows::Runs, r.id, rx::kMaxHistory);
    }
}
