#include "ReflexEngine.h"

#include "../handlers/HandlerSupport.h"
#include "../PresenceController.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Message.h"
#include "../../model/ServerContext.h"
#include "../../model/User.h"
#include "../../network/SecureProtocol.h"
#include "../../utils/CoreUtils.h"
#include "../../utils/ImageUtils.h"
#include "../../utils/NCCrypt.h"
#include "../../utils/UsernamePolicy.h"
#include "../../utils/dotenv.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QRunnable>

#include <algorithm>
#include <mutex>

namespace synapsys::controller {

    using namespace synapsys::model;
    namespace rx = synapsys::model::reflex;
    using services::MessageDatabase;

    namespace {
        constexpr const char* kSealColumn = "reflex";
        constexpr const char* kPersonaColumn = "reflex_persona";
        constexpr int kRunsKeptDays = 7;
        const QString kPausedAllSetting = QStringLiteral("reflexes_paused");

        qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

        /** @return The reflex and who saved it, for the audit log's details. */
        QJsonObject reflexDetail(uint64_t id, const QString& name) {
            return QJsonObject{ {"id", QString::number(id)}, {"name", name} };
        }

        /** @return Whether a pause holds now: -1 never, 0 until saved again, else until then. */
        bool pausedNow(qint64 pausedUntil, qint64 now) {
            return pausedUntil == 0 || pausedUntil > now;
        }

        /** @return Runs per day with today's one more, the last seven days kept. */
        QJsonArray countedRun(const QJsonArray& runs, qint64 now) {
            const qint64 today = now / (24LL * 3600 * 1000);
            QJsonArray out;
            bool counted = false;
            for (const QJsonValue& v : runs) {
                const QJsonArray pair = v.toArray();
                const qint64 day = static_cast<qint64>(pair.at(0).toDouble());
                int count = pair.at(1).toInt();
                if (day <= today - kRunsKeptDays) continue;
                if (day == today) {
                    ++count;
                    counted = true;
                }
                out.append(QJsonArray{ static_cast<double>(day), count });
            }
            if (!counted) out.append(QJsonArray{ static_cast<double>(today), 1 });
            return out;
        }

        int runsInWeek(const QJsonArray& runs, qint64 now) {
            const qint64 today = now / (24LL * 3600 * 1000);
            int total = 0;
            for (const QJsonValue& v : runs) {
                const QJsonArray pair = v.toArray();
                if (static_cast<qint64>(pair.at(0).toDouble()) > today - kRunsKeptDays) total += pair.at(1).toInt();
            }
            return total;
        }
    }

    ReflexEngine::ReflexEngine(ServerContext& ctx)
        : ctx_(ctx), serverBudget_(services::RateLimiter::refilling(kServerRunsPerMinute, 60)) {
        pool_.setMaxThreadCount(2);
    }

    ReflexEngine::~ReflexEngine() {
        stop();
    }

    void ReflexEngine::stop() {
        stopping_ = true;
        pool_.clear();
        pool_.waitForDone();
    }

    void ReflexEngine::load() {
        pausedAll_ = ctx_.userDatabase.serverSettings().value(kPausedAllSetting) == QLatin1String("1");

        std::unique_lock lock(mutex_);
        for (MessageDatabase::ReflexRecord& rec : ctx_.messageController.reflexRecords()) {
            Entry e;
            e.personaName = ctx_.userDatabase.openField(rec.persona, kPersonaColumn, rec.id).value_or(QString());
            e.pictureHash = rec.picture.isEmpty() ? QString() : User::avatarHashOf(rec.picture);

            // One that no longer opens, or reads wrong, is kept switched off: someone saves it again.
            if (!rec.deleted) {
                QString error, where;
                const auto plain = ctx_.userDatabase.openField(rec.sealed, kSealColumn, rec.id);
                const QJsonDocument doc = QJsonDocument::fromJson(plain.value_or(QString()).toUtf8());
                if (doc.isObject()) e.def = rx::parse(doc.object(), error, where);
                if (!e.def) rec.enabled = false;
            }
            e.rec = std::move(rec);
            entries_.insert(e.rec.id, std::move(e));
        }
        lock.unlock();

        // Roles given for a while: those due while the server was down are taken back now.
        for (const MessageDatabase::ReflexWait& wait : ctx_.messageController.reflexWaitRecords()) armWait(wait);
    }

    // --- Events ---

    void ReflexEngine::memberJoined(uint64_t userId) {
        const User user = ctx_.userDatabase.getUserAnyStatus(userId);
        if (user.userId() == 0) return;
        dispatch(Event{ rx::Trigger::MemberJoin, userId, 0, user.username(), user.displayName() });
    }

    void ReflexEngine::memberLeft(uint64_t userId, const QString& username, const QString& displayName,
                                  bool announce, bool banned) {
        // Their reflexes act as nobody now: paused until someone saves them again.
        QVector<uint64_t> theirs;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (e.rec.saver == userId && !e.rec.deleted) theirs.append(e.rec.id);
        }
        for (uint64_t id : theirs) pause(id, banned ? QStringLiteral("SAVER_BANNED") : QStringLiteral("SAVER_LEFT"), {}, 0);

        if (announce) dispatch(Event{ rx::Trigger::MemberLeave, userId, 0, username, displayName });
    }

    void ReflexEngine::roleChanged(uint64_t userId, quint64 roleId, bool given) {
        const User user = ctx_.userDatabase.getUserAnyStatus(userId);
        if (user.userId() == 0) return;
        dispatch(Event{ given ? rx::Trigger::RoleGiven : rx::Trigger::RoleTaken, userId, roleId, user.username(),
                        user.displayName() });
    }

    void ReflexEngine::dispatch(const Event& event) {
        if (stopping_ || pausedAll_) return;

        const qint64 now = nowMs();
        QVector<uint64_t> toRun;
        QVector<uint64_t> tooOften;
        {
            std::unique_lock lock(mutex_);
            for (Entry& e : entries_) {
                if (e.rec.deleted || !e.rec.enabled || !e.def || pausedNow(e.rec.pausedUntil, now)) continue;
                if (e.def->trigger != event.trigger) continue;
                if ((event.trigger == rx::Trigger::RoleGiven || event.trigger == rx::Trigger::RoleTaken)
                    && e.def->triggerRole != event.roleId)
                    continue;

                // Its cooldown: once per member, or once overall, in so long.
                const qint64 cooldownMs = static_cast<qint64>(e.def->cooldownSeconds) * 1000;
                if (e.def->cooldown == rx::Cooldown::Overall && e.lastOverall != 0 && now - e.lastOverall < cooldownMs) continue;
                if (e.def->cooldown == rx::Cooldown::PerMember) {
                    const qint64 last = e.lastByMember.value(event.userId, 0);
                    if (last != 0 && now - last < cooldownMs) continue;
                }

                // Thirty runs a minute, then a pause: whatever sets it off that often is not what was meant.
                while (!e.recentRuns.empty() && now - e.recentRuns.front() >= 60 * 1000) e.recentRuns.pop_front();
                if (static_cast<int>(e.recentRuns.size()) >= rx::kRunsPerMinute) {
                    tooOften.append(e.rec.id);
                    continue;
                }

                e.recentRuns.push_back(now);
                e.lastOverall = now;
                if (e.def->cooldown == rx::Cooldown::PerMember) {
                    e.lastByMember.insert(event.userId, now);

                    // Forgotten once they no longer hold anything back.
                    if (e.lastByMember.size() > 4096)
                        for (auto it = e.lastByMember.begin(); it != e.lastByMember.end();)
                            it = now - it.value() >= cooldownMs ? e.lastByMember.erase(it) : std::next(it);
                }
                toRun.append(e.rec.id);
            }
        }

        for (uint64_t id : tooOften)
            pause(id, QStringLiteral("RATE"), {}, now + static_cast<qint64>(rx::kRatePauseSeconds) * 1000);

        for (uint64_t id : toRun) {
            // The whole server's budget, and a bound on what waits: past either, the run is dropped.
            if (!serverBudget_.isAllowed(QStringLiteral("all"))) return;
            if (queued_.load() >= kMaxQueued) return;
            serverBudget_.recordFailure(QStringLiteral("all"));

            ++queued_;
            pool_.start(QRunnable::create([this, id, event] {
                --queued_;
                if (!stopping_) run(id, event);
            }));
        }
    }

    // --- Running ---

    QString ReflexEngine::saverRefusal(uint64_t saver, QJsonObject& args, bool& skip) const {
        skip = false;
        const User user = ctx_.userDatabase.getUserAnyStatus(saver);
        if (saver == 0 || user.userId() == 0) return QStringLiteral("SAVER_LEFT");
        if (!user.isActive()) return QStringLiteral("SAVER_BANNED");

        // A time-out passes: the run waits it out by not happening, and nothing is paused.
        if (ctx_.roles.isTimedOut(saver)) {
            skip = true;
            return QStringLiteral("SAVER_TIMED_OUT");
        }
        if (!hasPermission(ctx_.roles.serverPermissions(saver), ManageReflexes)) {
            args["permission"] = permissionKey(ManageReflexes);
            return QStringLiteral("SAVER_LOST");
        }
        return {};
    }

    void ReflexEngine::run(uint64_t id, const Event& event) {
        if (pausedAll_) return;

        rx::Definition def;
        uint64_t saver = 0;
        QString persona, picture;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) return;
            def = *it->def;
            saver = it->rec.saver;
            persona = it->personaName;
            picture = it->pictureHash;
        }

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(id, refusal, args, 0);
            return;
        }

        // The values, read once for the whole run.
        rx::Values values;
        values.memberId = event.userId;
        values.memberUsername = event.username;
        values.memberName = event.displayName.isEmpty() ? event.username : event.displayName;
        values.serverName = QString::fromStdString(dotenv::config.get<std::string>("SERVER_NAME", "Unnamed Server"));
        values.memberCount = std::max(0, ctx_.userDatabase.countUsers());
        values.date = QDateTime::currentDateTimeUtc().date().toString(Qt::ISODate);

        const QJsonObject reflexJson = reflexDetail(id, def.name);
        bool failed = false;
        int taken = 0;

        for (const rx::Step& step : def.steps) {
            if (++taken > rx::kMaxSteps) break;

            if (step.kind == rx::StepKind::Post) {
                const QString channel = QString::number(step.channel);
                if (!ctx_.messageController.channelExists(step.channel)) {
                    pause(id, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", channel} }, 0);
                    return;
                }

                // As the saver may write there now. A lock that keeps them out passes like a time-out.
                const quint64 perms = channelPermissions(ctx_, saver, channel);
                if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
                    if (ctx_.roles.lockedOut(saver, step.channel)) return;
                    pause(id, QStringLiteral("SAVER_LOST"),
                          QJsonObject{ {"permission", permissionKey(SendMessages)}, {"channel", channel} }, 0);
                    return;
                }

                QString why;
                const auto parts = rx::parseTemplate(step.text, why);
                if (!parts) {
                    failed = true;
                    break;
                }
                const QString text = rx::render(*parts, values, step.pingMember);
                if (text.size() > rx::kMaxRenderedLength) {
                    failed = true;
                    break;
                }

                // Sealed as every channel message is, with the channel's key.
                QString sealed;
                try {
                    sealed = QString::fromStdString(NCCrypt(ctx_.messageController.channelKey(step.channel))
                                                        .msgEncrypt(text.toStdString()));
                } catch (const std::exception&) {
                    failed = true;
                    break;
                }
                if (!isAcceptableChatContent(sealed)) {
                    failed = true;
                    break;
                }

                // Named as the reflex for whoever reads the frame by name; it is never stored.
                Message msg(persona, sealed, channel);
                msg.setUserId(Message::kReflexAuthorId);
                msg.setReflex(QString::number(id), persona, picture);
                if (!ctx_.messageController.handleClientMessage(msg, {})) {
                    failed = true;
                    break;
                }
                recordAudit(ctx_, saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, step.channel),
                            QJsonObject{ {"reflex", reflexJson}, {"channel", channel} });
                continue;
            }

            // A role, given or taken: the member who set it off, on the saver's terms.
            const bool giving = step.kind == rx::StepKind::GiveRole;
            const User target = ctx_.userDatabase.getUserAnyStatus(event.userId);
            if (target.userId() == 0 || !target.isActive()) break;     // gone since: nothing left to do

            const QString refusal = roleChangeRefusal(ctx_, saver, event.userId, step.role, giving);
            if (refusal == QLatin1String("ROLE_NOT_FOUND")) {
                pause(id, QStringLiteral("ROLE_GONE"), QJsonObject{ {"role", QString::number(step.role)} }, 0);
                return;
            }
            if (refusal == QLatin1String("FORBIDDEN") || refusal == QLatin1String("CANNOT_GRANT")) {
                pause(id, QStringLiteral("SAVER_LOST"), QJsonObject{ {"role", QString::number(step.role)} }, 0);
                return;
            }
            if (!refusal.isEmpty()) {
                // Above the saver, or the role cannot be held: this member, not the reflex.
                failed = true;
                break;
            }

            const QString result = giving ? ctx_.roles.assign(event.userId, step.role) : ctx_.roles.unassign(event.userId, step.role);
            if (!result.isEmpty()) {
                failed = true;
                break;
            }

            const auto role = ctx_.roles.role(step.role);
            recordAudit(ctx_, saver, giving ? audit::MemberRoleAdd : audit::MemberRoleRemove, AuditTarget::User, event.userId,
                        QJsonObject{ {"role", QJsonObject{ {"id", QString::number(step.role)}, {"name", role ? role->name : QString()} }},
                                     {"reflex", reflexJson} });
            syncRolesToLiveClients(ctx_, event.userId);
            ctx_.messageController.sendChannelStructureToUser(event.userId);
            if (ctx_.presence) ctx_.presence->refreshUserList();

            // Given for a while: taken back when the time is up, restarts or not.
            if (giving && step.seconds > 0) {
                const MessageDatabase::ReflexWait wait{ generateSnowflake(), id, event.userId, step.role,
                                                        nowMs() + static_cast<qint64>(step.seconds) * 1000 };
                ctx_.messageController.addReflexWaitRecord(wait);
                armWait(wait);
            }
        }

        // Counted, and three failures in a row pause it.
        bool tooManyFailures = false;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end()) return;
            const qint64 now = nowMs();
            it->rec.lastRunMs = now;
            it->rec.runs = countedRun(it->rec.runs, now);
            it->failures = failed ? it->failures + 1 : 0;
            tooManyFailures = it->failures >= rx::kFailuresToPause;
            if (tooManyFailures) it->failures = 0;
        }
        if (tooManyFailures) pause(id, QStringLiteral("FAILING"), {}, 0);
        else persist(id);
    }

    void ReflexEngine::armWait(const MessageDatabase::ReflexWait& wait) {
        ctx_.services.scheduler.at(wait.dueMs, QStringLiteral("reflex-wait:") + QString::number(wait.id), [this, wait] {
            if (stopping_) return;
            ctx_.messageController.removeReflexWaitRecord(wait.id);

            // Taken back whatever has changed since: it was only ever given for a while.
            const User target = ctx_.userDatabase.getUserAnyStatus(wait.userId);
            if (target.userId() == 0 || !ctx_.roles.role(wait.roleId)) return;
            if (!ctx_.roles.unassign(wait.userId, wait.roleId).isEmpty()) return;

            uint64_t saver = 0;
            QString name;
            {
                std::shared_lock lock(mutex_);
                if (const auto it = entries_.constFind(wait.reflex); it != entries_.constEnd()) {
                    saver = it->rec.saver;
                    name = it->def ? it->def->name : QString();
                }
            }
            const auto role = ctx_.roles.role(wait.roleId);
            recordAudit(ctx_, saver, audit::MemberRoleRemove, AuditTarget::User, wait.userId,
                        QJsonObject{ {"role", QJsonObject{ {"id", QString::number(wait.roleId)}, {"name", role ? role->name : QString()} }},
                                     {"reflex", reflexDetail(wait.reflex, name)} });
            syncRolesToLiveClients(ctx_, wait.userId);
            ctx_.messageController.sendChannelStructureToUser(wait.userId);
            if (ctx_.presence) ctx_.presence->refreshUserList();
        });
    }

    // --- Pausing ---

    void ReflexEngine::pause(uint64_t id, const QString& reason, const QJsonObject& args, qint64 untilMs) {
        QString name;
        uint64_t saver = 0;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted) return;

            // Once: a pause already standing for the same reason says nothing new.
            if (pausedNow(it->rec.pausedUntil, nowMs()) && it->rec.pauseReason == reason) return;
            it->rec.pausedUntil = untilMs;
            it->rec.pauseReason = reason;
            it->rec.pauseArgs = args;
            name = it->def ? it->def->name : QString();
            saver = it->rec.saver;
        }
        persist(id);

        QJsonObject details{ {"reflex", reflexDetail(id, name)}, {"reason", reason} };
        if (!args.isEmpty()) details["args"] = args;
        if (untilMs > 0) details["until"] = QString::number(untilMs);
        recordAudit(ctx_, saver, audit::ReflexPaused, AuditTarget::None, 0, details);

        sendToManagers(MAGIC_REFLEX_NOTICE, QJsonObject{ {"id", QString::number(id)}, {"name", name}, {"reason", reason},
                                                         {"args", args} });
        broadcastChanged();

        // A pause for running too often ends on its own; the list says so when it does.
        if (untilMs > 0)
            ctx_.services.scheduler.at(untilMs, QStringLiteral("reflex-pause:") + QString::number(id), [this, id, untilMs] {
                if (stopping_) return;
                {
                    std::unique_lock lock(mutex_);
                    const auto it = entries_.find(id);
                    if (it == entries_.end() || it->rec.pausedUntil != untilMs) return;
                    it->rec.pausedUntil = -1;
                    it->rec.pauseReason.clear();
                    it->rec.pauseArgs = {};
                    it->recentRuns.clear();
                }
                persist(id);
                broadcastChanged();
            });
    }

    void ReflexEngine::persist(uint64_t id) {
        MessageDatabase::ReflexRecord rec;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd()) return;
            rec = it->rec;
        }
        ctx_.messageController.saveReflexRecord(rec);
    }

    // --- Managing ---

    QJsonObject ReflexEngine::summaryOf(const Entry& e) const {
        QJsonObject o{ {"id", QString::number(e.rec.id)}, {"enabled", e.rec.enabled}, {"persona", e.personaName},
                       {"picture", e.pictureHash}, {"saver", QString::number(e.rec.saver)},
                       {"updatedAt", static_cast<double>(e.rec.updatedMs)},
                       {"runs7d", runsInWeek(e.rec.runs, nowMs())} };
        if (e.rec.lastRunMs > 0) o["lastRun"] = static_cast<double>(e.rec.lastRunMs);

        if (e.def) {
            o["name"] = e.def->name;
            QJsonObject trigger{ {"kind", rx::triggerKey(e.def->trigger)} };
            if (e.def->triggerRole != 0) trigger["role"] = QString::number(e.def->triggerRole);
            if (e.def->cooldown != rx::Cooldown::None)
                trigger["cooldown"] = QJsonObject{ {"per", rx::cooldownKey(e.def->cooldown)}, {"seconds", e.def->cooldownSeconds} };
            o["trigger"] = trigger;

            QJsonArray steps;
            for (const rx::Step& s : e.def->steps) {
                QJsonObject step{ {"kind", rx::stepKey(s.kind)} };
                if (s.channel != 0) step["channel"] = QString::number(s.channel);
                if (s.role != 0) step["role"] = QString::number(s.role);
                if (s.seconds != 0) step["seconds"] = s.seconds;
                steps.append(step);
            }
            o["steps"] = steps;
        } else {
            // Kept, but no longer readable: shown so someone can delete it.
            o["name"] = QString();
            o["unreadable"] = true;
        }

        if (pausedNow(e.rec.pausedUntil, nowMs())) {
            o["pausedUntil"] = static_cast<double>(e.rec.pausedUntil);
            o["pause"] = QJsonObject{ {"reason", e.rec.pauseReason}, {"args", e.rec.pauseArgs} };
        }
        return o;
    }

    QJsonArray ReflexEngine::summaries() const {
        std::shared_lock lock(mutex_);
        std::vector<const Entry*> shown;
        for (const Entry& e : entries_)
            if (!e.rec.deleted) shown.push_back(&e);

        // The oldest first, as they were made.
        std::sort(shown.begin(), shown.end(), [](const Entry* a, const Entry* b) {
            return a->rec.createdMs != b->rec.createdMs ? a->rec.createdMs < b->rec.createdMs : a->rec.id < b->rec.id;
        });

        QJsonArray out;
        for (const Entry* e : shown) out.append(summaryOf(*e));
        return out;
    }

    std::optional<std::pair<QJsonObject, QJsonObject>> ReflexEngine::get(uint64_t id) const {
        std::shared_lock lock(mutex_);
        const auto it = entries_.constFind(id);
        if (it == entries_.constEnd() || it->rec.deleted) return std::nullopt;
        return std::make_pair(it->def ? rx::toJson(*it->def) : QJsonObject(), summaryOf(*it));
    }

    QString ReflexEngine::checkAgainstServer(uint64_t saver, const rx::Definition& d, QJsonObject& details) const {
        // A role that sets it off must be one that can be held.
        if (d.triggerRole != 0) {
            const auto role = ctx_.roles.role(d.triggerRole);
            if (!role || !isAssignable(*role)) {
                details["where"] = QStringLiteral("trigger.role");
                return QStringLiteral("ROLE_NOT_FOUND");
            }
        }

        for (int i = 0; i < d.steps.size(); ++i) {
            const rx::Step& s = d.steps[i];
            const QString at = QStringLiteral("steps.%1").arg(i);

            if (s.kind == rx::StepKind::Post) {
                // A channel shown as its messages, that the saver may write in.
                const QString channel = QString::number(s.channel);
                if (!ctx_.messageController.channelExists(s.channel)
                    || !listsMessages(ctx_.messageController.channelType(s.channel))) {
                    details["where"] = at + QStringLiteral(".channel");
                    return QStringLiteral("CHANNEL_NOT_FOUND");
                }
                const quint64 perms = channelPermissions(ctx_, saver, channel);
                if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
                    details["where"] = at + QStringLiteral(".channel");
                    details["permission"] = permissionKey(SendMessages);
                    details["channel"] = channel;
                    return QStringLiteral("FORBIDDEN");
                }

                // Channels it links: ones the saver sees, so a name never leaks through it.
                QString why;
                const auto parts = rx::parseTemplate(s.text, why);
                for (quint64 linked : parts ? rx::linkedChannels(*parts) : QVector<quint64>()) {
                    if (!ctx_.messageController.channelExists(linked)
                        || !hasPermission(channelPermissions(ctx_, saver, QString::number(linked)), ViewChannel)) {
                        details["where"] = at + QStringLiteral(".text");
                        details["channel"] = QString::number(linked);
                        return QStringLiteral("CHANNEL_NOT_FOUND");
                    }
                }
                continue;
            }

            // A role the saver may hand on, or take away, from a member below them.
            const bool giving = s.kind == rx::StepKind::GiveRole;
            const auto role = ctx_.roles.role(s.role);
            if (!role || !isAssignable(*role)) {
                details["where"] = at + QStringLiteral(".role");
                return QStringLiteral("ROLE_NOT_FOUND");
            }
            const quint64 perms = ctx_.roles.serverPermissions(saver);
            if (!hasPermission(perms, ManageRoles)
                || !canManageRole(ctx_.roles.topPosition(saver), ctx_.roles.isOwner(saver), *role)
                || (giving && !canGrant(perms, role->permissions))
                || !mayApplyOverwritesOf(ctx_, saver, s.role, giving)) {
                details["where"] = at + QStringLiteral(".role");
                details["role"] = QString::number(s.role);
                return QStringLiteral("CANNOT_GRANT");
            }
        }
        return {};
    }

    ReflexEngine::SaveResult ReflexEngine::save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                                                const std::optional<QString>& picture) {
        SaveResult result;
        const auto refuse = [&](const QString& error, const QString& where = {}) {
            result.error = error;
            if (!where.isEmpty()) result.details["where"] = where;
            return result;
        };

        // Names first, cleaned as every name is, then the whole shape.
        QJsonObject cleaned = definition;
        cleaned["name"] = cleanName(definition.value("name").toString());
        cleaned["persona"] = cleanName(definition.value("persona").toString());

        QString error, where;
        const auto def = rx::parse(cleaned, error, where);
        if (!def) return refuse(error, where);

        // Its name can never pass for a member's, nor for a mention of everyone.
        const QString key = utils::lookAlikeKey(def->persona);
        if (key.isEmpty() || key == QLatin1String("everyone") || key == QLatin1String("here")
            || utils::mixesLookAlikeScripts(def->persona))
            return refuse(QStringLiteral("PERSONA_INVALID"), QStringLiteral("persona"));
        if (ctx_.userDatabase.displayNameLooksLikeSomeone(def->persona, 0))
            return refuse(QStringLiteral("PERSONA_TAKEN"), QStringLiteral("persona"));

        if (const QString refusal = checkAgainstServer(actorId, *def, result.details); !refusal.isEmpty()) {
            result.error = refusal;
            return result;
        }

        // A picture made like any avatar: a still PNG, scaled as one.
        QString normalized;
        if (picture && !picture->isEmpty() && !normalizeAvatarBase64(*picture, normalized))
            return refuse(QStringLiteral("PICTURE_INVALID"), QStringLiteral("picture"));

        const qint64 now = nowMs();
        bool created = false;
        MessageDatabase::ReflexRecord rec;
        {
            std::unique_lock lock(mutex_);
            if (id == 0) {
                int count = 0;
                for (const Entry& e : entries_)
                    if (!e.rec.deleted) ++count;
                if (count >= rx::kMaxReflexes) return refuse(QStringLiteral("TOO_MANY_REFLEXES"));
                id = generateSnowflake();
                created = true;
                Entry e;
                e.rec.id = id;
                e.rec.createdMs = now;
                entries_.insert(id, std::move(e));
            }

            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted) return refuse(QStringLiteral("NOT_FOUND"));

            Entry& e = it.value();
            e.def = *def;
            e.personaName = def->persona;
            if (picture) {
                e.rec.picture = normalized;
                e.pictureHash = normalized.isEmpty() ? QString() : User::avatarHashOf(normalized);
            }

            // Saving makes the saver the one it acts as, and lifts any pause: it was checked just now.
            e.rec.sealed = ctx_.userDatabase.sealField(QString::fromUtf8(QJsonDocument(rx::toJson(*def)).toJson(QJsonDocument::Compact)),
                                                       kSealColumn, id);
            e.rec.persona = ctx_.userDatabase.sealField(def->persona, kPersonaColumn, id);
            e.rec.enabled = enabled;
            e.rec.saver = actorId;
            e.rec.updatedMs = now;
            e.rec.pausedUntil = -1;
            e.rec.pauseReason.clear();
            e.rec.pauseArgs = {};
            e.failures = 0;
            e.recentRuns.clear();
            rec = e.rec;
        }
        ctx_.messageController.saveReflexRecord(rec);

        recordAudit(ctx_, actorId, created ? audit::ReflexCreate : audit::ReflexUpdate, AuditTarget::None, 0,
                    QJsonObject{ {"reflex", reflexDetail(id, def->name)}, {"enabled", enabled} });
        broadcastChanged();
        result.id = id;
        return result;
    }

    QString ReflexEngine::remove(uint64_t actorId, uint64_t id) {
        QString name;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted) return QStringLiteral("NOT_FOUND");

            // Its name and picture stay, for the posts it made; what it did does not.
            name = it->def ? it->def->name : QString();
            it->rec.deleted = true;
            it->rec.enabled = false;
            it->rec.sealed.clear();
            it->def.reset();
        }
        persist(id);
        recordAudit(ctx_, actorId, audit::ReflexDelete, AuditTarget::None, 0, QJsonObject{ {"reflex", reflexDetail(id, name)} });
        broadcastChanged();
        return {};
    }

    QString ReflexEngine::setEnabled(uint64_t actorId, uint64_t id, bool enabled) {
        QString name;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted || !it->def) return QStringLiteral("NOT_FOUND");
            name = it->def->name;
            it->rec.enabled = enabled;

            // Switched on again by hand: whatever paused it is for its next run to find again.
            if (enabled) {
                it->rec.pausedUntil = -1;
                it->rec.pauseReason.clear();
                it->rec.pauseArgs = {};
                it->failures = 0;
                it->recentRuns.clear();
            }
        }
        persist(id);
        recordAudit(ctx_, actorId, enabled ? audit::ReflexEnable : audit::ReflexDisable, AuditTarget::None, 0,
                    QJsonObject{ {"reflex", reflexDetail(id, name)} });
        broadcastChanged();
        return {};
    }

    void ReflexEngine::setPausedAll(uint64_t actorId, bool paused) {
        if (pausedAll_.exchange(paused) == paused) {
            broadcastChanged();
            return;
        }
        ctx_.userDatabase.storeServerSetting(kPausedAllSetting, paused ? QStringLiteral("1") : QStringLiteral("0"));
        recordAudit(ctx_, actorId, paused ? audit::ReflexPauseAll : audit::ReflexResumeAll, AuditTarget::None, 0);
        broadcastChanged();
    }

    // --- Personas ---

    ReflexEngine::Persona ReflexEngine::personaOf(uint64_t id) const {
        std::shared_lock lock(mutex_);
        const auto it = entries_.constFind(id);
        if (it == entries_.constEnd()) return {};
        return Persona{ it->personaName, it->pictureHash };
    }

    QHash<QString, QString> ReflexEngine::picturesByHash(const QSet<QString>& hashes) const {
        QHash<QString, QString> out;
        std::shared_lock lock(mutex_);
        for (const Entry& e : entries_)
            if (!e.pictureHash.isEmpty() && hashes.contains(e.pictureHash)) out.insert(e.pictureHash, e.rec.picture);
        return out;
    }

    // --- Telling the managers ---

    void ReflexEngine::broadcastChanged() {
        sendToManagers(MAGIC_REFLEX_CHANGED, QJsonObject{ {"reflexes", summaries()}, {"pausedAll", pausedAll_.load()},
                                                          {"limit", rx::kMaxReflexes} });
    }

    void ReflexEngine::sendToManagers(quint32 magic, const QJsonObject& body) {
        std::vector<std::pair<std::shared_ptr<ClientChannel>, uint64_t>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx_.state.mutex);
            for (const auto& client : ctx_.state.clients) {
                auto it = ctx_.state.channels.find(client.socket);
                if (it == ctx_.state.channels.end() || !it->second || !it->second->usable()) continue;
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
            }
        }

        // Asked after the lock is dropped, as the roster does.
        for (const auto& [channel, userId] : targets) {
            if (!hasPermission(ctx_.roles.serverPermissions(userId), ManageReflexes)) continue;
            if (channel->layer) channel->layer->sendSecure(channel->socket(), magic, 0, body);
        }
    }
}
