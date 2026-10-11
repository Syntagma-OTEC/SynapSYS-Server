#include "ReflexEngine.h"
#include "ReflexSchedule.h"
#include "ReflexSupport.h"

#include "../handlers/HandlerSupport.h"
#include "../PresenceController.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Message.h"
#include "../../model/SearchText.h"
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
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QRunnable>
#include <QTimeZone>

#include <algorithm>
#include <mutex>
#include <cmath>

namespace synapsys::controller {

    using namespace synapsys::model;
    using namespace synapsys::controller::reflexes::detail;
    using services::MessageDatabase;
    using Rows = services::MessageDatabase::ReflexRows;

    namespace {
        constexpr int kRunsKeptDays = 7;
        const QString kPausedAllSetting = QStringLiteral("reflexes_paused");

        /** @return Whether a pause holds now: -1 never, 0 until saved again, else until then. */
        bool pausedNow(qint64 pausedUntil, qint64 now) {
            return pausedUntil == 0 || pausedUntil > now;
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

        // The saved values first: a reflex is read against the ones there are.
        loadValues();
        const rx::Catalog catalog = values_.catalog();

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
                if (doc.isObject()) e.def = rx::parse(doc.object(), error, where, &catalog);
                if (!e.def) rec.enabled = false;
            }
            e.rec = std::move(rec);
            entries_.insert(e.rec.id, std::move(e));
        }
        // Runs that wait, each at its time: those due while the server was down carry on now.
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Waiting))
            waiting_.insert(row.id, Waiting{ row.owner, row.at });
        const QHash<uint64_t, Waiting> waiting = waiting_;
        QVector<uint64_t> schedules;
        for (const Entry& e : entries_)
            if (e.def && e.def->trigger == rx::Trigger::Schedule) schedules.append(e.rec.id);
        lock.unlock();

        for (auto it = waiting.constBegin(); it != waiting.constEnd(); ++it) armRun(it.key(), it->dueMs);

        // Roles given for a while: those due while the server was down are taken back now.
        for (const MessageDatabase::ReflexWait& wait : ctx_.messageController.reflexWaitRecords()) armWait(wait);

        // Schedules from now on: what was missed while the server was down is skipped, not made up.
        for (uint64_t id : schedules) armSchedule(id);
        rebuildMessageIndex();
        armValuePurge();

        // Slow modes set for a while are put back at their time, or now if it passed; calendar events looked at.
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Undo)) armUndo(row.id, row.at);
        rememberFiredEvents();
        armEvents();
    }

    // --- Events ---

    void ReflexEngine::memberJoined(uint64_t userId) {
        const User user = ctx_.userDatabase.getUserAnyStatus(userId);
        if (user.userId() == 0) return;
        Event e;
        e.trigger = rx::Trigger::MemberJoin;
        e.memberId = userId;
        e.memberUsername = user.username();
        e.memberDisplay = user.displayName();
        dispatch(e);

        // Joins are counted too, for a wave of them.
        if (!stopping_ && !pausedAll_) joinWave(e);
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

        // What reflexes remember of them is kept a month, out of the ranks, then forgotten.
        values_.markLeft(userId, nowMs());

        // Leaving no trace: their names go from what runs, waits and posts kept, so nothing brings them back.
        if (!announce) {
            pool_.start(QRunnable::create([this, userId] {
                if (!stopping_) forgetNames(userId);
            }));
            return;
        }
        Event e;
        e.trigger = rx::Trigger::MemberLeave;
        e.memberId = userId;
        e.memberUsername = username;
        e.memberDisplay = displayName;
        dispatch(e);
    }

    void ReflexEngine::memberUnbanned(uint64_t userId) {
        values_.markBack(userId);
    }

    void ReflexEngine::roleChanged(uint64_t userId, quint64 roleId, bool given) {
        const User user = ctx_.userDatabase.getUserAnyStatus(userId);
        if (user.userId() == 0) return;
        Event e;
        e.trigger = given ? rx::Trigger::RoleGiven : rx::Trigger::RoleTaken;
        e.memberId = userId;
        e.memberUsername = user.username();
        e.memberDisplay = user.displayName();
        e.roleId = roleId;
        dispatch(e);
    }

    void ReflexEngine::messagePosted(uint64_t authorId, uint64_t channelId, uint64_t messageId, const QString& sealedContent) {
        if (stopping_ || pausedAll_) return;
        std::shared_ptr<const MessageIndex> index;
        {
            std::shared_lock lock(mutex_);
            index = messageIndex_;
        }
        if (!index || index->channels.isEmpty()) return;

        // Only if one listens here; its words are read and matched on an engine thread.
        bool here = false;
        for (auto it = index->channels.constBegin(); it != index->channels.constEnd() && !here; ++it)
            here = it->isEmpty() || it->contains(channelId);
        if (!here || queued_.load() >= kMaxQueued) return;

        ++queued_;
        pool_.start(QRunnable::create([this, index, authorId, channelId, messageId, sealedContent] {
            --queued_;
            if (stopping_) return;
            const User author = ctx_.userDatabase.getUserAnyStatus(authorId);
            if (author.userId() == 0) return;

            QString plain;
            try {
                plain = QString::fromStdString(NCCrypt(ctx_.messageController.channelKey(channelId)).msgDecrypt(sealedContent.toStdString()));
            } catch (const std::exception&) {
                return;
            }

            // Every reflex whose words are in it, in one pass, and those that listen to every message.
            QVector<uint64_t> found = index->anyWords;
            if (!index->matcher.empty())
                for (int owner : index->matcher.match(reflexes::foldForMatching(model::search::searchable(plain).text)))
                    found.append(index->owners.value(owner));

            Event e;
            e.trigger = rx::Trigger::Message;
            e.memberId = e.actorId = authorId;
            e.memberUsername = e.actorUsername = author.username();
            e.memberDisplay = e.actorDisplay = author.displayName();
            e.channelId = channelId;
            e.messageId = messageId;
            e.messageText = quoteOf(plain);

            for (uint64_t id : found) {
                const QVector<quint64> where = index->channels.value(id);
                if (!where.isEmpty() && !where.contains(channelId)) continue;
                if (!saverSees(id, channelId) || !admit(id, authorId).error.isEmpty()) continue;
                run(id, e);
            }

            // What protection counts, one reflex at a time.
            for (uint64_t id : index->protection) protect(id, e, plain);
        }));
    }

    void ReflexEngine::reactionAdded(uint64_t userId, uint64_t channelId, uint64_t messageId, const QString& key) {
        if (stopping_ || pausedAll_) return;

        QVector<uint64_t> listening;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.rec.enabled || !e.def || e.def->trigger != rx::Trigger::Reaction) continue;
                if (!e.def->channels.isEmpty() && !e.def->channels.contains(channelId)) continue;
                if (!e.def->emoji.isEmpty() && !e.def->emoji.contains(key)) continue;
                listening.append(e.rec.id);
            }
        }
        if (listening.isEmpty() || queued_.load() >= kMaxQueued) return;

        // The message's words are read on an engine thread.
        ++queued_;
        pool_.start(QRunnable::create([this, listening, userId, channelId, messageId] {
            --queued_;
            if (stopping_) return;
            const User reactor = ctx_.userDatabase.getUserAnyStatus(userId);
            const auto message = ctx_.messageController.message(messageId);
            if (reactor.userId() == 0 || !message) return;

            Event e;
            e.trigger = rx::Trigger::Reaction;
            e.memberId = e.actorId = userId;
            e.memberUsername = e.actorUsername = reactor.username();
            e.memberDisplay = e.actorDisplay = reactor.displayName();
            e.channelId = channelId;
            e.messageId = messageId;
            e.messageText = quoteOfMessage(message->channelId().toULongLong(), message->content());
            for (uint64_t id : listening)
                if (saverSees(id, channelId) && admit(id, userId).error.isEmpty()) run(id, e);
        }));
    }

    bool ReflexEngine::saverSees(uint64_t id, uint64_t channelId) const {
        // A reflex hears only what its saver could read: it never quotes a channel they can't see.
        uint64_t saver = 0;
        {
            std::shared_lock lock(mutex_);
            saver = entries_.value(id).rec.saver;
        }
        return saver != 0 && hasPermission(channelPermissions(ctx_, saver, QString::number(channelId)), ViewChannel);
    }

    QString ReflexEngine::quoteOfMessage(uint64_t channelId, const QString& sealed) const {
        try {
            return quoteOf(QString::fromStdString(NCCrypt(ctx_.messageController.channelKey(channelId)).msgDecrypt(sealed.toStdString())));
        } catch (const std::exception&) {
            return {};
        }
    }

    void ReflexEngine::dispatch(const Event& event) {
        if (stopping_ || pausedAll_) return;

        QVector<uint64_t> waiting;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.rec.enabled || !e.def || e.def->trigger != event.trigger) continue;
                if ((event.trigger == rx::Trigger::RoleGiven || event.trigger == rx::Trigger::RoleTaken)
                    && e.def->triggerRole != event.roleId)
                    continue;
                waiting.append(e.rec.id);
            }
        }

        // Each on its own terms: its cooldown, its rate, its pause.
        for (uint64_t id : waiting)
            if (admit(id, event.memberId).error.isEmpty()) queue(id, event);
    }

    ReflexEngine::UseResult ReflexEngine::admit(uint64_t id, uint64_t personId, bool budgetOnly) {
        UseResult result;
        const qint64 now = nowMs();
        bool tooOften = false;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted || !it->rec.enabled || !it->def) {
                result.error = QStringLiteral("NOT_FOUND");
                return result;
            }
            Entry& e = it.value();
            if (pausedAll_ || pausedNow(e.rec.pausedUntil, now)) {
                result.error = QStringLiteral("PAUSED");
                return result;
            }

            // The whole server's budget and what may wait, before anything of this one is spent.
            if (stopping_ || queued_.load() >= kMaxQueued || !serverBudget_.isAllowed(QStringLiteral("all"))) {
                result.error = QStringLiteral("SERVER_BUSY");
                return result;
            }

            // Its cooldown: once per member or person, or once overall, in so long.
            const qint64 cooldownMs = static_cast<qint64>(e.def->cooldownSeconds) * 1000;
            const qint64 last = e.def->cooldown == rx::Cooldown::Overall ? e.lastOverall
                              : e.def->cooldown == rx::Cooldown::PerMember ? e.lastByMember.value(personId, 0) : 0;
            if (!budgetOnly && e.def->cooldown != rx::Cooldown::None && last != 0 && now - last < cooldownMs) {
                result.error = QStringLiteral("COOLDOWN");
                result.retryAfterSeconds = static_cast<int>((cooldownMs - (now - last) + 999) / 1000);
                return result;
            }

            // Thirty runs a minute, then a pause: whatever sets it off that often is not what was meant. What
            // members use themselves goes four times as often, and past that they are asked to wait a moment.
            // Presses are counted apart, so a busy button never pauses what the reflex itself listens to.
            std::deque<qint64>& runs = budgetOnly ? e.recentPresses : e.recentRuns;
            while (!runs.empty() && now - runs.front() >= 60 * 1000) runs.pop_front();
            const bool used = budgetOnly || rx::isUsed(e.def->trigger);
            if (used && static_cast<int>(runs.size()) >= rx::kUsesPerMinute) {
                result.error = QStringLiteral("BUSY");
                result.retryAfterSeconds = static_cast<int>((60 * 1000 - (now - runs.front()) + 999) / 1000);
                return result;
            }

            if (!used && static_cast<int>(runs.size()) >= rx::kRunsPerMinute) {
                tooOften = true;
            } else {
                // A press spends only the budget: the cooldown is for what the reflex itself listens to.
                runs.push_back(now);
                serverBudget_.recordFailure(QStringLiteral("all"));
                if (budgetOnly) return result;
                e.lastOverall = now;
                if (e.def->cooldown == rx::Cooldown::PerMember) {
                    e.lastByMember.insert(personId, now);

                    // Forgotten once they no longer hold anything back.
                    if (e.lastByMember.size() > 4096)
                        for (auto m = e.lastByMember.begin(); m != e.lastByMember.end();)
                            m = now - m.value() >= cooldownMs ? e.lastByMember.erase(m) : std::next(m);
                }
            }
        }

        if (tooOften) {
            pause(id, QStringLiteral("RATE"), {}, now + static_cast<qint64>(rx::kRatePauseSeconds) * 1000);
            result.error = QStringLiteral("PAUSED");
        }
        return result;
    }

    bool ReflexEngine::queue(uint64_t id, const Event& event) {
        // A bound on what waits: past it, the run is dropped. The server's budget was spent when it was admitted.
        if (stopping_ || queued_.load() >= kMaxQueued) return false;

        ++queued_;
        pool_.start(QRunnable::create([this, id, event] {
            --queued_;
            if (!stopping_) run(id, event);
        }));
        return true;
    }

    // --- Commands and actions ---

    bool ReflexEngine::mayUse(const rx::Definition& d, uint64_t userId) const {
        // The owner may use anything; everyone else only what the roles chosen for it let them.
        if (d.roles.contains(kEveryoneRoleId) || ctx_.roles.isOwner(userId)) return true;
        const QVector<quint64> held = ctx_.roles.rolesOf(userId);
        for (quint64 role : d.roles)
            if (held.contains(role)) return true;
        return false;
    }

    QJsonArray ReflexEngine::commandsFor(uint64_t userId, uint64_t channelId) const {
        // Only where they may write, and only what they may use there: the rest they never see.
        if (!ctx_.messageController.channelExists(channelId) || !takesChat(ctx_.messageController.channelType(channelId))) return {};
        const quint64 perms = channelPermissions(ctx_, userId, QString::number(channelId));
        if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) return {};

        QJsonArray out;
        std::shared_lock lock(mutex_);
        for (const Entry& e : entries_) {
            if (e.rec.deleted || !e.rec.enabled || !e.def || e.def->trigger != rx::Trigger::Command) continue;
            if (!e.def->channels.isEmpty() && !e.def->channels.contains(channelId)) continue;
            if (!mayUse(*e.def, userId)) continue;

            QJsonArray options;
            for (const rx::Option& o : e.def->options) options.append(rx::toJson(o));
            out.append(QJsonObject{ {"name", e.def->command}, {"description", e.def->description}, {"options", options} });
        }
        return out;
    }

    QJsonObject ReflexEngine::actionsFor(uint64_t userId) const {
        QJsonArray messages, members;
        std::shared_lock lock(mutex_);
        for (const Entry& e : entries_) {
            if (e.rec.deleted || !e.rec.enabled || !e.def || !mayUse(*e.def, userId)) continue;
            const QJsonObject item{ {"id", QString::number(e.rec.id)}, {"label", e.def->label} };
            if (e.def->trigger == rx::Trigger::MessageAction) messages.append(item);
            else if (e.def->trigger == rx::Trigger::MemberAction) members.append(item);
        }
        return QJsonObject{ {"messages", messages}, {"members", members} };
    }

    ReflexEngine::UseResult ReflexEngine::runCommand(uint64_t userId, uint64_t channelId, const QString& name,
                                                     const QJsonObject& options) {
        UseResult result;
        const auto refuse = [&](const char* error, const QString& option = QString()) {
            result.error = QString::fromLatin1(error);
            result.option = option;
            return result;
        };

        // The command, as one the user may use in this channel.
        uint64_t id = 0;
        rx::Definition def;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.rec.enabled || !e.def || e.def->trigger != rx::Trigger::Command) continue;
                if (e.def->command == name) {
                    id = e.rec.id;
                    def = *e.def;
                    break;
                }
            }
        }
        if (id == 0 || !mayUse(def, userId)) return refuse("NOT_FOUND");
        if (!def.channels.isEmpty() && !def.channels.contains(channelId)) return refuse("NOT_FOUND");

        const QString channel = QString::number(channelId);
        if (!ctx_.messageController.channelExists(channelId) || !takesChat(ctx_.messageController.channelType(channelId)))
            return refuse("CHANNEL_NOT_FOUND");
        const quint64 perms = channelPermissions(ctx_, userId, channel);
        if (!hasPermission(perms, ViewChannel)) return refuse("CHANNEL_NOT_FOUND");
        if (!hasPermission(perms, SendMessages)) {
            const QString why = interactionRefusal(ctx_, userId, channel);
            result.error = why.isEmpty() ? QStringLiteral("FORBIDDEN") : why;
            return result;
        }

        const User user = ctx_.userDatabase.getUserAnyStatus(userId);
        Event event;
        event.trigger = rx::Trigger::Command;
        event.memberId = event.actorId = userId;
        event.memberUsername = event.actorUsername = user.username();
        event.memberDisplay = event.actorDisplay = user.displayName();
        event.channelId = channelId;
        event.invocationName = QLatin1Char('/') + def.command;

        if (!readOptions(def, userId, options, event, result, false)) return result;

        result = admit(id, userId);
        if (!result.error.isEmpty()) return result;
        if (!queue(id, event)) result.error = QStringLiteral("SERVER_BUSY");
        return result;
    }

    bool ReflexEngine::readOptions(const rx::Definition& def, uint64_t userId, const QJsonObject& options, Event& event,
                                   UseResult& result, bool lenient) const {
        const auto refuse = [&](const char* error, const QString& option = QString()) {
            result.error = QString::fromLatin1(error);
            result.option = option;
            return false;
        };

        // Every option by its rules, nothing it does not have.
        for (auto it = options.begin(); it != options.end(); ++it) {
            bool known = false;
            for (const rx::Option& o : def.options) known |= o.name == it.key();
            if (!known) return refuse("INVALID_OPTION", it.key());
        }

        QStringList args;
        for (const rx::Option& o : def.options) {
            const QJsonValue v = options.value(o.name);
            const QString key = QStringLiteral("option.") + o.name;
            if (v.isUndefined() || v.isNull() || (v.isString() && v.toString().trimmed().isEmpty())) {
                // In a test, one left out is shown by its name, so the steps still read.
                if (o.required && lenient) event.options.insert(key, rx::Value{ QStringLiteral("(%1)").arg(o.name), {}, {}, {}, {} });
                else if (o.required) return refuse("OPTION_REQUIRED", o.name);
                continue;
            }

            QString shown;
            switch (o.type) {
                case rx::OptionType::Text: {
                    if (!v.isString()) return refuse("INVALID_OPTION", o.name);
                    const QString text = cleanName(v.toString());
                    if (text.isEmpty() || text.size() > o.maxLength) return refuse("INVALID_OPTION", o.name);
                    event.options.insert(key, rx::Value{ text, {}, {}, {} });
                    shown = text;
                    break;
                }

                case rx::OptionType::Number: {
                    if (!v.isDouble()) return refuse("INVALID_OPTION", o.name);
                    const double d = v.toDouble();
                    if (!std::isfinite(d) || std::abs(d) > static_cast<double>(rx::kMaxOptionNumber) || d != std::floor(d))
                        return refuse("INVALID_OPTION", o.name);
                    const qint64 n = static_cast<qint64>(d);
                    if ((o.min && n < *o.min) || (o.max && n > *o.max)) return refuse("INVALID_OPTION", o.name);
                    event.options.insert(key, rx::Value{ QString::number(n), {}, {}, n });
                    shown = QString::number(n);
                    break;
                }

                case rx::OptionType::Member: {
                    const uint64_t member = v.toString().toULongLong();
                    const User m = member ? ctx_.userDatabase.getUserAnyStatus(member) : User();
                    if (m.userId() == 0 || !m.isActive()) return refuse("INVALID_OPTION", o.name);
                    if (o.notSelf && member == userId) return refuse("INVALID_OPTION", o.name);
                    rx::Values person;
                    addPerson(person, key, member, m.username(), m.displayName());
                    for (auto p = person.begin(); p != person.end(); ++p) event.options.insert(p.key(), p.value());
                    event.options.insert(key, person.value(key + QStringLiteral(".mention")));
                    event.optionMembers.insert(key, member);
                    shown = QLatin1Char('@') + shownName(m);
                    break;
                }

                case rx::OptionType::Role: {
                    const auto role = ctx_.roles.role(v.toString().toULongLong());
                    if (!role || role->isEveryone() || role->divider) return refuse("INVALID_OPTION", o.name);
                    event.options.insert(key, rx::Value{ role->name, {}, QStringLiteral("<@&%1>").arg(role->id), {} });
                    event.options.insert(key + QStringLiteral(".name"), rx::Value{ role->name, {}, {}, {} });
                    shown = QLatin1Char('@') + role->name;
                    break;
                }

                case rx::OptionType::Channel: {
                    const uint64_t picked = v.toString().toULongLong();
                    if (picked == 0 || !ctx_.messageController.channelExists(picked)
                        || !hasPermission(channelPermissions(ctx_, userId, QString::number(picked)), ViewChannel))
                        return refuse("INVALID_OPTION", o.name);
                    const QString pickedName = ctx_.messageController.itemName(picked, false);
                    event.options.insert(key, rx::Value{ pickedName, {}, QStringLiteral("<#%1>").arg(picked), {} });
                    event.options.insert(key + QStringLiteral(".name"), rx::Value{ pickedName, {}, {}, {} });
                    shown = QLatin1Char('#') + pickedName;
                    break;
                }

                case rx::OptionType::Choice: {
                    if (!v.isString() || !o.choices.contains(v.toString())) return refuse("INVALID_OPTION", o.name);
                    event.options.insert(key, rx::Value{ v.toString(), {}, {}, {} });
                    shown = v.toString();
                    break;
                }

                case rx::OptionType::YesNo:
                    if (!v.isBool()) return refuse("INVALID_OPTION", o.name);
                    event.options.insert(key, rx::Value{ v.toBool() ? QStringLiteral("yes") : QStringLiteral("no"), {}, {}, v.toBool() ? 1 : 0 });
                    shown = v.toBool() ? QStringLiteral("yes") : QStringLiteral("no");
                    break;
            }

            args << o.name + QStringLiteral(": ") + shown;
        }
        event.invocationArgs = args.join(QStringLiteral(" · ")).left(rx::kMaxTextLength);
        return true;
    }

    ReflexEngine::UseResult ReflexEngine::runAction(uint64_t userId, uint64_t id, uint64_t messageId, uint64_t targetId) {
        UseResult result;
        rx::Definition def;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) {
                result.error = QStringLiteral("NOT_FOUND");
                return result;
            }
            def = *it->def;
        }

        if ((def.trigger != rx::Trigger::MessageAction && def.trigger != rx::Trigger::MemberAction) || !mayUse(def, userId)) {
            result.error = QStringLiteral("NOT_FOUND");
            return result;
        }
        if (ctx_.messageController.mustAgreeToRules(userId)) {
            result.error = QStringLiteral("RULES_NOT_AGREED");
            return result;
        }

        const User actor = ctx_.userDatabase.getUserAnyStatus(userId);
        Event event;
        event.trigger = def.trigger;
        event.actorId = userId;
        event.actorUsername = actor.username();
        event.actorDisplay = actor.displayName();
        event.invocationName = def.label;

        if (def.trigger == rx::Trigger::MessageAction) {
            // A message the user can see, and the reflex's saver too, and nothing a server wrote by itself.
            const auto message = messageId ? ctx_.messageController.message(messageId) : std::nullopt;
            const uint64_t channel = message ? message->channelId().toULongLong() : 0;
            if (!message || channel == 0 || message->isNotice() || message->deleted()
                || !hasPermission(channelPermissions(ctx_, userId, message->channelId()), ViewChannel) || !saverSees(id, channel)) {
                result.error = QStringLiteral("MESSAGE_NOT_FOUND");
                return result;
            }
            event.messageId = messageId;
            event.channelId = channel;

            // A reflex's own post has no member behind it: named as the reflex, and no one to give a role.
            if (message->userId() == Message::kReflexAuthorId) {
                event.memberDisplay = personaOf(message->reflexId().toULongLong()).name;
            } else if (const User author = ctx_.userDatabase.getUserAnyStatus(message->userId()); author.userId() != 0) {
                event.memberId = message->userId();
                event.memberUsername = author.username();
                event.memberDisplay = author.displayName();
            }

            // Its words, as plain as a search sees them, and no longer than a quote.
            event.messageText = quoteOfMessage(channel, message->content());
        } else {
            const User target = targetId ? ctx_.userDatabase.getUserAnyStatus(targetId) : User();
            if (target.userId() == 0 || !target.isActive()) {
                result.error = QStringLiteral("USER_NOT_FOUND");
                return result;
            }
            event.memberId = targetId;
            event.memberUsername = target.username();
            event.memberDisplay = target.displayName();
        }

        result = admit(id, userId);
        if (!result.error.isEmpty()) return result;
        if (!queue(id, event)) result.error = QStringLiteral("SERVER_BUSY");
        return result;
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
                    it->recentPresses.clear();
                }
                persist(id);
                broadcastChanged();
            });
    }

    void ReflexEngine::persist(uint64_t id) {
        // Copied and written in one turn: a write can never land after a newer one and undo it.
        std::lock_guard writing(persistMutex_);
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

            // Without its words: the trigger as the definition has it, less the options' rules and the words it hears.
            QJsonObject trigger = rx::toJson(*e.def)["trigger"].toObject();
            if (trigger.contains("options")) trigger["options"] = static_cast<int>(e.def->options.size());
            if (trigger.contains("words")) trigger["words"] = static_cast<int>(e.def->words.size());
            o["trigger"] = trigger;
            if (!e.def->notes.isEmpty()) o["notes"] = e.def->notes;

            // When a schedule runs next, if it is on.
            if (e.def->trigger == rx::Trigger::Schedule && e.rec.enabled)
                if (const auto next = reflexes::nextRun(e.def->schedule, nowMs())) o["nextRun"] = static_cast<double>(*next);

            QJsonArray steps;
            for (const rx::Step& s : e.def->steps) {
                QJsonObject step{ {"kind", rx::stepKey(s.kind)} };
                if (s.channel != 0) step["channel"] = QString::number(s.channel);
                if (s.role != 0) step["role"] = QString::number(s.role);
                if (s.seconds != 0) step["seconds"] = s.seconds;
                if (s.kind == rx::StepKind::Reply) step["to"] = s.toUser ? QStringLiteral("user") : QStringLiteral("channel");
                if (!s.value.isEmpty()) step["value"] = s.value;
                if (!s.buttons.empty()) step["buttons"] = static_cast<int>(s.buttons.size());
                if (s.menu) step["menu"] = s.menu->multiple ? QStringLiteral("several") : QStringLiteral("one");
                if (s.card) step["card"] = true;
                if (s.kind == rx::StepKind::Lock) step["locked"] = s.on;
                if (s.kind == rx::StepKind::Delete) step["what"] = s.what;
                if (s.minutes != 0) step["minutes"] = s.minutes;
                steps.append(step);
            }
            o["steps"] = steps;
            if (!e.def->conditions.isEmpty()) o["conditions"] = static_cast<int>(e.def->conditions.size());
        } else {
            // Kept, but no longer readable: shown so someone can delete it.
            o["name"] = QString();
            o["unreadable"] = true;
        }

        int waiting = 0;
        for (const Waiting& w : waiting_) waiting += w.reflex == e.rec.id ? 1 : 0;
        if (waiting > 0) o["waiting"] = waiting;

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

    QString ReflexEngine::checkAgainstServer(uint64_t saver, uint64_t id, const rx::Definition& d, bool confirmEveryone,
                                             QJsonObject& details) const {
        const auto roleThere = [&](quint64 roleId, bool everyoneToo) {
            const auto role = ctx_.roles.role(roleId);
            return role && (everyoneToo ? (role->isEveryone() || isAssignable(*role)) : isAssignable(*role));
        };
        const auto textChannel = [&](quint64 channel) {
            return ctx_.messageController.channelExists(channel) && listsMessages(ctx_.messageController.channelType(channel));
        };

        // What sets it off: roles that can be held, channels shown as their messages.
        if (d.triggerRole != 0 && !roleThere(d.triggerRole, false)) {
            details["where"] = QStringLiteral("trigger.role");
            return QStringLiteral("ROLE_NOT_FOUND");
        }
        for (quint64 role : d.roles)
            if (!roleThere(role, true)) {
                details["where"] = QStringLiteral("trigger.roles");
                details["role"] = QString::number(role);
                return QStringLiteral("ROLE_NOT_FOUND");
            }

        // A calendar for what is about to start; a chat channel for everything else.
        const auto listensIn = [&](quint64 channel) {
            if (!ctx_.messageController.channelExists(channel)) return false;
            const ChannelType type = ctx_.messageController.channelType(channel);
            return d.trigger == rx::Trigger::EventSoon ? type == ChannelType::Calendar && ctx_.messageController.parentOf(channel) == 0
                                                       : takesChat(type);
        };
        for (quint64 channel : d.channels)
            if (!listensIn(channel) || !hasPermission(channelPermissions(ctx_, saver, QString::number(channel)), ViewChannel)) {
                details["where"] = QStringLiteral("trigger.channels");
                details["channel"] = QString::number(channel);
                return QStringLiteral("CHANNEL_NOT_FOUND");
            }

        // A schedule in a time zone there is, and one that runs once still to come.
        if (d.trigger == rx::Trigger::Schedule) {
            if (!QTimeZone::isTimeZoneIdAvailable(d.schedule.zone.toUtf8())) {
                details["where"] = QStringLiteral("trigger.zone");
                return QStringLiteral("INVALID_SCHEDULE");
            }
            if (!reflexes::nextRun(d.schedule, nowMs())) {
                details["where"] = QStringLiteral("trigger.date");
                return QStringLiteral("INVALID_SCHEDULE");
            }
        }

        // A command's name is the server's one of that name, and there are only so many commands.
        if (d.trigger == rx::Trigger::Command) {
            int commands = 0;
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.def || e.rec.id == id || e.def->trigger != rx::Trigger::Command) continue;
                ++commands;
                if (e.def->command == d.command) {
                    details["where"] = QStringLiteral("trigger.name");
                    return QStringLiteral("COMMAND_TAKEN");
                }
            }
            if (commands >= rx::kMaxCommands) return QStringLiteral("TOO_MANY_COMMANDS");
        }

        // A member action has no channel to answer in.
        QString refusal;
        bool handsOutRoles = false;
        int index = 0;
        const quint64 serverPerms = ctx_.roles.serverPermissions(saver);
        bool anyonePresses = false;   // Checking a button anyone who sees it may press.

        // The saver may do it in a channel: see it, and hold the permission there.
        const auto mayIn = [&](quint64 channel, Permission permission, const QString& at) {
            const quint64 perms = channelPermissions(ctx_, saver, QString::number(channel));
            if (hasPermission(perms, ViewChannel) && hasPermission(perms, permission)) return QString();
            details["where"] = at;
            details["permission"] = permissionKey(permission);
            details["channel"] = QString::number(channel);
            return QStringLiteral("FORBIDDEN");
        };
        const auto topOf = [&](quint64 channel, std::optional<ChannelType> type, const QString& at) {
            const bool there = channel != 0 && ctx_.messageController.channelExists(channel) && ctx_.messageController.parentOf(channel) == 0
                            && (!type || ctx_.messageController.channelType(channel) == *type);
            if (there) return QString();
            details["where"] = at;
            details["channel"] = QString::number(channel);
            return QStringLiteral("CHANNEL_NOT_FOUND");
        };

        const auto checkCondition = [&](const rx::Condition& c, const QString& at) {
            if ((c.kind == rx::ConditionKind::HasRole || c.kind == rx::ConditionKind::LacksRole) && !roleThere(c.role, true)) {
                details["where"] = at + QStringLiteral(".role");
                return QStringLiteral("ROLE_NOT_FOUND");
            }
            for (quint64 channel : c.channels)
                if (!textChannel(channel)) {
                    details["where"] = at + QStringLiteral(".channels");
                    return QStringLiteral("CHANNEL_NOT_FOUND");
                }
            return QString();
        };
        for (const rx::Condition& c : d.conditions) {
            if (const QString why = checkCondition(c, QStringLiteral("conditions.%1").arg(index++)); !why.isEmpty()) return why;
        }

        std::function<QString(const std::vector<rx::Step>&, const QString&)> checkSteps =
            [&](const std::vector<rx::Step>& steps, const QString& base) -> QString {
            for (int i = 0; i < static_cast<int>(steps.size()); ++i) {
                const rx::Step& s = steps[i];
                const QString at = base + QStringLiteral(".%1").arg(i);

                if (s.kind == rx::StepKind::If) {
                    if (const QString why = checkCondition(s.condition, at + QStringLiteral(".condition")); !why.isEmpty()) return why;
                    if (const QString why = checkSteps(s.then, at + QStringLiteral(".then")); !why.isEmpty()) return why;
                    if (const QString why = checkSteps(s.otherwise, at + QStringLiteral(".else")); !why.isEmpty()) return why;
                    continue;
                }

                // Waiting, changing values, asking with a form and marking a decision need nothing of the saver.
                if (s.kind == rx::StepKind::Wait || s.kind == rx::StepKind::ChangeValue || s.kind == rx::StepKind::AskForm
                    || s.kind == rx::StepKind::Mark)
                    continue;

                // Moderation, as the saver could do it by hand; for @everyone it is asked first, as roles are.
                if (s.kind == rx::StepKind::SlowMode || s.kind == rx::StepKind::Lock) {
                    handsOutRoles = true;
                    if (s.channels.isEmpty() && !hasPermission(serverPerms, ManageChannels)) {
                        details["where"] = at;
                        details["permission"] = permissionKey(ManageChannels);
                        return QStringLiteral("FORBIDDEN");
                    }

                    for (quint64 channel : s.channels) {
                        if (const QString why = topOf(channel, std::nullopt, at + QStringLiteral(".channels")); !why.isEmpty()) return why;
                        if (s.kind == rx::StepKind::SlowMode && !takesChat(ctx_.messageController.channelType(channel))) {
                            details["where"] = at + QStringLiteral(".channels");
                            details["channel"] = QString::number(channel);
                            return QStringLiteral("CHANNEL_NOT_FOUND");
                        }
                        if (const QString why = mayIn(channel, ManageChannels, at + QStringLiteral(".channels")); !why.isEmpty()) return why;
                    }

                    for (quint64 role : s.roles)
                        if (!roleThere(role, false)) {
                            details["where"] = at + QStringLiteral(".roles");
                            details["role"] = QString::number(role);
                            return QStringLiteral("ROLE_NOT_FOUND");
                        }
                    continue;
                }

                // Invites paused or messages deleted: the saver needs that permission across the server.
                if (s.kind == rx::StepKind::PauseInvites || s.kind == rx::StepKind::Delete) {
                    handsOutRoles = true;
                    const Permission needed = s.kind == rx::StepKind::PauseInvites ? BanMembers : ManageMessages;
                    if (!hasPermission(serverPerms, needed)) {
                        details["where"] = at;
                        details["permission"] = permissionKey(needed);
                        return QStringLiteral("FORBIDDEN");
                    }
                    continue;
                }

                // The other kinds of channel: one of that kind, where the saver may make one.
                if (s.kind == rx::StepKind::CreateThread || s.kind == rx::StepKind::CreatePoll || s.kind == rx::StepKind::CreateEvent
                    || s.kind == rx::StepKind::CreateListItem || s.kind == rx::StepKind::CreateForumPost) {
                    const QString where = at + QStringLiteral(".channel");
                    if (s.channel != 0) {
                        const std::optional<ChannelType> type = s.kind == rx::StepKind::CreateEvent ? std::optional(ChannelType::Calendar)
                                                              : s.kind == rx::StepKind::CreateListItem ? std::optional(ChannelType::List)
                                                              : s.kind == rx::StepKind::CreateForumPost ? std::optional(ChannelType::Forum)
                                                                                                         : std::nullopt;
                        if (const QString why = topOf(s.channel, type, where); !why.isEmpty()) return why;
                        const ChannelType type2 = ctx_.messageController.channelType(s.channel);
                        if ((s.kind == rx::StepKind::CreatePoll && !takesChat(type2))
                            || (s.kind == rx::StepKind::CreateThread && (!holdsMessages(type2) || type2 == ChannelType::Forum
                                                                        || type2 == ChannelType::Announcements || type2 == ChannelType::Media))) {
                            details["where"] = where;
                            details["channel"] = QString::number(s.channel);
                            return QStringLiteral("CHANNEL_NOT_FOUND");
                        }

                        const Permission needed = s.kind == rx::StepKind::CreateEvent ? CreateEvents
                                                : s.kind == rx::StepKind::CreateListItem ? CreateListItems
                                                : s.kind == rx::StepKind::CreateForumPost ? CreateForumPosts : SendMessages;
                        if (const QString why = mayIn(s.channel, needed, where); !why.isEmpty()) return why;
                        if (s.kind == rx::StepKind::CreateForumPost)
                            if (const auto settings = ctx_.messageController.forumSettings(s.channel); settings && !settings->tagIds.isEmpty()) {
                                details["where"] = where;
                                details["channel"] = QString::number(s.channel);
                                return QStringLiteral("TAGS_REQUIRED");
                            }
                    }
                }

                // A time-out, as the saver could give one; for @everyone it is asked first, as roles are.
                if (s.kind == rx::StepKind::Timeout) {
                    handsOutRoles = true;
                    if (!hasPermission(ctx_.roles.serverPermissions(saver), TimeoutMembers)) {
                        details["where"] = at;
                        details["permission"] = permissionKey(TimeoutMembers);
                        return QStringLiteral("FORBIDDEN");
                    }
                    continue;
                }

                if (s.kind == rx::StepKind::Post || s.kind == rx::StepKind::Reply || s.kind == rx::StepKind::AddLine
                    || s.kind == rx::StepKind::CreateThread || s.kind == rx::StepKind::CreatePoll || s.kind == rx::StepKind::CreateEvent
                    || s.kind == rx::StepKind::CreateListItem || s.kind == rx::StepKind::CreateForumPost) {
                    if (s.kind == rx::StepKind::Reply && !s.toUser && d.trigger == rx::Trigger::MemberAction) {
                        details["where"] = at + QStringLiteral(".to");
                        return QStringLiteral("INVALID_STEP");
                    }

                    // A channel shown as its messages, that the saver may write in.
                    if (s.kind == rx::StepKind::Post) {
                        const QString channel = QString::number(s.channel);
                        if (!textChannel(s.channel)) {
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
                    }

                    // A dropdown: each role one the saver may give and take, as a role step needs; who may pick, roles there are.
                    if (s.menu) {
                        const QString here = at + QStringLiteral(".menu");
                        for (quint64 id : s.menu->roles) {
                            const auto role = ctx_.roles.role(id);
                            const quint64 perms = ctx_.roles.serverPermissions(saver);
                            if (!role || !isAssignable(*role)) {
                                details["where"] = here + QStringLiteral(".roles");
                                details["role"] = QString::number(id);
                                return QStringLiteral("ROLE_NOT_FOUND");
                            }
                            if (!hasPermission(perms, ManageRoles) || !canManageRole(ctx_.roles.topPosition(saver), ctx_.roles.isOwner(saver), *role)
                                || !canGrant(perms, role->permissions) || !mayApplyOverwritesOf(ctx_, saver, id, true)
                                || !mayApplyOverwritesOf(ctx_, saver, id, false)) {
                                details["where"] = here + QStringLiteral(".roles");
                                details["role"] = QString::number(id);
                                return QStringLiteral("CANNOT_GRANT");
                            }
                        }
                        for (quint64 role : s.menu->who)
                            if (!roleThere(role, true)) {
                                details["where"] = here + QStringLiteral(".who");
                                details["role"] = QString::number(role);
                                return QStringLiteral("ROLE_NOT_FOUND");
                            }
                        // It hands out roles: anyone who may pick it is asked about, as for a button.
                        anyonePresses = anyonePresses || s.menu->who.isEmpty() || s.menu->who.contains(kEveryoneRoleId);
                    }

                    // Who may press each button: roles there are; what a press does, checked as any step is.
                    for (int b = 0; b < static_cast<int>(s.buttons.size()); ++b) {
                        const rx::Button& button = s.buttons[static_cast<size_t>(b)];
                        const QString here = at + QStringLiteral(".buttons.%1").arg(b);
                        for (quint64 role : button.roles)
                            if (!roleThere(role, true)) {
                                details["where"] = here + QStringLiteral(".roles");
                                details["role"] = QString::number(role);
                                return QStringLiteral("ROLE_NOT_FOUND");
                            }
                        const bool before = handsOutRoles;
                        handsOutRoles = false;
                        if (const QString why = checkSteps(button.steps, here + QStringLiteral(".steps")); !why.isEmpty()) return why;
                        // A press is not a use: what it does counts only when anyone may press it.
                        anyonePresses = anyonePresses || (handsOutRoles && (button.roles.isEmpty() || button.roles.contains(kEveryoneRoleId)));
                        handsOutRoles = before;
                    }

                    // Channels it links: ones the saver sees, so a name never leaks through it.
                    const QStringList texts = rx::templatesOf(s);
                    for (int t = 0; t < texts.size(); ++t) {
                        QString why;
                        const auto parts = rx::parseTemplate(texts[t], why, nullptr);
                        for (quint64 linked : parts ? rx::linkedChannels(*parts) : QVector<quint64>()) {
                            if (!ctx_.messageController.channelExists(linked)
                                || !hasPermission(channelPermissions(ctx_, saver, QString::number(linked)), ViewChannel)) {
                                details["where"] = s.choices.isEmpty() ? at + QStringLiteral(".text") : at + QStringLiteral(".choices.%1").arg(t);
                                details["channel"] = QString::number(linked);
                                return QStringLiteral("CHANNEL_NOT_FOUND");
                            }
                        }
                    }
                    continue;
                }

                // A role the saver may hand on, or take away, from a member below them.
                handsOutRoles = true;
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
            return QString();
        };
        refusal = checkSteps(d.steps, QStringLiteral("steps"));
        if (!refusal.isEmpty()) return refusal;

        // Anyone may use it or press it, and it hands out roles or moderates with the saver's permissions: asked first.
        if (((rx::isUsed(d.trigger) && d.roles.contains(kEveryoneRoleId) && handsOutRoles) || anyonePresses) && !confirmEveryone)
            return QStringLiteral("NEEDS_CONFIRM");
        return {};
    }

    std::optional<rx::Definition> ReflexEngine::readDefinition(const QJsonObject& definition, SaveResult& refused) const {
        const auto refuse = [&](const QString& error, const QString& where) -> std::optional<rx::Definition> {
            refused.error = error;
            if (!where.isEmpty()) refused.details["where"] = where;
            return std::nullopt;
        };

        // Names first, cleaned as every name is, then the whole shape, against the saved values there are.
        QJsonObject cleaned = definition;
        cleaned["name"] = cleanName(definition.value("name").toString());
        cleaned["persona"] = cleanName(definition.value("persona").toString());
        if (definition.contains("notes")) cleaned["notes"] = definition.value("notes").toString().trimmed();
        if (definition.value("trigger").isObject()) {
            QJsonObject trigger = definition.value("trigger").toObject();
            if (trigger.contains("description")) trigger["description"] = cleanName(trigger.value("description").toString());
            if (trigger.contains("label")) trigger["label"] = cleanName(trigger.value("label").toString());
            cleaned["trigger"] = trigger;
        }

        QString error, where;
        const rx::Catalog catalog = values_.catalog();
        const auto def = rx::parse(cleaned, error, where, &catalog);
        if (!def) return refuse(error, where);

        // Its name can never pass for a member's, nor for a mention of everyone.
        const QString key = utils::lookAlikeKey(def->persona);
        if (key.isEmpty() || key == QLatin1String("everyone") || key == QLatin1String("here")
            || utils::mixesLookAlikeScripts(def->persona))
            return refuse(QStringLiteral("PERSONA_INVALID"), QStringLiteral("persona"));
        if (ctx_.userDatabase.displayNameLooksLikeSomeone(def->persona, 0))
            return refuse(QStringLiteral("PERSONA_TAKEN"), QStringLiteral("persona"));
        return def;
    }

    ReflexEngine::SaveResult ReflexEngine::save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                                                const std::optional<QString>& picture, bool confirmEveryone, int restoredFrom) {
        // Saves, and saved values made or deleted, one at a time: a key is taken once, and one in use stays.
        std::lock_guard managing(manageMutex_);
        SaveResult result;
        const auto refuse = [&](const QString& error, const QString& where = {}) {
            result.error = error;
            if (!where.isEmpty()) result.details["where"] = where;
            return result;
        };

        // Saved switched off, it lets nobody do anything yet: the confirmation is asked when it is switched on.
        const auto def = readDefinition(definition, result);
        if (!def) return result;
        if (const QString refusal = checkAgainstServer(actorId, id, *def, confirmEveryone || !enabled, result.details); !refusal.isEmpty()) {
            result.error = refusal;
            return result;
        }

        // A picture made like any avatar: a still PNG, scaled as one.
        QString normalized;
        if (picture && !picture->isEmpty() && !normalizeAvatarBase64(*picture, normalized))
            return refuse(QStringLiteral("PICTURE_INVALID"), QStringLiteral("picture"));

        const qint64 now = nowMs();
        const QJsonObject kept = rx::toJson(*def);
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
            e.rec.sealed = ctx_.userDatabase.sealField(QString::fromUtf8(QJsonDocument(kept).toJson(QJsonDocument::Compact)),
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
            e.recentPresses.clear();
            rec = e.rec;
        }
        persist(id);

        // A version of each save, saying what changed; a restore says from which.
        const auto last = ctx_.messageController.reflexStore().reflexRows(Rows::Versions, id, 1);
        const QJsonObject before = last.empty() ? QJsonObject() : openRow(last.front().data, last.front().id).value("definition").toObject();
        QJsonArray changes = last.empty() ? QJsonArray{ QStringLiteral("created") } : changesBetween(before, kept);
        if (picture) changes.append(QStringLiteral("picture"));
        if (restoredFrom > 0) changes = QJsonArray{ QStringLiteral("restored:%1").arg(restoredFrom) };
        addVersion(id, actorId, kept, enabled, changes);

        recordAudit(ctx_, actorId, restoredFrom > 0 ? audit::ReflexRestore : created ? audit::ReflexCreate : audit::ReflexUpdate,
                    AuditTarget::None, 0, QJsonObject{ {"reflex", reflexDetail(id, def->name)}, {"enabled", enabled} });
        armSchedule(id);
        rebuildMessageIndex();
        broadcastChanged();
        result.id = id;
        return result;
    }

    QString ReflexEngine::remove(uint64_t actorId, uint64_t id) {
        QString name;
        QVector<uint64_t> stopped;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted) return QStringLiteral("NOT_FOUND");

            // Its name and picture stay, for the posts it made; what it did, and the runs it had waiting, do not.
            name = it->def ? it->def->name : QString();
            it->rec.deleted = true;
            it->rec.enabled = false;
            it->rec.sealed.clear();
            it->def.reset();
            for (auto w = waiting_.begin(); w != waiting_.end();) {
                if (w->reflex == id) {
                    stopped.append(w.key());
                    w = waiting_.erase(w);
                } else {
                    ++w;
                }
            }
        }
        persist(id);

        auto& store = ctx_.messageController.reflexStore();
        for (uint64_t runId : stopped) {
            ctx_.services.scheduler.cancel(QStringLiteral("reflex-run:") + QString::number(runId));
            store.removeReflexRow(Rows::Waiting, runId);
        }
        store.trimReflexRows(Rows::Runs, id, 0);
        store.trimReflexRows(Rows::Versions, id, 0);
        store.trimReflexRows(Rows::Posts, id, 0);
        ctx_.services.scheduler.cancel(QStringLiteral("reflex-schedule:") + QString::number(id));

        recordAudit(ctx_, actorId, audit::ReflexDelete, AuditTarget::None, 0, QJsonObject{ {"reflex", reflexDetail(id, name)} });
        rebuildMessageIndex();
        broadcastChanged();
        return {};
    }

    ReflexEngine::SaveResult ReflexEngine::setEnabled(uint64_t actorId, uint64_t id, bool enabled, bool confirmEveryone) {
        SaveResult result;
        result.id = id;

        // Switched on, checked as a save is, as its saver: whoever switches it on confirms what it lets anyone do.
        if (enabled) {
            std::optional<rx::Definition> def;
            uint64_t saver = 0;
            {
                std::shared_lock lock(mutex_);
                const auto it = entries_.constFind(id);
                if (it == entries_.constEnd() || it->rec.deleted || !it->def) return SaveResult{ id, QStringLiteral("NOT_FOUND"), {} };
                def = *it->def;
                saver = it->rec.saver;
            }
            if (const QString refusal = checkAgainstServer(saver, id, *def, confirmEveryone, result.details); !refusal.isEmpty()) {
                result.error = refusal;
                return result;
            }
        }

        QString name;
        QJsonObject kept;
        bool switched = false;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end() || it->rec.deleted || !it->def) return SaveResult{ id, QStringLiteral("NOT_FOUND"), {} };
            name = it->def->name;
            kept = rx::toJson(*it->def);
            switched = it->rec.enabled != enabled;
            it->rec.enabled = enabled;

            // Switched on again by hand: whatever paused it is for its next run to find again.
            if (enabled) {
                it->rec.pausedUntil = -1;
                it->rec.pauseReason.clear();
                it->rec.pauseArgs = {};
                it->failures = 0;
                it->recentRuns.clear();
                it->recentPresses.clear();
            }
        }
        persist(id);
        if (switched) addVersion(id, actorId, kept, enabled, QJsonArray{ enabled ? QStringLiteral("enabled") : QStringLiteral("disabled") });
        recordAudit(ctx_, actorId, enabled ? audit::ReflexEnable : audit::ReflexDisable, AuditTarget::None, 0,
                    QJsonObject{ {"reflex", reflexDetail(id, name)} });
        armSchedule(id);
        rebuildMessageIndex();
        broadcastChanged();
        return result;
    }

    void ReflexEngine::setPausedAll(uint64_t actorId, bool paused) {
        if (pausedAll_.exchange(paused) == paused) {
            broadcastChanged();
            return;
        }
        ctx_.userDatabase.storeServerSetting(kPausedAllSetting, paused ? QStringLiteral("1") : QStringLiteral("0"));
        recordAudit(ctx_, actorId, paused ? audit::ReflexPauseAll : audit::ReflexResumeAll, AuditTarget::None, 0);

        // Running again: the runs that came due meanwhile carry on now, the rest at their time.
        if (!paused) {
            QHash<uint64_t, Waiting> all;
            {
                std::shared_lock lock(mutex_);
                all = waiting_;
            }
            for (auto it = all.constBegin(); it != all.constEnd(); ++it) armRun(it.key(), it->dueMs);
        }
        broadcastChanged();
    }

    void ReflexEngine::rebuildMessageIndex() {
        // One automaton for every word of every message reflex that is on; built aside, then swapped in.
        // One build at a time, so the last one in is built from the reflexes as they are last.
        std::lock_guard building(indexMutex_);
        auto index = std::make_shared<MessageIndex>();
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.rec.enabled || !e.def) continue;

                // Floods, mentions and links are counted message by message, wherever they listen.
                if (e.def->trigger == rx::Trigger::Flood || e.def->trigger == rx::Trigger::Mentions || e.def->trigger == rx::Trigger::NewLinks) {
                    index->channels.insert(e.rec.id, e.def->channels);
                    index->protection.append(e.rec.id);
                    continue;
                }
                if (e.def->trigger != rx::Trigger::Message) continue;
                index->channels.insert(e.rec.id, e.def->channels);
                if (e.def->words.isEmpty()) {
                    index->anyWords.append(e.rec.id);
                    continue;
                }
                const int owner = static_cast<int>(index->owners.size());
                index->owners.append(e.rec.id);
                for (const QString& word : e.def->words) index->matcher.add(word, owner, e.def->wholeWord);
            }
        }
        index->matcher.build();

        std::unique_lock lock(mutex_);
        messageIndex_ = std::move(index);
    }

    // --- Personas ---

    QString ReflexEngine::nameOf(uint64_t id) const {
        std::shared_lock lock(mutex_);
        const auto it = entries_.constFind(id);
        return it != entries_.constEnd() && it->def ? it->def->name : QString();
    }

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

        // What anyone may use may have changed too: each is told their own, and asks for commands afresh.
        std::vector<std::pair<std::shared_ptr<ClientChannel>, uint64_t>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx_.state.mutex);
            for (const auto& client : ctx_.state.clients) {
                auto it = ctx_.state.channels.find(client.socket);
                if (it == ctx_.state.channels.end() || !it->second || !it->second->usable() || client.user.userId() <= 0) continue;
                targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()) });
            }
        }
        for (const auto& [channel, userId] : targets) {
            QJsonObject body = actionsFor(userId);
            body["status"] = QStringLiteral("success");
            if (channel->layer) channel->layer->sendSecure(channel->socket(), MAGIC_REFLEX_ACTIONS_RESPONSE, 0, body);
        }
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
