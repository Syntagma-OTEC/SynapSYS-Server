#include "ReflexEngine.h"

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

        /** @return The reflex, for the audit log's details. */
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

        /** @return A member's name as values show it: their display name, or their username. */
        QString shownName(const User& u) {
            return u.displayName().isEmpty() ? u.username() : u.displayName();
        }

        /** @brief The values naming one account, under a prefix such as "member". */
        void addPerson(rx::Values& values, const QString& prefix, uint64_t id, const QString& username, const QString& display) {
            const QString name = display.isEmpty() ? username : display;
            values.insert(prefix + QStringLiteral(".mention"), rx::Value{ name, id ? QStringLiteral("<@%1>").arg(id) : QString(), {}, {} });
            values.insert(prefix + QStringLiteral(".name"), rx::Value{ name, {}, {}, {} });
            values.insert(prefix + QStringLiteral(".username"), rx::Value{ username, {}, {}, {} });
        }

        /** @return A message's words for a quote: one line, without the marks that format it. */
        QString quoteOf(const QString& plain) {
            static const QRegularExpression lineMarks(QStringLiteral("(^|\\n)[ \\t]*(#{1,6}|>|[-*+]|[0-9]{1,9}[.)])[ \\t]+"));
            static const QRegularExpression emphasis(QStringLiteral("\\*{1,3}|_{2,3}|~~|\\|\\||`+"));
            QString words = model::search::searchable(plain).text;
            words.replace(lineMarks, QStringLiteral("\\1"));
            words.remove(emphasis);
            words = words.simplified();
            if (words.size() > rx::kMaxQuote) words = words.left(rx::kMaxQuote - 1) + QChar(0x2026);
            return words;
        }

        /** @brief What a run comes to after a step. */
        enum class Outcome { Go, Fail, Stop };
    }

    /** @brief A run under way: what it has, and what it has done. */
    struct ReflexEngine::Run {
        uint64_t id = 0;
        rx::Definition def;
        uint64_t saver = 0;
        QString persona;
        QString picture;
        Event event;
        rx::Values values;
        QJsonObject reflexJson;
        int taken = 0;
        bool failed = false;
    };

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
        Event e;
        e.trigger = rx::Trigger::MemberJoin;
        e.memberId = userId;
        e.memberUsername = user.username();
        e.memberDisplay = user.displayName();
        dispatch(e);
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

        if (!announce) return;
        Event e;
        e.trigger = rx::Trigger::MemberLeave;
        e.memberId = userId;
        e.memberUsername = username;
        e.memberDisplay = displayName;
        dispatch(e);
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

    ReflexEngine::UseResult ReflexEngine::admit(uint64_t id, uint64_t personId) {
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

            // Its cooldown: once per member or person, or once overall, in so long.
            const qint64 cooldownMs = static_cast<qint64>(e.def->cooldownSeconds) * 1000;
            const qint64 last = e.def->cooldown == rx::Cooldown::Overall ? e.lastOverall
                              : e.def->cooldown == rx::Cooldown::PerMember ? e.lastByMember.value(personId, 0) : 0;
            if (e.def->cooldown != rx::Cooldown::None && last != 0 && now - last < cooldownMs) {
                result.error = QStringLiteral("COOLDOWN");
                result.retryAfterSeconds = static_cast<int>((cooldownMs - (now - last) + 999) / 1000);
                return result;
            }

            // Thirty runs a minute, then a pause: whatever sets it off that often is not what was meant.
            while (!e.recentRuns.empty() && now - e.recentRuns.front() >= 60 * 1000) e.recentRuns.pop_front();
            if (static_cast<int>(e.recentRuns.size()) >= rx::kRunsPerMinute) {
                tooOften = true;
            } else {
                e.recentRuns.push_back(now);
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
        // The whole server's budget, and a bound on what waits: past either, the run is dropped.
        if (stopping_ || !serverBudget_.isAllowed(QStringLiteral("all")) || queued_.load() >= kMaxQueued) return false;
        serverBudget_.recordFailure(QStringLiteral("all"));

        ++queued_;
        pool_.start(QRunnable::create([this, id, event] {
            --queued_;
            if (!stopping_) run(id, event);
        }));
        return true;
    }

    // --- Commands and actions ---

    bool ReflexEngine::mayUse(const rx::Definition& d, uint64_t userId) const {
        if (d.roles.contains(kEveryoneRoleId)) return true;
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
                if (o.required) return refuse("OPTION_REQUIRED", o.name);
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
                    if (d != static_cast<double>(static_cast<qint64>(d)) || std::abs(d) > static_cast<double>(rx::kMaxOptionNumber))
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

        result = admit(id, userId);
        if (!result.error.isEmpty()) return result;
        if (!queue(id, event)) result.error = QStringLiteral("SERVER_BUSY");
        return result;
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

        const User actor = ctx_.userDatabase.getUserAnyStatus(userId);
        Event event;
        event.trigger = def.trigger;
        event.actorId = userId;
        event.actorUsername = actor.username();
        event.actorDisplay = actor.displayName();
        event.invocationName = def.label;

        if (def.trigger == rx::Trigger::MessageAction) {
            // A message the user can see, and nothing a server wrote by itself.
            const auto message = messageId ? ctx_.messageController.message(messageId) : std::nullopt;
            const uint64_t channel = message ? message->channelId().toULongLong() : 0;
            if (!message || channel == 0 || message->isNotice()
                || !hasPermission(channelPermissions(ctx_, userId, message->channelId()), ViewChannel)) {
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
            try {
                const std::string plain = NCCrypt(ctx_.messageController.channelKey(channel)).msgDecrypt(message->content().toStdString());
                event.messageText = quoteOf(QString::fromStdString(plain));
            } catch (const std::exception&) {
                event.messageText.clear();
            }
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

        values.insert(QStringLiteral("server.name"),
                      rx::Value{ QString::fromStdString(dotenv::config.get<std::string>("SERVER_NAME", "Unnamed Server")), {}, {}, {} });
        const int members = std::max(0, ctx_.userDatabase.countUsers());
        values.insert(QStringLiteral("server.members"), rx::Value{ QString::number(members), {}, {}, members });
        values.insert(QStringLiteral("date"), rx::Value{ QDateTime::currentDateTimeUtc().date().toString(Qt::ISODate), {}, {}, {} });

        if (event.channelId != 0) {
            const QString link = QStringLiteral("<#%1>").arg(event.channelId);
            values.insert(QStringLiteral("here"), rx::Value{ ctx_.messageController.itemName(event.channelId, false), {}, link, {} });
            values.insert(QStringLiteral("message.channel"), rx::Value{ ctx_.messageController.itemName(event.channelId, false), {}, link, {} });
        }
        if (event.messageId != 0) {
            values.insert(QStringLiteral("message.text"), rx::Value{ event.messageText, {}, {}, {} });
            values.insert(QStringLiteral("message.author"), values.value(QStringLiteral("member.mention")));
        }
        return values;
    }

    bool ReflexEngine::holds(const rx::Condition& c, const Run& run) const {
        switch (c.kind) {
            case rx::ConditionKind::HasRole:
            case rx::ConditionKind::LacksRole: {
                const uint64_t who = subjectOf(c.subject, run.event);
                const bool has = who != 0 && (c.role == kEveryoneRoleId || ctx_.roles.rolesOf(who).contains(c.role));
                return c.kind == rx::ConditionKind::HasRole ? has : !has;
            }
            case rx::ConditionKind::AccountAge: {
                const User u = ctx_.userDatabase.getUserAnyStatus(subjectOf(c.subject, run.event));
                if (u.userId() == 0 || !u.createdAt().isValid()) return false;
                const qint64 age = u.createdAt().secsTo(QDateTime::currentDateTimeUtc());
                return c.op == rx::Op::AtLeast ? age >= c.seconds : age <= c.seconds;
            }
            case rx::ConditionKind::InChannel:
                return run.event.channelId != 0 && c.channels.contains(run.event.channelId);
            case rx::ConditionKind::Compare: {
                const rx::Value v = run.values.value(c.value);
                switch (c.op) {
                    case rx::Op::Is:       return v.text.compare(c.operand, Qt::CaseInsensitive) == 0;
                    case rx::Op::IsNot:    return v.text.compare(c.operand, Qt::CaseInsensitive) != 0;
                    case rx::Op::Contains: return v.text.contains(c.operand, Qt::CaseInsensitive);
                    case rx::Op::AtLeast:
                    case rx::Op::AtMost: {
                        bool ok = false;
                        const double right = c.operand.toDouble(&ok);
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

    void ReflexEngine::run(uint64_t id, const Event& event) {
        if (pausedAll_) return;

        Run r;
        r.id = id;
        r.event = event;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->rec.enabled || !it->def) return;
            r.def = *it->def;
            r.saver = it->rec.saver;
            r.persona = it->personaName;
            r.picture = it->pictureHash;
        }

        QJsonObject args;
        bool skip = false;
        if (const QString refusal = saverRefusal(r.saver, args, skip); !refusal.isEmpty()) {
            if (!skip) pause(id, refusal, args, 0);
            return;
        }

        r.values = valuesFor(event);
        r.reflexJson = reflexDetail(id, r.def.name);

        // Only if every condition holds; otherwise it was not for this one, and nothing is counted.
        for (const rx::Condition& c : r.def.conditions)
            if (!holds(c, r)) return;

        if (!runSteps(r.def.steps, r, 0)) return;

        // Counted, and three failures in a row pause it.
        bool tooManyFailures = false;
        {
            std::unique_lock lock(mutex_);
            const auto it = entries_.find(id);
            if (it == entries_.end()) return;
            const qint64 now = nowMs();
            it->rec.lastRunMs = now;
            it->rec.runs = countedRun(it->rec.runs, now);
            it->failures = r.failed ? it->failures + 1 : 0;
            tooManyFailures = it->failures >= rx::kFailuresToPause;
            if (tooManyFailures) it->failures = 0;
        }
        if (tooManyFailures) pause(id, QStringLiteral("FAILING"), {}, 0);
        else persist(id);
    }

    bool ReflexEngine::runSteps(const std::vector<rx::Step>& steps, Run& r, int depth) {
        for (const rx::Step& step : steps) {
            if (r.failed) return true;
            if (!runStep(step, r, depth)) return false;
        }
        return true;
    }

    bool ReflexEngine::runStep(const rx::Step& step, Run& r, int depth) {
        if (++r.taken > rx::kMaxSteps) {
            r.failed = true;
            return true;
        }

        // A post's or a reply's words: its text, or one of its texts at random.
        const auto words = [&]() -> std::optional<QString> {
            const QString chosen = step.choices.isEmpty()
                ? step.text
                : step.choices.at(static_cast<int>(QRandomGenerator::global()->bounded(static_cast<quint32>(step.choices.size()))));
            QString why;
            const QSet<QString> allowed = rx::valueKeysFor(r.def);
            const auto parts = rx::parseTemplate(chosen, why, &allowed);
            if (!parts) return std::nullopt;
            const QString text = rx::render(*parts, r.values, step.pingMember);
            if (text.trimmed().isEmpty() || text.size() > rx::kMaxRenderedLength) return std::nullopt;
            return text;
        };

        // Posted as every channel message is: sealed with the channel's key, under the reflex's name.
        const auto post = [&](uint64_t channelId, const QString& text, bool answer) -> Outcome {
            const QString channel = QString::number(channelId);
            QString sealed, sealedArgs;
            try {
                NCCrypt crypt(ctx_.messageController.channelKey(channelId));
                sealed = QString::fromStdString(crypt.msgEncrypt(text.toStdString()));
                if (answer && !r.event.invocationArgs.isEmpty())
                    sealedArgs = QString::fromStdString(crypt.msgEncrypt(r.event.invocationArgs.toStdString()));
            } catch (const std::exception&) {
                return Outcome::Fail;
            }
            if (!isAcceptableChatContent(sealed)) return Outcome::Fail;

            // Named as the reflex for whoever reads the frame by name; it is never stored.
            Message msg(r.persona, sealed, channel);
            msg.setUserId(Message::kReflexAuthorId);
            msg.setReflex(QString::number(r.id), r.persona, r.picture);
            if (answer)
                msg.setInvocation(r.event.actorId, r.event.trigger == rx::Trigger::Command ? QStringLiteral("command") : QStringLiteral("action"),
                                  r.event.invocationName, sealedArgs);
            if (!ctx_.messageController.handleClientMessage(msg, {})) return Outcome::Fail;
            recordAudit(ctx_, r.saver, audit::ReflexPost, AuditTarget::Channel, auditPlaceOf(ctx_, channelId),
                        QJsonObject{ {"reflex", r.reflexJson}, {"channel", channel} });
            return Outcome::Go;
        };

        switch (step.kind) {
            case rx::StepKind::Post: {
                if (!ctx_.messageController.channelExists(step.channel)) {
                    pause(r.id, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(step.channel)} }, 0);
                    return false;
                }

                // As the saver may write there now. A lock that keeps them out passes like a time-out.
                const quint64 perms = channelPermissions(ctx_, r.saver, QString::number(step.channel));
                if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
                    if (ctx_.roles.lockedOut(r.saver, ctx_.messageController.permissionsFrom(step.channel))) return false;
                    pause(r.id, QStringLiteral("SAVER_LOST"),
                          QJsonObject{ {"permission", permissionKey(SendMessages)}, {"channel", QString::number(step.channel)} }, 0);
                    return false;
                }
                const auto text = words();
                if (!text || post(step.channel, *text, false) == Outcome::Fail) r.failed = true;
                return true;
            }

            case rx::StepKind::Reply: {
                const auto text = words();
                if (!text) {
                    r.failed = true;
                    return true;
                }

                // Only to them: to each of their sessions, and kept nowhere.
                if (step.toUser) {
                    QJsonObject body{ {"channelId", QString::number(r.event.channelId)},
                                      {"reflex", QJsonObject{ {"id", QString::number(r.id)}, {"name", r.persona}, {"picture", r.picture} }},
                                      {"text", *text}, {"at", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)} };
                    if (!r.event.invocationName.isEmpty())
                        body["invocation"] = QJsonObject{ {"kind", r.event.trigger == rx::Trigger::Command ? "command" : "action"},
                                                          {"name", r.event.invocationName}, {"args", r.event.invocationArgs} };
                    sendToUser(ctx_, r.event.actorId, MAGIC_REFLEX_EPHEMERAL, body);
                    return true;
                }

                // In the channel it was used in, with who used it and how; the saver must be able to write there.
                const uint64_t channel = r.event.channelId;
                const quint64 perms = channel ? channelPermissions(ctx_, r.saver, QString::number(channel)) : 0;
                if (channel == 0 || !hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) {
                    r.failed = true;
                    return true;
                }
                if (post(channel, *text, true) == Outcome::Fail) r.failed = true;
                return true;
            }

            case rx::StepKind::GiveRole:
            case rx::StepKind::TakeRole: {
                // A role, given or taken: the member the step names, on the saver's terms.
                const bool giving = step.kind == rx::StepKind::GiveRole;
                const uint64_t whom = subjectOf(step.target, r.event);
                const User target = whom ? ctx_.userDatabase.getUserAnyStatus(whom) : User();
                if (target.userId() == 0 || !target.isActive()) return true;   // gone since: nothing left to do

                const QString refusal = roleChangeRefusal(ctx_, r.saver, whom, step.role, giving);
                if (refusal == QLatin1String("ROLE_NOT_FOUND")) {
                    pause(r.id, QStringLiteral("ROLE_GONE"), QJsonObject{ {"role", QString::number(step.role)} }, 0);
                    return false;
                }
                if (refusal == QLatin1String("FORBIDDEN") || refusal == QLatin1String("CANNOT_GRANT")) {
                    pause(r.id, QStringLiteral("SAVER_LOST"), QJsonObject{ {"role", QString::number(step.role)} }, 0);
                    return false;
                }
                if (!refusal.isEmpty()) {
                    // Above the saver, or the role cannot be held: this member, not the reflex.
                    r.failed = true;
                    return true;
                }

                const QString result = giving ? ctx_.roles.assign(whom, step.role) : ctx_.roles.unassign(whom, step.role);
                if (!result.isEmpty()) {
                    r.failed = true;
                    return true;
                }

                const auto role = ctx_.roles.role(step.role);
                recordAudit(ctx_, r.saver, giving ? audit::MemberRoleAdd : audit::MemberRoleRemove, AuditTarget::User, whom,
                            QJsonObject{ {"role", QJsonObject{ {"id", QString::number(step.role)}, {"name", role ? role->name : QString()} }},
                                         {"reflex", r.reflexJson} });
                syncRolesToLiveClients(ctx_, whom);
                ctx_.messageController.sendChannelStructureToUser(whom);
                if (ctx_.presence) ctx_.presence->refreshUserList();

                // Given for a while: taken back when the time is up, restarts or not.
                if (giving && step.seconds > 0) {
                    const MessageDatabase::ReflexWait wait{ generateSnowflake(), r.id, whom, step.role,
                                                            nowMs() + static_cast<qint64>(step.seconds) * 1000 };
                    ctx_.messageController.addReflexWaitRecord(wait);
                    armWait(wait);
                }
                return true;
            }

            case rx::StepKind::If:
                return runSteps(holds(step.condition, r) ? step.then : step.otherwise, r, depth + 1);
        }
        return true;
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

            // Without its words: the trigger as the definition has it, less the options' rules.
            QJsonObject trigger = rx::toJson(*e.def)["trigger"].toObject();
            if (trigger.contains("options")) trigger["options"] = static_cast<int>(e.def->options.size());
            o["trigger"] = trigger;

            QJsonArray steps;
            for (const rx::Step& s : e.def->steps) {
                QJsonObject step{ {"kind", rx::stepKey(s.kind)} };
                if (s.channel != 0) step["channel"] = QString::number(s.channel);
                if (s.role != 0) step["role"] = QString::number(s.role);
                if (s.seconds != 0) step["seconds"] = s.seconds;
                if (s.kind == rx::StepKind::Reply) step["to"] = s.toUser ? QStringLiteral("user") : QStringLiteral("channel");
                steps.append(step);
            }
            o["steps"] = steps;
            if (!e.def->conditions.isEmpty()) o["conditions"] = static_cast<int>(e.def->conditions.size());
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
        for (quint64 channel : d.channels)
            if (!ctx_.messageController.channelExists(channel) || !takesChat(ctx_.messageController.channelType(channel)) || !hasPermission(channelPermissions(ctx_, saver, QString::number(channel)), ViewChannel)) {
                details["where"] = QStringLiteral("trigger.channels");
                details["channel"] = QString::number(channel);
                return QStringLiteral("CHANNEL_NOT_FOUND");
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
        const QSet<QString> allowed = rx::valueKeysFor(d);
        int index = 0;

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

                if (s.kind == rx::StepKind::Post || s.kind == rx::StepKind::Reply) {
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

                    // Channels it links: ones the saver sees, so a name never leaks through it.
                    const QStringList texts = rx::templatesOf(s);
                    for (int t = 0; t < texts.size(); ++t) {
                        QString why;
                        const auto parts = rx::parseTemplate(texts[t], why, &allowed);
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

        // Anyone may use it, and it hands out roles with the saver's permissions: asked first.
        if (rx::isUsed(d.trigger) && d.roles.contains(kEveryoneRoleId) && handsOutRoles && !confirmEveryone)
            return QStringLiteral("NEEDS_CONFIRM");
        return {};
    }

    ReflexEngine::SaveResult ReflexEngine::save(uint64_t actorId, uint64_t id, const QJsonObject& definition, bool enabled,
                                                const std::optional<QString>& picture, bool confirmEveryone) {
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
        if (definition.value("trigger").isObject()) {
            QJsonObject trigger = definition.value("trigger").toObject();
            if (trigger.contains("description")) trigger["description"] = cleanName(trigger.value("description").toString());
            if (trigger.contains("label")) trigger["label"] = cleanName(trigger.value("label").toString());
            cleaned["trigger"] = trigger;
        }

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

        if (const QString refusal = checkAgainstServer(actorId, id, *def, confirmEveryone, result.details); !refusal.isEmpty()) {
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
