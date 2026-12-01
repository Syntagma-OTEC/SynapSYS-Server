/**
 * @file ReflexAdmin.cpp
 * @brief What the engine answers the managers: test runs, history, schedules, versions and saved values.
 * @author SashexSRB
 */
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/controller/reflexes/ReflexRun.h"
#include "src/controller/reflexes/ReflexSchedule.h"
#include "src/controller/reflexes/ReflexSupport.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/Post.h"
#include "src/model/ServerContext.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/SecretBuffer.h"

#include <QJsonDocument>
#include <QTimeZone>
#include <QRunnable>
#include <QRegularExpression>

#include <sodium.h>

#include <functional>
#include <mutex>
#include <cmath>

namespace synapsys::controller {

    using namespace synapsys::model;
    using namespace synapsys::controller::reflexes::detail;
    using services::MessageDatabase;
    using Rows = services::MessageDatabase::ReflexRows;

    // --- Sealing what is kept beside a reflex ---

    QString ReflexEngine::sealRow(const QJsonObject& data, uint64_t rowId) const {
        return ctx_.userDatabase.sealField(QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Compact)), kRowColumn, rowId);
    }

    QJsonObject ReflexEngine::openRow(const QString& sealed, uint64_t rowId) const {
        const auto plain = ctx_.userDatabase.openField(sealed, kRowColumn, rowId);
        return plain ? QJsonDocument::fromJson(plain->toUtf8()).object() : QJsonObject();
    }

    QJsonObject ReflexEngine::openRun(const MessageDatabase::ReflexRow& row) const {
        // Sealed whole; kept first with what happened in the clear and only what set it off sealed.
        if (row.v >= 2) return openRow(row.data, row.id);
        QJsonObject data = QJsonDocument::fromJson(row.data.toUtf8()).object();
        data["event"] = openRow(data.value("event").toString(), row.id);
        return data;
    }

    void ReflexEngine::saveRun(uint64_t runId, uint64_t reflex, qint64 at, const QJsonObject& data) {
        MessageDatabase::ReflexRow row{ runId, reflex, at, sealRow(data, runId) };
        row.people = peopleOf(data.value("event").toObject());
        row.v = 2;
        ctx_.messageController.reflexStore().saveReflexRow(Rows::Runs, row);
    }

    // --- Tags of accounts, for the rows that name them ---

    void ReflexEngine::loadTagKey() {
        // Kept sealed among the server's settings, made once: the same account has the same tag after a restart.
        // A key that is there but does not open (the data key changed) is never replaced, as every tag made with it
        // would be lost for good: the engine runs without tags until it opens again.
        // The key lives in locked memory and every copy of its base64 is zeroed once used.
        constexpr size_t kBase64Bytes = sodium_base64_ENCODED_LEN(crypto_generichash_KEYBYTES, sodium_base64_VARIANT_ORIGINAL);
        const auto opened = [this](const QString& kept, utils::SecretBuffer& into) {
            auto plain = ctx_.userDatabase.openField(kept, kTagKeyColumn, 0);
            if (!plain) return false;
            QByteArray text = plain->toLatin1();
            plain->fill(QChar(0));

            size_t length = 0;
            const bool ok = sodium_base642bin(into.data(), into.capacity(), text.constData(), static_cast<size_t>(text.size()), nullptr, &length,
                                              nullptr, sodium_base64_VARIANT_ORIGINAL) == 0 && length == crypto_generichash_KEYBYTES;
            sodium_memzero(text.data(), static_cast<size_t>(text.size()));
            if (!ok || !into.setSize(length)) {
                into.clear();
                return false;
            }
            return true;
        };

        std::unique_lock keys(keysMutex_);
        QString kept = ctx_.userDatabase.serverSettings().value(kTagKeySetting);
        if (kept.isEmpty()) {
            // None read: made, and added only where there is none, so a read that failed never replaces a key.
            // Used only once it is kept, or the tags made with it would not outlive a restart.
            utils::SecretBuffer key(crypto_generichash_KEYBYTES);
            randombytes_buf(key.data(), key.capacity());
            key.setSize(key.capacity());

            char text[kBase64Bytes];
            sodium_bin2base64(text, sizeof(text), key.data(), key.size(), sodium_base64_VARIANT_ORIGINAL);
            QString plain = QString::fromLatin1(text);
            sodium_memzero(text, sizeof(text));
            const bool added = ctx_.userDatabase.addServerSetting(kTagKeySetting, ctx_.userDatabase.sealField(plain, kTagKeyColumn, 0));
            plain.fill(QChar(0));

            if (added)
                tagKey_.assign(key);
            else
                kept = ctx_.userDatabase.serverSettings().value(kTagKeySetting);   // there after all, or not writable
        }
        if (tagKey_.empty()) {
            if (!kept.isEmpty()) opened(kept, tagKey_);
            if (tagKey_.empty())
                qWarning() << "The reflexes' tag key does not open or could not be kept: rows naming accounts are not tagged until it does.";
        }

        // Definitions posts are made with are told apart by the same key; without it, by one for this run only, so
        // posts still work and the same definition is at worst kept twice.
        if (!defKey_.assign(tagKey_) || defKey_.empty()) {
            randombytes_buf(defKey_.data(), defKey_.capacity());
            defKey_.setSize(defKey_.capacity());
        }
    }

    QString ReflexEngine::tagOf(uint64_t account) const {
        std::shared_lock keys(keysMutex_);
        if (account == 0 || tagKey_.size() != crypto_generichash_KEYBYTES) return {};
        const QByteArray input = QByteArrayLiteral("person|") + QByteArray::number(static_cast<qulonglong>(account));
        unsigned char out[12];
        if (crypto_generichash(out, sizeof(out), reinterpret_cast<const unsigned char*>(input.constData()),
                               static_cast<unsigned long long>(input.size()), tagKey_.data(), tagKey_.size()) != 0)
            return {};
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(out), sizeof(out)).toHex());
    }

    QStringList ReflexEngine::peopleOf(const QJsonObject& event, uint64_t also) const {
        // Whom it is about and who did it, a command's member options, and the people listed in its values.
        QSet<uint64_t> ids{ event.value("member").toString().toULongLong(), event.value("actor").toString().toULongLong(), also };
        const QJsonObject members = event.value("optionMembers").toObject();
        for (auto it = members.begin(); it != members.end(); ++it) ids.insert(it.value().toString().toULongLong());
        static const QRegularExpression mention(QStringLiteral("<@([0-9]{1,20})>"));
        const QJsonObject extra = event.value("extra").toObject();
        for (auto it = extra.begin(); it != extra.end(); ++it)
            for (auto m = mention.globalMatch(it.value().toObject().value("mention").toString()); m.hasNext();)
                ids.insert(m.next().captured(1).toULongLong());
        ids.remove(0);

        QStringList out;
        for (uint64_t id : ids)
            if (const QString tag = tagOf(id); !tag.isEmpty()) out << tag;
        out.sort();
        return out;
    }

    void ReflexEngine::migrateRows() {
        // Each kind a batch at a time; a row that fails to be written again is not tried twice. Without the tag key
        // nothing is moved, and a row that does not open is left as it is: under the right data key it opens again.
        if (tagOf(1).isEmpty()) return;
        auto& store = ctx_.messageController.reflexStore();
        constexpr int kBatch = 500;
        QSet<uint64_t> done;
        const auto batch = [&](Rows where) {
            std::vector<MessageDatabase::ReflexRow> rows;
            for (MessageDatabase::ReflexRow& row : store.reflexRowsOfOldShape(where, kBatch))
                if (!done.contains(row.id)) rows.push_back(std::move(row));
            for (const MessageDatabase::ReflexRow& row : rows) done.insert(row.id);
            return rows;
        };

        // Runs: sealed whole, and tagged with whom they name.
        for (auto rows = batch(Rows::Runs); !rows.empty(); rows = batch(Rows::Runs))
            for (const MessageDatabase::ReflexRow& row : rows) {
                const QJsonObject data = openRun(row);
                if (data.isEmpty() || data.value("event").toObject().isEmpty()) continue;
                saveRun(row.id, row.owner, row.at, data);
            }

        // Waiting runs: tagged.
        for (auto rows = batch(Rows::Waiting); !rows.empty(); rows = batch(Rows::Waiting))
            for (MessageDatabase::ReflexRow row : rows) {
                const QJsonObject data = openRow(row.data, row.id);
                if (data.isEmpty()) continue;
                row.people = peopleOf(data.value("event").toObject(), data.value("asked").toString().toULongLong());
                row.v = 2;
                store.saveReflexRow(Rows::Waiting, row);
            }

        // Posts: the definition kept apart, once; the decision in a field of its own, written first, so a post is
        // never without it; tagged.
        for (auto rows = batch(Rows::Posts); !rows.empty(); rows = batch(Rows::Posts))
            for (const MessageDatabase::ReflexRow& row : rows) {
                const QJsonObject data = openRow(row.data, row.id);
                if (data.isEmpty()) continue;
                const uint64_t defId = keepPostDefinition(row.owner, data.value("definition").toObject());
                if (defId == 0) continue;
                if (const QJsonObject decided = data.value("decided").toObject(); !decided.isEmpty())
                    store.setReflexPostDecided(row.id, sealDecided(decided, row.id));

                const QJsonObject event = data.value("event").toObject();
                MessageDatabase::ReflexRow kept{ row.id, row.owner, row.at,
                                                 sealRow(QJsonObject{ {"channel", data.value("channel")}, {"path", data.value("path")},
                                                                      {"event", event} }, row.id) };
                kept.people = peopleOf(event);
                kept.v = 2;
                kept.def = defId;
                store.saveReflexRow(Rows::Posts, kept);
            }
    }

    // --- Test runs ---

    QJsonArray ReflexEngine::test(uint64_t actorId, uint64_t id, const QJsonObject& definition, const QJsonObject& pretend,
                                  SaveResult& refused) {
        // Read and checked as Save would, with the tester as the one it acts as.
        const auto def = readDefinition(definition, refused);
        if (!def) return {};
        if (const QString refusal = checkAgainstServer(actorId, id, *def, true, refused.details); !refusal.isEmpty()) {
            refused.error = refusal;
            return {};
        }

        // Someone the tester can see in the member list: themselves unless they pick another.
        const uint64_t picked = pretend.value("member").toString().toULongLong();
        const uint64_t memberId = picked != 0 ? picked : actorId;
        const User member = ctx_.userDatabase.getUserAnyStatus(memberId);
        if (member.userId() == 0) {
            refused.error = QStringLiteral("USER_NOT_FOUND");
            return {};
        }

        Event event;
        event.trigger = def->trigger;
        if (rx::hasMember(def->trigger)) {
            event.memberId = memberId;
            event.memberUsername = member.username();
            event.memberDisplay = member.displayName();
        }
        if (rx::hasUser(def->trigger)) {
            event.actorId = memberId;
            event.actorUsername = member.username();
            event.actorDisplay = member.displayName();
        }
        event.roleId = def->triggerRole;

        // A channel the tester sees, and one the reflex listens in when it names any: nothing else gets named.
        event.channelId = pretend.value("channel").toString().toULongLong();
        if (event.channelId != 0
            && (!ctx_.messageController.channelExists(event.channelId)
                || !hasPermission(channelPermissions(ctx_, actorId, QString::number(event.channelId)), ViewChannel)
                || (!def->channels.isEmpty() && def->trigger != rx::Trigger::EventSoon && !def->channels.contains(event.channelId)))) {
            refused.error = QStringLiteral("CHANNEL_NOT_FOUND");
            return {};
        }
        if (event.channelId == 0 && rx::hasPlace(def->trigger) && !def->channels.isEmpty()) event.channelId = def->channels.first();
        if (def->trigger == rx::Trigger::Command) event.invocationName = QLatin1Char('/') + def->command;
        if (rx::hasMessage(def->trigger)) {
            event.messageId = 1;   // only that there is one: nothing is read by it
            event.messageText = quoteOf(pretend.value("text").toString());
        }

        // What a protection trigger or a calendar event would bring: just enough to set it off, the tester as whoever.
        const rx::Value tester{ shownName(member), QStringLiteral("<@%1>").arg(memberId), {}, 1, {} };
        if (def->trigger == rx::Trigger::Flood || def->trigger == rx::Trigger::JoinWave || def->trigger == rx::Trigger::Mentions) {
            const int count = def->trigger == rx::Trigger::Mentions ? def->count + 1 : def->count;
            event.extra.insert(QStringLiteral("trigger.count"), rx::Value{ QString::number(count), {}, {}, count, {} });
        }
        if (def->trigger == rx::Trigger::JoinWave) event.extra.insert(QStringLiteral("trigger.joined"), tester);
        if (def->trigger == rx::Trigger::RolePicked || def->trigger == rx::Trigger::RoleDropped) {
            // The role it listens for, or any: a test of one listening to every role names none.
            const auto role = ctx_.roles.role(def->triggerRole);
            event.extra.insert(QStringLiteral("role.name"), rx::Value{ role ? rx::escapeValue(role->name) : QStringLiteral("…"), {}, {}, {}, {} });
            if (event.channelId == 0 && !def->channels.isEmpty()) event.channelId = def->channels.first();
        }
        if (def->trigger == rx::Trigger::PostPublished) {
            // A post as the tester names it, in a channel it listens to.
            const QString title = pretend.value("text").toString().simplified().left(model::posts::kMaxTitleChars);
            event.extra.insert(QStringLiteral("post.title"), rx::Value{ title.isEmpty() ? QStringLiteral("…") : rx::escapeValue(title), {}, {}, {}, {} });
            if (event.channelId == 0 && !def->channels.isEmpty()) event.channelId = def->channels.first();
            event.extra.insert(QStringLiteral("post.channel"), rx::Value{ event.channelId != 0
                ? rx::escapeValue(ctx_.messageController.itemName(event.channelId, false)) : QStringLiteral("…"), {}, {}, {}, {} });
        }
        if (rx::isListTrigger(def->trigger)) {
            // An item as the tester names it, in the list it listens to; nothing is moved by a test.
            const QString title = pretend.value("text").toString().simplified().left(model::lists::kMaxTitleChars);
            event.extra.insert(QStringLiteral("item.title"), rx::Value{ title.isEmpty() ? QStringLiteral("…") : rx::escapeValue(title), {}, {}, {}, {} });
            event.extra.insert(QStringLiteral("item.column"), rx::Value{ def->triggerColumn.isEmpty() ? QStringLiteral("…") : def->triggerColumn, {}, {}, {}, {} });
            if (event.channelId == 0 && !def->channels.isEmpty()) event.channelId = def->channels.first();
            event.extra.insert(QStringLiteral("item.list"), rx::Value{ event.channelId != 0
                ? rx::escapeValue(ctx_.messageController.itemName(event.channelId, false)) : QStringLiteral("…"), {}, {}, {}, {} });
        }
        if (def->trigger == rx::Trigger::EventSoon) {
            const QString title = pretend.value("text").toString().simplified().left(150);
            event.extra.insert(QStringLiteral("event.title"), rx::Value{ title.isEmpty() ? QStringLiteral("…") : title, {}, {}, {}, {} });
            const qint64 start = nowMs() + static_cast<qint64>(def->leadMinutes) * 60 * 1000;
            event.extra.insert(QStringLiteral("event.start"),
                               rx::Value{ QDateTime::fromMSecsSinceEpoch(start, QTimeZone::utc()).toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                                              + QStringLiteral(" UTC"),
                                          {}, {}, {}, {} });
            event.extra.insert(QStringLiteral("event.going"), tester);
        }

        // A command's options as they would be given; one left out shows by its name. A channel option is one the
        // tester sees, whoever they pretend uses it.
        UseResult options;
        if (def->trigger == rx::Trigger::Command
            && !readOptions(*def, memberId, actorId, pretend.value("options").toObject(), event, options, true)) {
            refused.error = options.error;
            refused.details["option"] = options.option;
            return {};
        }

        Run r;
        r.dry = true;
        r.id = id;
        r.def = *def;
        r.saver = actorId;
        r.persona = def->persona;
        r.event = event;
        r.values = valuesFor(event);
        r.reflexJson = reflexDetail(id, def->name);
        r.report.append(QJsonObject{ {"where", "when"}, {"what", rx::triggerKey(def->trigger)},
                                     {"args", QJsonObject{ {"member", QString::number(event.memberId)},
                                                           {"role", QString::number(event.roleId)} }}, {"ok", true} });
        execute(r, {});
        return r.report;
    }

    // --- History ---

    QJsonArray ReflexEngine::history(uint64_t id) const {
        QJsonArray out;
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Runs, id, rx::kMaxHistory)) {
            QJsonObject run = openRun(row);
            run.remove("event");
            run["id"] = QString::number(row.id);
            run["reflex"] = QString::number(row.owner);
            run["at"] = static_cast<double>(row.at);
            out.append(run);
        }
        return out;
    }

    QString ReflexEngine::stopRun(uint64_t actorId, uint64_t id, uint64_t runId) {
        QString name;
        {
            std::unique_lock lock(mutex_);
            const auto it = waiting_.constFind(runId);
            if (it == waiting_.constEnd() || it->reflex != id) return QStringLiteral("NOT_FOUND");
            waiting_.remove(runId);
            if (const auto e = entries_.constFind(id); e != entries_.constEnd() && e->def) name = e->def->name;
        }
        // Its history says it was stopped, and by whom.
        endWaiting(runId, QStringLiteral("stopped"), QStringLiteral("STOPPED_BY_HAND"), QJsonObject{ {"by", QString::number(actorId)} });
        recordAudit(ctx_, actorId, audit::ReflexStopRun, AuditTarget::None, 0,
                    QJsonObject{ {"reflex", reflexDetail(id, name)}, {"run", QString::number(runId)} });
        broadcastChanged();
        return {};
    }

    QString ReflexEngine::runAgain(uint64_t actorId, uint64_t id, uint64_t runId) {
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Runs, runId);
        if (!row || row->owner != id) return QStringLiteral("NOT_FOUND");
        const Event event = Event::fromJson(openRun(*row).value("event").toObject());

        // A press ran a button's steps, not the reflex's: there is nothing of its own to run again. A message the
        // saver can no longer see is not quoted again, as it would not be heard now.
        if (event.pressed) return QStringLiteral("NOT_FOUND");
        if (event.channelId != 0 && !saverSees(id, event.channelId)) return QStringLiteral("NOT_FOUND");

        // On its usual terms: its cooldown, its rate, its pause.
        const UseResult admitted = admit(id, event.actorId ? event.actorId : event.memberId);
        if (!admitted.error.isEmpty()) return admitted.error;
        if (!queue(id, event)) return QStringLiteral("SERVER_BUSY");
        recordAudit(ctx_, actorId, audit::ReflexRunAgain, AuditTarget::None, 0,
                    QJsonObject{ {"reflex", reflexDetail(id, nameOf(id))}, {"run", QString::number(runId)} });
        return {};
    }

    // --- Schedules ---

    void ReflexEngine::armSchedule(uint64_t id) {
        const QString key = QStringLiteral("reflex-schedule:") + QString::number(id);
        std::optional<qint64> next;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it != entries_.constEnd() && !it->rec.deleted && it->rec.enabled && it->def && it->def->trigger == rx::Trigger::Schedule)
                next = reflexes::nextRun(it->def->schedule, nowMs());
        }
        if (!next) {
            ctx_.services.scheduler.cancel(key);
            return;
        }

        // When it comes round: run, as any event would be, then wait for the next time.
        ctx_.services.scheduler.at(*next, key, [this, id] {
            if (stopping_) return;
            Event e;
            e.trigger = rx::Trigger::Schedule;
            if (!pausedAll_ && admit(id, 0).error.isEmpty()) queue(id, e);
            armSchedule(id);
        });
    }

    QString ReflexEngine::runNow(uint64_t actorId, uint64_t id) {
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted || !it->def) return QStringLiteral("NOT_FOUND");
            if (it->def->trigger != rx::Trigger::Schedule) return QStringLiteral("NOT_SCHEDULE");
            if (!it->rec.enabled) return QStringLiteral("OFF");
        }
        Event e;
        e.trigger = rx::Trigger::Schedule;
        const UseResult admitted = admit(id, 0);
        if (!admitted.error.isEmpty()) return admitted.error;
        if (!queue(id, e)) return QStringLiteral("SERVER_BUSY");
        recordAudit(ctx_, actorId, audit::ReflexRunNow, AuditTarget::None, 0, QJsonObject{ {"reflex", reflexDetail(id, nameOf(id))} });
        return {};
    }

    // --- Versions ---

    QJsonArray ReflexEngine::changesBetween(const QJsonObject& before, const QJsonObject& after) {
        QJsonArray out;
        for (const char* part : { "name", "persona", "notes", "trigger", "conditions" })
            if (before.value(QLatin1String(part)) != after.value(QLatin1String(part))) out.append(QString::fromLatin1(part));

        // Steps by their place: added, taken out, or changed, the first few.
        const QJsonArray was = before.value("steps").toArray(), now = after.value("steps").toArray();
        const int common = static_cast<int>(std::min(was.size(), now.size()));
        for (int i = 0; i < common && out.size() < 6; ++i)
            if (was.at(i) != now.at(i)) out.append(QStringLiteral("step:%1").arg(i + 1));
        for (int i = common; i < now.size() && out.size() < 6; ++i) out.append(QStringLiteral("added:%1").arg(i + 1));
        for (int i = common; i < was.size() && out.size() < 6; ++i) out.append(QStringLiteral("removed:%1").arg(i + 1));
        return out;
    }

    void ReflexEngine::addVersion(uint64_t id, uint64_t saver, const QJsonObject& definition, bool enabled, const QJsonArray& changes) {
        auto& store = ctx_.messageController.reflexStore();
        const auto last = store.reflexRows(Rows::Versions, id, 1);
        const int n = last.empty() ? 1 : openRow(last.front().data, last.front().id).value("n").toInt() + 1;

        const uint64_t rowId = generateSnowflake();
        const QJsonObject data{ {"n", n}, {"saver", QString::number(saver)}, {"enabled", enabled}, {"changes", changes},
                                {"definition", definition} };
        store.saveReflexRow(Rows::Versions, MessageDatabase::ReflexRow{ rowId, id, nowMs(), sealRow(data, rowId) });
        store.trimReflexRows(Rows::Versions, id, rx::kMaxVersions);
    }

    void ReflexEngine::holdMedia(uint64_t id) {
        // Each version as saved: the definition is the server's own JSON, so its media are where toJson() put them.
        QSet<QString> held;
        std::function<void(const QJsonValue&)> collect = [&](const QJsonValue& v) {
            if (v.isArray()) {
                for (const QJsonValue& e : v.toArray()) collect(e);
                return;
            }
            if (!v.isObject()) return;
            const QJsonObject o = v.toObject();
            for (const QJsonValue& m : o.value("media").toArray()) {
                held.insert(m.toObject().value("id").toString());
                if (const QString poster = m.toObject().value("poster").toObject().value("id").toString(); !poster.isEmpty())
                    held.insert(poster);
            }
            for (const char* nested : { "steps", "then", "else", "buttons" }) collect(o.value(QLatin1String(nested)));
        };

        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Versions, id, rx::kMaxVersions))
            collect(openRow(row.data, row.id).value("definition").toObject().value("steps"));
        held.remove(QString());
        ctx_.messageController.attachments().setHeldByReflex(id, held);
    }

    QJsonArray ReflexEngine::versions(uint64_t id) const {
        QJsonArray out;
        bool current = true;
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Versions, id, rx::kMaxVersions)) {
            QJsonObject v = openRow(row.data, row.id);
            v.remove("definition");
            v["at"] = static_cast<double>(row.at);
            v["current"] = current;
            current = false;
            out.append(v);
        }
        return out;
    }

    std::optional<QJsonObject> ReflexEngine::version(uint64_t id, int n) const {
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Versions, id, rx::kMaxVersions)) {
            const QJsonObject v = openRow(row.data, row.id);
            if (v.value("n").toInt() == n) return QJsonObject{ {"definition", v.value("definition")}, {"enabled", v.value("enabled")} };
        }
        return std::nullopt;
    }

    ReflexEngine::SaveResult ReflexEngine::restore(uint64_t actorId, uint64_t id, int n, bool confirmEveryone) {
        const auto v = version(id, n);
        if (!v) return SaveResult{ 0, QStringLiteral("NOT_FOUND"), {} };

        // Saved again as it was, under the restorer and on the same terms as any save; switched on or off as it is now.
        bool enabled = false;
        {
            std::shared_lock lock(mutex_);
            const auto it = entries_.constFind(id);
            if (it == entries_.constEnd() || it->rec.deleted) return SaveResult{ 0, QStringLiteral("NOT_FOUND"), {} };
            enabled = it->rec.enabled;
        }
        return save(actorId, id, v->value("definition").toObject(), enabled, std::nullopt, confirmEveryone, n);
    }

    // --- Saved values ---

    void ReflexEngine::loadValues() {
        auto& store = ctx_.messageController.reflexStore();
        for (const MessageDatabase::ReflexRow& row : store.reflexRows(Rows::Values)) {
            const QJsonObject o = QJsonDocument::fromJson(row.data.toUtf8()).object();
            rx::SavedValue v{ o.value("key").toString(), o.value("number").toBool(true), o.value("perMember").toBool(true),
                              static_cast<qint64>(o.value("min").toDouble()), static_cast<qint64>(o.value("max").toDouble()),
                              static_cast<qint64>(o.value("start").toDouble()) };
            if (rx::isCommandName(v.key)) values_.putDefinition({ row.id, v, row.at });
        }

        // Entries, their lines opened; a line that doesn't open is left out rather than shown wrong.
        for (const MessageDatabase::ReflexRow& row : store.reflexRows(Rows::ValueEntries)) {
            const QJsonObject o = QJsonDocument::fromJson(row.data.toUtf8()).object();
            reflexes::ValueStore::Entry e;
            e.number = static_cast<qint64>(o.value("number").toDouble());
            if (o.contains("lines")) {
                const auto plain = ctx_.userDatabase.openField(o.value("lines").toString(), kValueColumn, row.id);
                for (const QJsonValue& line : QJsonDocument::fromJson(plain.value_or(QString()).toUtf8()).array())
                    e.lines.append(line.toString());
            }
            e.changedMs = row.at;
            e.byReflex = o.value("byReflex").toString().toULongLong();
            e.byHand = o.value("byHand").toString().toULongLong();
            e.leftAt = static_cast<qint64>(o.value("leftAt").toDouble());
            values_.load(row.owner, o.value("member").toString().toULongLong(), e);
        }

        // From now on every change is written as it is made: numbers clear, lines sealed.
        values_.setPersist([this](uint64_t value, uint64_t member, const reflexes::ValueStore::Entry* e) {
            auto& rows = ctx_.messageController.reflexStore();
            const uint64_t rowId = entryRowId(value, member);
            if (!e) {
                rows.removeReflexRow(Rows::ValueEntries, rowId);
                return;
            }
            QJsonObject o{ {"member", QString::number(member)}, {"number", static_cast<double>(e->number)},
                           {"byReflex", QString::number(e->byReflex)}, {"byHand", QString::number(e->byHand)},
                           {"leftAt", static_cast<double>(e->leftAt)} };
            if (!e->lines.isEmpty())
                o["lines"] = ctx_.userDatabase.sealField(QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(e->lines))
                                                                               .toJson(QJsonDocument::Compact)),
                                                         kValueColumn, rowId);
            rows.saveReflexRow(Rows::ValueEntries, MessageDatabase::ReflexRow{ rowId, value, e->changedMs,
                                                                                QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)) });
        });
    }

    void ReflexEngine::armValuePurge() {
        // Now and once a day: what reflexes remember of members gone a month is forgotten, and the
        // buttons of posts deleted some other way than one at a time go with their rows.
        ctx_.services.scheduler.at(nowMs() + 24LL * 3600 * 1000, QStringLiteral("reflex-values-purge"), [this] {
            if (!stopping_) armValuePurge();
        });
        startGuarded(pool_, "daily purge", [this] {
            if (stopping_) return;
            values_.purgeLeft(nowMs() - static_cast<qint64>(kKeepLeaversDays) * 24 * 3600 * 1000);
            ctx_.messageController.reflexStore().removeReflexPostsWithoutMessage();
        });
    }

    QJsonArray ReflexEngine::savedValues() const {
        // Which reflexes use each, by name, so a manager knows before deleting one.
        QHash<QString, QStringList> usedBy;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_) {
                if (e.rec.deleted || !e.def) continue;
                for (const QString& key : rx::valuesUsedBy(*e.def)) usedBy[key].append(e.def->name);
            }
        }

        QJsonArray out;
        for (const reflexes::ValueStore::Definition& d : values_.definitions()) {
            const rx::SavedValue& v = d.value;
            QJsonObject o{ {"id", QString::number(d.id)}, {"key", v.key}, {"kind", v.number ? "number" : "list"},
                           {"scope", v.perMember ? "member" : "server"}, {"count", values_.entryCount(d.id)},
                           {"usedBy", QJsonArray::fromStringList(usedBy.value(v.key))} };
            if (v.number) {
                o["min"] = static_cast<double>(v.min);
                o["max"] = static_cast<double>(v.max);
                o["start"] = static_cast<double>(v.start);
            }
            out.append(o);
        }
        return out;
    }

    std::optional<QJsonArray> ReflexEngine::valueEntries(uint64_t id) const {
        const auto d = values_.definition(id);
        if (!d) return std::nullopt;

        QJsonArray out;
        for (const auto& [member, e] : values_.entries(id)) {
            QJsonObject o{ {"user", QString::number(member)}, {"changedMs", static_cast<double>(e.changedMs)},
                           {"byReflex", QString::number(e.byReflex)}, {"byHand", QString::number(e.byHand)} };
            if (d->value.number) o["number"] = static_cast<double>(e.number);
            else o["lines"] = QJsonArray::fromStringList(e.lines);
            if (e.leftAt != 0) o["leftAt"] = static_cast<double>(e.leftAt);
            out.append(o);
        }
        return out;
    }

    ReflexEngine::SaveResult ReflexEngine::saveValue(uint64_t actorId, uint64_t id, const QJsonObject& in) {
        std::lock_guard managing(manageMutex_);
        SaveResult result;
        const auto refuse = [&](const char* error, const char* where = nullptr) {
            result.error = QString::fromLatin1(error);
            if (where) result.details["where"] = QString::fromLatin1(where);
            return result;
        };

        // A name as a template writes it, each once; its kind and scope as it was made.
        rx::SavedValue v;
        v.key = in.value("key").toString();
        if (!rx::isCommandName(v.key)) return refuse("INVALID_NAME", "key");
        const QString kind = in.value("kind").toString(QStringLiteral("number"));
        const QString scope = in.value("scope").toString(QStringLiteral("member"));
        if ((kind != QLatin1String("number") && kind != QLatin1String("list"))
            || (scope != QLatin1String("member") && scope != QLatin1String("server")))
            return refuse("INVALID_KIND", "kind");
        v.number = kind == QLatin1String("number");
        v.perMember = scope == QLatin1String("member");

        // A number's range, every part a whole number within a billion, the start inside it.
        const auto whole = [&](const char* name, qint64 fallback) -> std::optional<qint64> {
            const QJsonValue x = in.value(QLatin1String(name));
            if (x.isUndefined()) return fallback;
            const double d = x.toDouble(1e18);
            if (!x.isDouble() || !std::isfinite(d) || std::abs(d) > static_cast<double>(rx::kMaxOptionNumber) || d != std::floor(d))
                return std::nullopt;
            return static_cast<qint64>(d);
        };
        if (v.number) {
            const auto min = whole("min", 0), max = whole("max", rx::kMaxOptionNumber), start = whole("start", 0);
            if (!min || !max || !start || *min > *max || *start < *min || *start > *max) return refuse("INVALID_RANGE", "min");
            v.min = *min;
            v.max = *max;
            v.start = *start;
        } else if (in.contains("min") || in.contains("max") || in.contains("start")) {
            return refuse("UNKNOWN_FIELD");
        }

        const auto sameKey = values_.byKey(v.key);
        const bool created = id == 0;
        if (created) {
            if (sameKey) return refuse("VALUE_TAKEN", "key");
            if (values_.definitions().size() >= rx::kMaxSavedValues) return refuse("TOO_MANY_VALUES");
            id = generateSnowflake();
        } else {
            const auto was = values_.definition(id);
            if (!was) return refuse("NOT_FOUND");
            if (was->value.key != v.key || was->value.number != v.number || was->value.perMember != v.perMember)
                return refuse("VALUE_FIXED", "key");
        }

        const qint64 madeMs = created ? nowMs() : values_.definition(id)->createdMs;
        values_.putDefinition({ id, v, madeMs });
        {
            // The definitions posts were read with were read against the values there were.
            std::lock_guard lock(postDefsMutex_);
            postDefs_.clear();
        }
        const QJsonObject kept{ {"key", v.key}, {"number", v.number}, {"perMember", v.perMember},
                                {"min", static_cast<double>(v.min)}, {"max", static_cast<double>(v.max)}, {"start", static_cast<double>(v.start)} };
        ctx_.messageController.reflexStore().saveReflexRow(Rows::Values, MessageDatabase::ReflexRow{
            id, 0, madeMs, QString::fromUtf8(QJsonDocument(kept).toJson(QJsonDocument::Compact)) });

        recordAudit(ctx_, actorId, created ? audit::ReflexValueCreate : audit::ReflexValueUpdate, AuditTarget::None, 0,
                    QJsonObject{ {"value", v.key} });
        result.id = id;
        return result;
    }

    ReflexEngine::SaveResult ReflexEngine::deleteValue(uint64_t actorId, uint64_t id) {
        std::lock_guard managing(manageMutex_);
        SaveResult result;
        const auto d = values_.definition(id);
        if (!d) return SaveResult{ 0, QStringLiteral("NOT_FOUND"), {} };

        // One a reflex still uses stays, and the refusal names them.
        QStringList users;
        {
            std::shared_lock lock(mutex_);
            for (const Entry& e : entries_)
                if (!e.rec.deleted && e.def && rx::valuesUsedBy(*e.def).contains(d->value.key)) users.append(e.def->name);
        }
        if (!users.isEmpty()) return SaveResult{ 0, QStringLiteral("VALUE_IN_USE"), QJsonObject{ {"usedBy", QJsonArray::fromStringList(users)} } };

        values_.removeDefinition(id);
        {
            std::lock_guard lock(postDefsMutex_);
            postDefs_.clear();
        }
        ctx_.messageController.reflexStore().removeReflexRow(Rows::Values, id);
        recordAudit(ctx_, actorId, audit::ReflexValueDelete, AuditTarget::None, 0, QJsonObject{ {"value", d->value.key} });
        result.id = id;
        return result;
    }

    QString ReflexEngine::setValue(uint64_t actorId, uint64_t id, uint64_t member, const QJsonObject& change) {
        const auto d = values_.definition(id);
        if (!d) return QStringLiteral("NOT_FOUND");
        if (d->value.perMember == (member == 0)) return QStringLiteral("INVALID_MEMBER");
        if (member != 0 && memberOf(member).userId() == 0) return QStringLiteral("USER_NOT_FOUND");

        // The member it is about as the entry's target, where an account that leaves no trace is taken out of it.
        QJsonObject details{ {"value", d->value.key} };

        // One change at a time: set a number, take a line out, or back to the start.
        if (change.value("reset").toBool()) {
            if (!values_.reset(id, member)) return QStringLiteral("NOT_FOUND");
            details["reset"] = true;
        } else if (change.contains("number")) {
            const double n = change.value("number").toDouble(1e18);
            if (!d->value.number || !std::isfinite(n) || std::abs(n) > static_cast<double>(rx::kMaxOptionNumber) || n != std::floor(n))
                return QStringLiteral("INVALID_NUMBER");
            details["from"] = static_cast<double>(values_.number(id, member));
            details["to"] = static_cast<double>(values_.change(id, member, true, static_cast<qint64>(n), 0, actorId, nowMs()));
        } else if (change.contains("removeLine")) {
            const int line = change.value("removeLine").toInt(-1);
            if (d->value.number || !values_.removeLine(id, member, line, actorId, nowMs())) return QStringLiteral("NOT_FOUND");
            details["line"] = line + 1;
        } else {
            return QStringLiteral("INVALID_FORMAT");
        }

        recordAudit(ctx_, actorId, audit::ReflexValueSet, member != 0 ? AuditTarget::User : AuditTarget::None, member, details);
        return {};
    }
}
