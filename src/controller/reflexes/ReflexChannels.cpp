/**
 * @file ReflexChannels.cpp
 * @brief The channels reflexes make and close: the Create channel and Delete channel steps, and what keeps them safe.
 * @author SashexSRB
 *
 * A reflex runs with its saver's rights, so a step that makes channels could be a way round Manage Channels.
 * Every rule that closes that is enforced here, on the server, again at every run:
 *
 *  - Only the owner switches it on ("reflexChannels"), and it is capped: per member, per reflex, per server,
 *    and a wait between two made for one member.
 *  - A channel a reflex made is recorded with the reflex that made it; only that reflex may close it, whatever a
 *    hand-edited reflex says. Until it is taken over its permissions are the reflex's.
 *  - Its kind and category are fixed when the reflex is saved. It is made private: @everyone is denied View, and
 *    the member and the named roles get only what the kind needs, which the saver must hold themselves.
 *  - A run in a channel a reflex made can never make another: no chains, no loops.
 */
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/controller/reflexes/ReflexRun.h"
#include "src/controller/reflexes/ReflexSupport.h"

#include "src/controller/CallService.h"
#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/ServerContext.h"
#include "src/model/Template.h"
#include "src/utils/CoreUtils.h"

#include <QJsonArray>

#include <mutex>

namespace synapsys::controller {

    using namespace synapsys::model;
    using namespace synapsys::controller::reflexes::detail;
    using services::MessageDatabase;
    using Rows = services::MessageDatabase::ReflexRows;

    namespace {
        /** @brief The longest a name built from a template gets, before a number is added to make it its own. */
        constexpr int kBuiltNameLength = 48;

        /** @brief How often channels due or quiet are looked at. */
        constexpr qint64 kSweepMs = 60 * 1000;

        QJsonArray pathOf(const QVector<int>& position) {
            QJsonArray out;
            for (int i : position) out.append(i);
            return out;
        }

        /**
         * @return Words as a channel's name: lower case letters and digits joined by single dashes, never longer than
         *         kBuiltNameLength. A mention, a space or any mark that is not a letter or a digit never survives it.
         */
        QString channelNameFrom(const QString& words) {
            QString out;
            bool dash = false;
            for (const QChar c : cleanName(words).toLower()) {
                if (c.isLetterOrNumber()) {
                    out += c;
                    dash = false;
                } else if (!dash && !out.isEmpty()) {
                    out += QLatin1Char('-');
                    dash = true;
                }
            }
            out = out.left(kBuiltNameLength);
            while (out.endsWith(QLatin1Char('-'))) out.chop(1);
            return out.isEmpty() ? QStringLiteral("channel") : out;
        }

        /** @return The first permission of @p wanted that @p held lacks; 0 when it holds them all. */
        quint64 firstMissing(quint64 wanted, quint64 held) {
            const quint64 missing = wanted & ~held;
            return missing & (~missing + 1);
        }
    }

    // --- The rows ---

    std::optional<ReflexEngine::Made> ReflexEngine::madeRow(uint64_t channelId) const {
        const auto row = ctx_.messageController.reflexStore().reflexRow(Rows::Made, channelId);
        if (!row) return std::nullopt;
        return madeFrom(*row);
    }

    ReflexEngine::Made ReflexEngine::madeFrom(const MessageDatabase::ReflexRow& row) const {
        const QJsonObject data = openRow(row.data, row.id);
        Made made;
        made.channel = row.id;
        made.reflex = row.owner;
        made.at = row.at;
        made.member = data.value("member").toString().toULongLong();
        made.idleDays = data.value("idleDays").toInt();
        made.deleteAt = static_cast<qint64>(data.value("deleteAt").toDouble());
        return made;
    }

    void ReflexEngine::saveMade(const Made& made) {
        const QJsonObject data{ {"member", QString::number(made.member)}, {"idleDays", made.idleDays},
                                {"deleteAt", static_cast<double>(made.deleteAt)} };
        ctx_.messageController.reflexStore().saveReflexRow(Rows::Made, MessageDatabase::ReflexRow{ made.channel, made.reflex, made.at, sealRow(data, made.channel) });
        ctx_.messageController.setReflexChannel(made.channel, made.reflex);
    }

    uint64_t ReflexEngine::placeChannel(const rx::Step& step, const Run& r) const {
        if (step.place == QLatin1String("new")) return r.made;
        if (step.place == QLatin1String("here")) return r.event.postChannelId ? r.event.postChannelId : r.event.channelId;
        return 0;
    }

    void ReflexEngine::restoreMade(Run& r) const {
        if (r.made == 0 || !ctx_.messageController.channelExists(r.made)) {
            r.made = 0;
            return;
        }
        r.values.insert(QStringLiteral("new.channel"), rx::Value{ ctx_.messageController.itemName(r.made, false), {},
                                                                  QStringLiteral("<#%1>").arg(r.made), {}, {} });
        r.values.insert(QStringLiteral("new.name"), rx::Value{ ctx_.messageController.itemName(r.made, false), {}, {}, {}, {} });
    }

    // --- Create channel ---

    ReflexEngine::Flow ReflexEngine::runCreateChannel(const rx::Step& step, Run& r) {
        // Stopped, not failed: a member asking too often, or asking while it is off, must never pause the reflex.
        const uint64_t member = subjectOf(step.target, r.event);
        const auto refuse = [&](const QString& reason, const QJsonObject& args = {}) {
            r.failReason = reason;
            r.failArgs = args;
            r.failStep = pathOf(r.position);
            QJsonObject shown = args;
            shown["reason"] = reason;
            noteRun(r, "refused", shown, QString(), false);

            // Said to them alone, and kept nowhere; the app words it by its code.
            if (member != 0 && !r.dry) {
                static const QHash<QString, QString> words = {
                    { QStringLiteral("CHANNELS_OFF"), QStringLiteral("Channels can't be made this way right now.") },
                    { QStringLiteral("ALREADY_OPEN"), QStringLiteral("You already have one open.") },
                    { QStringLiteral("TOO_FAST"), QStringLiteral("Please wait a moment before opening another.") },
                    { QStringLiteral("CHANNEL_LIMIT"), QStringLiteral("There are too many open right now. Try again later.") },
                    { QStringLiteral("NO_CHAIN"), QStringLiteral("That can't be done from here.") },
                };
                QJsonObject body{ {"channelId", QString::number(r.event.postChannelId ? r.event.postChannelId : r.event.channelId)},
                                  {"reflex", QJsonObject{ {"id", QString::number(r.id)}, {"name", r.persona}, {"picture", r.picture} }},
                                  {"notice", reason}, {"text", words.value(reason, QStringLiteral("It could not be opened."))},
                                  {"at", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)} };
                if (args.contains("channel")) body["channel"] = args.value("channel");
                sendToUser(ctx_, member, MAGIC_REFLEX_EPHEMERAL, body);
            }
            return Flow::Stop;
        };

        // Off unless the owner turned it on; a reflex's own run in a channel a reflex made never makes another.
        if (ctx_.services.settings.value(rx::kChannelsOnSetting) == 0) {
            // A test says so and goes on, so the rest of the steps are shown as they would run; a real run stops.
            if (!r.dry) return refuse(QStringLiteral("CHANNELS_OFF"));
            noteRun(r, "refused", QJsonObject{ {"reason", "CHANNELS_OFF"} }, QString(), false);
        }
        // A thread counts as its channel: a message in one under a made channel is a run in that channel.
        const uint64_t place = r.event.postChannelId ? r.event.postChannelId : r.event.channelId;
        if (place != 0 && ctx_.messageController.reflexOf(ctx_.messageController.permissionsFrom(place)) != 0) return refuse(QStringLiteral("NO_CHAIN"));

        // For someone who is still here.
        const User who = member ? memberOf(member) : User();
        if (who.userId() == 0 || !who.isActive()) return failRun(r, QStringLiteral("NO_MEMBER"));

        // As the saver may do it by hand, as they are now: a lost permission pauses the reflex, as it does for a post.
        if (!hasPermission(ctx_.roles.serverPermissions(r.saver), ManageChannels))
            return haltRun(r, QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(ManageChannels)} });
        const QString category = ctx_.messageController.itemName(step.channel, true);
        if (category.isEmpty()) return haltRun(r, QStringLiteral("CHANNEL_GONE"), QJsonObject{ {"channel", QString::number(step.channel)} });

        const auto kind = channelTypeFromKey(step.channelType);
        if (!kind || *kind == ChannelType::Rules) return failRun(r, QStringLiteral("INVALID_STEP"));
        const ChannelType type = *kind;

        // What is handed out, the saver must hold: in the category it is made in.
        const quint64 grant = rx::channelGrant(type);
        const quint64 held = ctx_.roles.channelPermissions(r.saver, 0, step.channel);
        if (const quint64 missing = firstMissing(grant, held); missing != 0)
            return haltRun(r, QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(static_cast<Permission>(missing))},
                                                                         {"channel", QString::number(step.channel)} });
        for (quint64 role : step.roles) {
            const auto found = ctx_.roles.role(role);
            if (!found || found->divider || found->isEveryone())
                return haltRun(r, QStringLiteral("ROLE_NOT_FOUND"), QJsonObject{ {"role", QString::number(role)} });
        }

        const auto built = renderFor(step.title, r, false, true);
        if (!built) return failRun(r, QStringLiteral("TEXT_EMPTY"));
        const QString wanted = channelNameFrom(*built);

        if (r.dry) {
            r.made = kDryMade;
            r.values.insert(QStringLiteral("new.channel"), rx::Value{ wanted, {}, {}, {}, {} });
            r.values.insert(QStringLiteral("new.name"), rx::Value{ wanted, {}, {}, {}, {} });
            noteRun(r, "create_channel", QJsonObject{ {"category", category}, {"type", step.channelType}, {"roles", static_cast<int>(step.roles.size())} }, wanted);
            return Flow::Go;
        }

        // One at a time: the caps are counted, and the row kept, under one lock.
        std::lock_guard<std::mutex> creating(madeMutex_);
        auto& store = ctx_.messageController.reflexStore();
        const std::vector<MessageDatabase::ReflexRow> all = store.reflexRows(Rows::Made);
        const int perReflexCap = ctx_.services.settings.value(rx::kChannelsPerReflexSetting);
        const int perServerCap = ctx_.services.settings.value(rx::kChannelsServerSetting);

        // This reflex's own: how many, and how many for this member.
        int ofThisReflex = 0;
        int openForMember = 0;
        uint64_t theirs = 0;
        for (const MessageDatabase::ReflexRow& row : all) {
            if (row.owner != r.id) continue;
            ++ofThisReflex;
            if (openRow(row.data, row.id).value("member").toString().toULongLong() != member) continue;
            ++openForMember;
            theirs = row.id;
        }
        if (openForMember >= step.perMember) return refuse(QStringLiteral("ALREADY_OPEN"), QJsonObject{ {"channel", QString::number(theirs)} });
        if (ofThisReflex >= perReflexCap || static_cast<int>(all.size()) >= perServerCap
            || static_cast<int>(ctx_.messageController.topLevelChannels().size()) >= tmpl::kMaxServerChannels)
            return refuse(QStringLiteral("CHANNEL_LIMIT"));

        // Between two for one member: when the last was made, kept only while it can still matter.
        const qint64 now = nowMs();
        const qint64 waitMs = static_cast<qint64>(ctx_.services.settings.value(rx::kChannelWaitSetting)) * 1000;
        if (const auto last = lastMade_.constFind(member); last != lastMade_.constEnd() && *last + waitMs > now)
            return refuse(QStringLiteral("TOO_FAST"));
        if (lastMade_.size() > 5000) {
            for (auto it = lastMade_.begin(); it != lastMade_.end();)
                it = *it + waitMs <= now ? lastMade_.erase(it) : std::next(it);
        }

        // A name taken in that category gets a number.
        QSet<QString> taken;
        for (uint64_t channel : ctx_.messageController.channelsIn(step.channel))
            taken.insert(ctx_.messageController.itemName(channel, false).toLower());
        QString name = wanted;
        for (int n = 2; taken.contains(name) && n < 1000; ++n) name = QStringLiteral("%1-%2").arg(wanted).arg(n);
        if (taken.contains(name)) return refuse(QStringLiteral("CHANNEL_LIMIT"));

        // Made, then closed to everyone but those it is for; a batch that stops part-way takes the channel back.
        const QString key = QStringLiteral("temp-reflex");
        QJsonArray ops{ QJsonObject{ {"type", "create_channel"}, {"client_id", key}, {"name", name},
                                     {"category_id", QString::number(step.channel)}, {"channel_type", step.channelType} } };
        const auto allow = [&](const QString& field, uint64_t id, quint64 allowed, quint64 denied) {
            ops.append(QJsonObject{ {"type", "set_permissions"}, {"kind", "channel"}, {"client_id", key}, {field, QString::number(id)},
                                    {"allow", QString::number(allowed)}, {"deny", QString::number(denied)} });
        };
        allow(QStringLiteral("roleId"), kEveryoneRoleId, 0, ViewChannel);
        allow(QStringLiteral("userId"), member, grant, 0);
        for (quint64 role : step.roles) allow(QStringLiteral("roleId"), role, grant, 0);

        QHash<QString, uint64_t> mappings;
        QString error;
        std::vector<AuditEntry> applied;
        const bool ok = ctx_.messageController.applyChannelBatch(ops, mappings, error, &applied);
        const uint64_t channel = mappings.value(key, 0);
        for (const AuditEntry& e : applied) {
            QJsonObject details = e.details;
            details["reflex"] = r.reflexJson;
            if (e.action == audit::ChannelCreate) details["for"] = QJsonObject{ {"id", QString::number(member)} };
            recordAudit(ctx_, r.saver, e.action, e.targetKind, e.targetId, details);
        }
        if (!ok || channel == 0) {
            // Never left open to everyone: what was made is taken back.
            if (channel != 0) {
                std::vector<AuditEntry> undone;
                QHash<QString, uint64_t> ignored;
                QString ignoredError;
                ctx_.messageController.applyChannelBatch(QJsonArray{ QJsonObject{ {"type", "delete_channel"}, {"id", QString::number(channel)} } },
                                                         ignored, ignoredError, &undone);
                for (const AuditEntry& e : undone) recordAudit(ctx_, r.saver, e.action, e.targetKind, e.targetId, QJsonObject{ {"reflex", r.reflexJson} });
            }
            ctx_.messageController.broadcastChannelStructure();
            return failRun(r, QStringLiteral("CREATE_FAILED"), QJsonObject{ {"error", error} });
        }

        Made made;
        made.channel = channel;
        made.reflex = r.id;
        made.member = member;
        made.at = now;
        made.idleDays = step.idleDays;
        saveMade(made);
        lastMade_.insert(member, now);
        ctx_.messageController.broadcastChannelStructure();

        r.made = channel;
        restoreMade(r);
        return Flow::Go;
    }

    // --- Delete channel ---

    ReflexEngine::Flow ReflexEngine::runDeleteChannel(const rx::Step& step, Run& r) {
        const uint64_t channel = placeChannel(step, r);
        if (r.dry && channel == kDryMade) {
            noteRun(r, "delete_channel", QJsonObject{ {"minutes", step.minutes} });
            return Flow::Go;
        }
        if (channel == 0) return failRun(r, QStringLiteral("CHANNEL_GONE"));

        // Only a channel this reflex made: the server holds to it whatever the reflex says.
        const auto made = madeRow(channel);
        if (!made || made->reflex != r.id)
            return failRun(r, QStringLiteral("NOT_MINE"), QJsonObject{ {"channel", QString::number(channel)} });
        if (!hasPermission(ctx_.roles.serverPermissions(r.saver), ManageChannels))
            return haltRun(r, QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(ManageChannels)} });
        if (r.dry) {
            noteRun(r, "delete_channel", QJsonObject{ {"minutes", step.minutes} });
            return Flow::Go;
        }

        // Later: the time is kept with the channel, so a restart does not forget it; the sooner of two stands.
        if (step.minutes > 0) {
            Made later = *made;
            const qint64 due = nowMs() + static_cast<qint64>(step.minutes) * 60 * 1000;
            if (later.deleteAt == 0 || due < later.deleteAt) later.deleteAt = due;
            saveMade(later);
            return Flow::Go;
        }
        if (!closeMade(*made, r.saver, QStringLiteral("reflex"))) return failRun(r, QStringLiteral("CHANNEL_GONE"));
        if (r.made == channel) r.made = 0;
        return Flow::Go;
    }

    bool ReflexEngine::closeMade(const Made& made, uint64_t actorId, const QString& why) {
        QString name;
        {
            std::shared_lock lock(mutex_);
            if (const auto it = entries_.constFind(made.reflex); it != entries_.constEnd() && it->def) name = it->def->name;
        }
        const QJsonObject reflex = reflexDetail(made.reflex, name);

        QHash<QString, uint64_t> mappings;
        QString error;
        std::vector<AuditEntry> applied;
        const bool ok = ctx_.messageController.applyChannelBatch(
            QJsonArray{ QJsonObject{ {"type", "delete_channel"}, {"id", QString::number(made.channel)} } }, mappings, error, &applied);
        for (const AuditEntry& e : applied) {
            QJsonObject details = e.details;
            details["reflex"] = reflex;
            details["reason"] = why;
            if (made.member != 0) details["for"] = QJsonObject{ {"id", QString::number(made.member)} };
            recordAudit(ctx_, actorId, e.action, e.targetKind, e.targetId, details);
        }
        ctx_.messageController.broadcastChannelStructure();
        return ok;
    }

    // --- Taking over, and the sweep ---

    QString ReflexEngine::takeOver(uint64_t actorId, uint64_t channelId) {
        if (!hasPermission(ctx_.roles.serverPermissions(actorId), ManageChannels)) return QStringLiteral("FORBIDDEN");

        // One answer for a channel they cannot see and one that is none.
        if (!ctx_.messageController.channelExists(channelId) || !ctx_.messageController.canView(actorId, channelId)) return QStringLiteral("NOT_FOUND");
        const auto made = madeRow(channelId);
        if (!made) return QStringLiteral("NOT_FOUND");

        QString name;
        {
            std::shared_lock lock(mutex_);
            if (const auto it = entries_.constFind(made->reflex); it != entries_.constEnd() && it->def) name = it->def->name;
        }

        // For good: the reflex loses every right to it, and its permissions are edited like any channel's.
        ctx_.messageController.reflexStore().removeReflexRow(Rows::Made, channelId);
        ctx_.messageController.setReflexChannel(channelId, 0);
        recordAudit(ctx_, actorId, audit::ChannelTakeOver, AuditTarget::Channel, channelId,
                    QJsonObject{ {"name", ctx_.messageController.itemName(channelId, false)}, {"reflex", reflexDetail(made->reflex, name)} });
        ctx_.messageController.broadcastChannelStructure();
        return {};
    }

    void ReflexEngine::armMadeSweep() {
        ctx_.services.scheduler.at(nowMs() + kSweepMs, QStringLiteral("reflex-made-sweep"), [this] {
            if (!stopping_) armMadeSweep();
        });
        startGuarded(pool_, "made channels", [this] {
            if (!stopping_) sweepMade();
        });
    }

    void ReflexEngine::sweepMade() {
        const qint64 now = nowMs();
        for (const MessageDatabase::ReflexRow& row : ctx_.messageController.reflexStore().reflexRows(Rows::Made)) {
            if (stopping_) return;
            const uint64_t channel = row.id;

            // A channel that went some other way: nothing to keep a row for. One only
            // failing its seal is not served, but its row stays.
            if (!ctx_.messageController.channelExists(channel)) {
                if (ctx_.messageController.channelDocumentExists(channel)) continue;
                ctx_.messageController.reflexStore().removeReflexRow(Rows::Made, channel);
                ctx_.messageController.setReflexChannel(channel, 0);
                continue;
            }

            // Built from the row in hand: one read for the whole sweep, not one more for each row.
            const Made made = madeFrom(row);

            // Quiet for too long, or its time came; closed as the reflex's saver, if the reflex is still on.
            bool due = made.deleteAt != 0 && made.deleteAt <= now;
            const qint64 idleMs = static_cast<qint64>(made.idleDays) * 24 * 3600 * 1000;
            if (!due && made.idleDays > 0 && made.at + idleMs <= now) {
                // Only now, when it could be due at all, is the newest message looked for: in the channel or in one of
                // its threads, and nothing is quiet while a call is going in it.
                qint64 last = 0;
                const auto newestOf = [&](uint64_t id) {
                    const QString newest = ctx_.messageController.returnNewestMessageId(QString::number(id));
                    if (!newest.isEmpty()) last = std::max(last, static_cast<qint64>(newest.toULongLong() >> 22));
                };
                newestOf(channel);
                for (uint64_t id : ctx_.messageController.allChannels())
                    if (ctx_.messageController.parentOf(id) == channel) newestOf(id);

                const bool inCall = ctx_.calls && ctx_.calls->registry().size(channel) > 0;
                due = !inCall && std::max(last, made.at) + idleMs <= now;
            }
            if (!due) continue;

            uint64_t saver = 0;
            {
                std::shared_lock lock(mutex_);
                const auto it = entries_.constFind(made.reflex);
                if (it != entries_.constEnd() && !it->rec.deleted && it->rec.enabled) saver = it->rec.saver;
            }
            if (saver == 0) continue;
            if (!hasPermission(ctx_.roles.serverPermissions(saver), ManageChannels)) {
                pause(made.reflex, QStringLiteral("SAVER_LOST"), QJsonObject{ {"permission", permissionKey(ManageChannels)} }, 0);
                continue;
            }
            closeMade(made, saver, made.deleteAt != 0 && made.deleteAt <= now ? QStringLiteral("reflex") : QStringLiteral("idle"));
        }
    }
}
