#include "src/handlers/channels/EventsHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/voice/CallService.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/AuditEntry.h"
#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Role.h"
#include "src/model/Thread.h"
#include "src/shared/SecureProtocol.h"
#include "src/voice/VoiceRooms.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <cmath>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using EventRecord = services::MessageDatabase::EventRecord;

namespace {
    /** @return An event as @p reader is told it: the channel it happens in only if they see that channel. */
    QJsonObject eventFor(ServerContext& ctx, const events::EventInfo& e, uint64_t reader) {
        QJsonObject o = e.toJson();
        if (e.placeChannelId != 0 && !ctx.messageController.canView(reader, e.placeChannelId)) {
            o.remove(QStringLiteral("placeChannelId"));
            o.remove(QStringLiteral("placeRoomId"));
        }
        return o;
    }

    /** @brief The latest instant an event may be at: the start of the year 2200. */
    constexpr qint64 kLatestMs = 7258118400000ll;

    /** @brief How far into an occurrence's answers a page may start. */
    constexpr int kMaxOffset = 100000;

    using synapsys::json::idFrom;
    using synapsys::json::textIn;

    /** @return An instant given as a whole number of milliseconds since 1970, before 2200; nothing for anything else. */
    std::optional<qint64> msFrom(const QJsonValue& v) { return synapsys::json::wholeNumber(v, 0, kLatestMs); }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("events:") + QString::number(userId);
    }

    /**
     * @brief Reads what an event is from a request: its words, its times, how it repeats, and the rest.
     * @param error Set to why, when the request is not one.
     * @return Whether it was one.
     */
    bool readEvent(ServerContext& ctx, uint64_t actorId, const QJsonObject& o, EventRecord& r, ErrorCode* error) {
        auto fail = [error](ErrorCode why) { *error = why; return false; };

        if (!textIn(o["title"], events::kMaxSealedTitle) || !textIn(o["content"], events::kMaxSealedContent, true))
            return fail(ErrorCode::InvalidFormat);
        const auto start = msFrom(o["start"]);
        const auto end = msFrom(o["end"]);
        const auto repeat = events::repeatFromKey(o["repeat"].toString());
        if (!start || !end || *end < *start || *end - *start > events::kMaxDurationMs || !o["allDay"].isBool() || !repeat)
            return fail(ErrorCode::InvalidFormat);

        // Until when it repeats: after it starts, or not at all.
        qint64 until = 0;
        if (o.contains("until")) {
            const auto given = msFrom(o["until"]);
            if (!given || *repeat == events::Repeat::None || *given < *start) return fail(ErrorCode::InvalidFormat);
            until = *given;
        }

        const QString zone = o["zone"].toString();
        const double colour = o["colour"].toDouble(-1);
        if (!events::isZone(zone) || !o["colour"].isDouble() || colour != std::floor(colour) || colour < 0
            || colour >= lists::kColours)
            return fail(ErrorCode::InvalidFormat);

        // A channel it happens in: one that is there, and that whoever says so can see.
        uint64_t place = 0;
        if (o.contains("placeChannelId")) {
            place = idFrom(o["placeChannelId"]);
            if (place == 0 || !ctx.messageController.channelExists(place) || !ctx.messageController.canView(actorId, place))
                return fail(ErrorCode::PlaceNotFound);
        }

        // And one of its rooms, when it is a voice channel: a permanent one, a temporary one being gone in minutes.
        uint64_t room = 0;
        if (o.contains("placeRoomId")) {
            room = idFrom(o["placeRoomId"]);
            if (room == 0 || place == 0 || !ctx.calls || ctx.messageController.parentOf(place) != 0
                || ctx.messageController.channelType(place) != ChannelType::Voice)
                return fail(ErrorCode::PlaceNotFound);
            const auto found = ctx.calls->rooms().room(place, room);
            if (!found || found->temporary) return fail(ErrorCode::PlaceNotFound);
        }

        // What it asks whoever answers: a form's shape, or nothing.
        QJsonObject spec;
        if (o.contains("spec")) {
            bool ok = false;
            spec = o["spec"].toObject();
            cards::FormSpec::fromJson(spec, &ok);
            if (!o["spec"].isObject() || !ok) return fail(ErrorCode::InvalidFormat);
            spec = cards::FormSpec::fromJson(spec, nullptr).toJson();
        }

        r.info.title = o["title"].toString();
        r.content = o["content"].toString();
        r.info.startMs = *start;
        r.info.endMs = *end;
        r.info.allDay = o["allDay"].toBool();
        r.info.repeat = *repeat;
        r.info.untilMs = until;
        r.info.zone = zone;
        r.info.colour = static_cast<int>(colour);
        r.info.placeChannelId = place;
        r.info.placeRoomId = room;
        r.info.spec = spec;
        return true;
    }

    /** @brief An event as one account finds it: what it is, what they may do in its calendar, and whether it is theirs to change. */
    struct EventAccess {
        std::optional<EventRecord> event;
        quint64 perms = 0;
        bool mayChange = false;
    };

    EventAccess accessTo(ServerContext& ctx, uint64_t eventId, uint64_t userId) {
        EventAccess a;
        a.event = ctx.messageController.event(eventId);
        if (!a.event || !ctx.messageController.channelOfType(a.event->info.channelId, ChannelType::Calendar)) {
            a.event.reset();
            return a;
        }
        a.perms = channelPermissions(ctx, userId, QString::number(a.event->info.channelId));
        if (!hasPermission(a.perms, ViewChannel)) {
            a.event.reset();
            return a;
        }

        // Its organiser, while they still may add events here; or whoever manages events here and outranks the organiser.
        const bool own = a.event->info.organizerId == userId && hasPermission(a.perms, CreateEvents);
        a.mayChange = own || (hasPermission(a.perms, ManageEvents) && mayModerateAuthor(ctx, userId, a.event->info.organizerId));
        return a;
    }

    /** @return How many said what about one occurrence. */
    services::MessageDatabase::RsvpCount countsFor(ServerContext& ctx, uint64_t eventId, qint64 occurrence) {
        for (const auto& c : ctx.messageController.rsvpCounts({ eventId }, occurrence, occurrence + 1))
            if (c.occurrence == occurrence) return c;
        services::MessageDatabase::RsvpCount none;
        none.eventId = eventId;
        none.occurrence = occurrence;
        return none;
    }

    /** @brief The event an edit or a delete names: refused as malformed, over budget, missing or not theirs. */
    std::optional<EventAccess> changeable(ClientRequest& r, uint64_t eventId) {
        if (eventId == 0) { r.fail(ErrorCode::InvalidFormat); return std::nullopt; }
        if (!r.budget(r.ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return std::nullopt;
        const EventAccess access = accessTo(r.ctx, eventId, r.userId);
        if (!access.event) { r.fail(ErrorCode::EventNotFound); return std::nullopt; }
        if (!access.mayChange) { r.fail(ErrorCode::Forbidden); return std::nullopt; }
        return access;
    }

}

void EventsHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // A stretch of time no wider than a month and its edges.
    const auto from = msFrom(r.body["from"]);
    const auto to = msFrom(r.body["to"]);
    if (channel == 0 || !from || !to || *to <= *from || *to - *from > events::kMaxRangeMs)
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!ctx.messageController.channelOfType(channel, ChannelType::Calendar) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    // Only those that do happen in it: a repeating one may have no occurrence there.
    QJsonArray listed;
    std::vector<uint64_t> ids;
    for (const events::EventInfo& e : ctx.messageController.eventsBetween(channel, *from, *to)) {
        if (events::occurrences(e, *from, *to, 1).isEmpty()) continue;
        listed.append(eventFor(ctx, e, r.userId));
        ids.push_back(e.id);
    }

    QJsonArray counts;
    for (const auto& c : ctx.messageController.rsvpCounts(ids, *from, *to))
        counts.append(QJsonObject{ {"eventId", QString::number(c.eventId)}, {"occurrence", c.occurrence},
                                   {"going", c.going}, {"maybe", c.maybe}, {"cant", c.cant} });
    QJsonArray mine;
    for (const auto& rsvp : ctx.messageController.rsvpsBy(r.userId, ids, *from, *to))
        mine.append(QJsonObject{ {"eventId", QString::number(rsvp.eventId)}, {"occurrence", rsvp.occurrence}, {"status", rsvp.status} });

    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"from", *from}, {"to", *to},
        {"events", listed}, {"rsvps", counts}, {"mine", mine}
    });
}

void EventsHandler::handleGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");
    const auto occurrence = msFrom(r.body["occurrence"]);
    if (eventId == 0 || !occurrence) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for an event that is not there and one this account may not see.
    const EventAccess access = accessTo(ctx, eventId, r.userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) return r.fail(ErrorCode::EventNotFound);

    // Who said what, the first so many of each named.
    int total = 0;
    QJsonArray going, maybe, cant;
    for (const auto& rsvp : ctx.messageController.rsvpsOf(eventId, *occurrence, 0, 3 * events::kMaxNamed, false, &total)) {
        QJsonArray& into = rsvp.status == QLatin1String("going") ? going : rsvp.status == QLatin1String("maybe") ? maybe : cant;
        if (into.size() < events::kMaxNamed) into.append(QString::number(rsvp.userId));
    }
    const auto counts = countsFor(ctx, eventId, *occurrence);

    QJsonObject answer{
        {"status", "success"}, {"event", eventFor(ctx, access.event->info, r.userId)}, {"content", access.event->content},
        {"occurrence", *occurrence}, {"going", going}, {"maybe", maybe}, {"cant", cant},
        {"counts", QJsonObject{ {"going", counts.going}, {"maybe", counts.maybe}, {"cant", counts.cant} }},
        {"mayReadAnswers", access.mayChange}
    };
    if (access.event->info.threadId != 0)
        if (const auto thread = ctx.messageController.thread(access.event->info.threadId))
            answer["threadReplies"] = thread->messageCount;
    for (const auto& rsvp : ctx.messageController.rsvpsBy(r.userId, { eventId }, *occurrence, *occurrence + 1))
        if (rsvp.occurrence == *occurrence) answer["mine"] = QJsonObject{ {"status", rsvp.status}, {"answers", rsvp.answers} };

    r.ok(answer);
}

void EventsHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Calendar) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, CreateEvents)) return r.fail(ErrorCode::Forbidden);

    EventRecord record;
    ErrorCode error{};
    if (!readEvent(ctx, r.userId, r.body, record, &error)) return r.fail(error);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    record.info.channelId = channel;
    record.info.organizerId = r.userId;
    record.info.createdAtMs = now;
    record.info.updatedAtMs = now;

    const uint64_t id = ctx.messageController.createEvent(record);
    if (id == 0) return r.fail(ErrorCode::EventLimit);
    record.info.id = id;

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}, {"eventId", QString::number(id)}});
    ctx.messageController.broadcastEvent(record.info);
    if (ctx.reflexes) ctx.reflexes->eventsChanged();
}

void EventsHandler::handleEdit(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");
    const auto access = changeable(r, eventId);
    if (!access) return;

    // Who organised it and when stay; everything else is as now said.
    EventRecord record = *access->event;
    ErrorCode error{};
    if (!readEvent(ctx, r.userId, r.body, record, &error)) return r.fail(error);
    record.info.updatedAtMs = QDateTime::currentMSecsSinceEpoch();
    if (!ctx.messageController.editEvent(record)) return r.fail(ErrorCode::EventNotFound);

    r.ok({{"status", "success"}, {"eventId", QString::number(eventId)}});
    ctx.messageController.broadcastEvent(record.info);
    if (ctx.reflexes) ctx.reflexes->eventsChanged();

    // Somebody else's, changed by whoever manages events, is something to account for.
    if (record.info.organizerId != r.userId)
        recordAudit(ctx, r.userId, AuditAction::EventEdit, AuditTarget::Channel, record.info.channelId,
                    { {"name", ctx.messageController.itemName(record.info.channelId, false)} });
}

void EventsHandler::handleDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");
    const auto access = changeable(r, eventId);
    if (!access) return;
    if (!ctx.messageController.removeEvent(eventId)) return r.fail(ErrorCode::EventNotFound);

    const uint64_t channel = access->event->info.channelId;
    r.ok({{"status", "success"}, {"eventId", QString::number(eventId)}});
    ctx.messageController.broadcastEvents(channel, QStringLiteral("deleted"), QJsonObject{ {"eventId", QString::number(eventId)} });
    if (ctx.reflexes) ctx.reflexes->eventsChanged();

    if (access->event->info.organizerId != r.userId)
        recordAudit(ctx, r.userId, AuditAction::EventDelete, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)} });
}

void EventsHandler::handleRsvp(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");
    const auto occurrence = msFrom(r.body["occurrence"]);
    const QString status = r.body["status"].toString();
    if (eventId == 0 || !occurrence || !r.body["status"].isString() || (!status.isEmpty() && !events::rsvpFromKey(status))
        || (r.body.contains("answers") && !r.body["answers"].isArray()))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;
    const EventAccess access = accessTo(ctx, eventId, r.userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) return r.fail(ErrorCode::EventNotFound);
    if (!hasPermission(access.perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    // An answer is a row per occurrence, with its form answers. A repeating
    // event takes them for its last kMaxOccurrences occurrences and up to a
    // year ahead, not occurrence after occurrence from its first to 2200.
    // Taking an answer back is always possible; a one-off event has one.
    const events::EventInfo& info = access.event->info;
    if (!status.isEmpty() && info.repeat != events::Repeat::None) {
        static constexpr qint64 kYearMs = 366ll * 24 * 3600 * 1000;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (*occurrence > now + kYearMs) return r.fail(ErrorCode::TooSoon);
        if (*occurrence < now && events::occurrences(info, *occurrence + 1, now, events::kMaxOccurrences + 1).size()
                                     > events::kMaxOccurrences)
            return r.fail(ErrorCode::EventNotFound);
    }

    // Answers go with going or maybe, and fit what the event asks; nothing goes with not going.
    const QJsonArray answers = r.body["answers"].toArray();
    const bool coming = status == QLatin1String("going") || status == QLatin1String("maybe");
    if (!coming && !answers.isEmpty()) return r.fail(ErrorCode::InvalidFormat);
    if (coming && !access.event->info.spec.isEmpty()) {
        const cards::FormSpec spec = cards::FormSpec::fromJson(access.event->info.spec, nullptr);
        QString why;
        if (!cards::checkResponse(spec, answers, &why)) return r.fail(why);
    } else if (!answers.isEmpty()) {
        return r.fail(ErrorCode::InvalidFormat);
    }

    const uint64_t channel = access.event->info.channelId;
    ctx.messageController.setRsvp(eventId, channel, *occurrence, r.userId, status, answers);
    r.ok({{"status", "success"}, {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}});

    const auto counts = countsFor(ctx, eventId, *occurrence);
    ctx.messageController.broadcastEvents(channel, QStringLiteral("rsvp"), QJsonObject{
        {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}, {"going", counts.going}, {"maybe", counts.maybe},
        {"cant", counts.cant}, {"userId", QString::number(r.userId)}, {"status", status} });
}

void EventsHandler::handleAnswers(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");
    const auto occurrence = msFrom(r.body["occurrence"]);
    const int offset = r.body["offset"].toInt(0);
    if (eventId == 0 || !occurrence || offset < 0 || offset > kMaxOffset) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    const EventAccess access = accessTo(ctx, eventId, r.userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) return r.fail(ErrorCode::EventNotFound);
    if (!access.mayChange) return r.fail(ErrorCode::Forbidden);

    int total = 0;
    QJsonArray responses;
    for (const auto& rsvp : ctx.messageController.rsvpsOf(eventId, *occurrence, offset, events::kAnswersPage, true, &total))
        responses.append(QJsonObject{ {"userId", QString::number(rsvp.userId)}, {"status", rsvp.status}, {"answers", rsvp.answers},
                                      {"at", rsvp.atMs} });

    r.ok({
        {"status", "success"}, {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}, {"offset", offset},
        {"responses", responses}, {"total", total}
    });
}

void EventsHandler::handleThread(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t eventId = r.named("eventId");

    const QString name = cleanName(r.body["name"].toString());
    if (eventId == 0 || name.isEmpty() || name.size() > kThreadNameMax) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;
    const EventAccess access = accessTo(ctx, eventId, r.userId);
    if (!access.event) return r.fail(ErrorCode::EventNotFound);

    // One that has started is read by everyone who sees the calendar; the first is started by whoever may write in it.
    uint64_t threadId = access.event->info.threadId;
    if (threadId == 0) {
        if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
        if (!hasPermission(access.perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

        switch (ctx.messageController.eventThread(eventId, name, r.userId, &threadId)) {
            case MessageController::EventThreadResult::TooMany:  return r.fail(ErrorCode::ThreadLimit);
            case MessageController::EventThreadResult::NotFound: return r.fail(ErrorCode::EventNotFound);
            case MessageController::EventThreadResult::Done:     break;
        }
    }

    r.ok({
        {"status", "success"}, {"eventId", QString::number(eventId)}, {"threadId", QString::number(threadId)}
    });
}

}
