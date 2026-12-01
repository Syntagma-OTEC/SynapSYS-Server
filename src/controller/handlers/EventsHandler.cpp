#include "src/controller/handlers/EventsHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/CallService.h"
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/model/AuditEntry.h"
#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Role.h"
#include "src/model/Thread.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/VoiceRooms.h"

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

    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @return An instant given as a whole number of milliseconds since 1970, before 2200; nothing for anything else. */
    std::optional<qint64> msFrom(const QJsonValue& v) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d != std::floor(d) || d < 0 || d > double(kLatestMs)) return std::nullopt;
        return static_cast<qint64>(d);
    }

    /** @return Whether @p channel is a calendar: a channel of that kind, not a thread. */
    bool isCalendar(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Calendar;
    }

    bool isSealed(const QJsonValue& v, int max, bool mayBeEmpty) {
        return v.isString() && (mayBeEmpty || !v.toString().isEmpty()) && v.toString().size() <= max;
    }

    /** @return Where a write's budget is kept: the account's, apart from its messages'. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("events:") + QString::number(userId);
    }

    /**
     * @brief Reads what an event is from a request: its words, its times, how it repeats, and the rest.
     * @param error Set to why, when the request is not one.
     * @return Whether it was one.
     */
    bool readEvent(ServerContext& ctx, uint64_t actorId, const QJsonObject& o, EventRecord& r, QString* error) {
        auto fail = [error](const char* why) { *error = QString::fromLatin1(why); return false; };

        if (!isSealed(o["title"], events::kMaxSealedTitle, false) || !isSealed(o["content"], events::kMaxSealedContent, true))
            return fail("INVALID_FORMAT");
        const auto start = msFrom(o["start"]);
        const auto end = msFrom(o["end"]);
        const auto repeat = events::repeatFromKey(o["repeat"].toString());
        if (!start || !end || *end < *start || *end - *start > events::kMaxDurationMs || !o["allDay"].isBool() || !repeat)
            return fail("INVALID_FORMAT");

        // Until when it repeats: after it starts, or not at all.
        qint64 until = 0;
        if (o.contains("until")) {
            const auto given = msFrom(o["until"]);
            if (!given || *repeat == events::Repeat::None || *given < *start) return fail("INVALID_FORMAT");
            until = *given;
        }

        const QString zone = o["zone"].toString();
        const double colour = o["colour"].toDouble(-1);
        if (!events::isZone(zone) || !o["colour"].isDouble() || colour != std::floor(colour) || colour < 0
            || colour >= lists::kColours)
            return fail("INVALID_FORMAT");

        // A channel it happens in: one that is there, and that whoever says so can see.
        uint64_t place = 0;
        if (o.contains("placeChannelId")) {
            place = idFrom(o["placeChannelId"]);
            if (place == 0 || !ctx.messageController.channelExists(place) || !ctx.messageController.canView(actorId, place))
                return fail("PLACE_NOT_FOUND");
        }

        // And one of its rooms, when it is a voice channel: a permanent one, a temporary one being gone in minutes.
        uint64_t room = 0;
        if (o.contains("placeRoomId")) {
            room = idFrom(o["placeRoomId"]);
            if (room == 0 || place == 0 || !ctx.calls || ctx.messageController.parentOf(place) != 0
                || ctx.messageController.channelType(place) != ChannelType::Voice)
                return fail("PLACE_NOT_FOUND");
            const auto found = ctx.calls->rooms().room(place, room);
            if (!found || found->temporary) return fail("PLACE_NOT_FOUND");
        }

        // What it asks whoever answers: a form's shape, or nothing.
        QJsonObject spec;
        if (o.contains("spec")) {
            bool ok = false;
            spec = o["spec"].toObject();
            cards::FormSpec::fromJson(spec, &ok);
            if (!o["spec"].isObject() || !ok) return fail("INVALID_FORMAT");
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
    struct Access {
        std::optional<EventRecord> event;
        quint64 perms = 0;
        bool mayChange = false;
    };

    Access accessTo(ServerContext& ctx, uint64_t eventId, uint64_t userId) {
        Access a;
        a.event = ctx.messageController.event(eventId);
        if (!a.event || !isCalendar(ctx, a.event->info.channelId)) {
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
}

EventsHandler::EventsHandler(ServerContext& context) : ctx(context) {}

void EventsHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_LIST_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // A stretch of time no wider than a month and its edges.
    const auto from = msFrom(obj["from"]);
    const auto to = msFrom(obj["to"]);
    if (channel == 0 || !from || !to || *to <= *from || *to - *from > events::kMaxRangeMs) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_EVENT_LIST_RESPONSE)) return;
    if (!isCalendar(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    // Only those that do happen in it: a repeating one may have no occurrence there.
    QJsonArray listed;
    std::vector<uint64_t> ids;
    for (const events::EventInfo& e : ctx.messageController.eventsBetween(channel, *from, *to)) {
        if (events::occurrences(e, *from, *to, 1).isEmpty()) continue;
        listed.append(eventFor(ctx, e, userId));
        ids.push_back(e.id);
    }

    QJsonArray counts;
    for (const auto& c : ctx.messageController.rsvpCounts(ids, *from, *to))
        counts.append(QJsonObject{ {"eventId", QString::number(c.eventId)}, {"occurrence", c.occurrence},
                                   {"going", c.going}, {"maybe", c.maybe}, {"cant", c.cant} });
    QJsonArray mine;
    for (const auto& r : ctx.messageController.rsvpsBy(userId, ids, *from, *to))
        mine.append(QJsonObject{ {"eventId", QString::number(r.eventId)}, {"occurrence", r.occurrence}, {"status", r.status} });

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_LIST_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"from", *from}, {"to", *to},
        {"events", listed}, {"rsvps", counts}, {"mine", mine}
    });
}

void EventsHandler::handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_GET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_GET_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };
    const auto occurrence = msFrom(obj["occurrence"]);
    if (eventId == 0 || !occurrence) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_EVENT_GET_RESPONSE)) return;

    // One answer for an event that is not there and one this account may not see.
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) { fail("EVENT_NOT_FOUND"); return; }

    // Who said what, the first so many of each named.
    int total = 0;
    QJsonArray going, maybe, cant;
    for (const auto& r : ctx.messageController.rsvpsOf(eventId, *occurrence, 0, 3 * events::kMaxNamed, false, &total)) {
        QJsonArray& into = r.status == QLatin1String("going") ? going : r.status == QLatin1String("maybe") ? maybe : cant;
        if (into.size() < events::kMaxNamed) into.append(QString::number(r.userId));
    }
    const auto counts = countsFor(ctx, eventId, *occurrence);

    QJsonObject answer{
        {"status", "success"}, {"event", eventFor(ctx, access.event->info, userId)}, {"content", access.event->content},
        {"occurrence", *occurrence}, {"going", going}, {"maybe", maybe}, {"cant", cant},
        {"counts", QJsonObject{ {"going", counts.going}, {"maybe", counts.maybe}, {"cant", counts.cant} }},
        {"mayReadAnswers", access.mayChange}
    };
    if (access.event->info.threadId != 0)
        if (const auto thread = ctx.messageController.thread(access.event->info.threadId))
            answer["threadReplies"] = thread->messageCount;
    for (const auto& r : ctx.messageController.rsvpsBy(userId, { eventId }, *occurrence, *occurrence + 1))
        if (r.occurrence == *occurrence) answer["mine"] = QJsonObject{ {"status", r.status}, {"answers", r.answers} };

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_GET_RESPONSE, 0, answer);
}

void EventsHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_CREATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_CREATE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail(QStringLiteral("INVALID_FORMAT")); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_EVENT_CREATE_RESPONSE)) return;
    const quint64 perms = isCalendar(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail(QStringLiteral("CHANNEL_NOT_FOUND")); return; }
    if (!hasPermission(perms, CreateEvents)) { fail(QStringLiteral("FORBIDDEN")); return; }

    EventRecord record;
    QString error;
    if (!readEvent(ctx, userId, obj, record, &error)) { fail(error); return; }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    record.info.channelId = channel;
    record.info.organizerId = userId;
    record.info.createdAtMs = now;
    record.info.updatedAtMs = now;

    const uint64_t id = ctx.messageController.createEvent(record);
    if (id == 0) { fail(QStringLiteral("EVENT_LIMIT")); return; }
    record.info.id = id;

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_CREATE_RESPONSE, 0,
                            {{"status", "success"}, {"channelId", QString::number(channel)}, {"eventId", QString::number(id)}});
    ctx.messageController.broadcastEvent(record.info);
    if (ctx.reflexes) ctx.reflexes->eventsChanged();
}

void EventsHandler::handleEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_EDIT_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_EDIT_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };
    if (eventId == 0) { fail(QStringLiteral("INVALID_FORMAT")); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_EVENT_EDIT_RESPONSE)) return;
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event) { fail(QStringLiteral("EVENT_NOT_FOUND")); return; }
    if (!access.mayChange) { fail(QStringLiteral("FORBIDDEN")); return; }

    // Who organised it and when stay; everything else is as now said.
    EventRecord record = *access.event;
    QString error;
    if (!readEvent(ctx, userId, obj, record, &error)) { fail(error); return; }
    record.info.updatedAtMs = QDateTime::currentMSecsSinceEpoch();
    if (!ctx.messageController.editEvent(record)) { fail(QStringLiteral("EVENT_NOT_FOUND")); return; }

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_EDIT_RESPONSE, 0, {{"status", "success"}, {"eventId", QString::number(eventId)}});
    ctx.messageController.broadcastEvent(record.info);
    if (ctx.reflexes) ctx.reflexes->eventsChanged();

    // Somebody else's, changed by whoever manages events, is something to account for.
    if (record.info.organizerId != userId)
        recordAudit(ctx, userId, audit::EventEdit, AuditTarget::Channel, record.info.channelId,
                    { {"name", ctx.messageController.itemName(record.info.channelId, false)} });
}

void EventsHandler::handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_DELETE_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };
    if (eventId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_EVENT_DELETE_RESPONSE)) return;
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event) { fail("EVENT_NOT_FOUND"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }
    if (!ctx.messageController.removeEvent(eventId)) { fail("EVENT_NOT_FOUND"); return; }

    const uint64_t channel = access.event->info.channelId;
    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_DELETE_RESPONSE, 0, {{"status", "success"}, {"eventId", QString::number(eventId)}});
    ctx.messageController.broadcastEvents(channel, QStringLiteral("deleted"), QJsonObject{ {"eventId", QString::number(eventId)} });
    if (ctx.reflexes) ctx.reflexes->eventsChanged();

    if (access.event->info.organizerId != userId)
        recordAudit(ctx, userId, audit::EventDelete, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)} });
}

void EventsHandler::handleRsvp(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_RSVP_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_RSVP_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };
    const auto occurrence = msFrom(obj["occurrence"]);
    const QString status = obj["status"].toString();
    if (eventId == 0 || !occurrence || !obj["status"].isString() || (!status.isEmpty() && !events::rsvpFromKey(status))
        || (obj.contains("answers") && !obj["answers"].isArray())) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_EVENT_RSVP_RESPONSE)) return;
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) { fail(QStringLiteral("EVENT_NOT_FOUND")); return; }
    if (!hasPermission(access.perms, SendMessages)) { fail(QStringLiteral("FORBIDDEN")); return; }

    // An answer is a row per occurrence, with its form answers. A repeating
    // event takes them for its last kMaxOccurrences occurrences and up to a
    // year ahead, not occurrence after occurrence from its first to 2200.
    // Taking an answer back is always possible; a one-off event has one.
    const events::EventInfo& info = access.event->info;
    if (!status.isEmpty() && info.repeat != events::Repeat::None) {
        static constexpr qint64 kYearMs = 366ll * 24 * 3600 * 1000;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (*occurrence > now + kYearMs) {
            fail(QStringLiteral("TOO_SOON"));
            return;
        }
        if (*occurrence < now && events::occurrences(info, *occurrence + 1, now, events::kMaxOccurrences + 1).size()
                                     > events::kMaxOccurrences) {
            fail(QStringLiteral("EVENT_NOT_FOUND"));
            return;
        }
    }

    // Answers go with going or maybe, and fit what the event asks; nothing goes with not going.
    const QJsonArray answers = obj["answers"].toArray();
    const bool coming = status == QLatin1String("going") || status == QLatin1String("maybe");
    if (!coming && !answers.isEmpty()) { fail(QStringLiteral("INVALID_FORMAT")); return; }
    if (coming && !access.event->info.spec.isEmpty()) {
        const cards::FormSpec spec = cards::FormSpec::fromJson(access.event->info.spec, nullptr);
        QString why;
        if (!cards::checkResponse(spec, answers, &why)) { fail(why); return; }
    } else if (!answers.isEmpty()) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t channel = access.event->info.channelId;
    ctx.messageController.setRsvp(eventId, channel, *occurrence, userId, status, answers);
    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_RSVP_RESPONSE, 0,
                            {{"status", "success"}, {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}});

    const auto counts = countsFor(ctx, eventId, *occurrence);
    ctx.messageController.broadcastEvents(channel, QStringLiteral("rsvp"), QJsonObject{
        {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}, {"going", counts.going}, {"maybe", counts.maybe},
        {"cant", counts.cant}, {"userId", QString::number(userId)}, {"status", status} });
}

void EventsHandler::handleAnswers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_ANSWERS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_ANSWERS_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };
    const auto occurrence = msFrom(obj["occurrence"]);
    const int offset = obj["offset"].toInt(0);
    if (eventId == 0 || !occurrence || offset < 0 || offset > kMaxOffset) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_EVENT_ANSWERS_RESPONSE)) return;
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event || !events::isOccurrence(access.event->info, *occurrence)) { fail("EVENT_NOT_FOUND"); return; }
    if (!access.mayChange) { fail("FORBIDDEN"); return; }

    int total = 0;
    QJsonArray responses;
    for (const auto& r : ctx.messageController.rsvpsOf(eventId, *occurrence, offset, events::kAnswersPage, true, &total))
        responses.append(QJsonObject{ {"userId", QString::number(r.userId)}, {"status", r.status}, {"answers", r.answers},
                                      {"at", r.atMs} });

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_ANSWERS_RESPONSE, 0, {
        {"status", "success"}, {"eventId", QString::number(eventId)}, {"occurrence", *occurrence}, {"offset", offset},
        {"responses", responses}, {"total", total}
    });
}

void EventsHandler::handleThread(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_EVENT_THREAD_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t eventId = idFrom(obj["eventId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_EVENT_THREAD_RESPONSE, 1, {{"eventId", QString::number(eventId)}, {"error", error}});
    };

    const QString name = cleanName(obj["name"].toString());
    if (eventId == 0 || name.isEmpty() || name.size() > kThreadNameMax) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_EVENT_THREAD_RESPONSE)) return;
    const Access access = accessTo(ctx, eventId, userId);
    if (!access.event) { fail("EVENT_NOT_FOUND"); return; }

    // One that has started is read by everyone who sees the calendar; the first is started by whoever may write in it.
    uint64_t threadId = access.event->info.threadId;
    if (threadId == 0) {
        if (ctx.messageController.mustAgreeToRules(userId)) { fail("RULES_NOT_AGREED"); return; }
        if (!hasPermission(access.perms, SendMessages)) { fail("FORBIDDEN"); return; }

        switch (ctx.messageController.eventThread(eventId, name, userId, &threadId)) {
            case MessageController::EventThreadResult::TooMany:  fail("THREAD_LIMIT");    return;
            case MessageController::EventThreadResult::NotFound: fail("EVENT_NOT_FOUND"); return;
            case MessageController::EventThreadResult::Done:     break;
        }
    }

    secureLayer->sendSecure(clientSocket, MAGIC_EVENT_THREAD_RESPONSE, 0, {
        {"status", "success"}, {"eventId", QString::number(eventId)}, {"threadId", QString::number(threadId)}
    });
}

}
