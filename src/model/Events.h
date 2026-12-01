/**
 * @file Events.h
 * @brief Calendar channels: their events, when each happens, and who is going.
 * @author SashexSRB
 *
 * An event's title and its words (description, place, the questions it asks
 * whoever answers it) are sealed under the channel's key, like any message's.
 * When it happens is not: the server lists a month by it. Times are instants
 * in UTC milliseconds; an event that repeats does so in the time zone it was
 * made in, so a weekly 19:00 stays 19:00 there across a change of clocks.
 * Who is going is kept per occurrence: a monthly game night is answered for
 * each night, not once for all of them.
 *
 * The shape of an event's questions is a form's (model/Card.h): clear, so
 * the server can check answers; their words are sealed with the event's.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include "src/model/Card.h"
#include "src/model/Lists.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QTimeZone>
#include <QVector>

#include <algorithm>
#include <optional>

namespace synapsys::model::events {

    /** @brief Longest a title is, opened; and sealed. */
    inline constexpr int kMaxTitleChars = 150;
    inline constexpr int kMaxSealedTitle = 1024;

    /** @brief Longest a description and a place are, opened; and the words sealed together. */
    inline constexpr int kMaxDescriptionChars = 4000;
    inline constexpr int kMaxPlaceChars = 200;
    inline constexpr int kMaxSealedContent = 160 * 1024;

    /** @brief Longest an event lasts, and the widest stretch of time one listing covers. */
    inline constexpr qint64 kMaxDurationMs = 14ll * 24 * 3600 * 1000;
    inline constexpr qint64 kMaxRangeMs = 62ll * 24 * 3600 * 1000;

    /** @brief Most events one calendar holds, and most occurrences one window shows of one event. */
    inline constexpr int kMaxEvents = 5000;
    inline constexpr int kMaxOccurrences = 400;

    /** @brief Longest a time zone's name is. */
    inline constexpr int kMaxZoneChars = 64;

    /** @brief How many answers to an event one page holds, for whoever reads them. */
    inline constexpr int kAnswersPage = 50;

    /** @brief How many of each answer an event's details name, the rest counted. */
    inline constexpr int kMaxNamed = 200;

    /** @brief How long before an event starts its place may be joined from it. */
    inline constexpr qint64 kJoinEarlyMs = 10ll * 60 * 1000;

    /** @brief How often an event comes round. */
    enum class Repeat { None, Daily, Weekly, Biweekly, Monthly };

    inline QString repeatKey(Repeat r) {
        switch (r) {
            case Repeat::Daily:    return QStringLiteral("daily");
            case Repeat::Weekly:   return QStringLiteral("weekly");
            case Repeat::Biweekly: return QStringLiteral("biweekly");
            case Repeat::Monthly:  return QStringLiteral("monthly");
            case Repeat::None:     break;
        }
        return QStringLiteral("none");
    }

    inline std::optional<Repeat> repeatFromKey(const QString& key) {
        if (key == QLatin1String("none"))     return Repeat::None;
        if (key == QLatin1String("daily"))    return Repeat::Daily;
        if (key == QLatin1String("weekly"))   return Repeat::Weekly;
        if (key == QLatin1String("biweekly")) return Repeat::Biweekly;
        if (key == QLatin1String("monthly"))  return Repeat::Monthly;
        return std::nullopt;
    }

    /** @brief What someone said about going. */
    enum class Rsvp { Going, Maybe, Cant };

    inline QString rsvpKey(Rsvp r) {
        switch (r) {
            case Rsvp::Maybe: return QStringLiteral("maybe");
            case Rsvp::Cant:  return QStringLiteral("cant");
            case Rsvp::Going: break;
        }
        return QStringLiteral("going");
    }

    inline std::optional<Rsvp> rsvpFromKey(const QString& key) {
        if (key == QLatin1String("going")) return Rsvp::Going;
        if (key == QLatin1String("maybe")) return Rsvp::Maybe;
        if (key == QLatin1String("cant"))  return Rsvp::Cant;
        return std::nullopt;
    }

    /** @return Whether @p zone names a time zone this side knows. */
    inline bool isZone(const QString& zone) {
        return !zone.isEmpty() && zone.size() <= kMaxZoneChars && QTimeZone::isTimeZoneIdAvailable(zone.toUtf8());
    }

    /** @brief An event as the server keeps it: its sealed title, its times, how it repeats, who made it. */
    struct EventInfo {
        quint64 id = 0;
        quint64 channelId = 0;
        QString title;              ///< Sealed.
        qint64  startMs = 0;        ///< Its first occurrence.
        qint64  endMs = 0;
        bool    allDay = false;
        Repeat  repeat = Repeat::None;
        qint64  untilMs = 0;        ///< The last occurrence starts no later; 0 for no end.
        QString zone;               ///< Where it repeats from.
        int     colour = 1;
        quint64 placeChannelId = 0; ///< A channel it happens in; 0 for none.
        quint64 placeRoomId = 0;    ///< One of that voice channel's permanent rooms; 0 for its lobby or none.
        quint64 threadId = 0;       ///< Its discussion, once somebody started it; 0 for none yet.
        quint64 organizerId = 0;
        QJsonObject spec;           ///< Its questions' shape (model/Card.h FormSpec); empty for none.
        qint64  createdAtMs = 0;
        qint64  updatedAtMs = 0;
        bool    byReflex = false;   ///< A run an event soon set off made it: kept, never sent, and no reflex is set off by it.

        QJsonObject toJson() const {
            QJsonObject o{ {"id", QString::number(id)}, {"channelId", QString::number(channelId)}, {"title", title},
                           {"start", startMs}, {"end", endMs}, {"allDay", allDay}, {"repeat", repeatKey(repeat)},
                           {"zone", zone}, {"colour", colour}, {"organizerId", QString::number(organizerId)},
                           {"createdAt", createdAtMs}, {"updatedAt", updatedAtMs} };
            if (untilMs > 0) o["until"] = untilMs;
            if (placeChannelId != 0) o["placeChannelId"] = QString::number(placeChannelId);
            if (placeRoomId != 0) o["placeRoomId"] = QString::number(placeRoomId);
            if (threadId != 0) o["threadId"] = QString::number(threadId);
            if (!spec.isEmpty()) o["spec"] = spec;
            return o;
        }

        static EventInfo fromJson(const QJsonObject& o) {
            EventInfo e;
            e.id = o["id"].toString().toULongLong();
            e.channelId = o["channelId"].toString().toULongLong();
            e.title = o["title"].toString();
            e.startMs = o["start"].toInteger();
            e.endMs = o["end"].toInteger();
            e.allDay = o["allDay"].toBool();
            e.repeat = repeatFromKey(o["repeat"].toString()).value_or(Repeat::None);
            e.untilMs = o["until"].toInteger();
            e.zone = o["zone"].toString().left(kMaxZoneChars);
            e.colour = std::clamp(o["colour"].toInt(1), 0, lists::kColours - 1);
            e.placeChannelId = o["placeChannelId"].toString().toULongLong();
            e.placeRoomId = e.placeChannelId != 0 ? o["placeRoomId"].toString().toULongLong() : 0;
            e.threadId = o["threadId"].toString().toULongLong();
            e.organizerId = o["organizerId"].toString().toULongLong();
            e.spec = o["spec"].toObject();
            e.createdAtMs = o["createdAt"].toInteger();
            e.updatedAtMs = o["updatedAt"].toInteger();
            return e;
        }
    };

    /** @brief An event's words, as its content seals them. */
    struct EventText {
        QString description;
        QString place;                  ///< Where, in words; empty for none.
        cards::FormText questions;      ///< The labels and choices of what it asks; no title or description.

        QJsonObject toJson() const {
            QJsonObject o{ {"description", description}, {"place", place} };
            if (!questions.questions.isEmpty()) o["questions"] = questions.toJson();
            return o;
        }

        /** @brief Read leniently: an event shows what it can of words that do not fit. */
        static EventText fromJson(const QJsonObject& o) {
            EventText t;
            t.description = o["description"].toString().left(kMaxDescriptionChars);
            t.place = o["place"].toString().left(kMaxPlaceChars);
            t.questions = cards::FormText::fromJson(o["questions"].toObject());
            return t;
        }
    };

    /**
     * @brief When an event happens within a stretch of time.
     *
     * A repeating one is stepped in the time zone it was made in, a day,
     * a week, two weeks or a month at a time from its first; a month without
     * its first's day (a 31st) has none, as a calendar file's rule has it.
     * It starts from the step nearest the stretch, so an event years old
     * costs no more than a new one.
     *
     * @param e The event.
     * @param fromMs The stretch's start.
     * @param toMs Its end, not included.
     * @param limit Most to return.
     * @return The start of each occurrence that overlaps the stretch, in order.
     */
    inline QVector<qint64> occurrences(const EventInfo& e, qint64 fromMs, qint64 toMs, int limit = kMaxOccurrences) {
        QVector<qint64> out;
        if (toMs <= fromMs || limit <= 0) return out;

        const qint64 length = std::max<qint64>(0, e.endMs - e.startMs);
        auto overlaps = [&](qint64 s) { return s < toMs && (s + length > fromMs || (length == 0 && s >= fromMs)); };

        if (e.repeat == Repeat::None) {
            if (overlaps(e.startMs)) out.append(e.startMs);
            return out;
        }

        const QTimeZone zone = isZone(e.zone) ? QTimeZone(e.zone.toUtf8()) : QTimeZone::UTC;
        const QDateTime first = QDateTime::fromMSecsSinceEpoch(e.startMs, zone);
        const QDate firstDate = first.date();
        const QTime at = first.time();

        // The step that could first reach the stretch: one starting no later than its length before it.
        const QDate near = QDateTime::fromMSecsSinceEpoch(fromMs - length, zone).date();
        const int step = e.repeat == Repeat::Daily ? 1 : e.repeat == Repeat::Weekly ? 7 : 14;
        qint64 k = 0;
        if (e.repeat == Repeat::Monthly) {
            const qint64 months = qint64(near.year() - firstDate.year()) * 12 + (near.month() - firstDate.month());
            k = std::max<qint64>(0, months - 1);
        } else {
            k = std::max<qint64>(0, firstDate.daysTo(near) / step - 1);
        }

        for (int guard = 0; guard < 4 * kMaxOccurrences && out.size() < limit; ++guard, ++k) {
            QDate date;
            if (e.repeat == Repeat::Monthly) {
                date = firstDate.addMonths(int(std::min<qint64>(k, 12 * 1000)));
                if (date.day() != firstDate.day()) continue;   // a month without that day
            } else {
                date = firstDate.addDays(k * step);
            }

            const qint64 s = QDateTime(date, at, zone).toMSecsSinceEpoch();
            if (e.untilMs > 0 && s > e.untilMs) break;
            if (s >= toMs) break;
            if (overlaps(s)) out.append(s);
        }
        return out;
    }

    /** @return Whether @p at is when one of @p e's occurrences starts. */
    inline bool isOccurrence(const EventInfo& e, qint64 at) {
        const QVector<qint64> found = occurrences(e, at, at + 1, 2);
        return std::find(found.cbegin(), found.cend(), at) != found.cend();
    }
}
