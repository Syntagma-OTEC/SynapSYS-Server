/**
 * @file ReflexSchedule.h
 * @brief When a scheduled reflex runs next, in its own time zone.
 * @author SashexSRB
 */
#pragma once

#include "../../model/Reflex.h"

#include <QDateTime>
#include <QTimeZone>

#include <optional>

namespace synapsys::controller::reflexes {

    /**
     * @return The first run strictly after @p afterMs, in milliseconds since the epoch; nullopt when there is
     *         none (a single run already past, or a time zone there isn't).
     *
     * A time that a clock change skips runs at the first moment after it; one that comes twice runs once.
     * A day of the month a month doesn't have runs on its last day.
     */
    inline std::optional<qint64> nextRun(const model::reflex::Schedule& s, qint64 afterMs) {
        const QTimeZone zone(s.zone.toUtf8());
        if (!zone.isValid()) return std::nullopt;

        const QDateTime after = QDateTime::fromMSecsSinceEpoch(afterMs, zone);
        const QTime time(s.minute / 60, s.minute % 60);
        const auto at = [&](const QDate& day) { return QDateTime(day, time, zone).toMSecsSinceEpoch(); };

        if (s.every == QLatin1String("once")) {
            const qint64 when = at(QDate::fromString(s.date, Qt::ISODate));
            return when > afterMs ? std::optional<qint64>(when) : std::nullopt;
        }

        // Day by day from the one it is now: at most a year and a bit to find one.
        QDate day = after.date();
        for (int i = 0; i < 400; ++i, day = day.addDays(1)) {
            bool fits = s.every == QLatin1String("day");
            if (s.every == QLatin1String("weekdays")) fits = s.weekdays.contains(day.dayOfWeek());
            if (s.every == QLatin1String("month")) fits = day.day() == std::min(s.day, day.daysInMonth());
            if (!fits) continue;
            const qint64 when = at(day);
            if (when > afterMs) return when;
        }
        return std::nullopt;
    }
}
