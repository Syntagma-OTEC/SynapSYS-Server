/**
 * @file Scheduling.h
 * @brief Availability polls: the half hours a poll asks about, who is free in which, and the best times.
 * @author SashexSRB
 *
 * Shared byte-for-byte between server and client.
 *
 * A poll asks about a few days, between two times of day, in the time zone of
 * whoever asked. The server works out the half hours once, when the poll is
 * made, and keeps them as runs of consecutive half hours; both sides then
 * number them the same way whatever their time zone data says. An answer is a
 * bitmap over those numbers: a bit set for each half hour its member is free.
 *
 * Its title is sealed under the channel's key; the half hours and who is free
 * in them are not, so the server can check them, count them and say who has
 * not answered.
 */

#pragma once

#include <QByteArray>
#include <QDate>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QTimeZone>
#include <QVector>

#include <algorithm>

namespace synapsys::model::scheduling {

    // --- Limits ---------------------------------------------------------------------

    /** @brief How long a slot is. */
    inline constexpr int kSlotMinutes = 30;
    inline constexpr qint64 kSlotMs = qint64(kSlotMinutes) * 60 * 1000;

    /** @brief The most days a poll asks about, and so the most slots it has. */
    inline constexpr int kMaxDays = 14;
    inline constexpr int kMaxSlots = kMaxDays * 24 * 60 / kSlotMinutes;

    /** @brief A title's length as typed, and sealed. */
    inline constexpr int kMaxTitleChars = 150;
    inline constexpr int kMaxSealedTitle = 1024;

    /** @brief The longest an answer's bitmap is, as base64. */
    inline constexpr int kMaxFreeChars = (kMaxSlots / 8 + 3) / 3 * 4 + 4;

    /** @brief How far ahead a poll may close. */
    inline constexpr qint64 kMaxOpenMs = 60ll * 24 * 3600 * 1000;

    /** @brief How long "Remind them" waits before it may be used again on the same poll. */
    inline constexpr qint64 kRemindEveryMs = 12ll * 3600 * 1000;

    /** @brief Earlier polls kept per channel, and best times kept and shown per poll. */
    inline constexpr int kMaxHistory = 5;
    inline constexpr int kBestShown = 3;

    /** @brief The most answers a poll's answer lists in full, and the most not-yet members it names. */
    inline constexpr int kMaxAnswersListed = 2000;
    inline constexpr int kMaxNotYetNamed = 50;

    // --- Slots ------------------------------------------------------------------------

    /** @brief Consecutive slots: the first one's start, and how many follow it with no gap. */
    struct Run {
        qint64 startMs = 0;
        int    count = 0;
    };

    /** @return How many slots @p runs hold. */
    inline int slotCount(const QVector<Run>& runs) {
        int n = 0;
        for (const Run& r : runs) n += r.count;
        return n;
    }

    /** @return When slot @p index starts; 0 for none. */
    inline qint64 slotStart(const QVector<Run>& runs, int index) {
        for (const Run& r : runs) {
            if (index < r.count) return r.startMs + qint64(index) * kSlotMs;
            index -= r.count;
        }
        return 0;
    }

    /**
     * @brief The slots of @p days days from @p firstDay, between two times of day, in @p zone.
     *
     * Each half hour from @p fromMinute up to @p toMinute on each day, as an
     * instant. A time a clock change skips is where the clock lands, and one
     * already counted is not counted twice, so the slots only ever go forward.
     */
    inline QVector<Run> runsFor(const QDate& firstDay, int days, int fromMinute, int toMinute, const QTimeZone& zone) {
        QVector<Run> runs;
        if (!firstDay.isValid() || !zone.isValid() || days < 1 || days > kMaxDays) return runs;
        if (fromMinute < 0 || toMinute > 24 * 60 || fromMinute >= toMinute) return runs;
        if (fromMinute % kSlotMinutes != 0 || toMinute % kSlotMinutes != 0) return runs;

        qint64 last = 0;
        for (int d = 0; d < days; ++d) {
            const QDate day = firstDay.addDays(d);
            for (int m = fromMinute; m < toMinute; m += kSlotMinutes) {
                const QDateTime at(day, QTime(m / 60, m % 60), zone);
                if (!at.isValid()) continue;
                const qint64 ms = at.toMSecsSinceEpoch();
                if (ms <= last) continue;

                if (!runs.isEmpty() && runs.last().startMs + qint64(runs.last().count) * kSlotMs == ms) ++runs.last().count;
                else runs.append({ ms, 1 });
                last = ms;
            }
        }
        return runs;
    }

    inline QJsonArray runsToJson(const QVector<Run>& runs) {
        QJsonArray out;
        for (const Run& r : runs) out.append(QJsonObject{ {"start", r.startMs}, {"slots", r.count} });
        return out;
    }

    /** @return The runs in @p a; empty when they are not runs: out of order, overlapping, or too many slots. */
    inline QVector<Run> runsFromJson(const QJsonArray& a) {
        // Before the year 2200: a start near the end of qint64 would wrap the end it is added to.
        static constexpr qint64 kLatestStartMs = 7258118400000ll;

        QVector<Run> runs;
        qint64 end = 0;
        qint64 total = 0;
        for (const QJsonValue& v : a) {
            const QJsonObject o = v.toObject();
            const Run r{ o["start"].toInteger(), o["slots"].toInt() };
            // Each run within the cap on its own, the total kept wide: a run
            // of two billion slots must not wrap the sum back under it.
            if (r.startMs <= 0 || r.startMs > kLatestStartMs || r.count < 1 || r.count > kMaxSlots || r.startMs < end) return {};
            total += r.count;
            if (total > kMaxSlots) return {};
            end = r.startMs + qint64(r.count) * kSlotMs;
            runs.append(r);
        }
        return runs;
    }

    // --- Answers ------------------------------------------------------------------------

    /** @return The bytes a bitmap over @p total slots takes. */
    inline int bitmapBytes(int total) { return (total + 7) / 8; }

    /** @return Whether slot @p index is set in @p bitmap: bit i % 8 of byte i / 8. */
    inline bool isSet(const QByteArray& bitmap, int index) {
        if (index < 0 || index / 8 >= bitmap.size()) return false;
        return (static_cast<unsigned char>(bitmap[index / 8]) >> (index % 8)) & 1;
    }

    inline void setBit(QByteArray& bitmap, int index, bool on) {
        if (index < 0 || index / 8 >= bitmap.size()) return;
        const unsigned char bit = static_cast<unsigned char>(1u << (index % 8));
        unsigned char byte = static_cast<unsigned char>(bitmap[index / 8]);
        byte = on ? (byte | bit) : (byte & static_cast<unsigned char>(~bit));
        bitmap[index / 8] = static_cast<char>(byte);
    }

    /**
     * @return The bitmap @p base64 holds for a poll of @p total slots; @p ok false when it is not one:
     *         not base64, the wrong length, or a bit set past the last slot.
     */
    inline QByteArray bitmapFrom(const QString& base64, int total, bool* ok) {
        *ok = false;
        if (base64.size() > kMaxFreeChars) return {};
        const auto decoded = QByteArray::fromBase64Encoding(base64.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.size() != bitmapBytes(total)) return {};
        if (total % 8 != 0 && !decoded.decoded.isEmpty()) {
            const unsigned char beyond = static_cast<unsigned char>(0xFFu << (total % 8));
            if (static_cast<unsigned char>(decoded.decoded.back()) & beyond) return {};
        }
        *ok = true;
        return decoded.decoded;
    }

    inline QString bitmapToString(const QByteArray& bitmap) { return QString::fromLatin1(bitmap.toBase64()); }

    // --- Best times -----------------------------------------------------------------------

    /** @brief A stretch of slots, and how many are free all through it. */
    struct Best {
        qint64 startMs = 0;
        qint64 endMs = 0;
        int    free = 0;
        int    first = 0;   ///< Its first slot.
        int    length = 0;  ///< How many slots.

        QJsonObject toJson() const { return QJsonObject{ {"start", startMs}, {"end", endMs}, {"free", free} }; }
        static Best fromJson(const QJsonObject& o) {
            Best b;
            b.startMs = o["start"].toInteger();
            b.endMs = o["end"].toInteger();
            b.free = std::max(0, o["free"].toInt());
            return b;
        }
    };

    /**
     * @brief The best stretches to meet, given how many are free in each slot.
     *
     * Every stretch where at least so many are free all through it, within
     * consecutive slots, is a candidate: most free first, then longest, then
     * soonest. An hour at least where one is possible. The best are picked
     * so that none overlap.
     *
     * @param runs The poll's slots.
     * @param counts How many are free in each slot.
     * @param shown How many to pick.
     */
    inline QVector<Best> bestTimes(const QVector<Run>& runs, const QVector<int>& counts, int shown = kBestShown) {
        QVector<Best> candidates;
        int base = 0;
        for (const Run& r : runs) {
            // Every count in the run, as a floor: the stretches never below it.
            QVector<int> floors;
            for (int i = 0; i < r.count; ++i) {
                const int c = counts.value(base + i);
                if (c > 0 && !floors.contains(c)) floors.append(c);
            }

            for (int floor : std::as_const(floors)) {
                int i = 0;
                while (i < r.count) {
                    if (counts.value(base + i) < floor) { ++i; continue; }

                    int j = i;
                    int least = counts.value(base + i);
                    while (j < r.count && counts.value(base + j) >= floor) least = std::min(least, counts.value(base + j++));

                    // Kept once, at the most it can say: everyone free all through it.
                    if (least == floor) {
                        Best b;
                        b.first = base + i;
                        b.length = j - i;
                        b.startMs = r.startMs + qint64(i) * kSlotMs;
                        b.endMs = r.startMs + qint64(j) * kSlotMs;
                        b.free = floor;
                        candidates.append(b);
                    }
                    i = j;
                }
            }
            base += r.count;
        }

        const bool anHourPossible = std::any_of(candidates.cbegin(), candidates.cend(), [](const Best& b) { return b.length >= 2; });
        if (anHourPossible)
            candidates.erase(std::remove_if(candidates.begin(), candidates.end(), [](const Best& b) { return b.length < 2; }),
                             candidates.end());

        std::sort(candidates.begin(), candidates.end(), [](const Best& a, const Best& b) {
            if (a.free != b.free) return a.free > b.free;
            if (a.length != b.length) return a.length > b.length;
            return a.startMs < b.startMs;
        });

        QVector<Best> picked;
        for (const Best& c : std::as_const(candidates)) {
            if (picked.size() >= shown) break;
            const bool overlaps = std::any_of(picked.cbegin(), picked.cend(), [&c](const Best& p) {
                return c.startMs < p.endMs && p.startMs < c.endMs;
            });
            if (!overlaps) picked.append(c);
        }
        return picked;
    }

    // --- Polls ----------------------------------------------------------------------------

    /** @brief A poll as the server keeps it. */
    struct PollInfo {
        quint64 id = 0;
        quint64 channelId = 0;
        QString title;              ///< Sealed.
        QString zone;               ///< Where its days were counted.
        QVector<Run> runs;
        qint64  closesAtMs = 0;     ///< 0 for when it is closed by hand.
        bool    closed = false;
        quint64 createdBy = 0;
        qint64  createdAtMs = 0;
        qint64  remindedAtMs = 0;   ///< When "Remind them" was last used; 0 for never.

        /** @return Whether it takes answers at @p nowMs. */
        bool open(qint64 nowMs) const { return !closed && (closesAtMs == 0 || nowMs < closesAtMs); }

        QJsonObject toJson() const {
            QJsonObject o{ {"id", QString::number(id)}, {"channelId", QString::number(channelId)}, {"title", title},
                           {"zone", zone}, {"runs", runsToJson(runs)}, {"closed", closed},
                           {"createdBy", QString::number(createdBy)}, {"createdAt", createdAtMs} };
            if (closesAtMs > 0) o["closesAt"] = closesAtMs;
            if (remindedAtMs > 0) o["remindedAt"] = remindedAtMs;
            return o;
        }

        static PollInfo fromJson(const QJsonObject& o) {
            PollInfo p;
            p.id = o["id"].toString().toULongLong();
            p.channelId = o["channelId"].toString().toULongLong();
            p.title = o["title"].toString().left(kMaxSealedTitle);
            p.zone = o["zone"].toString().left(64);
            p.runs = runsFromJson(o["runs"].toArray());
            p.closesAtMs = std::max<qint64>(0, o["closesAt"].toInteger());
            p.closed = o["closed"].toBool();
            p.createdBy = o["createdBy"].toString().toULongLong();
            p.createdAtMs = o["createdAt"].toInteger();
            p.remindedAtMs = std::max<qint64>(0, o["remindedAt"].toInteger());
            return p;
        }
    };

    /** @brief An earlier poll, as its channel remembers it: what it asked, how many answered, and its best times. */
    struct PastPoll {
        quint64 id = 0;
        QString title;              ///< Sealed.
        qint64  createdAtMs = 0;
        int     answered = 0;
        QVector<Best> best;

        QJsonObject toJson() const {
            QJsonArray b;
            for (const Best& x : best) b.append(x.toJson());
            return QJsonObject{ {"id", QString::number(id)}, {"title", title}, {"createdAt", createdAtMs},
                                {"answered", answered}, {"best", b} };
        }

        static PastPoll fromJson(const QJsonObject& o) {
            PastPoll p;
            p.id = o["id"].toString().toULongLong();
            p.title = o["title"].toString().left(kMaxSealedTitle);
            p.createdAtMs = o["createdAt"].toInteger();
            p.answered = std::max(0, o["answered"].toInt());
            for (const QJsonValue& v : o["best"].toArray()) {
                if (p.best.size() == kBestShown) break;
                p.best.append(Best::fromJson(v.toObject()));
            }
            return p;
        }
    };
}
