/**
 * @file ReflexSupport.h
 * @brief What the engine's three files share: the names its sealed columns go by, and small helpers.
 * @author SashexSRB
 *
 * Private to reflexes/.
 */
#pragma once

#include "src/model/Reflex.h"
#include "src/model/SearchText.h"
#include "src/model/User.h"
#include "src/utils/Clock.h"

#include <QDateTime>
#include <QDebug>
#include <QRunnable>
#include <QThreadPool>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>

#include <algorithm>
#include <deque>
#include <iterator>

namespace synapsys::controller::reflexes::detail {

    namespace rx = synapsys::model::reflex;

    /** @brief The FieldCipher columns a reflex's words are sealed under. */
    inline constexpr const char* kSealColumn = "reflex";
    inline constexpr const char* kPersonaColumn = "reflex_persona";
    inline constexpr const char* kRowColumn = "reflex_row";
    inline constexpr const char* kValueColumn = "reflex_value";
    inline constexpr const char* kDecidedColumn = "reflex_decided";
    inline constexpr const char* kTagKeyColumn = "reflex_tag_key";

    /** @brief The server setting the key of tagOf() is kept under, sealed. */
    inline constexpr const char* kTagKeySetting = "reflex_tag_key";

    using synapsys::utils::nowMs;

    /** @return The reflex, for the audit log's details. */
    inline QJsonObject reflexDetail(uint64_t id, const QString& name) {
        return QJsonObject{ {"id", QString::number(id)}, {"name", name} };
    }

    /** @return A member's name as values show it: their display name, or their username. */
    inline QString shownName(const model::User& u) {
        return u.displayName().isEmpty() ? u.username() : u.displayName();
    }

    /** @brief The values naming one account, under a prefix such as "member". */
    inline void addPerson(rx::Values& values, const QString& prefix, uint64_t id, const QString& username, const QString& display) {
        const QString name = display.isEmpty() ? username : display;
        values.insert(prefix + QStringLiteral(".mention"), rx::Value{ name, id ? QStringLiteral("<@%1>").arg(id) : QString(), {}, {}, {} });
        values.insert(prefix + QStringLiteral(".name"), rx::Value{ name, {}, {}, {}, {} });
        values.insert(prefix + QStringLiteral(".username"), rx::Value{ username, {}, {}, {}, {} });
    }

    /** @return A message's words for a quote: one line, without the marks that format it or anything that changes how it reads. */
    inline QString quoteOf(const QString& plain) {
        static const QRegularExpression lineMarks(QStringLiteral("(^|\\n)[ \\t]*(#{1,6}|>|[-*+]|[0-9]{1,9}[.)])[ \\t]+"));
        static const QRegularExpression emphasis(QStringLiteral("\\*{1,3}|_{2,3}|~~|\\|\\||`+"));
        QString words = model::search::searchable(plain).text;
        words.replace(lineMarks, QStringLiteral("\\1"));
        words.remove(emphasis);
        QString shown;
        shown.reserve(words.size());
        for (const char32_t c : words.toUcs4()) {
            const auto category = QChar::category(c);
            if (category == QChar::Other_Format) continue;
            if (category == QChar::Other_Control || category == QChar::Separator_Line || category == QChar::Separator_Paragraph) shown += QLatin1Char(' ');
            else shown += QString::fromUcs4(&c, 1);
        }
        words = shown.simplified();
        if (words.size() > rx::kMaxQuote) words = words.left(rx::kMaxQuote - 1) + QChar(0x2026);
        return words;
    }

    /**
     * @brief Starts a task on the engine's threads, and keeps whatever it throws in it: a database that fails for a
     *        moment fails that task, and is said so in the log, but never ends the server.
     */
    template <typename Task>
    void startGuarded(QThreadPool& pool, const char* what, Task task) {
        pool.start(QRunnable::create([what, task = std::move(task)]() mutable {
            try {
                task();
            } catch (const std::exception& e) {
                qWarning() << "A reflex task failed:" << what << e.what();
            } catch (...) {
                qWarning() << "A reflex task failed:" << what;
            }
        }));
    }

    /** @return The id an entry of a saved value is kept under: the value's and the member's, mixed. */
    inline uint64_t entryRowId(uint64_t value, uint64_t member) {
        return value ^ (member * 0x9E3779B97F4A7C15ULL) ^ 0x5bd1e995ULL;
    }

    /** @return A run's position as the path kept with it: the index in each list, and each If's branch. */
    inline QJsonArray pathOf(const QVector<int>& position) {
        QJsonArray out;
        for (int i : position) out.append(i);
        return out;
    }

    /** @return Seconds until the oldest of @p limit times leaves a window of @p windowMs, those out of it dropped first; 0 while there is room. */
    inline int windowWait(std::deque<qint64>& times, qint64 now, qint64 windowMs, int limit) {
        while (!times.empty() && now - times.front() >= windowMs) times.pop_front();
        return static_cast<int>(times.size()) >= limit ? static_cast<int>((windowMs - (now - times.front()) + 999) / 1000) : 0;
    }

    /** @return Whether a window's times all left it, so it holds nothing back. */
    inline bool windowIdle(const std::deque<qint64>& times, qint64 now, qint64 windowMs) {
        return times.empty() || now - times.back() >= windowMs;
    }

    /** @brief Erases the entries @p stale names, looked through only once @p map has doubled since (and passed @p floor). */
    template <typename Map, typename Stale>
    void forgetStale(Map& map, int& kept, int floor, Stale stale) {
        if (map.size() <= std::max(floor, 2 * kept)) return;
        for (auto it = map.begin(); it != map.end();) it = stale(*it) ? map.erase(it) : std::next(it);
        kept = static_cast<int>(map.size());
    }
}
