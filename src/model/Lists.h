/**
 * @file Lists.h
 * @brief List channels: items in columns, with labels, assignees, due dates, votes, checklists and comments.
 * @author SashexSRB
 *
 * A list channel holds items, each in one of the list's columns and in an
 * order within it. An item's title is sealed under the channel's key, and
 * apart from it its description and its checklist's words, which only an
 * opened item needs. What the board sorts and counts by stays readable to the
 * server: the column, the label's id, who it is assigned to, when it is due,
 * which checklist entries are done, and who voted for it.
 *
 * The columns and labels are the list's own, set by whoever manages its
 * channels; their names and colours are sealed, and the server knows them by
 * id. A list never set up has the four columns every list starts with.
 *
 * An item's comments are a thread of the list's, made with the first one.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include <QDate>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <optional>

namespace synapsys::model::lists {

    /** @brief The most items a list holds, columns and labels it has, and entries an item's checklist has. */
    inline constexpr int kMaxItems = 500;
    inline constexpr int kMaxColumns = 12;
    inline constexpr int kMaxLabels = 20;
    inline constexpr int kMaxChecklist = 30;

    inline constexpr int kMaxTitleChars = 200;
    inline constexpr int kMaxBodyChars = 4000;
    inline constexpr int kMaxChecklistChars = 200;
    inline constexpr int kMaxNameChars = 40;
    inline constexpr int kMaxIdChars = 16;

    /** @brief Sealed text, in UTF-16 units: room for each at its longest. */
    inline constexpr int kMaxSealedTitleChars = 1024;
    inline constexpr int kMaxSealedContentChars = 64 * 1024;
    inline constexpr int kMaxSealedSettingsChars = 16 * 1024;

    /** @brief How many colours a column or a label picks from; see colourOf(). */
    inline constexpr int kColours = 8;

    /** @brief How an item repeats: when it reaches the last column, its next copy starts in the first, due again. */
    enum Repeat { NoRepeat = 0, Daily = 1, Weekly = 2, Fortnightly = 3, Monthly = 4, Yearly = 5 };
    inline constexpr int kRepeats = 6;

    /**
     * @return When the next copy of an item due on @p due is due: one step on, then as many more as it takes to
     *         be after @p today, so one done late does not come back overdue. Empty for no due date or no repeat.
     */
    inline QString nextDue(const QString& due, int repeat, const QDate& today) {
        QDate d = QDate::fromString(due, Qt::ISODate);
        if (!d.isValid() || repeat <= NoRepeat || repeat >= kRepeats) return {};

        auto step = [repeat](const QDate& from) {
            switch (repeat) {
                case Daily:       return from.addDays(1);
                case Weekly:      return from.addDays(7);
                case Fortnightly: return from.addDays(14);
                case Monthly:     return from.addMonths(1);
                default:          return from.addYears(1);
            }
        };
        d = step(d);
        for (int i = 0; d <= today && i < 40000; ++i) d = step(d);
        return d.isValid() ? d.toString(Qt::ISODate) : QString();
    }

    /** @brief The most templates a server keeps beside the built-in ones, and sample items one holds. */
    inline constexpr int kMaxTemplates = 20;
    inline constexpr int kMaxTemplateItems = 20;
    inline constexpr int kMaxTemplateChars = 16 * 1024;

    /**
     * @return A template's content, checked and written again compactly: a name, 1 to kMaxColumns columns and up
     *         to kMaxLabels labels (each a name and a colour), and up to kMaxTemplateItems sample items (a title,
     *         the column and label they are in by place, and a checklist). Nothing for anything else.
     *
     * Templates belong to the whole server, not to a list: the server reads them, so they are kept apart from
     * any list's sealed words.
     */
    inline std::optional<QJsonObject> templateFrom(const QJsonObject& o) {
        auto entries = [](const QJsonValue& v, int min, int max) -> std::optional<QJsonArray> {
            if (!v.isArray() || v.toArray().size() < min || v.toArray().size() > max) return std::nullopt;
            QJsonArray out;
            for (const QJsonValue& item : v.toArray()) {
                const QJsonObject e = item.toObject();
                const QString name = e["name"].toString().simplified();
                const int colour = e["colour"].toInt(-1);
                if (name.isEmpty() || name.size() > kMaxNameChars || colour < 0 || colour >= kColours) return std::nullopt;
                out.append(QJsonObject{ {"name", name}, {"colour", colour} });
            }
            return out;
        };

        const QString name = o["name"].toString().simplified();
        const auto columns = entries(o["columns"], 1, kMaxColumns);
        const auto labels = entries(o["labels"], 0, kMaxLabels);
        if (name.isEmpty() || name.size() > kMaxNameChars || !columns || !labels || !o["items"].isArray()
            || o["items"].toArray().size() > kMaxTemplateItems)
            return std::nullopt;

        QJsonArray items;
        for (const QJsonValue& v : o["items"].toArray()) {
            const QJsonObject i = v.toObject();
            const QString title = i["title"].toString().simplified();
            const int column = i["column"].toInt(-1);
            const int label = i["label"].toInt(-1);
            if (title.isEmpty() || title.size() > kMaxTitleChars || column < 0 || column >= columns->size()
                || label < -1 || label >= labels->size() || !i["checklist"].isArray() || i["checklist"].toArray().size() > kMaxChecklist)
                return std::nullopt;

            QJsonArray checklist;
            for (const QJsonValue& c : i["checklist"].toArray()) {
                const QString entry = c.toString().simplified();
                if (entry.isEmpty() || entry.size() > kMaxChecklistChars) return std::nullopt;
                checklist.append(entry);
            }
            items.append(QJsonObject{ {"title", title}, {"column", column}, {"label", label}, {"checklist", checklist} });
        }
        return QJsonObject{ {"name", name}, {"columns", *columns}, {"labels", *labels}, {"items", items} };
    }

    /** @brief The most changes an item's activity keeps, newest first. */
    inline constexpr int kMaxActivity = 40;

    /** @brief The columns a list has until it is set up otherwise. */
    inline const QStringList& defaultColumnIds() {
        static const QStringList ids = { QStringLiteral("ideas"), QStringLiteral("planned"), QStringLiteral("progress"),
                                         QStringLiteral("done") };
        return ids;
    }

    /** @return The colour a default column has, by its place. */
    inline int defaultColumnColour(int place) {
        static const int colours[] = { 0, 1, 2, 3 };
        return colours[std::clamp(place, 0, 3)];
    }

    /** @return The colour @p index names: grey, blue, amber, green, red, violet, teal, orange. */
    inline QString colourOf(int index) {
        static const char* colours[kColours] = { "#a0a4ac", "#2f6fd6", "#faa61a", "#3ba55d",
                                                 "#d64545", "#6b4fbb", "#0f9488", "#e06c1f" };
        return QString::fromLatin1(colours[std::clamp(index, 0, kColours - 1)]);
    }

    /** @return Whether @p id is a column's or a label's id: lower-case letters and digits, short. */
    inline bool isId(const QString& id) {
        if (id.isEmpty() || id.size() > kMaxIdChars) return false;
        for (const QChar c : id)
            if (!((c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))))
                return false;
        return true;
    }

    /** @return The ids in @p value, if it is a list of distinct ones, @p min to @p max of them; nothing for anything else. */
    inline std::optional<QStringList> idsFrom(const QJsonValue& value, int min, int max) {
        if (!value.isArray()) return std::nullopt;
        const QJsonArray list = value.toArray();
        if (list.size() < min || list.size() > max) return std::nullopt;

        QStringList ids;
        for (const QJsonValue& v : list) {
            const QString id = v.toString();
            if (!v.isString() || !isId(id) || ids.contains(id)) return std::nullopt;
            ids << id;
        }
        return ids;
    }

    /** @return Whether @p due is a due date as items carry one: yyyy-MM-dd, a real day; or empty for none. */
    inline bool isDue(const QString& due) {
        return due.isEmpty() || (due.size() == 10 && QDate::fromString(due, Qt::ISODate).isValid());
    }

    /** @brief A list's columns and labels, as its sealed settings say them. */
    struct SettingsText {
        struct Entry {
            QString id;
            QString name;
            int colour = 0;
        };
        QVector<Entry> columns;
        QVector<Entry> labels;

        QJsonObject toJson() const {
            auto list = [](const QVector<Entry>& entries) {
                QJsonArray out;
                for (const Entry& e : entries) out.append(QJsonObject{ {"id", e.id}, {"name", e.name}, {"colour", e.colour} });
                return out;
            };
            return QJsonObject{ {"columns", list(columns)}, {"labels", list(labels)} };
        }

        /** @brief Read leniently: what does not fit is cut or left out. */
        static SettingsText fromJson(const QJsonObject& o) {
            auto read = [](const QJsonValue& v, int max) {
                QVector<Entry> out;
                QSet<QString> seen;
                for (const QJsonValue& item : v.toArray()) {
                    if (out.size() >= max) break;
                    const QJsonObject e = item.toObject();
                    const QString id = e["id"].toString();
                    const QString name = e["name"].toString().simplified().left(kMaxNameChars);
                    if (!isId(id) || name.isEmpty() || seen.contains(id)) continue;
                    seen.insert(id);
                    out.append({ id, name, std::clamp(e["colour"].toInt(), 0, kColours - 1) });
                }
                return out;
            };

            SettingsText s;
            s.columns = read(o["columns"], kMaxColumns);
            s.labels = read(o["labels"], kMaxLabels);
            return s;
        }

        /** @return The entry with @p id among @p entries; nothing for none. */
        static std::optional<Entry> find(const QVector<Entry>& entries, const QString& id) {
            for (const Entry& e : entries)
                if (e.id == id) return e;
            return std::nullopt;
        }
    };

    /**
     * @brief An item's words apart from its title, as they are sealed: its description, its checklist, and for one
     *        made from a message, which message, to go back to.
     */
    struct ItemText {
        QString body;
        QStringList checklist;
        QString sourceChannel;      ///< A channel's id; empty for an item not made from a message.
        QString sourceMessage;

        QJsonObject toJson() const {
            QJsonObject o{ {"body", body}, {"checklist", QJsonArray::fromStringList(checklist)} };
            if (!sourceChannel.isEmpty() && !sourceMessage.isEmpty())
                o["source"] = QJsonObject{ {"channel", sourceChannel}, {"message", sourceMessage} };
            return o;
        }

        static ItemText fromJson(const QJsonObject& o) {
            // Someone else's words: a source only as ids.
            const auto idOf = [](const QJsonValue& v) {
                const QString id = v.toString();
                bool ok = false;
                return id.size() <= 20 && id.toULongLong(&ok) > 0 && ok ? id : QString();
            };

            ItemText t;
            t.body = o["body"].toString().left(kMaxBodyChars);
            const QJsonObject source = o["source"].toObject();
            t.sourceChannel = idOf(source["channel"]);
            t.sourceMessage = idOf(source["message"]);
            if (t.sourceChannel.isEmpty() || t.sourceMessage.isEmpty()) {
                t.sourceChannel.clear();
                t.sourceMessage.clear();
            }
            for (const QJsonValue& v : o["checklist"].toArray()) {
                if (t.checklist.size() >= kMaxChecklist) break;
                t.checklist << v.toString().simplified().left(kMaxChecklistChars);
            }
            return t;
        }
    };

    /** @brief What the board knows of an item, as the server sends it. */
    struct ItemInfo {
        quint64 id = 0;
        QString column;
        int position = 0;           ///< Within its column, from 0.
        QString title;              ///< Sealed.
        QString label;              ///< A label's id; empty for none.
        quint64 assignee = 0;       ///< 0 for nobody.
        QString due;                ///< yyyy-MM-dd; empty for none.
        int repeat = NoRepeat;      ///< See Repeat; only with a due date.
        int votes = 0;
        bool voted = false;         ///< Whether the account it was sent to voted for it.
        QVector<bool> checks;       ///< Which checklist entries are done, in order.
        quint64 threadId = 0;       ///< Its comments; 0 before the first.
        int comments = 0;
        quint64 createdBy = 0;
        qint64 createdAtMs = 0;
        qint64 updatedAtMs = 0;

        /** @return How many checklist entries are done. */
        int done() const { return int(std::count(checks.begin(), checks.end(), true)); }

        QJsonObject toJson() const {
            QJsonArray checked;
            for (bool c : checks) checked.append(c);
            QJsonObject o{ {"id", QString::number(id)}, {"column", column}, {"position", position}, {"title", title},
                           {"votes", votes}, {"voted", voted}, {"checks", checked}, {"comments", comments},
                           {"createdBy", QString::number(createdBy)}, {"createdAt", QString::number(createdAtMs)},
                           {"updatedAt", QString::number(updatedAtMs)} };
            if (!label.isEmpty()) o["label"] = label;
            if (assignee != 0) o["assignee"] = QString::number(assignee);
            if (!due.isEmpty()) o["due"] = due;
            if (repeat != NoRepeat) o["repeat"] = repeat;
            if (threadId != 0) o["threadId"] = QString::number(threadId);
            return o;
        }

        static ItemInfo fromJson(const QJsonObject& o) {
            ItemInfo i;
            i.id = o["id"].toString().toULongLong();
            i.column = isId(o["column"].toString()) ? o["column"].toString() : QString();
            i.position = std::max(0, o["position"].toInt());
            i.title = o["title"].toString().left(kMaxSealedTitleChars);
            i.label = isId(o["label"].toString()) ? o["label"].toString() : QString();
            i.assignee = o["assignee"].toString().toULongLong();
            i.due = isDue(o["due"].toString()) ? o["due"].toString() : QString();
            i.repeat = std::clamp(o["repeat"].toInt(), int(NoRepeat), kRepeats - 1);
            i.votes = std::max(0, o["votes"].toInt());
            i.voted = o["voted"].toBool();
            for (const QJsonValue& v : o["checks"].toArray()) {
                if (i.checks.size() >= kMaxChecklist) break;
                i.checks.append(v.toBool());
            }
            i.threadId = o["threadId"].toString().toULongLong();
            i.comments = std::max(0, o["comments"].toInt());
            i.createdBy = o["createdBy"].toString().toULongLong();
            i.createdAtMs = o["createdAt"].toString().toLongLong();
            i.updatedAtMs = o["updatedAt"].toString().toLongLong();
            return i;
        }
    };

    /** @brief One change to an item, for its activity. */
    struct Activity {
        qint64 atMs = 0;
        quint64 by = 0;
        QString kind;     ///< created, moved, assigned, due, label, checked, unchecked, edited, repeat, repeated.
        QString from;     ///< For moved: the column it left.
        QString to;       ///< For moved: the column; assigned: the user, "0" for nobody; due: the date;
                          ///< label: its id; checked/unchecked: the entry's place; repeat: how, "0" for no
                          ///< longer; repeated: the next copy's due date.

        QJsonObject toJson() const {
            QJsonObject o{ {"at", QString::number(atMs)}, {"by", QString::number(by)}, {"kind", kind} };
            if (!from.isEmpty()) o["from"] = from;
            if (!to.isEmpty()) o["to"] = to;
            return o;
        }

        static Activity fromJson(const QJsonObject& o) {
            Activity a;
            a.atMs = o["at"].toString().toLongLong();
            a.by = o["by"].toString().toULongLong();
            a.kind = o["kind"].toString().left(16);
            a.from = o["from"].toString().left(32);
            a.to = o["to"].toString().left(32);
            return a;
        }
    };
}
