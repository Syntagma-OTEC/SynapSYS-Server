/**
 * @file RoleMenu.h
 * @brief A Roles channel's page: groups of roles members pick for themselves.
 * @author SashexSRB
 *
 * A Roles channel holds no messages. It is a page of groups, each a set of
 * self-assignable roles with a rule for how many a member may hold: one
 * (a new pick replaces the old one), any number, or up to a limit. Every
 * pick is a change to the member's roles, checked by the server as one;
 * this file only says what a page is and reads one from what was sent.
 */
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <cmath>
#include <functional>
#include <optional>

namespace synapsys::model {

    namespace rolemenu {
        /** @brief Most groups on one page. */
        inline constexpr int kMaxGroups = 20;

        /** @brief Most roles on one page, all groups together. */
        inline constexpr int kMaxRoles = 100;

        /** @brief Longest group name, in characters. */
        inline constexpr int kMaxGroupName = 64;

        /** @brief Longest heading of a page, in characters; empty for the app's own. */
        inline constexpr int kMaxTitle = 64;

        /** @brief Longest text above the groups, in characters. */
        inline constexpr int kMaxDescription = 300;

        /** @brief Longest line under a role on its tile, in characters. */
        inline constexpr int kMaxAbout = 100;

        /** @brief How many of a group's roles a member may hold. */
        enum class Mode { One, Many, UpTo };

        inline QString modeKey(Mode m) {
            switch (m) {
                case Mode::One:  return QStringLiteral("one");
                case Mode::Many: return QStringLiteral("many");
                case Mode::UpTo: return QStringLiteral("upto");
            }
            return QStringLiteral("many");
        }

        inline std::optional<Mode> modeFromKey(const QString& key) {
            for (Mode m : { Mode::One, Mode::Many, Mode::UpTo })
                if (modeKey(m) == key) return m;
            return std::nullopt;
        }
    }

    /**
     * @struct RoleMenu
     * @brief One Roles channel's page.
     */
    struct RoleMenu {
        /** @brief One role on the page, with the line its tile shows under its name. */
        struct Entry {
            quint64 roleId = 0;
            QString about;
        };

        /** @brief One group: a name, how many may be held, and its roles in order. */
        struct Group {
            QString name;
            rolemenu::Mode mode = rolemenu::Mode::Many;
            int max = 0;                ///< For UpTo: 2 to the number of its roles. 0 otherwise.
            QVector<Entry> roles;
        };

        QString title;          ///< Its heading; empty for the app's own, "Pick your roles".
        QString description;
        QVector<Group> groups;

        /** @return Which group a role is in, or -1. */
        int groupOf(quint64 roleId) const {
            for (int g = 0; g < groups.size(); ++g)
                for (const Entry& e : groups.at(g).roles)
                    if (e.roleId == roleId) return g;
            return -1;
        }

        /** @return Every role on the page, in order. */
        QVector<quint64> roleIds() const {
            QVector<quint64> ids;
            for (const Group& g : groups)
                for (const Entry& e : g.roles) ids.append(e.roleId);
            return ids;
        }

        /** @return How many of its roles a member may hold in group @p g; 0 for any number. */
        int limitOf(int g) const {
            const Group& group = groups.at(g);
            if (group.mode == rolemenu::Mode::One) return 1;
            if (group.mode == rolemenu::Mode::UpTo) return group.max;
            return 0;
        }

        /** @brief The page for transport; ids as decimal strings. */
        QJsonObject toJson() const {
            QJsonArray list;
            for (const Group& g : groups) {
                QJsonArray roles;
                for (const Entry& e : g.roles) {
                    QJsonObject r{ {"id", QString::number(e.roleId)} };
                    if (!e.about.isEmpty()) r["about"] = e.about;
                    roles.append(r);
                }
                QJsonObject o{ {"name", g.name}, {"mode", rolemenu::modeKey(g.mode)}, {"roles", roles} };
                if (g.mode == rolemenu::Mode::UpTo) o["max"] = g.max;
                list.append(o);
            }
            QJsonObject page{ {"description", description}, {"groups", list} };
            if (!title.isEmpty()) page["title"] = title;
            return page;
        }

        /**
         * @brief Reads a page as a manager sent it.
         *
         * Only its shape: names, lengths, counts, modes and that each role
         * is named once. Whether a role exists and may be picked is the
         * caller's to check, against the roles there are now.
         *
         * @param o The JSON.
         * @param error Set to the reason when it is not a page.
         * @return The page; empty and @p error set when refused.
         */
        static RoleMenu fromJson(const QJsonObject& o, QString& error, const std::function<QString(QString)>& clean) {
            RoleMenu menu;
            error.clear();
            const auto refuse = [&](const char* code) {
                error = QString::fromLatin1(code);
                return RoleMenu{};
            };

            if (!o.value("description").isString() || !o.value("groups").isArray()) return refuse("INVALID_FORMAT");
            if (o.contains("title") && !o.value("title").isString()) return refuse("INVALID_FORMAT");
            menu.title = clean(o.value("title").toString());
            if (menu.title.size() > rolemenu::kMaxTitle) return refuse("TITLE_TOO_LONG");
            menu.description = clean(o.value("description").toString());
            if (menu.description.size() > rolemenu::kMaxDescription) return refuse("DESCRIPTION_TOO_LONG");

            const QJsonArray groups = o.value("groups").toArray();
            if (groups.size() > rolemenu::kMaxGroups) return refuse("TOO_MANY_GROUPS");

            QSet<quint64> seen;
            for (const QJsonValue& gv : groups) {
                if (!gv.isObject()) return refuse("INVALID_FORMAT");
                const QJsonObject go = gv.toObject();
                for (auto it = go.constBegin(); it != go.constEnd(); ++it)
                    if (it.key() != QLatin1String("name") && it.key() != QLatin1String("mode") && it.key() != QLatin1String("max")
                        && it.key() != QLatin1String("roles"))
                        return refuse("INVALID_FORMAT");

                Group g;
                if (!go.value("name").isString() || !go.value("roles").isArray()) return refuse("INVALID_FORMAT");
                g.name = clean(go.value("name").toString());
                if (g.name.isEmpty() || g.name.size() > rolemenu::kMaxGroupName) return refuse("INVALID_GROUP_NAME");

                const auto mode = rolemenu::modeFromKey(go.value("mode").toString());
                if (!mode) return refuse("INVALID_MODE");
                g.mode = *mode;

                for (const QJsonValue& rv : go.value("roles").toArray()) {
                    if (!rv.isObject()) return refuse("INVALID_FORMAT");
                    const QJsonObject ro = rv.toObject();
                    if (!ro.value("id").isString() || (ro.contains("about") && !ro.value("about").isString()))
                        return refuse("INVALID_FORMAT");
                    bool ok = false;
                    Entry e;
                    e.roleId = ro.value("id").toString().toULongLong(&ok);
                    if (!ok || e.roleId == 0) return refuse("INVALID_FORMAT");
                    if (seen.contains(e.roleId)) return refuse("ROLE_TWICE");
                    seen.insert(e.roleId);
                    e.about = clean(ro.value("about").toString());
                    if (e.about.size() > rolemenu::kMaxAbout) return refuse("ABOUT_TOO_LONG");
                    g.roles.append(e);
                }
                if (seen.size() > rolemenu::kMaxRoles) return refuse("TOO_MANY_PAGE_ROLES");

                // Up to N means fewer than all of them, and more than one: otherwise it is one of the others.
                if (g.mode == rolemenu::Mode::UpTo) {
                    const QJsonValue max = go.value("max");
                    if (!max.isDouble() || max.toDouble() != std::floor(max.toDouble())) return refuse("INVALID_MODE");
                    g.max = max.toInt();
                    if (g.max < 2 || g.max > rolemenu::kMaxRoles) return refuse("INVALID_MODE");
                } else if (go.contains("max")) {
                    return refuse("INVALID_MODE");
                }
                menu.groups.append(g);
            }
            return menu;
        }
    };
}
