/**
 * @file Template.h
 * @brief A server template to import: roles, categories, channels and who may do what in them.
 * @author SashexSRB
 *
 * The owner can start a server, or add to one, from a template made in
 * another app. The client reads that app's JSON, shows what it would bring,
 * and turns what the owner keeps into a Plan in SynapSYS's own terms. The
 * server checks the plan as strictly as anything else a client sends and
 * applies it in one go; the other app's format never reaches it.
 *
 * Nothing in a plan has an id yet, so roles, categories and channels are
 * named by short references ("r3", "k1", "c12") and the overwrites point at
 * those. The server answers with the id each reference was given.
 *
 * Kept byte-identical between the server and the client.
 */

#pragma once

#include "ChannelType.h"
#include "Role.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QVector>

#include <optional>

namespace synapsys::model::tmpl {

    /** @brief Most roles one plan brings. The server's own total is model::kMaxRoles. */
    inline constexpr int kMaxPlanRoles = kMaxRoles;

    /** @brief Most categories and channels one plan brings, together. */
    inline constexpr int kMaxPlanItems = 500;

    /** @brief Most overwrites one plan sets, on all of its categories and channels together. */
    inline constexpr int kMaxPlanOverwrites = 5000;

    /** @brief Longest name a template, a category or a channel has. */
    inline constexpr int kMaxNameChars = 100;

    /** @brief Longest reference. */
    inline constexpr int kMaxRefChars = 12;

    /** @brief Most categories a server may have once a plan is applied. */
    inline constexpr int kMaxServerCategories = 500;

    /** @brief Most channels a server may have once a plan is applied. */
    inline constexpr int kMaxServerChannels = 2000;

    /** @return What an overwrite names instead of a role reference to mean @everyone. */
    inline QString everyoneRef() { return QStringLiteral("everyone"); }

    /** @brief What happens to what the server has already. */
    enum class Mode : quint8 {
        Add,     ///< Everything stays; the plan's go alongside.
        Replace, ///< The categories and channels go, once the plan's are made; only while none holds anything.
    };

    /** @brief What a category or channel says about one of the plan's roles, or @everyone. */
    struct PlanOverwrite {
        QString role;       ///< A role's reference, or everyoneRef().
        quint64 allow = 0;  ///< Channel permissions granted.
        quint64 deny = 0;   ///< Channel permissions taken away.
        bool required = false; ///< Members must hold the role to have any permission there; never @everyone.
    };

    /** @brief A role to make. */
    struct PlanRole {
        QString ref;
        QString name;
        quint32 color = 0;         ///< 0xRRGGBB, 0 for the theme's own.
        bool hoist = false;
        bool mentionable = false;
        quint64 permissions = 0;
        bool divider = false;      ///< A divider: no colour, flags or permissions, and no overwrite names it.
    };

    /** @brief A category to make. */
    struct PlanCategory {
        QString ref;
        QString name;
        QVector<PlanOverwrite> overwrites;
    };

    /**
     * @brief A channel to make, in one of the plan's categories.
     *
     * Synced with its category, or holding exactly the overwrites listed as
     * a set of its own: none listed then means none apply there.
     */
    struct PlanChannel {
        QString ref;
        QString category;          ///< The category's reference.
        QString name;
        ChannelType type = ChannelType::Text;
        QVector<PlanOverwrite> overwrites;
        bool synced = true;        ///< Follows its category's overwrites; then it lists none.
    };

    /** @brief Everything one import makes, in the order it is shown. */
    struct Plan {
        QString name;                        ///< The template's name, for the audit log.
        Mode mode = Mode::Add;
        std::optional<quint64> everyone;     ///< @everyone's permissions from now on; nothing leaves them.
        QVector<PlanRole> roles;             ///< Lowest first.
        QVector<PlanCategory> categories;    ///< Top to bottom.
        QVector<PlanChannel> channels;       ///< Top to bottom within each category.

        /** @return How many overwrites the plan sets. */
        int overwriteCount() const {
            int n = 0;
            for (const PlanCategory& c : categories) n += c.overwrites.size();
            for (const PlanChannel& c : channels) n += c.overwrites.size();
            return n;
        }

        /** @brief Serialises the plan; bitmasks as decimal strings, since JSON numbers lose 64 bits. */
        QJsonObject toJson() const {
            const auto overwritesJson = [](const QVector<PlanOverwrite>& list) {
                QJsonArray out;
                for (const PlanOverwrite& w : list) {
                    QJsonObject o{ {"role", w.role}, {"allow", QString::number(w.allow)}, {"deny", QString::number(w.deny)} };
                    if (w.required) o["required"] = true;
                    out.append(o);
                }
                return out;
            };

            QJsonArray roleList;
            for (const PlanRole& r : roles) {
                QJsonObject role{ {"ref", r.ref}, {"name", r.name}, {"color", static_cast<qint64>(r.color)},
                                  {"hoist", r.hoist}, {"mentionable", r.mentionable},
                                  {"permissions", QString::number(r.permissions)} };
                if (r.divider) role["divider"] = true;
                roleList.append(role);
            }

            QJsonArray categoryList;
            for (const PlanCategory& c : categories)
                categoryList.append(QJsonObject{ {"ref", c.ref}, {"name", c.name}, {"overwrites", overwritesJson(c.overwrites)} });

            QJsonArray channelList;
            for (const PlanChannel& c : channels)
                channelList.append(QJsonObject{ {"ref", c.ref}, {"category", c.category}, {"name", c.name},
                                                {"type", channelTypeKey(c.type)}, {"synced", c.synced},
                                                {"overwrites", overwritesJson(c.overwrites)} });

            QJsonObject o{ {"name", name}, {"mode", mode == Mode::Replace ? QStringLiteral("replace") : QStringLiteral("add")},
                           {"roles", roleList}, {"categories", categoryList}, {"channels", channelList} };
            if (everyone) o["everyone"] = QString::number(*everyone);
            return o;
        }

        /**
         * @brief Reads a plan, refusing anything malformed, oversized or self-contradictory.
         *
         * Checks everything that needs no knowledge of the server: shapes and
         * types, counts and lengths, references that are well-formed, unique
         * and lead somewhere, permissions within what each place may carry,
         * and at most one Rules channel. Whether the names are free and the
         * server has room is the server's to check.
         *
         * @param o The JSON.
         * @return The plan, or nothing.
         */
        static std::optional<Plan> fromJson(const QJsonObject& o) {
            Plan plan;
            QSet<QString> refs;
            QSet<QString> roleRefs;
            QSet<QString> categoryRefs;

            const auto isRef = [](const QJsonValue& v) {
                if (!v.isString()) return false;
                const QString s = v.toString();
                if (s.isEmpty() || s.size() > kMaxRefChars || s == everyoneRef()) return false;
                for (const QChar c : s)
                    if (!((c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))))
                        return false;
                return true;
            };

            // A decimal string, as toJson writes bitmasks.
            const auto bitsOf = [](const QJsonValue& v, quint64& out) {
                if (!v.isString()) return false;
                const QString s = v.toString();
                if (s.isEmpty() || s.size() > 20) return false;
                for (const QChar c : s)
                    if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
                bool ok = false;
                out = s.toULongLong(&ok);
                return ok;
            };

            const auto nameOf = [](const QJsonValue& v, int max, QString& out) {
                if (!v.isString()) return false;
                out = v.toString();
                return !out.trimmed().isEmpty() && out.size() <= max;
            };

            int overwrites = 0;
            const auto overwritesOf = [&](const QJsonValue& v, QVector<PlanOverwrite>& out) {
                if (!v.isArray()) return false;
                const QJsonArray list = v.toArray();
                overwrites += list.size();
                if (overwrites > kMaxPlanOverwrites) return false;

                QSet<QString> named;
                for (const QJsonValue& e : list) {
                    if (!e.isObject()) return false;
                    const QJsonObject w = e.toObject();
                    PlanOverwrite pw;
                    pw.role = w["role"].toString();
                    if (!w["role"].isString() || (pw.role != everyoneRef() && !roleRefs.contains(pw.role)) || named.contains(pw.role))
                        return false;
                    if (!bitsOf(w["allow"], pw.allow) || !bitsOf(w["deny"], pw.deny)) return false;
                    if (w.contains("required") && (!w["required"].isBool() || pw.role == everyoneRef())) return false;
                    pw.required = w["required"].toBool();

                    // Only what an overwrite can say, never both ways at once, and something.
                    if ((pw.allow | pw.deny) & ~kChannelPermissions) return false;
                    if ((pw.allow & pw.deny) != 0 || ((pw.allow | pw.deny) == 0 && !pw.required)) return false;

                    named.insert(pw.role);
                    out.append(pw);
                }
                return true;
            };

            if (!o["name"].isString() || o["name"].toString().size() > kMaxNameChars) return std::nullopt;
            plan.name = o["name"].toString();

            const QString mode = o["mode"].toString();
            if (mode == QLatin1String("add")) plan.mode = Mode::Add;
            else if (mode == QLatin1String("replace")) plan.mode = Mode::Replace;
            else return std::nullopt;

            if (o.contains("everyone")) {
                quint64 bits = 0;
                if (!bitsOf(o["everyone"], bits) || (bits & ~kAllPermissions) || (bits & kNeverOnEveryone)) return std::nullopt;
                plan.everyone = bits;
            }

            if (!o["roles"].isArray() || !o["categories"].isArray() || !o["channels"].isArray()) return std::nullopt;
            const QJsonArray roleList = o["roles"].toArray();
            const QJsonArray categoryList = o["categories"].toArray();
            const QJsonArray channelList = o["channels"].toArray();
            if (roleList.size() > kMaxPlanRoles || categoryList.size() + channelList.size() > kMaxPlanItems) return std::nullopt;

            for (const QJsonValue& v : roleList) {
                if (!v.isObject()) return std::nullopt;
                const QJsonObject r = v.toObject();
                PlanRole role;
                if (!isRef(r["ref"]) || refs.contains(r["ref"].toString())) return std::nullopt;
                role.ref = r["ref"].toString();
                if (!nameOf(r["name"], kRoleNameMaxLength, role.name)) return std::nullopt;

                const QJsonValue color = r["color"];
                if (!color.isDouble() || color.toInteger(-1) < 0 || color.toInteger(-1) > 0xFFFFFF) return std::nullopt;
                role.color = static_cast<quint32>(color.toInteger());

                if (!r["hoist"].isBool() || !r["mentionable"].isBool()) return std::nullopt;
                role.hoist = r["hoist"].toBool();
                role.mentionable = r["mentionable"].toBool();
                if (!bitsOf(r["permissions"], role.permissions) || (role.permissions & ~kAllPermissions)) return std::nullopt;

                // A divider is a heading and nothing else: no overwrite may name
                // it, so its reference is not one an overwrite can use.
                if (r.contains("divider") && !r["divider"].isBool()) return std::nullopt;
                role.divider = r["divider"].toBool();
                if (role.divider && (role.color != 0 || role.hoist || role.mentionable || role.permissions != 0)) return std::nullopt;

                refs.insert(role.ref);
                if (!role.divider) roleRefs.insert(role.ref);
                plan.roles.append(role);
            }

            for (const QJsonValue& v : categoryList) {
                if (!v.isObject()) return std::nullopt;
                const QJsonObject c = v.toObject();
                PlanCategory category;
                if (!isRef(c["ref"]) || refs.contains(c["ref"].toString())) return std::nullopt;
                category.ref = c["ref"].toString();
                if (!nameOf(c["name"], kMaxNameChars, category.name)) return std::nullopt;
                if (!overwritesOf(c["overwrites"], category.overwrites)) return std::nullopt;

                refs.insert(category.ref);
                categoryRefs.insert(category.ref);
                plan.categories.append(category);
            }

            bool rules = false;
            for (const QJsonValue& v : channelList) {
                if (!v.isObject()) return std::nullopt;
                const QJsonObject c = v.toObject();
                PlanChannel channel;
                if (!isRef(c["ref"]) || refs.contains(c["ref"].toString())) return std::nullopt;
                channel.ref = c["ref"].toString();
                if (!c["category"].isString() || !categoryRefs.contains(c["category"].toString())) return std::nullopt;
                channel.category = c["category"].toString();
                if (!nameOf(c["name"], kMaxNameChars, channel.name)) return std::nullopt;

                const auto type = channelTypeFromKey(c["type"].toString());
                if (!c["type"].isString() || !type || !canCreateChannelType(*type)) return std::nullopt;
                channel.type = *type;

                // One set of rules to a server.
                if (channel.type == ChannelType::Rules) {
                    if (rules) return std::nullopt;
                    rules = true;
                }

                if (!overwritesOf(c["overwrites"], channel.overwrites)) return std::nullopt;

                // Synced, and so listing nothing, or a set of its own; unsaid, whichever its list says.
                if (c.contains("synced") && !c["synced"].isBool()) return std::nullopt;
                channel.synced = c.contains("synced") ? c["synced"].toBool() : channel.overwrites.isEmpty();
                if (channel.synced && !channel.overwrites.isEmpty()) return std::nullopt;

                refs.insert(channel.ref);
                plan.channels.append(channel);
            }

            return plan;
        }
    };
}
