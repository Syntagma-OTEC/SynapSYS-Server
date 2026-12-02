#include "src/services/RoleMenus.h"

#include "src/security/integrity/RowSeal.h"

#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <mutex>
#include <stdexcept>

namespace synapsys::services {

using model::RoleMenu;
namespace rm = model::rolemenu;

namespace {
    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    int modeNumber(rm::Mode m) {
        switch (m) {
            case rm::Mode::One:  return 0;
            case rm::Mode::Many: return 1;
            case rm::Mode::UpTo: return 2;
        }
        return 1;
    }

    rm::Mode modeOf(int n) {
        return n == 0 ? rm::Mode::One : n == 2 ? rm::Mode::UpTo : rm::Mode::Many;
    }
}

RoleMenus::RoleMenus(UserDatabase& db) : db_(db) {
    load();
}

void RoleMenus::load() {
    QHash<uint64_t, RoleMenu> menus;
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());

    // A row without the server's seal is left out: a page whose own row fails
    // is gone with its groups, and a group or role that fails is missing from it.
    if (!q.exec(QStringLiteral("SELECT %1 FROM role_menus").arg(rowseal::selectList(QStringLiteral("role_menus")))))
        throw std::runtime_error("RoleMenus: cannot read role_menus: " + q.lastError().text().toStdString());
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("role_menus"), q.record())) continue;
        RoleMenu& menu = menus[q.value("channel_id").toULongLong()];
        menu.description = q.value("description").toString();
        menu.title = q.value("title").toString();
    }

    // Groups in their order; a group's place in the list is its position.
    if (!q.exec(QStringLiteral("SELECT %1 FROM role_menu_groups ORDER BY channel_id, position")
                    .arg(rowseal::selectList(QStringLiteral("role_menu_groups")))))
        throw std::runtime_error("RoleMenus: cannot read role_menu_groups: " + q.lastError().text().toStdString());
    QHash<uint64_t, QHash<int, int>> groupIndex;
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("role_menu_groups"), q.record())) continue;
        const uint64_t channel = q.value("channel_id").toULongLong();
        auto it = menus.find(channel);
        if (it == menus.end()) continue;
        RoleMenu::Group g;
        g.name = q.value("name").toString();
        g.mode = modeOf(q.value("mode").toInt());
        g.max = g.mode == rm::Mode::UpTo ? q.value("max_picks").toInt() : 0;
        groupIndex[channel].insert(q.value("position").toInt(), it->groups.size());
        it->groups.append(g);
    }

    if (!q.exec(QStringLiteral("SELECT %1 FROM role_menu_roles ORDER BY channel_id, group_pos, position")
                    .arg(rowseal::selectList(QStringLiteral("role_menu_roles")))))
        throw std::runtime_error("RoleMenus: cannot read role_menu_roles: " + q.lastError().text().toStdString());
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("role_menu_roles"), q.record())) continue;
        const uint64_t channel = q.value("channel_id").toULongLong();
        auto it = menus.find(channel);
        const int g = groupIndex.value(channel).value(q.value("group_pos").toInt(), -1);
        if (it == menus.end() || g < 0) continue;
        it->groups[g].roles.append({ q.value("role_id").toULongLong(), q.value("about").toString() });
    }

    std::unique_lock lock(mutex_);
    menus_ = std::move(menus);
}

RoleMenu RoleMenus::menu(uint64_t channelId) const {
    std::shared_lock lock(mutex_);
    return menus_.value(channelId);
}

QString RoleMenus::save(uint64_t channelId, const RoleMenu& menu) {
    // One writer at a time: the database and memory must say the same once it returns. Readers (every page view and
    // pick) are not held up by the database work: mutex_ is taken only for the swap of memory at the end.
    std::lock_guard<std::mutex> writing(writeMutex_);
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        const auto run = [&](const QString& sql, const QVector<std::pair<const char*, QVariant>>& binds) {
            q.prepare(sql);
            for (const auto& [name, value] : binds) q.bindValue(QString::fromLatin1(name), value);
            if (q.exec()) return true;
            qWarning() << "RoleMenus: save failed:" << q.lastError().text();
            return false;
        };

        // The old page goes whole, its groups and roles through the keys.
        const QVariantMap byChannel{ { QStringLiteral(":c"), u64(channelId) } };
        bool ok = rowseal::deleteRows(db, QStringLiteral("role_menus"), QStringLiteral("channel_id = :c"), byChannel)
               && run(QStringLiteral("INSERT INTO role_menus (channel_id, title, description) VALUES (:c, :t, :d)"),
                      { { ":c", u64(channelId) }, { ":t", menu.title }, { ":d", menu.description } });
        for (int g = 0; ok && g < menu.groups.size(); ++g) {
            const RoleMenu::Group& group = menu.groups.at(g);
            ok = run(QStringLiteral("INSERT INTO role_menu_groups (channel_id, position, name, mode, max_picks) VALUES (:c, :p, :n, :m, :x)"),
                     { { ":c", u64(channelId) }, { ":p", g }, { ":n", group.name }, { ":m", modeNumber(group.mode) }, { ":x", group.max } });
            for (int r = 0; ok && r < group.roles.size(); ++r)
                ok = run(QStringLiteral("INSERT INTO role_menu_roles (channel_id, role_id, group_pos, position, about) VALUES (:c, :r, :g, :p, :a)"),
                         { { ":c", u64(channelId) }, { ":r", u64(group.roles.at(r).roleId) }, { ":g", g }, { ":p", r },
                           { ":a", group.roles.at(r).about } });
        }

        // The page's rows are sealed together, by its channel, before they are seen.
        for (const char* table : { "role_menus", "role_menu_groups", "role_menu_roles" })
            ok = ok && rowseal::reseal(db, QString::fromLatin1(table), QStringLiteral("channel_id = :c"), byChannel);

        if (!ok || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }
    std::unique_lock lock(mutex_);
    menus_.insert(channelId, menu);
    return {};
}

void RoleMenus::remove(const std::vector<uint64_t>& channelIds) {
    std::lock_guard<std::mutex> writing(writeMutex_);
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    for (uint64_t channel : channelIds) {
        {
            std::shared_lock lock(mutex_);
            if (!menus_.contains(channel)) continue;
        }
        const bool removed = db.transaction()
                             && rowseal::deleteRows(db, QStringLiteral("role_menus"), QStringLiteral("channel_id = :c"),
                                                    { { QStringLiteral(":c"), u64(channel) } })
                             && db.commit();
        if (!removed) {
            db.rollback();
            qWarning() << "RoleMenus: a gone channel's page was not removed";
        }

        std::unique_lock lock(mutex_);
        menus_.remove(channel);
    }
}

}
