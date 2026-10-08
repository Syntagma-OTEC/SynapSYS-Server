#include "RoleService.h"
#include "../utils/CoreUtils.h"

#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <algorithm>
#include <functional>
#include <stdexcept>

using synapsys::services::RoleService;
using namespace synapsys::model;

namespace {
    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    bool validName(const QString& name) {
        const QString t = name.trimmed();
        return !t.isEmpty() && t.size() <= kRoleNameMaxLength && t == name && !t.startsWith(QLatin1Char('@'));
    }
}

RoleService::RoleService(UserDatabase& db) : db_(db) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    load();
}

void RoleService::load() {
    roles_.clear();
    userRoles_.clear();
    overwrites_.clear();
    owner_ = 0;

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());

    if (!q.exec(QStringLiteral("SELECT role_id, name, color, position, permissions, hoist, mentionable FROM roles")))
        throw std::runtime_error("RoleService: cannot read roles: " + q.lastError().text().toStdString());

    while (q.next()) {
        RoleDef r;
        r.id          = q.value(0).toULongLong();
        r.name        = q.value(1).toString();
        r.color       = q.value(2).toUInt();
        r.position    = q.value(3).toInt();
        r.permissions = q.value(4).toULongLong() & kAllPermissions;
        r.hoist       = q.value(5).toBool();
        r.mentionable = q.value(6).toBool();
        if (r.isEveryone()) r.position = kEveryonePosition;
        if (r.isOwner()) { r.position = kOwnerPosition; r.permissions = kAllPermissions; }
        roles_.insert(r.id, r);
    }

    // The builtins exist whatever the table says, so nothing below has to check.
    if (!roles_.contains(kEveryoneRoleId)) roles_.insert(kEveryoneRoleId, everyoneRole());
    if (!roles_.contains(kOwnerRoleId))    roles_.insert(kOwnerRoleId, ownerRole());

    if (!q.exec(QStringLiteral("SELECT user_id, role_id FROM user_roles")))
        throw std::runtime_error("RoleService: cannot read user roles: " + q.lastError().text().toStdString());

    while (q.next()) {
        const uint64_t user = q.value(0).toULongLong();
        const quint64 role = q.value(1).toULongLong();
        if (!roles_.contains(role)) continue;
        if (role == kOwnerRoleId) { owner_ = user; continue; }
        userRoles_[user].append(role);
    }

    if (!q.exec(QStringLiteral("SELECT target_id, target_kind, role_id, allow_bits, deny_bits FROM permission_overwrites")))
        throw std::runtime_error("RoleService: cannot read overwrites: " + q.lastError().text().toStdString());

    while (q.next()) {
        Overwrite w;
        w.roleId = q.value(2).toULongLong();
        w.allow  = q.value(3).toULongLong() & kChannelPermissions;
        w.deny   = q.value(4).toULongLong() & kChannelPermissions;
        if (!roles_.contains(w.roleId)) continue;
        overwrites_[targetKey(q.value(0).toULongLong(), q.value(1).toInt() == 1)].append(w);
    }
}

// --- Reads ---

QVector<RoleDef> RoleService::sortedLocked() const {
    QVector<RoleDef> out;
    out.reserve(roles_.size());
    for (const RoleDef& r : roles_) out.append(r);
    std::sort(out.begin(), out.end(), [](const RoleDef& a, const RoleDef& b) {
        if (a.position != b.position) return a.position > b.position;
        return a.id < b.id;
    });
    return out;
}

QVector<RoleDef> RoleService::roles() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return sortedLocked();
}

std::optional<RoleDef> RoleService::role(quint64 id) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    auto it = roles_.constFind(id);
    if (it == roles_.constEnd()) return std::nullopt;
    return *it;
}

std::optional<RoleDef> RoleService::roleByName(const QString& name) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    for (const RoleDef& r : roles_)
        if (r.name.compare(name, Qt::CaseInsensitive) == 0) return r;
    return std::nullopt;
}

QVector<quint64> RoleService::rolesOf(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    QVector<quint64> out = userRoles_.value(userId);
    if (ownsLocked(userId)) out.prepend(kOwnerRoleId);
    return out;
}

uint64_t RoleService::ownerId() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return owner_;
}

bool RoleService::isOwner(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return ownsLocked(userId);
}

quint64 RoleService::serverPermissions(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::serverPermissions(sortedLocked(), userRoles_.value(userId), ownsLocked(userId));
}

quint64 RoleService::channelPermissions(uint64_t userId, uint64_t channelId, uint64_t categoryId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::channelPermissions(sortedLocked(), userRoles_.value(userId), ownsLocked(userId),
                                     categoryId ? overwrites_.value(targetKey(categoryId, true)) : QVector<Overwrite>{},
                                     overwrites_.value(targetKey(channelId, false)));
}

int RoleService::topPosition(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::topPosition(sortedLocked(), userRoles_.value(userId), ownsLocked(userId));
}

RoleDef RoleService::topRole(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::topRole(sortedLocked(), userRoles_.value(userId), ownsLocked(userId));
}

bool RoleService::canTarget(uint64_t actorId, uint64_t targetId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto sorted = sortedLocked();
    return model::canTarget(model::topPosition(sorted, userRoles_.value(actorId), ownsLocked(actorId)), ownsLocked(actorId),
                            model::topPosition(sorted, userRoles_.value(targetId), ownsLocked(targetId)), ownsLocked(targetId));
}

QVector<Overwrite> RoleService::overwrites(uint64_t targetId, bool category) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return overwrites_.value(targetKey(targetId, category));
}

QVector<RoleService::RoleOverwrite> RoleService::overwritesForRole(quint64 roleId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    QVector<RoleOverwrite> out;
    for (auto it = overwrites_.constBegin(); it != overwrites_.constEnd(); ++it) {
        // The key is targetKey()'s: "c" or "h" and the id.
        const bool category = it.key().startsWith(QLatin1Char('c'));
        const uint64_t target = it.key().mid(1).toULongLong();
        for (const Overwrite& w : *it)
            if (w.roleId == roleId) out.append({ target, category, w });
    }
    return out;
}

QJsonArray RoleService::rolesJson() const {
    QJsonArray out;
    for (const RoleDef& r : roles()) out.append(r.toJson());
    return out;
}

QJsonArray RoleService::overwritesJson(uint64_t targetId, bool category) const {
    QJsonArray out;
    for (const Overwrite& w : overwrites(targetId, category)) out.append(w.toJson());
    return out;
}

// --- Writes ---

bool RoleService::storePosition(quint64 id, int position) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("UPDATE roles SET position = :p WHERE role_id = :id"));
    q.bindValue(":p", position);
    q.bindValue(":id", u64(id));
    return q.exec();
}

QString RoleService::renumberLocked() {
    // Dense from 1, in the order they already have; the builtins keep theirs.
    QVector<RoleDef*> ordered;
    for (RoleDef& r : roles_)
        if (!r.isBuiltin()) ordered.append(&r);

    std::sort(ordered.begin(), ordered.end(), [](const RoleDef* a, const RoleDef* b) {
        if (a->position != b->position) return a->position < b->position;
        return a->id < b->id;
    });

    int position = 1;
    for (RoleDef* r : ordered) {
        if (r->position != position && !storePosition(r->id, position)) return QStringLiteral("SERVER_ERROR");
        r->position = position++;
    }
    return {};
}

QString RoleService::createRole(const RoleDef& def, quint64* newId) {
    if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
    if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");

    std::unique_lock<std::shared_mutex> lock(mutex_);

    // Every permission check walks the whole table, and every change is sent
    // to everyone: a server does not need hundreds of roles.
    if (roles_.size() >= kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");
    for (const RoleDef& r : roles_)
        if (r.name.compare(def.name, Qt::CaseInsensitive) == 0) return QStringLiteral("NAME_TAKEN");

    RoleDef r = def;
    r.id = generateSnowflake();
    r.position = 0;   // renumbered to 1 below, pushing the rest up
    r.permissions &= kAllPermissions;

    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        q.prepare(QStringLiteral(
            "INSERT INTO roles (role_id, name, color, position, permissions, hoist, mentionable) "
            "VALUES (:id, :name, :color, :position, :perms, :hoist, :mentionable)"));
        q.bindValue(":id", u64(r.id));
        q.bindValue(":name", r.name);
        q.bindValue(":color", r.color);
        q.bindValue(":position", r.position);
        q.bindValue(":perms", u64(r.permissions));
        q.bindValue(":hoist", r.hoist ? 1 : 0);
        q.bindValue(":mentionable", r.mentionable ? 1 : 0);
        if (!q.exec()) {
            qWarning() << "createRole failed:" << q.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    roles_.insert(r.id, r);
    if (newId) *newId = r.id;
    return renumberLocked();
}

QString RoleService::createRoles(const QVector<RoleDef>& defs, QVector<quint64>* newIds) {
    for (const RoleDef& def : defs) {
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");
    }

    std::unique_lock<std::shared_mutex> lock(mutex_);
    if (roles_.size() + defs.size() > kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");

    // Unique as createRole() has them: regardless of case, the new ones among themselves too.
    QSet<QString> names;
    for (const RoleDef& r : std::as_const(roles_)) names.insert(r.name.toCaseFolded());
    for (const RoleDef& def : defs) {
        const QString folded = def.name.toCaseFolded();
        if (names.contains(folded)) return QStringLiteral("NAME_TAKEN");
        names.insert(folded);
    }

    // Past the highest position there is, lowest first, so nothing else moves.
    int top = 0;
    for (const RoleDef& r : std::as_const(roles_))
        if (!r.isBuiltin()) top = std::max(top, r.position);

    QVector<RoleDef> made;
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "INSERT INTO roles (role_id, name, color, position, permissions, hoist, mentionable) "
            "VALUES (:id, :name, :color, :position, :perms, :hoist, :mentionable)"));
        for (const RoleDef& def : defs) {
            RoleDef r = def;
            r.id = generateSnowflake();
            r.position = top + 1 + made.size();
            r.permissions &= kAllPermissions;

            q.bindValue(":id", u64(r.id));
            q.bindValue(":name", r.name);
            q.bindValue(":color", r.color);
            q.bindValue(":position", r.position);
            q.bindValue(":perms", u64(r.permissions));
            q.bindValue(":hoist", r.hoist ? 1 : 0);
            q.bindValue(":mentionable", r.mentionable ? 1 : 0);
            if (!q.exec()) {
                qWarning() << "createRoles failed:" << q.lastError().text();
                db.rollback();
                return QStringLiteral("SERVER_ERROR");
            }
            made.append(r);
        }

        if (!db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    for (const RoleDef& r : std::as_const(made)) {
        roles_.insert(r.id, r);
        if (newIds) newIds->append(r.id);
    }
    return renumberLocked();
}

QString RoleService::updateRole(const RoleDef& def) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto it = roles_.find(def.id);
    if (it == roles_.end()) return QStringLiteral("ROLE_NOT_FOUND");
    if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");

    RoleDef r = *it;
    if (it->isOwner()) {
        // The owner role keeps its permissions, position and holder; only
        // what it is called and what colour it shows can change.
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        for (const RoleDef& other : roles_)
            if (other.id != def.id && other.name.compare(def.name, Qt::CaseInsensitive) == 0) return QStringLiteral("NAME_TAKEN");
        r.name = def.name;
        r.color = def.color;
    } else if (it->isEveryone()) {
        if ((def.permissions & kNeverOnEveryone) != 0) return QStringLiteral("INVALID_PERMISSIONS");
        r.permissions = def.permissions;
    } else {
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        for (const RoleDef& other : roles_)
            if (other.id != def.id && other.name.compare(def.name, Qt::CaseInsensitive) == 0) return QStringLiteral("NAME_TAKEN");
        r.name = def.name;
        r.color = def.color;
        r.permissions = def.permissions;
        r.hoist = def.hoist;
        r.mentionable = def.mentionable;
    }

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral(
        "UPDATE roles SET name = :name, color = :color, permissions = :perms, hoist = :hoist, mentionable = :mentionable "
        "WHERE role_id = :id"));
    q.bindValue(":name", r.name);
    q.bindValue(":color", r.color);
    q.bindValue(":perms", u64(r.permissions));
    q.bindValue(":hoist", r.hoist ? 1 : 0);
    q.bindValue(":mentionable", r.mentionable ? 1 : 0);
    q.bindValue(":id", u64(r.id));
    if (!q.exec()) {
        qWarning() << "updateRole failed:" << q.lastError().text();
        return QStringLiteral("SERVER_ERROR");
    }

    *it = r;
    return {};
}

QString RoleService::deleteRole(quint64 id) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto it = roles_.find(id);
    if (it == roles_.end()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");

    {
        // Assignments and overwrites go with it through the foreign keys.
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        q.prepare(QStringLiteral("DELETE FROM roles WHERE role_id = :id"));
        q.bindValue(":id", u64(id));
        if (!q.exec()) {
            qWarning() << "deleteRole failed:" << q.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    roles_.erase(it);
    for (auto& held : userRoles_) held.removeAll(id);
    for (auto& list : overwrites_)
        list.erase(std::remove_if(list.begin(), list.end(), [id](const Overwrite& w) { return w.roleId == id; }), list.end());
    return renumberLocked();
}

QString RoleService::reorder(const QVector<quint64>& idsHighToLow) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    for (quint64 id : idsHighToLow) {
        auto it = roles_.constFind(id);
        if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
        if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    }

    // The listed roles trade places among the slots they already hold and
    // nothing else moves: a role can never be lifted past one that was not
    // listed, so a manager cannot raise a role above their own top.
    QVector<int> held;
    for (quint64 id : idsHighToLow) held.append(roles_[id].position);
    std::sort(held.begin(), held.end(), std::greater<int>());
    for (int i = 0; i < idsHighToLow.size(); ++i) roles_[idsHighToLow[i]].position = held[i];
    return renumberLocked();
}

QString RoleService::assign(uint64_t userId, quint64 roleId) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (userRoles_.value(userId).contains(roleId)) return {};

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("INSERT IGNORE INTO user_roles (user_id, role_id) VALUES (:u, :r)"));
    q.bindValue(":u", u64(userId));
    q.bindValue(":r", u64(roleId));
    if (!q.exec()) {
        qWarning() << "assign role failed:" << q.lastError().text();
        return QStringLiteral("SERVER_ERROR");
    }

    userRoles_[userId].append(roleId);
    return {};
}

QString RoleService::unassign(uint64_t userId, quint64 roleId) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("DELETE FROM user_roles WHERE user_id = :u AND role_id = :r"));
    q.bindValue(":u", u64(userId));
    q.bindValue(":r", u64(roleId));
    if (!q.exec()) {
        qWarning() << "unassign role failed:" << q.lastError().text();
        return QStringLiteral("SERVER_ERROR");
    }

    auto held = userRoles_.find(userId);
    if (held != userRoles_.end()) {
        held->removeAll(roleId);
        if (held->isEmpty()) userRoles_.erase(held);
    }
    return {};
}

QString RoleService::setOwner(uint64_t userId) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

    QSqlQuery clear(db);
    clear.prepare(QStringLiteral("DELETE FROM user_roles WHERE role_id = :r"));
    clear.bindValue(":r", u64(kOwnerRoleId));

    QSqlQuery set(db);
    set.prepare(QStringLiteral("INSERT INTO user_roles (user_id, role_id) VALUES (:u, :r)"));
    set.bindValue(":u", u64(userId));
    set.bindValue(":r", u64(kOwnerRoleId));

    if (!clear.exec() || !set.exec() || !db.commit()) {
        qWarning() << "setOwner failed:" << set.lastError().text();
        db.rollback();
        return QStringLiteral("SERVER_ERROR");
    }

    owner_ = userId;
    return {};
}

QString RoleService::setOverwrite(uint64_t targetId, bool category, const Overwrite& overwrite) {
    Overwrite w = overwrite;
    w.allow &= kChannelPermissions;
    w.deny  &= kChannelPermissions;
    w.deny  &= ~w.allow;   // one or the other, never both

    if (w.allow == 0 && w.deny == 0) return clearOverwrite(targetId, category, w.roleId);

    std::unique_lock<std::shared_mutex> lock(mutex_);
    if (!roles_.contains(w.roleId)) return QStringLiteral("ROLE_NOT_FOUND");

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral(
        "INSERT INTO permission_overwrites (target_id, target_kind, role_id, allow_bits, deny_bits) "
        "VALUES (:t, :k, :r, :a, :d) ON DUPLICATE KEY UPDATE allow_bits = :a2, deny_bits = :d2"));
    q.bindValue(":t", u64(targetId));
    q.bindValue(":k", category ? 1 : 0);
    q.bindValue(":r", u64(w.roleId));
    q.bindValue(":a", u64(w.allow));
    q.bindValue(":d", u64(w.deny));
    q.bindValue(":a2", u64(w.allow));
    q.bindValue(":d2", u64(w.deny));
    if (!q.exec()) {
        qWarning() << "setOverwrite failed:" << q.lastError().text();
        return QStringLiteral("SERVER_ERROR");
    }

    QVector<Overwrite>& list = overwrites_[targetKey(targetId, category)];
    for (Overwrite& existing : list)
        if (existing.roleId == w.roleId) { existing = w; return {}; }
    list.append(w);
    return {};
}

QString RoleService::clearOverwrite(uint64_t targetId, bool category, quint64 roleId) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("DELETE FROM permission_overwrites WHERE target_id = :t AND target_kind = :k AND role_id = :r"));
    q.bindValue(":t", u64(targetId));
    q.bindValue(":k", category ? 1 : 0);
    q.bindValue(":r", u64(roleId));
    if (!q.exec()) {
        qWarning() << "clearOverwrite failed:" << q.lastError().text();
        return QStringLiteral("SERVER_ERROR");
    }

    auto it = overwrites_.find(targetKey(targetId, category));
    if (it != overwrites_.end()) {
        it->erase(std::remove_if(it->begin(), it->end(), [roleId](const Overwrite& w) { return w.roleId == roleId; }), it->end());
        if (it->isEmpty()) overwrites_.erase(it);
    }
    return {};
}

void RoleService::removeOverwritesFor(uint64_t targetId, bool category) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("DELETE FROM permission_overwrites WHERE target_id = :t AND target_kind = :k"));
    q.bindValue(":t", u64(targetId));
    q.bindValue(":k", category ? 1 : 0);
    if (!q.exec()) qWarning() << "removeOverwritesFor failed:" << q.lastError().text();
    overwrites_.remove(targetKey(targetId, category));
}

void RoleService::forgetUser(uint64_t userId) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    userRoles_.remove(userId);
    if (ownsLocked(userId)) owner_ = 0;
}
