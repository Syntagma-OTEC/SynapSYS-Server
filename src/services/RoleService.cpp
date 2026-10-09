#include "RoleService.h"
#include "../utils/CoreUtils.h"
#include "../utils/UsernamePolicy.h"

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

    /** @brief A divider as it is kept: its name and place, and nothing it could give. */
    RoleDef asDivider(RoleDef r) {
        r.divider = true;
        r.color = 0;
        r.permissions = 0;
        r.hoist = false;
        r.mentionable = false;
        return r;
    }

    bool validName(const QString& name) {
        const QString t = name.trimmed();
        return !t.isEmpty() && t.size() <= kRoleNameMaxLength && t == name && !t.startsWith(QLatin1Char('@'));
    }

    /**
     * @brief Whether two role names pass for each other on screen.
     *
     * The same regardless of case, or the same look-alike key: a role named
     * like the owner's in another script would show the same pill. Names of
     * symbols only have no key and are told apart as written.
     */
    bool namesLookAlike(const QString& a, const QString& b) {
        if (a.compare(b, Qt::CaseInsensitive) == 0) return true;

        const QString key = synapsys::utils::lookAlikeKey(a);
        return !key.isEmpty() && key == synapsys::utils::lookAlikeKey(b);
    }
}

bool RoleService::nameTakenBy(quint64 exceptId, const QString& name) const {
    for (const RoleDef& other : roles_)
        if (other.id != exceptId && namesLookAlike(other.name, name)) return true;
    return false;
}

RoleService::RoleService(UserDatabase& db) : db_(db) {
    WriteLock lock(*this);
    load();
}

void RoleService::load() {
    roles_.clear();
    userRoles_.clear();
    overwrites_.clear();
    owner_ = 0;

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());

    if (!q.exec(QStringLiteral("SELECT role_id, name, color, position, permissions, hoist, mentionable, is_divider FROM roles")))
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
        if (q.value(7).toBool() && !r.isBuiltin()) r = asDivider(r);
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
        if (!roles_.contains(role) || roles_.value(role).divider) continue;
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
        if (!roles_.contains(w.roleId) || roles_.value(w.roleId).divider) continue;
        overwrites_[targetKey(q.value(0).toULongLong(), q.value(1).toInt() == 1)].append(w);
    }

    resortLocked();
}

// --- Reads ---

void RoleService::resortLocked() {
    sorted_.clear();
    sorted_.reserve(roles_.size());
    for (const RoleDef& r : roles_) sorted_.append(r);
    std::sort(sorted_.begin(), sorted_.end(), [](const RoleDef& a, const RoleDef& b) {
        if (a.position != b.position) return a.position > b.position;
        return a.id < b.id;
    });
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
    const auto& sorted = sortedLocked();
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
        // The key is targetKey()'s: the id, and a low bit for a category.
        const bool category = (it.key() & 1u) != 0;
        const uint64_t target = static_cast<uint64_t>(it.key() >> 1);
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

QString RoleService::renumberLocked() {
    // Dense from 1, in the order they already have; the builtins keep theirs.
    QVector<RoleDef*> ordered;
    for (RoleDef& r : roles_)
        if (!r.isBuiltin()) ordered.append(&r);

    std::sort(ordered.begin(), ordered.end(), [](const RoleDef* a, const RoleDef* b) {
        if (a->position != b->position) return a->position < b->position;
        return a->id < b->id;
    });

    QVector<QPair<RoleDef*, int>> moved;
    for (int i = 0; i < ordered.size(); ++i)
        if (ordered[i]->position != i + 1) moved.append({ ordered[i], i + 1 });

    // All of it or none: memory changes only once the commit has.
    if (!moved.isEmpty()) {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        const auto failed = [&] {
            db.rollback();
            resortLocked();
            return QStringLiteral("SERVER_ERROR");
        };
        if (!db.transaction()) return failed();

        QSqlQuery q(db);
        q.prepare(QStringLiteral("UPDATE roles SET position = :p WHERE role_id = :id"));
        for (const auto& [role, position] : moved) {
            q.bindValue(":p", position);
            q.bindValue(":id", u64(role->id));
            if (!q.exec()) {
                qWarning() << "renumbering roles failed:" << q.lastError().text();
                return failed();
            }
        }
        if (!db.commit()) return failed();

        for (const auto& [role, position] : moved) role->position = position;
    }

    resortLocked();
    return {};
}

QString RoleService::createRole(const RoleDef& def, quint64* newId) {
    if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
    if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");

    WriteLock lock(*this);

    // Every permission check walks the whole table, and every change is sent
    // to everyone: a server does not need hundreds of roles.
    if (roles_.size() >= kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");
    for (const RoleDef& r : roles_)
        if (namesLookAlike(r.name, def.name)) return QStringLiteral("NAME_TAKEN");

    RoleDef r = def.divider ? asDivider(def) : def;
    r.id = generateSnowflake();
    r.position = 0;   // renumbered to 1 below, pushing the rest up
    r.permissions &= kAllPermissions;

    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        q.prepare(QStringLiteral(
            "INSERT INTO roles (role_id, name, color, position, permissions, hoist, mentionable, is_divider) "
            "VALUES (:id, :name, :color, :position, :perms, :hoist, :mentionable, :divider)"));
        q.bindValue(":id", u64(r.id));
        q.bindValue(":name", r.name);
        q.bindValue(":color", r.color);
        q.bindValue(":position", r.position);
        q.bindValue(":perms", u64(r.permissions));
        q.bindValue(":hoist", r.hoist ? 1 : 0);
        q.bindValue(":mentionable", r.mentionable ? 1 : 0);
        q.bindValue(":divider", r.divider ? 1 : 0);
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

    WriteLock lock(*this);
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
            "INSERT INTO roles (role_id, name, color, position, permissions, hoist, mentionable, is_divider) "
            "VALUES (:id, :name, :color, :position, :perms, :hoist, :mentionable, :divider)"));
        for (const RoleDef& def : defs) {
            RoleDef r = def.divider ? asDivider(def) : def;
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
            q.bindValue(":divider", r.divider ? 1 : 0);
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

QString RoleService::updateRole(const RoleDef& def, const RoleDef* expected) {
    WriteLock lock(*this);
    auto it = roles_.find(def.id);
    if (it == roles_.end()) return QStringLiteral("ROLE_NOT_FOUND");

    // Checked against what the caller read: a change that landed since
    // would otherwise be written back over, and a permission an administrator
    // just took away handed back by someone not allowed to grant it.
    if (expected && (it->permissions != expected->permissions || it->position != expected->position))
        return QStringLiteral("ROLE_CHANGED");
    if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");

    RoleDef r = *it;
    if (it->isOwner()) {
        // The owner role keeps its permissions, position and holder; only
        // what it is called and what colour it shows can change.
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        if (def.name != it->name && nameTakenBy(def.id, def.name)) return QStringLiteral("NAME_TAKEN");
        r.name = def.name;
        r.color = def.color;
    } else if (it->isEveryone()) {
        if ((def.permissions & kNeverOnEveryone) != 0) return QStringLiteral("INVALID_PERMISSIONS");
        r.permissions = def.permissions;
    } else if (it->divider) {
        // A divider is only its name: whatever else came is not a divider's to have.
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        if (def.name != it->name && nameTakenBy(def.id, def.name)) return QStringLiteral("NAME_TAKEN");
        r.name = def.name;
    } else {
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        if (def.name != it->name && nameTakenBy(def.id, def.name)) return QStringLiteral("NAME_TAKEN");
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
    resortLocked();
    return {};
}

QString RoleService::deleteRole(quint64 id) {
    WriteLock lock(*this);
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

QString RoleService::toDivider(quint64 id, const QString& name, QVector<uint64_t>* formerHolders) {
    if (!validName(name)) return QStringLiteral("INVALID_NAME");

    WriteLock lock(*this);
    auto it = roles_.find(id);
    if (it == roles_.end()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");

    // Only a role that gives nothing, here or in any channel: its holders
    // lose it, and losing it must change nothing they can do.
    if (it->permissions != 0) return QStringLiteral("HAS_PERMISSIONS");
    for (const auto& list : std::as_const(overwrites_))
        for (const Overwrite& w : list)
            if (w.roleId == id) return QStringLiteral("HAS_PERMISSIONS");

    if (name != it->name && nameTakenBy(id, name)) return QStringLiteral("NAME_TAKEN");

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery turn(db);
        turn.prepare(QStringLiteral(
            "UPDATE roles SET name = :name, color = 0, permissions = 0, hoist = 0, mentionable = 0, is_divider = 1 "
            "WHERE role_id = :id"));
        turn.bindValue(":name", name);
        turn.bindValue(":id", u64(id));

        QSqlQuery drop(db);
        drop.prepare(QStringLiteral("DELETE FROM user_roles WHERE role_id = :id"));
        drop.bindValue(":id", u64(id));

        if (!turn.exec() || !drop.exec() || !db.commit()) {
            qWarning() << "toDivider failed:" << turn.lastError().text() << drop.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    RoleDef r = asDivider(*it);
    r.name = name;
    *it = r;

    for (auto held = userRoles_.begin(); held != userRoles_.end();) {
        if (held->removeAll(id) > 0 && formerHolders) formerHolders->append(held.key());
        held = held->isEmpty() ? userRoles_.erase(held) : std::next(held);
    }

    resortLocked();
    return {};
}

QString RoleService::reorder(const QVector<quint64>& idsHighToLow) {
    WriteLock lock(*this);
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

QString RoleService::assign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt) {
    WriteLock lock(*this);
    // Whatever was checked against may have moved since: the role's
    // permissions, its overwrites, the actor's own roles.
    if (checkedAt && generation_.load(std::memory_order_acquire) != *checkedAt) return QStringLiteral("ROLE_CHANGED");
    auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");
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

QString RoleService::unassign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt) {
    WriteLock lock(*this);
    // Whatever was checked against may have moved since: the role's
    // permissions, its overwrites, the actor's own roles.
    if (checkedAt && generation_.load(std::memory_order_acquire) != *checkedAt) return QStringLiteral("ROLE_CHANGED");
    auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");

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
    WriteLock lock(*this);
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

    WriteLock lock(*this);
    if (!roles_.contains(w.roleId)) return QStringLiteral("ROLE_NOT_FOUND");
    if (roles_.value(w.roleId).divider) return QStringLiteral("DIVIDER");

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
    WriteLock lock(*this);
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
    WriteLock lock(*this);
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    q.prepare(QStringLiteral("DELETE FROM permission_overwrites WHERE target_id = :t AND target_kind = :k"));
    q.bindValue(":t", u64(targetId));
    q.bindValue(":k", category ? 1 : 0);
    if (!q.exec()) qWarning() << "removeOverwritesFor failed:" << q.lastError().text();
    overwrites_.remove(targetKey(targetId, category));
}

void RoleService::forgetUser(uint64_t userId) {
    WriteLock lock(*this);
    userRoles_.remove(userId);
    if (ownsLocked(userId)) owner_ = 0;
}
