#include "RoleService.h"
#include "RowSeal.h"
#include "../utils/CoreUtils.h"
#include "../shared/UsernamePolicy.h"

#include <QDateTime>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <algorithm>
#include <functional>
#include <stdexcept>

using synapsys::services::RoleService;
using namespace synapsys::model;
namespace rowseal = synapsys::services::rowseal;

namespace {
    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    /** @brief A SELECT of every column the seal of @p table covers, for rows then given to rowseal::verify(). */
    QString sealedSelect(const QString& table, const QString& rest = QString()) {
        QString sql = QStringLiteral("SELECT %1 FROM %2").arg(rowseal::selectList(table), table);
        if (!rest.isEmpty()) sql += QLatin1Char(' ') + rest;
        return sql;
    }

    /** @brief The binds that name one role's row. */
    QVariantMap roleKey(quint64 id) { return { { QStringLiteral(":id"), u64(id) } }; }

    /** @brief A divider as it is kept: its name and place, and nothing it could give. */
    RoleDef asDivider(RoleDef r) {
        r.divider = true;
        r.color = 0;
        r.permissions = 0;
        r.hoist = false;
        r.mentionable = false;
        r.selfAssignable = false;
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
    lock.apply([this] { load(); });
}

void RoleService::load() {
    roles_.clear();
    userRoles_.clear();
    holders_.clear();
    overwrites_.clear();
    ownSets_.clear();
    timeouts_.clear();
    moderation_.clear();
    owner_ = 0;

    auto guard = db_.acquire();
    QSqlQuery q(guard.db());

    // A row without the server's seal is read as not there: a role that fails
    // does not exist, a holder row that fails is a role the member lacks, an
    // overwrite that fails grants and denies nothing. The builtins come back
    // with their defaults below.
    if (!q.exec(sealedSelect(QStringLiteral("roles"))))
        throw std::runtime_error("RoleService: cannot read roles: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("roles"), q.record())) continue;
        RoleDef r;
        r.id          = q.value("role_id").toULongLong();
        r.name        = q.value("name").toString();
        r.color       = q.value("color").toUInt();
        r.position    = q.value("position").toInt();
        r.permissions = q.value("permissions").toULongLong() & kAllPermissions;
        r.hoist       = q.value("hoist").toBool();
        r.mentionable = q.value("mentionable").toBool();
        r.selfAssignable = q.value("self_assignable").toBool() && !r.isBuiltin();
        if (q.value("is_divider").toBool() && !r.isBuiltin()) r = asDivider(r);
        if (r.isEveryone()) r.position = kEveryonePosition;
        if (r.isOwner()) { r.position = kOwnerPosition; r.permissions = kAllPermissions; }
        roles_.insert(r.id, r);
    }

    // The builtins exist whatever the table says, so nothing below has to check.
    if (!roles_.contains(kEveryoneRoleId)) roles_.insert(kEveryoneRoleId, everyoneRole());
    if (!roles_.contains(kOwnerRoleId))    roles_.insert(kOwnerRoleId, ownerRole());

    if (!q.exec(sealedSelect(QStringLiteral("user_roles"))))
        throw std::runtime_error("RoleService: cannot read user roles: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("user_roles"), q.record())) continue;
        const uint64_t user = q.value("user_id").toULongLong();
        const quint64 role = q.value("role_id").toULongLong();
        if (!roles_.contains(role) || roles_.value(role).divider) continue;
        if (role == kOwnerRoleId) { owner_ = user; continue; }
        userRoles_[user].append(role);
        holderAddedLocked(role);
    }

    if (!q.exec(sealedSelect(QStringLiteral("permission_overwrites"))))
        throw std::runtime_error("RoleService: cannot read overwrites: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("permission_overwrites"), q.record())) continue;
        Overwrite w;
        w.id    = q.value("role_id").toULongLong();
        w.allow = q.value("allow_bits").toULongLong() & kChannelPermissions;
        w.deny  = q.value("deny_bits").toULongLong() & kChannelPermissions & ~w.allow;
        w.required = q.value("required").toInt() != 0 && !w.isEveryone();
        if (!roles_.contains(w.id) || roles_.value(w.id).divider) continue;
        overwrites_[targetKey(q.value("target_id").toULongLong(), q.value("target_kind").toInt() == 1)].append(w);
    }

    if (!q.exec(sealedSelect(QStringLiteral("member_overwrites"))))
        throw std::runtime_error("RoleService: cannot read member overwrites: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("member_overwrites"), q.record())) continue;
        Overwrite w;
        w.member = true;
        w.id     = q.value("user_id").toULongLong();
        w.allow  = q.value("allow_bits").toULongLong() & kChannelPermissions;
        w.deny   = q.value("deny_bits").toULongLong() & kChannelPermissions & ~w.allow;
        if (w.id == 0) continue;
        overwrites_[targetKey(q.value("target_id").toULongLong(), q.value("target_kind").toInt() == 1)].append(w);
    }

    if (!q.exec(sealedSelect(QStringLiteral("channel_own_permissions"))))
        throw std::runtime_error("RoleService: cannot read channel sets: " + q.lastError().text().toStdString());

    while (q.next())
        if (rowseal::verify(QStringLiteral("channel_own_permissions"), q.record())) ownSets_.insert(q.value("channel_id").toULongLong());

    // Time-outs that ended while the server was down are left for the
    // timers set at start to clear; the clock check ignores them meanwhile.
    if (!q.exec(sealedSelect(QStringLiteral("member_timeouts"))))
        throw std::runtime_error("RoleService: cannot read time-outs: " + q.lastError().text().toStdString());

    while (q.next())
        if (rowseal::verify(QStringLiteral("member_timeouts"), q.record()))
            timeouts_.insert(q.value("user_id").toULongLong(), q.value("until_ms").toLongLong());

    if (!q.exec(sealedSelect(QStringLiteral("channel_moderation"))))
        throw std::runtime_error("RoleService: cannot read channel moderation: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("channel_moderation"), q.record())) continue;
        ChannelModeration m;
        const int slow = q.value("slow_seconds").toInt();
        m.slowSeconds = model::isSlowModeChoice(slow) ? slow : 0;
        m.locked      = q.value("locked").toBool();
        m.lockUntilMs = std::max<qint64>(0, q.value("lock_until_ms").toLongLong());
        m.lockedBy    = q.value("locked_by").toULongLong();
        moderation_.insert(q.value("channel_id").toULongLong(), m);
    }

    if (!q.exec(sealedSelect(QStringLiteral("channel_lock_exempt"))))
        throw std::runtime_error("RoleService: cannot read lock exemptions: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("channel_lock_exempt"), q.record())) continue;
        const quint64 role = q.value("role_id").toULongLong();
        auto it = moderation_.find(q.value("channel_id").toULongLong());
        if (it == moderation_.end() || !roles_.contains(role) || roles_.value(role).divider || role == kEveryoneRoleId) continue;
        it->exempt.append(role);
    }

    resortLocked();
    recountMembersLocked();
}

void RoleService::recountMembersLocked() {
    memberEntries_.clear();
    for (auto it = overwrites_.constBegin(); it != overwrites_.constEnd(); ++it)
        for (const Overwrite& w : *it)
            if (w.member) memberEntries_[w.id].append(MemberEntry{ it.key(), w.allow, w.deny });

    // In one order whatever order the table is walked in, so equal sets make equal keys.
    for (auto& entries : memberEntries_)
        std::sort(entries.begin(), entries.end(), [](const MemberEntry& a, const MemberEntry& b) { return a.target < b.target; });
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
    const bool owner = ownsLocked(userId);
    return model::restricted(model::serverPermissions(sortedLocked(), userRoles_.value(userId), owner), owner,
                             timedOutUntilLocked(userId, nowMs()) != 0, false);
}

QVector<Overwrite> RoleService::effectiveLocked(uint64_t channelId, uint64_t categoryId) const {
    if (channelId != 0 && (ownSets_.contains(channelId) || categoryId == 0))
        return overwrites_.value(targetKey(channelId, false));
    return categoryId != 0 ? overwrites_.value(targetKey(categoryId, true)) : QVector<Overwrite>{};
}

quint64 RoleService::channelPermissions(uint64_t userId, uint64_t channelId, uint64_t categoryId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const bool owner = ownsLocked(userId);
    const quint64 perms = model::channelPermissions(sortedLocked(), userRoles_.value(userId), owner, userId,
                                                    effectiveLocked(channelId, categoryId));

    const qint64 now = nowMs();
    return model::restricted(perms, owner, timedOutUntilLocked(userId, now) != 0,
                             channelId != 0 && lockedOutLocked(userId, channelId, now));
}

bool RoleService::hasMemberOverwrites(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return memberEntries_.contains(userId);
}

QString RoleService::memberOverwritesKey(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = memberEntries_.constFind(userId);
    if (it == memberEntries_.constEnd()) return {};

    QString key;
    for (const MemberEntry& e : *it)
        key += QString::number(e.target) + u':' + QString::number(e.allow) + u':' + QString::number(e.deny) + u';';
    return key;
}

int RoleService::topPosition(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::topPosition(sortedLocked(), userRoles_.value(userId), ownsLocked(userId));
}

RoleDef RoleService::topRole(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return model::topRole(sortedLocked(), userRoles_.value(userId), ownsLocked(userId));
}

bool RoleService::overwritesEverydayLocked(quint64 roleId) const {
    for (const QVector<Overwrite>& set : overwrites_)
        for (const Overwrite& w : set)
            if (!w.member && w.id == roleId && !everydayOnly(w.allow)) return false;
    return true;
}

bool RoleService::pickable(quint64 roleId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd() || it->isBuiltin() || it->divider || !it->selfAssignable) return false;
    if (!everydayOnly(it->permissions)) return false;

    // Read before the walk: a change that lands meanwhile moves it on, and the next ask builds again.
    const uint64_t at = rolesGeneration_.load(std::memory_order_acquire);
    std::lock_guard<std::mutex> guard(everydayMutex_);
    if (everydayAt_ != at) {
        beyondEveryday_.clear();
        for (const QVector<Overwrite>& set : overwrites_)
            for (const Overwrite& w : set)
                if (!w.member && !everydayOnly(w.allow)) beyondEveryday_.insert(w.id);
        everydayAt_ = at;
    }
    return !beyondEveryday_.contains(roleId);
}

QHash<quint64, int> RoleService::holderCounts(const QVector<quint64>& roleIds) const {
    QHash<quint64, int> counts;

    std::shared_lock<std::shared_mutex> lock(mutex_);
    for (quint64 id : roleIds) counts.insert(id, holders_.value(id, 0));
    return counts;
}

bool RoleService::exemptFromAnActiveLock(quint64 roleId, qint64 nowMs) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    for (const ChannelModeration& m : moderation_)
        if (m.lockActive(nowMs) && m.exempt.contains(roleId)) return true;
    return false;
}

void RoleService::holderAddedLocked(quint64 role) {
    ++holders_[role];
}

void RoleService::holdersDroppedLocked(const QVector<quint64>& held) {
    for (quint64 role : held) {
        const auto it = holders_.find(role);
        if (it == holders_.end()) continue;
        if (--*it <= 0) holders_.erase(it);
    }
}

bool RoleService::canTarget(uint64_t actorId, uint64_t targetId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto& sorted = sortedLocked();
    return model::canTarget(model::topPosition(sorted, userRoles_.value(actorId), ownsLocked(actorId)), ownsLocked(actorId),
                            model::topPosition(sorted, userRoles_.value(targetId), ownsLocked(targetId)), ownsLocked(targetId));
}

QVector<Overwrite> RoleService::overwrites(uint64_t targetId, bool category) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    if (!category && !ownSets_.contains(targetId)) return {};
    return overwrites_.value(targetKey(targetId, category));
}

bool RoleService::synced(uint64_t channelId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return !ownSets_.contains(channelId);
}

QVector<Overwrite> RoleService::effectiveOverwrites(uint64_t channelId, uint64_t categoryId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return effectiveLocked(channelId, categoryId);
}

QVector<RoleService::RoleOverwrite> RoleService::overwritesForRole(quint64 roleId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    QVector<RoleOverwrite> out;
    for (auto it = overwrites_.constBegin(); it != overwrites_.constEnd(); ++it) {
        // The key is targetKey()'s: the id, and a low bit for a category.
        const bool category = (it.key() & 1u) != 0;
        const uint64_t target = static_cast<uint64_t>(it.key() >> 1);
        // A synced channel's leftovers, if any, apply nowhere.
        if (!category && !ownSets_.contains(target)) continue;
        for (const Overwrite& w : *it)
            if (!w.member && w.id == roleId) out.append({ target, category, w });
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

RoleService::WriteLock::~WriteLock() {
    // After the change is in memory, so whoever reads a generation after it sees it moved.
    if (reach_ == Reach::Roles) service_.rolesGeneration_.fetch_add(1, std::memory_order_release);
    service_.generation_.fetch_add(1, std::memory_order_release);

    // Still holding the writers' lock: listeners hear of changes in the order they were made.
    if (reach_ == Reach::Holder && service_.holdersChanged_) {
        try {
            service_.holdersChanged_(holder_);
        } catch (...) {
            qWarning() << "A role change was made but not passed on to the caches";
        }
    }
}

QString RoleService::renumberInto(QHash<quint64, RoleDef>& next) {
    // Dense from 1, in the order they have in next; the builtins keep theirs.
    QVector<RoleDef*> ordered;
    for (RoleDef& r : next)
        if (!r.isBuiltin()) ordered.append(&r);

    std::sort(ordered.begin(), ordered.end(), [](const RoleDef* a, const RoleDef* b) {
        if (a->position != b->position) return a->position < b->position;
        return a->id < b->id;
    });

    // Measured against what is stored: a role new in next is stored as next
    // has it, every other as roles_ has it. Against next alone a reorder,
    // which only swaps positions that are dense already, would write nothing.
    QVector<QPair<quint64, int>> moved;
    for (int i = 0; i < ordered.size(); ++i) {
        const auto stored = roles_.constFind(ordered[i]->id);
        const int storedPosition = stored != roles_.constEnd() ? stored->position : ordered[i]->position;
        if (storedPosition != i + 1) moved.append({ ordered[i]->id, i + 1 });
    }

    // All of it or none: next changes only once the commit has.
    if (!moved.isEmpty()) {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        q.prepare(QStringLiteral("UPDATE roles SET position = :p WHERE role_id = :id"));
        for (const auto& [id, position] : moved) {
            rowseal::Hold hold;
            q.bindValue(":p", position);
            q.bindValue(":id", u64(id));
            if (!hold.read(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(id)) || !q.exec() || !hold.reseal(db)) {
                qWarning() << "renumbering roles failed:" << q.lastError().text();
                db.rollback();
                return QStringLiteral("SERVER_ERROR");
            }
        }
        if (!db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    for (int i = 0; i < ordered.size(); ++i) ordered[i]->position = i + 1;
    return {};
}

QString RoleService::createRole(const RoleDef& def, quint64* newId) {
    if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
    if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");

    WriteLock lock(*this);

    // Every permission check walks the whole table, and every change is sent
    // to everyone: a server does not need hundreds of roles.
    if (roles_.size() >= kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");
    for (const RoleDef& r : std::as_const(roles_))
        if (namesLookAlike(r.name, def.name)) return QStringLiteral("NAME_TAKEN");

    RoleDef r = def.divider ? asDivider(def) : def;
    r.id = generateSnowflake();
    r.position = 0;   // renumbered to 1 below, pushing the rest up
    r.permissions &= kAllPermissions;
    r.selfAssignable = false;   // a choice made on the role once it is there, by someone who sees what it allows

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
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
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
        if (!rowseal::reseal(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(r.id)) || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    // Placed on a copy, so no reader sees the new role before it has its place.
    QHash<quint64, RoleDef> next = roles_;
    next.insert(r.id, r);
    if (newId) *newId = r.id;
    const QString renumbered = renumberInto(next);

    // In memory whether or not the renumbering was written: the role itself was.
    lock.apply([&] {
        roles_ = std::move(next);
        resortLocked();
    });
    return renumbered;
}

QString RoleService::createRoles(const QVector<RoleDef>& defs, QVector<quint64>* newIds) {
    for (const RoleDef& def : defs) {
        if (!validName(def.name)) return QStringLiteral("INVALID_NAME");
        if ((def.permissions & ~kAllPermissions) != 0) return QStringLiteral("INVALID_PERMISSIONS");
    }

    WriteLock lock(*this);
    if (roles_.size() + defs.size() > kMaxRoles) return QStringLiteral("TOO_MANY_ROLES");

    // Unique as createRole() has them (namesLookAlike()): regardless of case
    // or of look-alike letters, the new ones among themselves too. Each name
    // stands for both its keys, so one pass finds any pair.
    QSet<QString> names;
    const auto keysOf = [](const QString& name) {
        QStringList keys{ QStringLiteral("case:") + name.toCaseFolded() };
        const QString look = synapsys::utils::lookAlikeKey(name);
        if (!look.isEmpty()) keys << QStringLiteral("look:") + look;
        return keys;
    };
    for (const RoleDef& r : std::as_const(roles_))
        for (const QString& key : keysOf(r.name)) names.insert(key);
    for (const RoleDef& def : defs) {
        const QStringList keys = keysOf(def.name);
        for (const QString& key : keys)
            if (names.contains(key)) return QStringLiteral("NAME_TAKEN");
        for (const QString& key : keys) names.insert(key);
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
            r.selfAssignable = false;   // an imported role is never one members may pick until the owner says so

            q.bindValue(":id", u64(r.id));
            q.bindValue(":name", r.name);
            q.bindValue(":color", r.color);
            q.bindValue(":position", r.position);
            q.bindValue(":perms", u64(r.permissions));
            q.bindValue(":hoist", r.hoist ? 1 : 0);
            q.bindValue(":mentionable", r.mentionable ? 1 : 0);
            q.bindValue(":divider", r.divider ? 1 : 0);
            if (!q.exec()
                || !rowseal::reseal(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(r.id))) {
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

    QHash<quint64, RoleDef> next = roles_;
    for (const RoleDef& r : std::as_const(made)) {
        next.insert(r.id, r);
        if (newIds) newIds->append(r.id);
    }
    const QString renumbered = renumberInto(next);

    lock.apply([&] {
        roles_ = std::move(next);
        resortLocked();
    });
    return renumbered;
}

QString RoleService::updateRole(const RoleDef& def, const RoleDef* expected) {
    WriteLock lock(*this);
    const auto it = roles_.constFind(def.id);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");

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

        // Members may pick it only while it allows everyday things alone. Asked for, that is checked here;
        // kept, it goes by itself when the role gains more.
        const bool fits = everydayOnly(r.permissions) && overwritesEverydayLocked(r.id);
        if (def.selfAssignable && !it->selfAssignable && !fits) return QStringLiteral("NOT_EVERYDAY");
        r.selfAssignable = def.selfAssignable && fits;
    }

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        // Its place and kind are not written here, so the row is sealed again only if it held.
        rowseal::Hold hold;
        if (!hold.read(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(r.id))) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }

        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "UPDATE roles SET name = :name, color = :color, permissions = :perms, hoist = :hoist, mentionable = :mentionable, "
            "self_assignable = :pick WHERE role_id = :id"));
        q.bindValue(":name", r.name);
        q.bindValue(":color", r.color);
        q.bindValue(":perms", u64(r.permissions));
        q.bindValue(":hoist", r.hoist ? 1 : 0);
        q.bindValue(":mentionable", r.mentionable ? 1 : 0);
        q.bindValue(":pick", r.selfAssignable ? 1 : 0);
        q.bindValue(":id", u64(r.id));
        if (!q.exec()) {
            qWarning() << "updateRole failed:" << q.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
        if (!hold.reseal(db) || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] {
        roles_.insert(r.id, r);
        resortLocked();
    });
    return {};
}

QString RoleService::deleteRole(quint64 id) {
    WriteLock lock(*this);
    const auto it = roles_.constFind(id);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");

    {
        // Assignments and overwrites go with it through the foreign keys; deleteRows tells the anchor of those too.
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");
        if (!rowseal::deleteRows(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(id)) || !db.commit()) {
            qWarning() << "deleteRole failed";
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    QHash<quint64, RoleDef> next = roles_;
    next.remove(id);
    const QString renumbered = renumberInto(next);

    lock.apply([&] {
        roles_ = std::move(next);
        for (auto& held : userRoles_) held.removeAll(id);
        holders_.remove(id);
        for (auto& m : moderation_) m.exempt.removeAll(id);
        for (auto& list : overwrites_)
            list.erase(std::remove_if(list.begin(), list.end(), [id](const Overwrite& w) { return !w.member && w.id == id; }), list.end());
        resortLocked();
    });
    return renumbered;
}

QString RoleService::toDivider(quint64 id, const QString& name, QVector<uint64_t>* formerHolders) {
    if (!validName(name)) return QStringLiteral("INVALID_NAME");

    WriteLock lock(*this);
    const auto it = roles_.constFind(id);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");

    // Only a role that gives nothing, here or in any channel: its holders
    // lose it, and losing it must change nothing they can do.
    if (it->permissions != 0) return QStringLiteral("HAS_PERMISSIONS");
    for (const auto& list : std::as_const(overwrites_))
        for (const Overwrite& w : list)
            if (!w.member && w.id == id) return QStringLiteral("HAS_PERMISSIONS");

    if (name != it->name && nameTakenBy(id, name)) return QStringLiteral("NAME_TAKEN");

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        rowseal::Hold hold;

        QSqlQuery turn(db);
        turn.prepare(QStringLiteral(
            "UPDATE roles SET name = :name, color = 0, permissions = 0, hoist = 0, mentionable = 0, is_divider = 1 "
            "WHERE role_id = :id"));
        turn.bindValue(":name", name);
        turn.bindValue(":id", u64(id));

        if (!hold.read(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(id))
            || !turn.exec() || !rowseal::deleteRows(db, QStringLiteral("user_roles"), QStringLiteral("role_id = :id"), roleKey(id))
            || !hold.reseal(db) || !db.commit()) {
            qWarning() << "toDivider failed:" << turn.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    RoleDef r = asDivider(*it);
    r.name = name;

    // A divider leaves no channel open to anyone; its rows go with the
    // memory, and are skipped by the next load if this delete fails.
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        const bool cleared = db.transaction()
                             && rowseal::deleteRows(db, QStringLiteral("channel_lock_exempt"), QStringLiteral("role_id = :id"), roleKey(id))
                             && db.commit();
        if (!cleared) {
            db.rollback();
            qWarning() << "toDivider: lock exemptions not cleared";
        }
    }

    lock.apply([&] {
        roles_.insert(id, r);
        holders_.remove(id);
        for (auto& m : moderation_) m.exempt.removeAll(id);

        for (auto held = userRoles_.begin(); held != userRoles_.end();) {
            if (held->removeAll(id) > 0 && formerHolders) formerHolders->append(held.key());
            held = held->isEmpty() ? userRoles_.erase(held) : std::next(held);
        }

        resortLocked();
    });
    return {};
}

QString RoleService::reorder(const QVector<quint64>& idsHighToLow) {
    WriteLock lock(*this);
    for (quint64 id : idsHighToLow) {
        const auto it = roles_.constFind(id);
        if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
        if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    }

    // The listed roles trade places among the slots they already hold and
    // nothing else moves: a role can never be lifted past one that was not
    // listed, so a manager cannot raise a role above their own top.
    QVector<int> held;
    for (quint64 id : idsHighToLow) held.append(roles_.value(id).position);
    std::sort(held.begin(), held.end(), std::greater<int>());

    QHash<quint64, RoleDef> next = roles_;
    for (int i = 0; i < idsHighToLow.size(); ++i) next[idsHighToLow[i]].position = held[i];

    // Nothing was written if this failed, so nothing changes.
    const QString renumbered = renumberInto(next);
    if (!renumbered.isEmpty()) return renumbered;

    lock.apply([&] {
        roles_ = std::move(next);
        resortLocked();
    });
    return {};
}

QString RoleService::assign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt) {
    WriteLock lock(*this);
    lock.onlyHolder(userId);

    // Whatever was checked against may have moved since: the role's
    // permissions, its overwrites, the actor's own roles.
    if (checkedAt && generation_.load(std::memory_order_acquire) != *checkedAt) return QStringLiteral("ROLE_CHANGED");
    const auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");
    if (userRoles_.value(userId).contains(roleId)) return {};

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        // The row is its key alone: sealing one that was already there says nothing it did not.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT IGNORE INTO user_roles (user_id, role_id) VALUES (:u, :r)"));
        q.bindValue(":u", u64(userId));
        q.bindValue(":r", u64(roleId));
        if (!q.exec()) {
            qWarning() << "assign role failed:" << q.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
        if (!rowseal::reseal(db, QStringLiteral("user_roles"), QStringLiteral("user_id = :u AND role_id = :r"),
                             { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":r"), u64(roleId) } })
            || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] {
        userRoles_[userId].append(roleId);
        holderAddedLocked(roleId);
    });
    return {};
}

QString RoleService::unassign(uint64_t userId, quint64 roleId, std::optional<uint64_t> checkedAt) {
    WriteLock lock(*this);
    lock.onlyHolder(userId);

    // Whatever was checked against may have moved since: the role's
    // permissions, its overwrites, the actor's own roles.
    if (checkedAt && generation_.load(std::memory_order_acquire) != *checkedAt) return QStringLiteral("ROLE_CHANGED");
    const auto it = roles_.constFind(roleId);
    if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
    if (it->isBuiltin()) return QStringLiteral("BUILTIN");
    if (it->divider) return QStringLiteral("DIVIDER");

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");
        if (!rowseal::deleteRows(db, QStringLiteral("user_roles"), QStringLiteral("user_id = :u AND role_id = :r"),
                                 { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":r"), u64(roleId) } })
            || !db.commit()) {
            qWarning() << "unassign role failed";
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] {
        auto held = userRoles_.find(userId);
        if (held != userRoles_.end()) {
            if (held->removeAll(roleId) > 0) holdersDroppedLocked({ roleId });
            if (held->isEmpty()) userRoles_.erase(held);
        }
    });
    return {};
}

QString RoleService::swapRoles(uint64_t userId, const QVector<quint64>& drop, std::optional<quint64> add, std::optional<uint64_t> checkedAt) {
    WriteLock lock(*this);
    lock.onlyHolder(userId);

    if (checkedAt && generation_.load(std::memory_order_acquire) != *checkedAt) return QStringLiteral("ROLE_CHANGED");

    // Every role, before anything is written.
    QVector<quint64> named = drop;
    if (add) named.append(*add);
    for (quint64 roleId : std::as_const(named)) {
        const auto it = roles_.constFind(roleId);
        if (it == roles_.constEnd()) return QStringLiteral("ROLE_NOT_FOUND");
        if (it->isBuiltin()) return QStringLiteral("BUILTIN");
        if (it->divider) return QStringLiteral("DIVIDER");
    }

    const QVector<quint64> held = userRoles_.value(userId);
    QVector<quint64> taking;
    for (quint64 roleId : drop)
        if (held.contains(roleId) && !taking.contains(roleId)) taking.append(roleId);
    const bool giving = add && !held.contains(*add);
    if (taking.isEmpty() && !giving) return {};

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        bool ok = true;
        for (quint64 roleId : std::as_const(taking))
            ok = ok && rowseal::deleteRows(db, QStringLiteral("user_roles"), QStringLiteral("user_id = :u AND role_id = :r"),
                                           { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":r"), u64(roleId) } });
        if (ok && giving) {
            q.prepare(QStringLiteral("INSERT IGNORE INTO user_roles (user_id, role_id) VALUES (:u, :r)"));
            q.bindValue(":u", u64(userId));
            q.bindValue(":r", u64(*add));
            ok = q.exec()
              && rowseal::reseal(db, QStringLiteral("user_roles"), QStringLiteral("user_id = :u AND role_id = :r"),
                                 { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":r"), u64(*add) } });
        }
        if (!ok || !db.commit()) {
            qWarning() << "swap roles failed:" << q.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] {
        QVector<quint64>& mine = userRoles_[userId];
        for (quint64 roleId : std::as_const(taking)) mine.removeAll(roleId);
        holdersDroppedLocked(taking);
        if (giving) {
            mine.append(*add);
            holderAddedLocked(*add);
        }
        if (mine.isEmpty()) userRoles_.remove(userId);
    });
    return {};
}

QString RoleService::setOwner(uint64_t userId) {
    WriteLock lock(*this);
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery set(db);
        set.prepare(QStringLiteral("INSERT INTO user_roles (user_id, role_id) VALUES (:u, :r)"));
        set.bindValue(":u", u64(userId));
        set.bindValue(":r", u64(kOwnerRoleId));

        if (!rowseal::deleteRows(db, QStringLiteral("user_roles"), QStringLiteral("role_id = :r"), { { QStringLiteral(":r"), u64(kOwnerRoleId) } })
            || !set.exec()
            || !rowseal::reseal(db, QStringLiteral("user_roles"), QStringLiteral("user_id = :u AND role_id = :r"),
                                { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":r"), u64(kOwnerRoleId) } })
            || !db.commit()) {
            qWarning() << "setOwner failed:" << set.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] { owner_ = userId; });
    return {};
}

bool RoleService::writeEntry(QSqlDatabase& db, uint64_t targetId, bool category, const Overwrite& entry) {
    const QString table = entry.member ? QStringLiteral("member_overwrites") : QStringLiteral("permission_overwrites");
    const QString subject = entry.member ? QStringLiteral("user_id") : QStringLiteral("role_id");

    const QString where = QStringLiteral("target_id = :t AND target_kind = :k AND %1 = :s").arg(subject);
    const QVariantMap key{ { QStringLiteral(":t"), u64(targetId) }, { QStringLiteral(":k"), category ? 1 : 0 },
                           { QStringLiteral(":s"), u64(entry.id) } };
    if (entry.empty()) return rowseal::deleteRows(db, table, where, key);

    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO %1 (target_id, target_kind, %2, allow_bits, deny_bits, required) VALUES (:t, :k, :s, :a, :d, :r) "
                             "ON DUPLICATE KEY UPDATE allow_bits = :a2, deny_bits = :d2, required = :r2").arg(table, subject));
    q.bindValue(":a", u64(entry.allow));
    q.bindValue(":d", u64(entry.deny));
    q.bindValue(":a2", u64(entry.allow));
    q.bindValue(":d2", u64(entry.deny));
    q.bindValue(":r", entry.required ? 1 : 0);
    q.bindValue(":r2", entry.required ? 1 : 0);
    q.bindValue(":t", u64(targetId));
    q.bindValue(":k", category ? 1 : 0);
    q.bindValue(":s", u64(entry.id));

    if (!q.exec()) {
        qWarning() << "Writing an overwrite failed:" << q.lastError().text();
        return false;
    }

    // Every sealed column is written above: the row is the server's whole, whatever was there.
    return rowseal::reseal(db, table, where, key);
}

bool RoleService::writeCopyLocked(QSqlDatabase& db, uint64_t channelId, uint64_t categoryId) {
    // Whatever a synced channel had left behind goes first: the copy is all it holds.
    for (const QString& table : { QStringLiteral("permission_overwrites"), QStringLiteral("member_overwrites") }) {
        if (!rowseal::deleteRows(db, table, QStringLiteral("target_id = :t AND target_kind = 0"), { { QStringLiteral(":t"), u64(channelId) } })) {
            qWarning() << "Copying a category's set failed";
            return false;
        }
    }

    // A row already there is one the load did not take, so one that failed its
    // seal: written over whole, every sealed column, so the seal covers only what the server said.
    const QVariantMap byChannel{ { QStringLiteral(":c"), u64(channelId) } };
    QSqlQuery own(db);
    own.prepare(QStringLiteral("INSERT INTO channel_own_permissions (channel_id, pending_fold) VALUES (:c, 0) "
                               "ON DUPLICATE KEY UPDATE pending_fold = 0"));
    own.bindValue(":c", u64(channelId));
    if (!own.exec() || !rowseal::reseal(db, QStringLiteral("channel_own_permissions"), QStringLiteral("channel_id = :c"), byChannel)) {
        qWarning() << "Copying a category's set failed:" << own.lastError().text();
        return false;
    }

    for (const Overwrite& w : overwrites_.value(targetKey(categoryId, true)))
        if (!writeEntry(db, channelId, false, w)) return false;
    return true;
}

QString RoleService::setOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const Overwrite& overwrite,
                                  bool memberExists, bool* pickDropped) {
    if (pickDropped) *pickDropped = false;
    Overwrite w = overwrite;
    w.allow &= kChannelPermissions;
    w.deny  &= kChannelPermissions;
    w.deny  &= ~w.allow;   // one or the other, never both
    w.required = w.required && !w.member && !w.isEveryone();

    if (w.empty()) return clearOverwrite(targetId, categoryId, category, w);

    WriteLock lock(*this);
    if (w.member) {
        if (w.id == 0 || !memberExists) return QStringLiteral("USER_NOT_FOUND");
    } else {
        if (!roles_.contains(w.id)) return QStringLiteral("ROLE_NOT_FOUND");
        if (roles_.value(w.id).divider) return QStringLiteral("DIVIDER");
    }

    // A synced channel's first change: it takes its category's set, and this on top.
    const bool copying = !category && !ownSets_.contains(targetId);
    const QVector<Overwrite> before = copying ? overwrites_.value(targetKey(categoryId, true))
                                              : overwrites_.value(targetKey(targetId, category));

    // Members are not as few as roles: a target says something about a bounded number of them.
    if (w.member) {
        int members = 0;
        for (const Overwrite& other : before)
            if (other.member && !other.sameSubject(w)) ++members;
        if (members >= kMaxMemberOverwrites) return QStringLiteral("TOO_MANY_OVERWRITES");
    }
    if (w.required && std::count_if(before.cbegin(), before.cend(), [&](const Overwrite& o) { return o.required && !o.sameSubject(w); })
                          >= kMaxRequiredRoles)
        return QStringLiteral("TOO_MANY_OVERWRITES");

    // A role members may pick, allowed more here than everyday things: they may pick it no more.
    const bool dropPick = !w.member && roles_.value(w.id).selfAssignable && !everydayOnly(w.allow);

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        bool written = (!copying || writeCopyLocked(db, targetId, categoryId)) && writeEntry(db, targetId, category, w);
        if (written && dropPick) {
            rowseal::Hold hold;
            QSqlQuery q(db);
            q.prepare(QStringLiteral("UPDATE roles SET self_assignable = 0 WHERE role_id = :id"));
            q.bindValue(":id", u64(w.id));
            written = hold.read(db, QStringLiteral("roles"), QStringLiteral("role_id = :id"), roleKey(w.id)) && q.exec() && hold.reseal(db);
        }
        if (!written || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    const QVector<Overwrite> after = withEntry(before, w);
    lock.apply([&] {
        if (copying) ownSets_.insert(targetId);
        overwrites_.insert(targetKey(targetId, category), after);
        if (w.member || copying) recountMembersLocked();
        if (dropPick) {
            roles_[w.id].selfAssignable = false;
            resortLocked();
        }
    });
    if (pickDropped) *pickDropped = dropPick;
    return {};
}

QString RoleService::clearOverwrite(uint64_t targetId, uint64_t categoryId, bool category, const Overwrite& subject) {
    WriteLock lock(*this);

    const bool copying = !category && !ownSets_.contains(targetId);
    const QVector<Overwrite> before = copying ? overwrites_.value(targetKey(categoryId, true))
                                              : overwrites_.value(targetKey(targetId, category));

    // Nothing said about them is nothing to take away; a synced channel stays synced.
    const bool present = std::any_of(before.cbegin(), before.cend(), [&](const Overwrite& w) { return w.sameSubject(subject); });
    if (!present) return {};

    Overwrite none;
    none.id = subject.id;
    none.member = subject.member;

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        const bool written = (!copying || writeCopyLocked(db, targetId, categoryId)) && writeEntry(db, targetId, category, none);
        if (!written || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    const QVector<Overwrite> after = withEntry(before, none);
    lock.apply([&] {
        if (copying) ownSets_.insert(targetId);
        if (after.isEmpty()) overwrites_.remove(targetKey(targetId, category));
        else overwrites_.insert(targetKey(targetId, category), after);
        if (none.member || copying) recountMembersLocked();
    });
    return {};
}

QString RoleService::detach(uint64_t channelId, uint64_t categoryId) {
    WriteLock lock(*this);
    if (ownSets_.contains(channelId)) return {};

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");
        if (!writeCopyLocked(db, channelId, categoryId) || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    const QVector<Overwrite> copy = overwrites_.value(targetKey(categoryId, true));
    lock.apply([&] {
        ownSets_.insert(channelId);
        if (copy.isEmpty()) overwrites_.remove(targetKey(channelId, false));
        else overwrites_.insert(targetKey(channelId, false), copy);
        recountMembersLocked();
    });
    return {};
}

QString RoleService::sync(uint64_t channelId) {
    WriteLock lock(*this);
    if (!ownSets_.contains(channelId)) return {};

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        const QVariantMap byChannel{ { QStringLiteral(":t"), u64(channelId) } };
        const bool written =
            rowseal::deleteRows(db, QStringLiteral("permission_overwrites"), QStringLiteral("target_id = :t AND target_kind = 0"), byChannel)
            && rowseal::deleteRows(db, QStringLiteral("member_overwrites"), QStringLiteral("target_id = :t AND target_kind = 0"), byChannel)
            && rowseal::deleteRows(db, QStringLiteral("channel_own_permissions"), QStringLiteral("channel_id = :t"), byChannel);
        if (!written) qWarning() << "Syncing a channel failed";
        if (!written || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] {
        ownSets_.remove(channelId);
        overwrites_.remove(targetKey(channelId, false));
        recountMembersLocked();
    });
    return {};
}

void RoleService::removeOverwritesFor(uint64_t targetId, bool category) {
    WriteLock lock(*this);
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();

        // Table and condition; all of them go in one transaction, or none.
        QVector<std::pair<QString, QString>> deletes{
            { QStringLiteral("permission_overwrites"), QStringLiteral("target_id = :t AND target_kind = :k") },
            { QStringLiteral("member_overwrites"), QStringLiteral("target_id = :t AND target_kind = :k") } };
        if (!category) {
            deletes.append({ QStringLiteral("channel_own_permissions"), QStringLiteral("channel_id = :t") });
            deletes.append({ QStringLiteral("channel_moderation"), QStringLiteral("channel_id = :t") });
            deletes.append({ QStringLiteral("channel_lock_exempt"), QStringLiteral("channel_id = :t") });
        }

        bool removed = db.transaction();
        for (const auto& [table, where] : std::as_const(deletes)) {
            QVariantMap binds{ { QStringLiteral(":t"), u64(targetId) } };
            if (where.contains(QLatin1String(":k"))) binds.insert(QStringLiteral(":k"), category ? 1 : 0);
            removed = removed && rowseal::deleteRows(db, table, where, binds);
        }
        if (!removed || !db.commit()) {
            db.rollback();
            qWarning() << "removeOverwritesFor failed";
        }
    }

    lock.apply([&] {
        overwrites_.remove(targetKey(targetId, category));
        if (!category) {
            ownSets_.remove(targetId);
            moderation_.remove(targetId);
        }
        recountMembersLocked();
    });
}

void RoleService::foldPendingChannels(const std::function<uint64_t(uint64_t)>& categoryOf) {
    // Which channels wait, and where each is, before the lock: the lookup takes the channel cache's.
    QVector<uint64_t> pending;
    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        if (!q.exec(sealedSelect(QStringLiteral("channel_own_permissions"), QStringLiteral("WHERE pending_fold = 1")))) {
            qWarning() << "Reading the channels to fold failed:" << q.lastError().text();
            return;
        }
        while (q.next())
            if (rowseal::verify(QStringLiteral("channel_own_permissions"), q.record())) pending.append(q.value("channel_id").toULongLong());
    }
    if (pending.isEmpty()) return;

    QHash<uint64_t, uint64_t> placed;
    for (uint64_t channel : pending) {
        // Not known now, say with the channels unread: left for the next start, as it is.
        const uint64_t category = categoryOf(channel);
        if (category != 0) placed.insert(channel, category);
    }
    if (placed.isEmpty()) return;

    WriteLock lock(*this);
    QHash<uint64_t, QVector<Overwrite>> folded;
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return;

        bool written = true;
        for (auto it = placed.constBegin(); it != placed.constEnd() && written; ++it) {
            const QVector<Overwrite> onCategory = overwrites_.value(targetKey(it.value(), true));
            const QVector<Overwrite> onChannel = overwrites_.value(targetKey(it.key(), false));

            // The category's entry with the channel's laid over it, bit by bit, as the two applied before.
            // A bit the channel's @everyone entry set was set for everyone, whatever the category's roles said.
            const Overwrite channelEveryone = entryFor(onChannel, Overwrite{ kEveryoneRoleId, 0, 0 });
            const quint64 shadowed = channelEveryone.allow | channelEveryone.deny;

            QVector<Overwrite> merged = onChannel;
            for (Overwrite below : onCategory) {
                if (!below.isEveryone()) {
                    below.allow &= ~shadowed;
                    below.deny &= ~shadowed;
                }
                const Overwrite above = entryFor(onChannel, below);
                Overwrite w = below;
                w.allow = (below.allow & ~above.deny) | above.allow;
                w.deny  = ((below.deny & ~above.allow) | above.deny) & ~w.allow;
                merged = withEntry(merged, w);
                written = written && writeEntry(db, it.key(), false, w);
            }

            // The row is its key and this flag: the update sets all of it.
            QSqlQuery done(db);
            done.prepare(QStringLiteral("UPDATE channel_own_permissions SET pending_fold = 0 WHERE channel_id = :c"));
            done.bindValue(":c", u64(it.key()));
            written = written && done.exec()
                   && rowseal::reseal(db, QStringLiteral("channel_own_permissions"), QStringLiteral("channel_id = :c"),
                                      { { QStringLiteral(":c"), u64(it.key()) } });
            folded.insert(it.key(), merged);
        }

        if (!written || !db.commit()) {
            qWarning() << "Folding categories into their channels failed; tried again at the next start.";
            db.rollback();
            return;
        }
    }

    lock.apply([&] {
        for (auto it = folded.constBegin(); it != folded.constEnd(); ++it) {
            if (it->isEmpty()) overwrites_.remove(targetKey(it.key(), false));
            else overwrites_.insert(targetKey(it.key(), false), *it);
        }
        recountMembersLocked();
    });
}

void RoleService::forgetUser(uint64_t userId) {
    WriteLock lock(*this);

    // The owner leaving changes what the owner role means; anyone else, only their own view.
    if (!ownsLocked(userId)) lock.onlyHolder(userId);

    lock.apply([&] {
        holdersDroppedLocked(userRoles_.value(userId));
        userRoles_.remove(userId);
        timeouts_.remove(userId);
        if (ownsLocked(userId)) owner_ = 0;

        // Whatever was said about them as a member went with the account, through the foreign key.
        if (!memberEntries_.contains(userId)) return;
        for (auto it = overwrites_.begin(); it != overwrites_.end();) {
            it->erase(std::remove_if(it->begin(), it->end(), [userId](const Overwrite& w) { return w.member && w.id == userId; }), it->end());
            it = it->isEmpty() ? overwrites_.erase(it) : std::next(it);
        }
        memberEntries_.remove(userId);
    });
}

bool RoleService::forgetModerator(uint64_t userId) {
    WriteLock lock(*this);
    lock.onlyModeration();

    // Who set a time-out is kept only in the row; who locked a channel in
    // memory too, and written back with every change to its moderation.
    bool ok = false;
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();

        // The rows are held by the moderator before the update and sealed
        // again by their keys after it: matched by set_by = 0 afterwards, the
        // seal would also cover rows that never named them.
        const QVariantMap byModerator{ { QStringLiteral(":u"), u64(userId) } };
        rowseal::Hold timedOut;
        rowseal::Hold lockedChannels;
        QSqlQuery timeouts(db);
        timeouts.prepare(QStringLiteral("UPDATE member_timeouts SET set_by = 0 WHERE set_by = :u"));
        timeouts.bindValue(":u", u64(userId));
        QSqlQuery locks(db);
        locks.prepare(QStringLiteral("UPDATE channel_moderation SET locked_by = 0 WHERE locked_by = :u"));
        locks.bindValue(":u", u64(userId));
        ok = db.transaction()
          && timedOut.read(db, QStringLiteral("member_timeouts"), QStringLiteral("set_by = :u"), byModerator)
          && lockedChannels.read(db, QStringLiteral("channel_moderation"), QStringLiteral("locked_by = :u"), byModerator)
          && timeouts.exec() && locks.exec()
          && timedOut.reseal(db) && lockedChannels.reseal(db)
          && db.commit();
        if (!ok) {
            qWarning() << "Forgetting a moderator's time-outs and locks failed:" << timeouts.lastError().text() << locks.lastError().text();
            db.rollback();
        }
    }

    lock.apply([&] {
        for (auto it = moderation_.begin(); it != moderation_.end(); ++it)
            if (it->lockedBy == userId) it->lockedBy = 0;
    });
    return ok;
}

// --- Time-outs, slow mode and locks ---

qint64 RoleService::timedOutUntilLocked(uint64_t userId, qint64 now) const {
    const auto it = timeouts_.constFind(userId);
    return it != timeouts_.constEnd() && *it > now ? *it : 0;
}

bool RoleService::lockedOutLocked(uint64_t userId, uint64_t channelId, qint64 now) const {
    const auto it = moderation_.constFind(channelId);
    if (it == moderation_.constEnd() || !it->lockActive(now)) return false;

    const QVector<quint64> held = userRoles_.value(userId);
    for (quint64 role : it->exempt)
        if (held.contains(role)) return false;
    return true;
}

qint64 RoleService::timedOutUntil(uint64_t userId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return timedOutUntilLocked(userId, nowMs());
}

RoleService::ChannelModeration RoleService::moderation(uint64_t channelId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return moderation_.value(channelId);
}

bool RoleService::lockedOut(uint64_t userId, uint64_t channelId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    if (ownsLocked(userId)) return false;
    if (model::serverPermissions(sortedLocked(), userRoles_.value(userId), false) & Administrator) return false;
    return lockedOutLocked(userId, channelId, nowMs());
}

QJsonObject RoleService::moderationJson(uint64_t channelId) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = moderation_.constFind(channelId);
    if (it == moderation_.constEnd()) return {};

    QJsonObject out;
    if (it->slowSeconds > 0) out["slowSeconds"] = it->slowSeconds;

    if (it->lockActive(nowMs())) {
        QJsonArray exempt;
        for (quint64 role : it->exempt) exempt.append(QString::number(role));
        out["lock"] = QJsonObject{ {"until", QString::number(it->lockUntilMs)},
                                   {"by", QString::number(it->lockedBy)},
                                   {"exempt", exempt} };
    }
    return out;
}

QString RoleService::setTimeout(uint64_t userId, qint64 untilMs, uint64_t setBy) {
    if (userId == 0 || untilMs <= nowMs()) return QStringLiteral("INVALID_DURATION");

    WriteLock lock(*this);
    lock.onlyModeration();
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO member_timeouts (user_id, until_ms, set_by) VALUES (:u, :until, :by) "
                                 "ON DUPLICATE KEY UPDATE until_ms = VALUES(until_ms), set_by = VALUES(set_by)"));
        q.bindValue(":u", u64(userId));
        q.bindValue(":until", untilMs);
        q.bindValue(":by", u64(setBy));
        if (!q.exec()) {
            qWarning() << "setTimeout failed:" << q.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
        // Every sealed column is written, so the row is sealed whole.
        if (!rowseal::reseal(db, QStringLiteral("member_timeouts"), QStringLiteral("user_id = :u"), { { QStringLiteral(":u"), u64(userId) } })
            || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    lock.apply([&] { timeouts_.insert(userId, untilMs); });
    return {};
}

bool RoleService::clearTimeout(uint64_t userId, std::optional<qint64> onlyIfUntil) {
    WriteLock lock(*this);
    lock.onlyModeration();

    const auto it = timeouts_.constFind(userId);
    if (it == timeouts_.constEnd()) return false;
    if (onlyIfUntil && *it != *onlyIfUntil) return false;
    const qint64 until = *it;

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        const bool removed = db.transaction()
                             && rowseal::deleteRows(db, QStringLiteral("member_timeouts"), QStringLiteral("user_id = :u AND until_ms = :until"),
                                                    { { QStringLiteral(":u"), u64(userId) }, { QStringLiteral(":until"), until } })
                             && db.commit();
        if (!removed) {
            // Left in memory too: a time-out that stays is safer than one that
            // ends here and comes back at the next start.
            db.rollback();
            qWarning() << "clearTimeout failed";
            return false;
        }
    }

    lock.apply([&] { timeouts_.remove(userId); });
    return true;
}

bool RoleService::writeModerationLocked(uint64_t channelId, const ChannelModeration& m) {
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    if (!db.transaction()) return false;

    const QVariantMap byChannel{ { QStringLiteral(":c"), u64(channelId) } };
    const bool empty = m.slowSeconds == 0 && !m.locked;

    bool ok = rowseal::deleteRows(db, QStringLiteral("channel_lock_exempt"), QStringLiteral("channel_id = :c"), byChannel);

    QSqlQuery row(db);
    if (empty) {
        ok = ok && rowseal::deleteRows(db, QStringLiteral("channel_moderation"), QStringLiteral("channel_id = :c"), byChannel);
    } else {
        row.prepare(QStringLiteral(
            "INSERT INTO channel_moderation (channel_id, slow_seconds, locked, lock_until_ms, locked_by) "
            "VALUES (:c, :slow, :locked, :until, :by) "
            "ON DUPLICATE KEY UPDATE slow_seconds = VALUES(slow_seconds), locked = VALUES(locked), "
            "lock_until_ms = VALUES(lock_until_ms), locked_by = VALUES(locked_by)"));
        row.bindValue(":slow", m.slowSeconds);
        row.bindValue(":locked", m.locked ? 1 : 0);
        row.bindValue(":until", m.lockUntilMs);
        row.bindValue(":by", u64(m.lockedBy));
        row.bindValue(":c", u64(channelId));
        ok = ok && row.exec();
    }

    for (quint64 role : m.exempt) {
        if (!ok) break;
        QSqlQuery add(db);
        add.prepare(QStringLiteral("INSERT IGNORE INTO channel_lock_exempt (channel_id, role_id) VALUES (:c, :r)"));
        add.bindValue(":c", u64(channelId));
        add.bindValue(":r", u64(role));
        ok = add.exec();
    }

    // The upsert writes every sealed column, and the exemptions were all deleted above: every row is the server's whole.
    ok = ok && (empty || rowseal::reseal(db, QStringLiteral("channel_moderation"), QStringLiteral("channel_id = :c"), byChannel))
            && rowseal::reseal(db, QStringLiteral("channel_lock_exempt"), QStringLiteral("channel_id = :c"), byChannel);

    if (!ok || !db.commit()) {
        qWarning() << "channel moderation not saved:" << row.lastError().text();
        db.rollback();
        return false;
    }
    return true;
}

QString RoleService::setSlowMode(uint64_t channelId, int seconds) {
    if (channelId == 0) return QStringLiteral("CHANNEL_NOT_FOUND");
    if (!model::isSlowModeChoice(seconds)) return QStringLiteral("INVALID_SLOW_MODE");

    WriteLock lock(*this);
    lock.onlyModeration();

    ChannelModeration m = moderation_.value(channelId);
    m.slowSeconds = seconds;
    if (!writeModerationLocked(channelId, m)) return QStringLiteral("SERVER_ERROR");

    lock.apply([&] {
        if (m.slowSeconds == 0 && !m.locked) moderation_.remove(channelId);
        else moderation_.insert(channelId, m);
    });
    return {};
}

QString RoleService::setLock(uint64_t channelId, bool locked, qint64 untilMs, uint64_t by, const QVector<quint64>& exempt) {
    if (channelId == 0) return QStringLiteral("CHANNEL_NOT_FOUND");
    if (locked && untilMs != 0 && untilMs <= nowMs()) return QStringLiteral("INVALID_DURATION");
    if (exempt.size() > model::kLockMaxExempt) return QStringLiteral("TOO_MANY_ROLES");

    WriteLock lock(*this);
    lock.onlyModeration();

    QVector<quint64> roles;
    if (locked) {
        for (quint64 role : exempt) {
            const auto it = roles_.constFind(role);
            if (it == roles_.constEnd() || it->divider) return QStringLiteral("ROLE_NOT_FOUND");
            if (it->isEveryone()) return QStringLiteral("BUILTIN");
            if (!roles.contains(role)) roles.append(role);
        }
    }

    ChannelModeration m = moderation_.value(channelId);
    m.locked      = locked;
    m.lockUntilMs = locked ? untilMs : 0;
    m.lockedBy    = locked ? by : 0;
    m.exempt      = roles;
    if (!writeModerationLocked(channelId, m)) return QStringLiteral("SERVER_ERROR");

    lock.apply([&] {
        if (m.slowSeconds == 0 && !m.locked) moderation_.remove(channelId);
        else moderation_.insert(channelId, m);
    });
    return {};
}

bool RoleService::liftExpiredLock(uint64_t channelId, qint64 onlyIfUntil) {
    WriteLock lock(*this);
    lock.onlyModeration();

    const auto it = moderation_.constFind(channelId);
    if (it == moderation_.constEnd() || !it->locked || it->lockUntilMs != onlyIfUntil || it->lockActive(nowMs())) return false;

    ChannelModeration m = *it;
    m.locked = false;
    m.lockUntilMs = 0;
    m.lockedBy = 0;
    m.exempt.clear();
    if (!writeModerationLocked(channelId, m)) return false;

    lock.apply([&] {
        if (m.slowSeconds == 0) moderation_.remove(channelId);
        else moderation_.insert(channelId, m);
    });
    return true;
}

QVector<QPair<uint64_t, qint64>> RoleService::timeoutDeadlines() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    QVector<QPair<uint64_t, qint64>> out;
    out.reserve(timeouts_.size());
    for (auto it = timeouts_.constBegin(); it != timeouts_.constEnd(); ++it) out.append({ it.key(), it.value() });
    return out;
}

QVector<QPair<uint64_t, qint64>> RoleService::lockDeadlines() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    QVector<QPair<uint64_t, qint64>> out;
    for (auto it = moderation_.constBegin(); it != moderation_.constEnd(); ++it)
        if (it->locked && it->lockUntilMs != 0) out.append({ it.key(), it->lockUntilMs });
    return out;
}
