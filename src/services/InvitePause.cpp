#include "src/services/InvitePause.h"

#include "src/security/integrity/RowSeal.h"
#include "src/utils/Clock.h"

#include <QDateTime>
#include <QSqlQuery>
#include <QVariant>

using synapsys::services::InvitePause;
namespace rowseal = synapsys::services::rowseal;

namespace {
    using synapsys::utils::nowMs;
}

InvitePause::InvitePause(UserDatabase& db) : SqlStore(db.pool(), "invite pause:") {
    auto guard = acquire();
    QSqlQuery q(guard.db());
    selectAll(q, QStringLiteral("invite_pause"), QStringLiteral("WHERE id = 1"));

    // A row without the server's seal counts as no pause at all.
    if (q.next() && rowseal::verify(QStringLiteral("invite_pause"), q.record())) {
        state_.untilMs = q.value("until_ms").toLongLong();
        state_.indefinite = q.value("indefinite").toBool();
        state_.by      = q.value("paused_by").toULongLong();
    }
}

InvitePause::State InvitePause::state() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

bool InvitePause::paused() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_.active(nowMs());
}

bool InvitePause::write(const State& s) {
    auto t = transaction("saving");
    if (!t) return false;

    QSqlQuery q(t.db());
    q.prepare(QStringLiteral("INSERT INTO invite_pause (id, until_ms, indefinite, paused_by) VALUES (1, :until, :indefinite, :by) "
                             "ON DUPLICATE KEY UPDATE until_ms = VALUES(until_ms), indefinite = VALUES(indefinite), "
                             "paused_by = VALUES(paused_by)"));
    q.bindValue(":until", s.untilMs);
    q.bindValue(":indefinite", s.indefinite ? 1 : 0);
    q.bindValue(":by", QVariant::fromValue<quint64>(s.by));

    // Every sealed column is written, so the row is sealed whole.
    return t.exec(q) && rowseal::reseal(t.db(), QStringLiteral("invite_pause"), QStringLiteral("id = 1")) && t.commit();
}

QString InvitePause::pause(qint64 untilMs, bool indefinite, uint64_t by) {
    if (!indefinite && untilMs <= nowMs()) return QStringLiteral("INVALID_DURATION");

    std::lock_guard<std::mutex> lock(mutex_);
    const State next{ indefinite ? 0 : untilMs, indefinite, by };
    if (!write(next)) return QStringLiteral("SERVER_ERROR");

    state_ = next;
    return {};
}

void InvitePause::forgetBy(uint64_t userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (userId == 0 || state_.by != userId) return;

    State next = state_;
    next.by = 0;
    if (write(next)) state_ = next;
}

bool InvitePause::resume(std::optional<qint64> onlyIfUntil) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (onlyIfUntil && (state_.indefinite || state_.untilMs != *onlyIfUntil)) return false;
    if (!state_.indefinite && state_.untilMs == 0) return false;

    // Kept as it was if the row cannot be written: safer than a pause that lifts here and returns at the next start.
    const State cleared{};
    if (!write(cleared)) return false;

    state_ = cleared;
    return true;
}

QJsonObject InvitePause::json() const {
    std::lock_guard<std::mutex> lock(mutex_);
    const bool active = state_.active(nowMs());
    return QJsonObject{ {"paused", active},
                        {"until", QString::number(active && !state_.indefinite ? state_.untilMs : 0)},
                        {"indefinite", active && state_.indefinite},
                        {"by", QString::number(active ? state_.by : 0)} };
}
