#include "src/services/InvitePause.h"

#include "src/security/integrity/RowSeal.h"

#include <QDateTime>
#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <stdexcept>

using synapsys::services::InvitePause;
namespace rowseal = synapsys::services::rowseal;

namespace {
    qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }
}

InvitePause::InvitePause(UserDatabase& db) : db_(db) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    if (!q.exec(QStringLiteral("SELECT %1 FROM invite_pause WHERE id = 1").arg(rowseal::selectList(QStringLiteral("invite_pause")))))
        throw std::runtime_error("InvitePause: cannot read the pause: " + q.lastError().text().toStdString());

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
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    if (!db.transaction()) {
        qWarning() << "invite pause not saved:" << db.lastError().text();
        return false;
    }

    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO invite_pause (id, until_ms, indefinite, paused_by) VALUES (1, :until, :indefinite, :by) "
                             "ON DUPLICATE KEY UPDATE until_ms = VALUES(until_ms), indefinite = VALUES(indefinite), "
                             "paused_by = VALUES(paused_by)"));
    q.bindValue(":until", s.untilMs);
    q.bindValue(":indefinite", s.indefinite ? 1 : 0);
    q.bindValue(":by", QVariant::fromValue<quint64>(s.by));
    if (!q.exec()) {
        qWarning() << "invite pause not saved:" << q.lastError().text();
        db.rollback();
        return false;
    }

    // Every sealed column is written, so the row is sealed whole.
    if (!rowseal::reseal(db, QStringLiteral("invite_pause"), QStringLiteral("id = 1")) || !db.commit()) {
        db.rollback();
        return false;
    }
    return true;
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

    // Kept as it was if the row cannot be written: a pause that stays is
    // safer than one that lifts here and returns at the next start.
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
