#include "src/controller/PresenceController.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QTimer>
#include <algorithm>
#include <optional>
#include <set>
#include <utility>
#include <vector>

using synapsys::controller::PresenceController;
using namespace synapsys::model;

PresenceController::PresenceController(ServerContext& context, QObject* parent)
    : QObject(parent), context(context) {}

void PresenceController::moveToWorkerThread(QThread* thread) {
    this->moveToThread(thread);
    thread->start();
}

void PresenceController::userConnected(const User& user, model::SocketType socket) {
    emit userConnectedSignal(user);

    // A new connection has no roster at all, so it is sent one even if it
    // matches the last one sent. With rosters folded together that is a real
    // case: a departure and an arrival of the same account inside one
    // interval leave the roster as it was, and so does an invisible login.
    {
        std::lock_guard<std::mutex> lock(freshMutex_);
        freshSockets_.insert(socket);
    }
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}

void PresenceController::userDisconnected(const QString& username) {
    emit userDisconnectedSignal(username);
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}

void PresenceController::scheduleRoster() {
    // A roster is one read of every account and a frame to every connection.
    // The first change after a quiet spell goes out at once, so one login is
    // seen at once; the rest of a burst, a crowd arriving after a restart or
    // leaving together, is folded into one more at the end of the interval.
    if (!rosterTimer_) {
        rosterTimer_ = new QTimer(this);
        rosterTimer_->setSingleShot(true);
        connect(rosterTimer_, &QTimer::timeout, this, &PresenceController::sendRosterNow);
    }

    if (rosterTimer_->isActive()) return;

    const qint64 since = sinceLastRoster_.isValid() ? sinceLastRoster_.elapsed() : kRosterIntervalMs;
    if (since >= kRosterIntervalMs) sendRosterNow();
    else rosterTimer_->start(static_cast<int>(kRosterIntervalMs - since));
}

void PresenceController::sendRosterNow() {
    sinceLastRoster_.start();
    broadcastActiveUsers();
}

void PresenceController::broadcastActiveUsers() {
    // Qt cannot carry an exception out of a queued slot: it aborts the process.
    // getUsers() below throws when the connection pool is saturated, so a
    // database that stops answering used to take the whole server with it. A
    // missed roster is recoverable; the next presence change sends a fresh one.
    try {
        broadcastActiveUsersOrThrow();
    } catch (const std::exception& e) {
        qWarning() << "Roster broadcast skipped:" << e.what();
    } catch (...) {
        qWarning() << "Roster broadcast skipped: non-standard exception";
    }
}

QJsonObject PresenceController::rosterEntry(const User& user) const {
    User decorated = user;
    const uint64_t id = static_cast<uint64_t>(user.userId());
    decorated.setRoles(context.roles.rolesOf(id));
    decorated.setRole(context.roles.topRole(id).name);
    QJsonObject entry = decorated.toJsonObject();

    // Which accounts are waiting to choose a password is between the server
    // and those accounts; the roster is everyone's.
    entry.remove("mustChangePassword");

    // A time-out is shown on the member, to everyone, until it ends.
    if (const qint64 until = context.roles.timedOutUntil(id)) entry["timedOutUntil"] = QString::number(until);
    return entry;
}

void PresenceController::broadcastActiveUsersOrThrow() {
    // Who is connected, one entry per account, copied out under the lock:
    // away only if every one of its sessions is.
    struct Live { Presence choice; bool everySessionAway; };
    QHash<uint64_t, Live> live;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            if (client.user.username().isEmpty() || !client.user.isActive()) continue;
            const uint64_t id = static_cast<uint64_t>(client.user.userId());
            auto it = live.find(id);
            if (it == live.end()) live.insert(id, { client.user.presence(), client.away });
            else it->everySessionAway = it->everySessionAway && client.away;
        }
    }

    // Every account as the roster shows it, from memory. One shown online
    // carries its presence; invisible is listed with everyone who is not
    // connected, exactly as they are, with nothing added.
    QJsonArray active, inactive, changed, removed;
    QHash<uint64_t, QByteArray> current;
    for (const User& user : context.userDatabase.getUsers()) {
        const uint64_t id = static_cast<uint64_t>(user.userId());
        QJsonObject entry = rosterEntry(user);

        std::optional<Presence> shown;
        if (const auto l = live.constFind(id); l != live.constEnd()) shown = shownPresence(l->choice, l->everySessionAway);
        if (shown) entry["presence"] = presenceName(*shown);
        (shown ? active : inactive).append(entry);

        // Compared as sent: an account whose entry reads the same is left out of the change.
        QJsonObject delta = entry;
        delta["online"] = shown.has_value();
        const QByteArray bytes = QJsonDocument(delta).toJson(QJsonDocument::Compact);
        if (lastSent_.value(id) != bytes) changed.append(delta);
        current.insert(id, bytes);
    }
    for (auto it = lastSent_.constBegin(); it != lastSent_.constEnd(); ++it)
        if (!current.contains(it.key())) removed.append(QString::number(it.key()));

    const bool anyChange = !changed.isEmpty() || !removed.isEmpty();
    lastSent_ = std::move(current);

    // Taken last, once nothing above can fail: a connection waiting for its
    // first roster is not dropped by a round that never went out.
    std::set<SocketType> fresh;
    {
        std::lock_guard<std::mutex> lock(freshMutex_);
        fresh.swap(freshSockets_);
    }
    if (!anyChange && fresh.empty()) return;

    // Held by shared_ptr for the same reason broadcastPayload does: these are
    // used after the lock is released, and a connection may end meanwhile.
    struct Target { std::shared_ptr<model::ClientChannel> channel; uint64_t userId; bool fresh; };
    std::vector<Target> targets;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            const bool isFresh = fresh.count(client.socket) > 0;
            if (!isFresh && !anyChange) continue;
            auto it = context.state.channels.find(client.socket);
            if (it == context.state.channels.end() || !it->second || !it->second->usable()) continue;
            targets.push_back({ it->second, static_cast<uint64_t>(client.user.userId()), isFresh });
        }
    }

    // Who may see account ids is a permission: everyone else's copy goes without them.
    const auto redact = [](const QJsonArray& arr) {
        QJsonArray out;
        for (const QJsonValue& v : arr) {
            QJsonObject o = v.toObject();
            o.remove("accountId");
            out.append(o);
        }
        return out;
    };

    // Each of the four serialised once, if anyone gets it, sealed for each recipient.
    QByteArray wholeAdmin, wholeOther, deltaAdmin, deltaOther;
    const auto whole = [&](bool admin) -> const QByteArray& {
        QByteArray& json = admin ? wholeAdmin : wholeOther;
        if (json.isEmpty())
            json = QJsonDocument(QJsonObject{ {"activeUsers", admin ? active : redact(active)},
                                              {"inactiveUsers", admin ? inactive : redact(inactive)} }).toJson(QJsonDocument::Compact);
        return json;
    };
    const auto delta = [&](bool admin) -> const QByteArray& {
        QByteArray& json = admin ? deltaAdmin : deltaOther;
        if (json.isEmpty())
            json = QJsonDocument(QJsonObject{ {"changed", admin ? changed : redact(changed)}, {"removed", removed} })
                       .toJson(QJsonDocument::Compact);
        return json;
    };

    for (const Target& t : targets) {
        if (!t.channel->layer) continue;
        // Asked from memory, after the lock is dropped, like the entries above.
        const bool admin = hasPermission(context.roles.serverPermissions(t.userId), ViewAccountIds);
        if (t.fresh) t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_USER_LIST_UPDATE, 0, whole(admin));
        else         t.channel->layer->sendSecureJson(t.channel->socket(), MAGIC_USER_LIST_DELTA, 0, delta(admin));
    }
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}