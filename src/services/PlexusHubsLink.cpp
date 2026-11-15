/**
 * @file PlexusHubsLink.cpp
 * @brief Plexus Hubs (17g-5): the item kinds, the hub lane, the host's checks and events, and the link hooks.
 *
 * Everything that arrives from another server is read as if hostile
 * (PlexusHubRules.h parses it), and checked against what this server holds:
 * a host answers only servers that take part in the hub, only for members
 * who joined; a taking-part server takes items only from the host of a hub it
 * takes part in, and hands events only to its own joined members.
 */

#include "PlexusHubs.h"

#include "../controller/handlers/UploadedPicture.h"
#include "../model/AuditEntry.h"
#include "../model/User.h"
#include "../network/SecureProtocol.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>

#include <algorithm>
#include <chrono>

namespace synapsys::services {

using namespace plexushub;

namespace {
    qint64 steadyNowMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    qint64 wallNowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    int jsonSize(const QJsonObject& o) { return static_cast<int>(QJsonDocument(o).toJson(QJsonDocument::Compact).size()); }

    QString hexOf(const QByteArray& raw) { return QString::fromLatin1(raw.toHex()); }

    /** @brief A picture from another server as this one would keep it; empty when it is none or not one. */
    QString rebuilt(const QString& sent) {
        if (sent.isEmpty()) return {};
        QString picture = sent;
        bool animated = false;
        if (controller::picture::normalize(picture, controller::picture::avatar(), &animated) != controller::picture::Result::Ok) return {};
        return picture;
    }
}

// --- Items: the host's side ---------------------------------------------------------------------------------

PlexusHubs::Handled PlexusHubs::onAnswer(const Item& item) {
    const auto a = AnswerItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!a || !route) return Handled::Dropped;

    std::lock_guard<std::mutex> lock(opMutex_);
    auto row = hostStore_.server(a->hub, route->fp);
    if (!row || row->state != QLatin1String("invited")) return Handled::Dropped;

    if (a->accept) {
        row->state = QStringLiteral("member");
        row->since = wallNowMs();
        if (!hostStore_.putServer(*row)) return Handled::Retry;
        // The new server learns the hub as it is, and every other one the new count.
        sendInfo(a->hub);
    } else if (!hostStore_.removeServer(a->hub, route->fp)) {
        return Handled::Retry;
    }
    adminChanged();
    hubsChanged();
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onWithdraw(const Item& item) {
    const auto w = WithdrawItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!w || !route) return Handled::Dropped;
    const auto row = hostStore_.server(w->hub, route->fp);
    if (!row || row->state == QLatin1String("host")) return Handled::Dropped;
    serverGone(w->hub, route->fp, false);
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onJoin(const Item& item) {
    const auto j = JoinItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!route) return Handled::Dropped;
    if (!j) {
        links_.strikeLink(route->linkId, "it sent a hub join that does not read");
        return Handled::Dropped;
    }

    // The answer must reach the home server: one that cannot be queued brings the join again.
    const auto refuse = [&](const QString& error) {
        return enqueue(*route, kind::Joined, JoinedItem{ j->hub, j->card.userId, false, error }.body()).isEmpty() ? Handled::Taken
                                                                                                                  : Handled::Retry;
    };

    // Only from a server taking part, within its budget, for one of its own members, signed by it.
    const auto row = hostStore_.server(j->hub, route->fp);
    if (!row || row->state != QLatin1String("member")) return refuse(QStringLiteral("NOT_FOUND"));
    if (!spend(joinsPerServer_, route->fp)) return refuse(QStringLiteral("RATE_LIMITED"));
    if (route->key.isEmpty() || j->card.fp != route->fp || !j->card.signedBy(ownKey_, j->hub, route->key)) {
        links_.strikeLink(route->linkId, "it sent a hub member card that fails its signature");
        return refuse(QStringLiteral("BAD_SIGNATURE"));
    }

    std::lock_guard<std::mutex> lock(opMutex_);
    const auto existing = hostStore_.member(j->hub, route->fp, j->card.userId);
    if (!existing || existing->left) {
        const int members = hostStore_.memberCount(j->hub);
        if (members < 0) return Handled::Retry;
        if (members >= config_.maxMembers) return refuse(QStringLiteral("HUB_FULL"));
    }

    // The card as its server signed it. The picture is rebuilt here and served only when it hashes as the card says (the
    // home server sends the picture it rebuilt the same way); otherwise none is kept, and the member shows none.
    Member m;
    m.hub = j->hub;
    m.card = j->card;
    QString avatar = rebuilt(j->avatar);
    if (avatar.isEmpty() || model::User::avatarHashOf(avatar) != m.card.avatarHash) avatar.clear();
    m.joinedAt = existing && !existing->left ? existing->joinedAt : wallNowMs();
    if (!hostStore_.putMember(m, avatar.toLatin1())) return Handled::Retry;

    // A member who joined already takes the new card in place of the old (a key their server re-issued it under).
    infoChanged(j->hub);
    return enqueue(*route, kind::Joined, JoinedItem{ j->hub, j->card.userId, true, QString() }.body()).isEmpty() ? Handled::Taken
                                                                                                                 : Handled::Retry;
}

PlexusHubs::Handled PlexusHubs::onLeave(const Item& item) {
    const auto l = LeaveItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!l || !route) return Handled::Dropped;
    if (!hostStore_.server(l->hub, route->fp)) return Handled::Dropped;
    const auto m = hostStore_.member(l->hub, route->fp, l->userId);
    if (!m) return Handled::Dropped;

    // A left member's posts stay as they are; on deleted, as the home server did with the account's own messages.
    memberGone(l->hub, route->fp, l->userId, l->removePosts, l->removeReactions, l->reason == QLatin1String("deleted"));
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onOp(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    if (!route) return Handled::Dropped;

    QString why;
    const auto o = OpItem::parse(item.body, &why);
    if (!o) {
        // Malformed: refused by name when it can be named, and the link struck.
        QString hub, opId;
        uint64_t userId = 0;
        links_.strikeLink(route->linkId, "it sent a hub act that does not read");
        if (OpItem::header(item.body, &hub, &userId, &opId))
            enqueue(*route, kind::OpState, OpStateItem{ hub, opId, userId, QStringLiteral("refused"), 0,
                                                        why.isEmpty() ? QStringLiteral("INVALID_FORMAT") : why }.body());
        return Handled::Dropped;
    }

    // What became of the act must reach the home server: one that cannot be queued brings the act again (applying it
    // again changes nothing).
    const auto tell = [&](const OpStateItem& state) {
        return enqueue(*route, kind::OpState, state.body()).isEmpty() ? Handled::Taken : Handled::Retry;
    };
    const auto refuse = [&](const QString& error) {
        return tell(OpStateItem{ o->hub, o->act.opId, o->userId, QStringLiteral("refused"), 0, error });
    };

    const auto row = hostStore_.server(o->hub, route->fp);
    if (!row || row->state != QLatin1String("member")) return refuse(QStringLiteral("NOT_FOUND"));
    if (!actTimeOk(o->act.time, wallNowMs())) return refuse(QStringLiteral("INVALID_FORMAT"));
    if (route->key.isEmpty()) return Handled::Retry;

    const Applied a = apply(o->hub, route->fp, o->userId, route->key, o->act);
    if (!a.error.isEmpty()) {
        // Forged only when it fails under the key the home server says it checked too: one signed under the member's
        // newer key (its new card still on the way) is refused without a strike.
        if (a.error == QLatin1String("BAD_SIGNATURE")
            && (o->signPub.isEmpty() || !o->act.signedBy(o->signPub, ownKey_, o->hub, route->key, o->userId)))
            links_.strikeLink(route->linkId, "it sent a hub act that fails its signature");
        if (a.error == QLatin1String("SERVER_ERROR")) return Handled::Retry;
        return refuse(a.error);
    }

    if (!a.kind.isEmpty()) publish(o->hub, a, route->fp, o->userId);
    return tell(OpStateItem{ o->hub, o->act.opId, o->userId, QStringLiteral("stored"), a.seq, QString() });
}

// --- Items: the taking-part side ----------------------------------------------------------------------------

PlexusHubs::Handled PlexusHubs::onInvite(const Item& item) {
    const auto i = InviteItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!i || !route) return Handled::Dropped;

    // Taken part in already: nothing changes. Too many hubs, or too many invites from that server waiting: declined at once.
    const auto existing = localStore_.taken(route->linkId, i->hub);
    if (existing && existing->state == QLatin1String("member")) return Handled::Taken;
    if (!existing) {
        const int taking = localStore_.countTaken();
        const int waiting = localStore_.countInvites(route->linkId);
        if (taking < 0 || waiting < 0) return Handled::Retry;
        if (taking >= kMaxTakenPart || waiting >= kMaxInvitesPerLink)
            return enqueue(*route, kind::Answer, AnswerItem{ i->hub, false }.body()).isEmpty() ? Handled::Taken : Handled::Retry;
    }

    Taken t;
    t.linkId = route->linkId;
    t.hub = i->hub;
    t.state = QStringLiteral("invited");
    t.name = i->name;
    t.description = i->description;
    t.servers = i->servers;
    t.invitedAt = wallNowMs();
    if (!localStore_.putTaken(t)) return Handled::Retry;
    adminChanged();
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onRemoved(const Item& item) {
    const auto r = RemovedItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!r || !route) return Handled::Dropped;
    if (!localStore_.taken(route->linkId, r->hub)) return Handled::Dropped;
    takenGone(route->linkId, r->hub);
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onInfo(const Item& item) {
    const auto i = InfoItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!i || !route) return Handled::Dropped;
    auto t = localStore_.taken(route->linkId, i->hub);
    if (!t) return Handled::Dropped;

    t->name = i->name;
    t->description = i->description;
    t->servers = i->servers;
    t->members = i->members;
    t->channels = i->channels;
    if (!localStore_.putTaken(*t)) return Handled::Retry;
    adminChanged();
    if (t->state == QLatin1String("member")) hubsChanged();
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onJoined(const Item& item) {
    const auto j = JoinedItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!j || !route) return Handled::Dropped;
    if (!localStore_.taken(route->linkId, j->hub)) return Handled::Dropped;

    auto lm = localStore_.member(route->linkId, j->hub, j->userId);
    if (!lm) {
        // The member left (or is gone) while the join waited: the host is told; nobody here hears of it.
        if (!j->ok) return Handled::Taken;
        return enqueue(*route, kind::Leave, LeaveItem{ j->hub, j->userId }.body()).isEmpty() ? Handled::Taken : Handled::Retry;
    }
    if (j->ok) {
        lm->state = QStringLiteral("joined");
        lm->at = wallNowMs();
        if (!localStore_.putMember(*lm)) return Handled::Retry;
    } else if (lm->state == QLatin1String("joining")) {
        if (!localStore_.dropMember(route->linkId, j->hub, j->userId)) return Handled::Retry;

        // The host's reason reaches the member's devices as a late join answer, so the card can say why.
        if (host_.toAccounts) {
            const QString error = j->error.isEmpty() ? QStringLiteral("NOT_ALLOWED") : knownError(j->error);
            host_.toAccounts({ j->userId }, MAGIC_HUB_JOIN_RESPONSE,
                             QJsonObject{ { QStringLiteral("hostFp"), route->fp }, { QStringLiteral("hub"), j->hub },
                                          { QStringLiteral("error"), error } });
        }
    }
    if (host_.toAccounts) host_.toAccounts({ j->userId }, MAGIC_HUB_CHANGED, QJsonObject{});
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onOpState(const Item& item) {
    const auto st = OpStateItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!st || !route) return Handled::Dropped;
    if (!localStore_.taken(route->linkId, st->hub) || !localStore_.member(route->linkId, st->hub, st->userId)) return Handled::Dropped;
    opState(st->userId, route->fp, st->hub, st->opId, st->state, st->seq, st->error.isEmpty() ? QString() : knownError(st->error));
    return Handled::Taken;
}

void PlexusHubs::opState(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId, const QString& state, qint64 seq,
                         const QString& error) {
    if (!host_.toAccounts) return;
    QJsonObject payload{ {"hostFp", hostFp}, {"hub", hub}, {"opId", opId}, {"state", state} };
    if (seq > 0) payload.insert(QStringLiteral("seq"), static_cast<double>(seq));
    if (!error.isEmpty()) payload.insert(QStringLiteral("error"), error);
    host_.toAccounts({ userId }, MAGIC_HUB_OP_STATE, payload);
}

// --- The hub lane -----------------------------------------------------------------------------------------------

void PlexusHubs::onLive(quint64 linkId, const QJsonObject& frame) {
    const auto route = routeById(linkId);
    if (!route || !route->hub) return;
    const QString op = frame.value(QLatin1String("op")).toString();
    if (op == QLatin1String("history") || op == QLatin1String("members") || op == QLatin1String("avatar")) answerLive(*route, frame);
    else if (op == QLatin1String("historyAnswer") || op == QLatin1String("membersAnswer") || op == QLatin1String("avatarAnswer"))
        takeAnswer(*route, frame);
    else if (op == QLatin1String("event")) forwardEvent(*route, frame);
}

void PlexusHubs::answerLive(const Route& route, const QJsonObject& frame) {
    const QString op = frame.value(QLatin1String("op")).toString();
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString req = frame.value(QLatin1String("req")).toString();
    const auto userId = plexusdm::userIdIn(frame.value(QLatin1String("userId")));
    if (!isId(hub) || !isId(req) || !userId) return;

    QJsonObject answer{ {"hub", hub}, {"op", op + QStringLiteral("Answer")}, {"req", req} };
    const auto send = [&](const QString& error) {
        if (!error.isEmpty()) answer.insert(QStringLiteral("error"), error);
        links_.sendHubLive(route.linkId, answer);
    };

    // Only a server taking part, only for a member of its own who joined.
    const auto row = hostStore_.server(hub, route.fp);
    if (!row || row->state != QLatin1String("member")) return send(QStringLiteral("NOT_FOUND"));
    if (!joinedHere(hub, route.fp, *userId)) return send(QStringLiteral("NOT_MEMBER"));

    // Within the member's budget for reads; pictures have their own.
    const QString who = route.fp + QLatin1Char(':') + QString::number(*userId);
    if (!spend(op == QLatin1String("avatar") ? avatarsPerMember_ : readsPerMember_, who)) return send(QStringLiteral("RATE_LIMITED"));

    QString error;
    if (op == QLatin1String("history")) {
        const QString channel = frame.value(QLatin1String("channel")).toString();
        const auto limit = countIn(frame.value(QLatin1String("limit")), kMaxHistoryPage);
        qint64 before = 0;
        if (frame.contains(QLatin1String("before"))) {
            const auto b = timeIn(frame.value(QLatin1String("before")));
            if (!b) return send(QStringLiteral("INVALID_FORMAT"));
            before = *b;
        }
        if (!isId(channel) || !limit || *limit < 1) return send(QStringLiteral("INVALID_FORMAT"));
        const QJsonObject page = historyAnswer(hub, route.fp, *userId, channel, before, *limit, &error);
        if (!error.isEmpty()) return send(error);
        for (auto it = page.begin(); it != page.end(); ++it) answer.insert(it.key(), it.value());
        return send(QString());
    }

    if (op == QLatin1String("members")) {
        const auto offset = countIn(frame.value(QLatin1String("offset")), kMaxMembersCeiling);
        const auto limit = countIn(frame.value(QLatin1String("limit")), kMaxMembersPage);
        if (!offset || !limit || *limit < 1) return send(QStringLiteral("INVALID_FORMAT"));
        const QJsonObject page = membersAnswer(hub, *offset, *limit, &error);
        if (!error.isEmpty()) return send(error);
        for (auto it = page.begin(); it != page.end(); ++it) answer.insert(it.key(), it.value());
        return send(QString());
    }

    // avatar: the picture in pieces, each under the lane's frame cap.
    const QString fp = frame.value(QLatin1String("fp")).toString();
    const auto memberId = plexusdm::userIdIn(frame.value(QLatin1String("memberId")));
    const QString hash = frame.value(QLatin1String("hash")).toString();
    if (!isFp(fp) || !memberId || hash.isEmpty() || hash.size() > 128) return send(QStringLiteral("INVALID_FORMAT"));
    const auto data = hostStore_.avatar(hub, fp, *memberId, hash);
    if (!data || data->isEmpty()) return send(QStringLiteral("NOT_FOUND"));
    const QString text = QString::fromLatin1(*data);
    const int parts = static_cast<int>((text.size() + kAvatarPieceChars - 1) / kAvatarPieceChars);
    for (int i = 0; i < parts; ++i) {
        QJsonObject piece = answer;
        piece.insert(QStringLiteral("data"), text.mid(static_cast<qsizetype>(i) * kAvatarPieceChars, kAvatarPieceChars));
        piece.insert(QStringLiteral("part"), i);
        piece.insert(QStringLiteral("parts"), parts);
        if (!links_.sendHubLive(route.linkId, piece)) return;
    }
}

void PlexusHubs::takeAnswer(const Route& route, const QJsonObject& frame) {
    const QString req = frame.value(QLatin1String("req")).toString();
    const QString op = frame.value(QLatin1String("op")).toString();
    if (!isId(req)) return;

    // Only the answer to a request of this server's, on the link it went over, of the kind it asked.
    Pending p;
    bool done = true;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_.find(req);
        if (it == pending_.end() || it->second.linkId != route.linkId || op != it->second.op + QStringLiteral("Answer")) return;

        // A picture in pieces: kept until the last, in order, within the picture cap.
        if (op == QLatin1String("avatarAnswer") && !frame.contains(QLatin1String("error"))) {
            Pending& waiting = it->second;
            const auto part = countIn(frame.value(QLatin1String("part")), 64);
            const auto parts = countIn(frame.value(QLatin1String("parts")), 64);
            const QJsonValue data = frame.value(QLatin1String("data"));
            const bool fits = part && parts && *parts >= 1 && *part == waiting.avatarNext && (waiting.avatarParts == 0 || waiting.avatarParts == *parts)
                              && data.isString() && waiting.avatarData.size() + data.toString().size() <= plexusdm::kMaxPictureBase64;
            if (!fits) {
                waiting.avatarData.clear();
                waiting.avatarParts = -1;   // Answered as not found below.
            } else {
                waiting.avatarParts = *parts;
                waiting.avatarNext = *part + 1;
                waiting.avatarData += data.toString();
                done = waiting.avatarNext >= waiting.avatarParts;
            }
        }
        if (!done) return;
        p = std::move(it->second);
        if (--pendingPerUser_[p.userId] <= 0) pendingPerUser_.remove(p.userId);
        pending_.erase(it);
    }

    QJsonObject out{ {"hostFp", route.fp}, {"hub", p.hub} };
    const auto fail = [&](const QString& error) {
        out.insert(QStringLiteral("error"), error);
        p.reply(1, out);
    };
    if (frame.contains(QLatin1String("error"))) return fail(knownError(frame.value(QLatin1String("error")).toString()));

    if (p.op == QLatin1String("history")) {
        out.insert(QStringLiteral("channel"), p.channel);
        const QJsonValue posts = frame.value(QLatin1String("posts"));
        const QJsonValue cards = frame.value(QLatin1String("cards"));
        if (!posts.isArray() || posts.toArray().size() > kMaxHistoryPage || !cards.isArray() || cards.toArray().size() > kMaxHistoryPage * 2)
            return fail(QStringLiteral("SERVER_ERROR"));
        for (const QJsonValue& v : posts.toArray())
            if (!v.isObject()) return fail(QStringLiteral("SERVER_ERROR"));
        out.insert(QStringLiteral("posts"), posts);
        out.insert(QStringLiteral("cards"), cards);
        out.insert(QStringLiteral("more"), frame.value(QLatin1String("more")).toBool(false));
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

    if (p.op == QLatin1String("members")) {
        const QJsonValue members = frame.value(QLatin1String("members"));
        const QJsonValue servers = frame.value(QLatin1String("servers"));
        const auto total = countIn(frame.value(QLatin1String("total")), kMaxMembersCeiling);
        if (!members.isArray() || members.toArray().size() > kMaxMembersPage || !servers.isArray()
            || servers.toArray().size() > kMaxServersCeiling || !total)
            return fail(QStringLiteral("SERVER_ERROR"));

        // Servers as this server names them: itself and its own links by its own words; any other only on the host's (viaHost).
        std::map<QString, Route> byFp;
        for (Route& r : routes()) byFp[r.fp] = r;
        QJsonArray shown;
        for (const QJsonValue& v : servers.toArray()) {
            QJsonObject s = v.toObject();
            const QString fp = s.value(QLatin1String("fp")).toString();
            if (!isFp(fp)) continue;
            s.insert(QStringLiteral("host"), fp == route.fp);
            if (fp == ownFp_) {
                s.insert(QStringLiteral("alias"), ownName());
                s.insert(QStringLiteral("name"), ownName());
                s.insert(QStringLiteral("serverKey"), b64(ownKey_));
                s.insert(QStringLiteral("iconHash"), QString());
                s.insert(QStringLiteral("viaHost"), false);
            } else if (const auto it = byFp.find(fp); it != byFp.end() && !it->second.key.isEmpty()) {
                s.insert(QStringLiteral("alias"), it->second.alias);
                s.insert(QStringLiteral("serverKey"), b64(it->second.key));
                s.insert(QStringLiteral("iconHash"), it->second.iconHash);
                s.insert(QStringLiteral("viaHost"), false);
            } else {
                s.insert(QStringLiteral("alias"), plexusdm::cleanServerName(s.value(QLatin1String("alias")).toString()));
                s.insert(QStringLiteral("iconHash"), QString());
                s.insert(QStringLiteral("viaHost"), true);
            }
            s.insert(QStringLiteral("name"), plexusdm::cleanServerName(s.value(QLatin1String("name")).toString()));
            shown.append(s);
        }
        out.insert(QStringLiteral("total"), *total);
        out.insert(QStringLiteral("admins"), frame.value(QLatin1String("admins")).toArray());
        out.insert(QStringLiteral("servers"), shown);
        out.insert(QStringLiteral("members"), members);
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

    // avatar
    out.insert(QStringLiteral("fp"), p.fp);
    out.insert(QStringLiteral("userId"), QString::number(p.memberId));
    out.insert(QStringLiteral("hash"), p.hash);
    if (p.avatarParts <= 0 || p.avatarData.isEmpty()) return fail(QStringLiteral("NOT_FOUND"));
    out.insert(QStringLiteral("data"), p.avatarData);
    out.insert(QStringLiteral("status"), QStringLiteral("success"));
    p.reply(0, out);
}

void PlexusHubs::forwardEvent(const Route& route, const QJsonObject& frame) {
    const QString hub = frame.value(QLatin1String("hub")).toString();
    const QString channel = frame.value(QLatin1String("channel")).toString();
    const QString kindName = frame.value(QLatin1String("kind")).toString();
    const QJsonValue post = frame.value(QLatin1String("post"));
    if (!isId(hub) || !isId(channel) || !post.isObject() || jsonSize(post.toObject()) > kMaxLiveAnswerBytes) return;
    if (kindName != QLatin1String("post") && kindName != QLatin1String("edit") && kindName != QLatin1String("delete")
        && kindName != QLatin1String("react"))
        return;

    // Only from the host of a hub this server takes part in, only to its members who joined.
    const auto taken = localStore_.taken(route.linkId, hub);
    if (!taken || taken->state != QLatin1String("member")) return;
    QSet<uint64_t> joined;
    for (const LocalMember& m : localStore_.members(route.linkId, hub))
        if (m.state == QLatin1String("joined")) joined.insert(m.userId);
    if (joined.isEmpty() || !host_.toAccounts) return;

    QJsonObject event{ {"hostFp", route.fp}, {"hub", hub}, {"channel", channel}, {"kind", kindName}, {"post", post} };
    for (const char* extra : { "card", "cards", "actor", "emoji", "on" })
        if (frame.contains(QLatin1String(extra))) event.insert(QLatin1String(extra), frame.value(QLatin1String(extra)));
    host_.toAccounts(joined, MAGIC_HUB_EVENT, event);
}

// --- The host: acts ---------------------------------------------------------------------------------------------

PlexusHubs::Applied PlexusHubs::apply(const QString& hubId, const QString& fp, uint64_t userId, const QByteArray& authorKey, const Act& act) {
    Applied out;
    const auto fail = [&](const char* error) {
        out.error = QString::fromLatin1(error);
        return out;
    };

    std::lock_guard<std::mutex> lock(opMutex_);
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return fail("NOT_FOUND");
    const auto member = hostStore_.member(hubId, fp, userId);
    if (!member || member->left) return fail("NOT_MEMBER");
    const auto channel = hostStore_.channel(hubId, act.channel);
    if (!channel) return fail("NOT_FOUND");

    // Within the member's and its server's budgets.
    if (!spend(opsPerMember_, fp + QLatin1Char(':') + QString::number(userId))) return fail("RATE_LIMITED");
    if (fp != ownFp_ && !spend(opsPerServer_, fp)) return fail("RATE_LIMITED");

    // Signed by the key the member's card names, for this hub, channel, post and payload.
    if (!act.signedBy(member->card.signPub, ownKey_, hubId, authorKey, userId)) return fail("BAD_SIGNATURE");

    const bool announcement = channel->type == QLatin1String("announcement");
    const bool admin = isAdmin(*hub, fp, userId);
    const qint64 now = wallNowMs();

    if (act.op == QLatin1String("post")) {
        if (announcement && !admin) return fail("NOT_ALLOWED");

        // A post comes once: the same one again (an acknowledgement lost) is stored already; another with its id is refused.
        if (const auto existing = hostStore_.post(hubId, act.postId)) {
            if (existing->fp == fp && existing->userId == userId && existing->sig == act.sig) {
                out.seq = existing->seq;
                return out;
            }
            return fail("NOT_ALLOWED");
        }
        const auto seq = hostStore_.takeSeq(hubId, act.channel);
        if (!seq) return fail("SERVER_ERROR");
        Post p;
        p.hub = hubId;
        p.channel = act.channel;
        p.seq = *seq;
        p.postId = act.postId;
        p.fp = fp;
        p.userId = userId;
        p.time = act.time;
        p.stored = now;
        p.text = act.text;
        p.sig = act.sig;
        p.signPub = member->card.signPub;
        bool duplicate = false;
        if (!hostStore_.insertPost(p, &duplicate)) return fail(duplicate ? "NOT_ALLOWED" : "SERVER_ERROR");
        out.seq = p.seq;
        out.kind = QStringLiteral("post");
        out.post = p;
        return out;
    }

    // Everything else acts on a post of that channel that is still there.
    auto target = hostStore_.post(hubId, act.postId);
    if (!target || target->channel != act.channel) return fail("NOT_FOUND");
    out.seq = target->seq;

    if (act.op == QLatin1String("edit") || act.op == QLatin1String("delete")) {
        if (target->fp != fp || target->userId != userId) return fail("NOT_ALLOWED");
        if (act.op == QLatin1String("edit")) {
            if (target->deleted) return fail("NOT_FOUND");
            if (announcement && !admin) return fail("NOT_ALLOWED");
            if (target->edited && target->editSig == act.sig) return out;
            // An edit older than the post or the edit it would replace is a replay: refused, and so is one of equal time.
            if (act.time <= std::max(target->time, target->edited ? target->editTime : 0)) return fail("NOT_ALLOWED");
            target->edited = true;
            target->editTime = act.time;
            target->editText = act.text;
            target->editSig = act.sig;
            target->editSignPub = member->card.signPub;
        } else {
            if (target->deleted) {
                if (target->delSig == act.sig) return out;
                return fail("NOT_FOUND");
            }
            target->deleted = true;
            target->delTime = act.time;
            target->delSig = act.sig;
            target->delSignPub = member->card.signPub;
        }
        if (!hostStore_.savePost(*target)) return fail("SERVER_ERROR");
        // A deleted post keeps no reactions.
        if (target->deleted && !hostStore_.deleteReactionsOn(*target)) qWarning() << "plexus hub: a deleted post's reactions could not be deleted";
        out.kind = act.op;
        out.post = *target;
        return out;
    }

    // react / unreact: the member's last word on that emoji is kept with its time, so an older one is a replay.
    if (target->deleted) return fail("NOT_FOUND");
    const bool on = act.op == QLatin1String("react");
    bool failed = false;
    const auto before = hostStore_.reaction(*target, fp, userId, act.emoji, &failed);
    if (failed) return fail("SERVER_ERROR");
    if (before && before->sig == act.sig) return out;               // The same act again: done already.
    if (before && act.time <= before->time) return fail("NOT_ALLOWED");

    const bool wasOn = before && before->on;
    if (on && !wasOn) {
        const auto present = hostStore_.reactions(hubId, act.channel, { target->seq });
        bool emojiThere = false;
        if (const auto it = present.find(target->seq); it != present.end())
            for (const Reaction& e : it->second)
                if (e.emoji == act.emoji) emojiThere = true;
        if (!emojiThere) {
            const int distinct = hostStore_.distinctEmoji(*target);
            if (distinct < 0) return fail("SERVER_ERROR");
            if (distinct >= kMaxEmojiPerPost) return fail("NOT_ALLOWED");
        }
    }
    Reaction r{ act.emoji, fp, userId, act.sig, act.time, on };
    if (!hostStore_.putReaction(*target, r)) return fail("SERVER_ERROR");
    if (on == wasOn) return out;                                     // Nothing anyone sees changed.
    out.on = on;
    out.kind = QStringLiteral("react");
    out.emoji = act.emoji;
    out.post = *target;
    return out;
}

void PlexusHubs::publish(const QString& hub, const Applied& applied, const QString& actorFp, uint64_t actorUserId) {
    const Post& p = applied.post;
    const auto reactions = hostStore_.reactions(hub, p.channel, { p.seq });
    static const std::vector<Reaction> none;
    const std::vector<Reaction>& onPost = reactions.count(p.seq) ? reactions.at(p.seq) : none;

    // The author's card goes with it, so every client can check the post without another request.
    QJsonObject base{ {"hub", hub}, {"channel", p.channel}, {"kind", applied.kind} };
    // The cards that signed what the post shows (its words, its edit, its deletion), and the one of this act.
    const QJsonArray cards = cardsFor(hub, { p });
    base.insert(QStringLiteral("cards"), cards);
    const QByteArray actKey = applied.kind == QLatin1String("edit") ? p.editSignPub
                            : applied.kind == QLatin1String("delete") ? p.delSignPub : p.signPub;
    for (const QJsonValue& c : cards)
        if (c.toObject().value(QLatin1String("signPub")).toString() == b64(actKey)) base.insert(QStringLiteral("card"), c);
    if (!base.contains(QLatin1String("card")) && !cards.isEmpty()) base.insert(QStringLiteral("card"), cards.first());
    if (applied.kind == QLatin1String("react")) {
        base.insert(QStringLiteral("actor"), QJsonObject{ {"fp", actorFp}, {"userId", QString::number(actorUserId)} });
        base.insert(QStringLiteral("emoji"), applied.emoji);
        base.insert(QStringLiteral("on"), applied.on);
    }

    // This server's own members who joined: mine marked for each one who reacted, the rest share one frame.
    if (host_.toAccounts) {
        QSet<uint64_t> reactors;
        for (const Reaction& r : onPost)
            if (r.fp == ownFp_) reactors.insert(r.userId);
        QSet<uint64_t> plain;
        QSet<uint64_t> reacted;
        for (const uint64_t u : hostStore_.memberIdsOf(hub, ownFp_)) (reactors.contains(u) ? reacted : plain).insert(u);

        QJsonObject event = base;
        event.insert(QStringLiteral("hostFp"), QString());
        event.insert(QStringLiteral("post"), postJson(p, onPost, QString(), 0));
        if (!plain.isEmpty()) host_.toAccounts(plain, MAGIC_HUB_EVENT, event);
        for (const uint64_t u : reacted) {
            QJsonObject own = event;
            own.insert(QStringLiteral("post"), postJson(p, onPost, ownFp_, u));
            host_.toAccounts({ u }, MAGIC_HUB_EVENT, own);
        }
    }

    // Every other server taking part, for its members online; counts only (mine is each one's own business).
    QJsonObject live = base;
    live.insert(QStringLiteral("op"), QStringLiteral("event"));
    live.insert(QStringLiteral("post"), postJson(p, onPost, QString(), 0));
    for (const ServerRow& r : hostStore_.servers(hub)) {
        if (r.state != QLatin1String("member")) continue;
        const auto route = routeByFp(r.fp);
        if (route && route->up && route->hub) links_.sendHubLive(route->linkId, live);
    }
}

// --- The host: answers ------------------------------------------------------------------------------------------

QJsonObject PlexusHubs::historyAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, qint64 before, int limit,
                                      QString* error) {
    if (!hostStore_.channel(hub, channel)) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }
    limit = std::clamp(limit, 1, kMaxHistoryPage);
    std::vector<Post> posts = hostStore_.history(hub, channel, before, limit + 1);
    bool more = static_cast<int>(posts.size()) > limit;
    if (more) posts.resize(static_cast<std::size_t>(limit));

    std::vector<qint64> seqs;
    for (const Post& p : posts) seqs.push_back(p.seq);
    const auto reactions = hostStore_.reactions(hub, channel, seqs);
    static const std::vector<Reaction> none;

    QJsonArray shown;
    for (const Post& p : posts) {
        const auto it = reactions.find(p.seq);
        shown.append(postJson(p, it != reactions.end() ? it->second : none, fp, userId));
    }

    // For every post, the card whose key signed it (and its edit and deletion), current or superseded, left or not.
    QJsonArray cards = cardsFor(hub, posts);

    QJsonObject page{ {"posts", shown}, {"more", more}, {"cards", cards} };

    // Within the lane's frame cap: the oldest posts of the page go to the next one.
    while (jsonSize(page) > kMaxLiveAnswerBytes && shown.size() > 1) {
        shown.removeLast();
        more = true;
        page.insert(QStringLiteral("posts"), shown);
        page.insert(QStringLiteral("more"), more);
    }
    return page;
}

QJsonObject PlexusHubs::membersAnswer(const QString& hub, int offset, int limit, QString* error) {
    const auto h = hostStore_.hub(hub);
    if (!h) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }

    std::map<QString, Route> byFp;
    for (Route& r : routes()) byFp[r.fp] = r;
    const QHash<QString, int> perServer = hostStore_.membersPerServer(hub);

    QJsonArray servers;
    for (const ServerRow& r : hostStore_.servers(hub)) {
        if (r.state == QLatin1String("invited")) continue;
        QJsonObject s{ {"fp", r.fp}, {"members", perServer.value(r.fp)}, {"host", r.state == QLatin1String("host")}, {"viaHost", false} };
        if (r.fp == ownFp_) {
            s.insert(QStringLiteral("alias"), ownName());
            s.insert(QStringLiteral("name"), ownName());
            s.insert(QStringLiteral("serverKey"), b64(ownKey_));
            s.insert(QStringLiteral("iconHash"), QString());
        } else {
            const auto it = byFp.find(r.fp);
            s.insert(QStringLiteral("alias"), it != byFp.end() ? it->second.alias : QString());
            s.insert(QStringLiteral("name"), it != byFp.end() ? it->second.name : QString());
            s.insert(QStringLiteral("serverKey"), it != byFp.end() ? b64(it->second.key) : QString());
            s.insert(QStringLiteral("iconHash"), it != byFp.end() ? it->second.iconHash : QString());
        }
        servers.append(s);
    }

    QJsonArray cards;
    for (const Member& m : hostStore_.members(hub, offset, std::clamp(limit, 1, kMaxMembersPage))) cards.append(m.card.json());

    QJsonObject page{ {"total", std::max(0, hostStore_.memberCount(hub))},
                      {"admins", QJsonArray{ QJsonObject{ {"fp", ownFp_}, {"userId", QString::number(h->creator)} } }},
                      {"servers", servers}, {"members", cards} };

    // Within the lane's frame cap: a shorter page; the client asks on from offset + members.size().
    while (jsonSize(page) > kMaxLiveAnswerBytes && cards.size() > 1) {
        cards.removeLast();
        page.insert(QStringLiteral("members"), cards);
    }
    return page;
}

QJsonArray PlexusHubs::cardsFor(const QString& hub, const std::vector<Post>& posts) {
    std::vector<CardKey> keys;
    QSet<std::pair<QString, uint64_t>> unkeyed;
    const auto want = [&](const Post& p, const QByteArray& signPub) {
        if (signPub.isEmpty()) {
            unkeyed.insert({ p.fp, p.userId });
            return;
        }
        const CardKey k{ p.fp, p.userId, signPub };
        if (std::find(keys.begin(), keys.end(), k) == keys.end()) keys.push_back(k);
    };
    for (const Post& p : posts) {
        if (p.deleted) {
            want(p, p.delSignPub);
            continue;
        }
        want(p, p.signPub);
        if (p.edited) want(p, p.editSignPub);
    }

    QJsonArray out;
    QSet<QString> seen;
    const auto add = [&](const Card& c) {
        const QString id = c.fp + QLatin1Char(':') + QString::number(c.userId) + QLatin1Char(':') + b64(c.signPub);
        if (seen.contains(id)) return;
        seen.insert(id);
        out.append(c.json());
    };
    for (const Card& c : hostStore_.cardsByKey(hub, keys)) add(c);
    // Posts kept from before cards were kept by key name no key: their author's current card.
    for (const Member& m : hostStore_.cardsOf(hub, unkeyed)) add(m.card);
    return out;
}

// --- The host: hubs and servers ---------------------------------------------------------------------------------

void PlexusHubs::infoChanged(const QString& hub) {
    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = steadyNowMs();
    const auto sent = infoSentAt_.find(hub);
    const qint64 due = sent == infoSentAt_.end() ? now : std::max(now, sent->second + kInfoMinGapMs);
    const auto it = infoDue_.find(hub);
    if (it == infoDue_.end() || it->second > due) infoDue_[hub] = due;
}

void PlexusHubs::sendInfo(const QString& hubId) {
    const auto hub = hostStore_.hub(hubId);
    if (!hub) return;

    InfoItem info;
    info.hub = hubId;
    info.name = hub->name;
    info.description = hub->description;
    info.members = std::max(0, hostStore_.memberCount(hubId));
    for (const Channel& c : hostStore_.channels(hubId)) info.channels.append(c.json());
    const auto rows = hostStore_.servers(hubId);
    for (const ServerRow& r : rows)
        if (r.state != QLatin1String("invited")) ++info.servers;

    const QByteArray body = info.body();
    for (const ServerRow& r : rows) {
        if (r.state != QLatin1String("member")) continue;
        if (const auto route = routeByFp(r.fp)) enqueueInfo(*route, hubId, body);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    infoSentAt_[hubId] = steadyNowMs();
    infoDue_.erase(hubId);
}

void PlexusHubs::serverGone(const QString& hub, const QString& fp, bool tell) {
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        if (!hostStore_.removeServer(hub, fp)) qWarning() << "plexus hub: a server could not be taken out of a hub";
    }
    if (tell)
        if (const auto route = routeByFp(fp)) enqueue(*route, kind::Removed, RemovedItem{ hub, QStringLiteral("removed") }.body());
    infoChanged(hub);
    adminChanged();
    hubsChanged();
}

void PlexusHubs::memberGone(const QString& hub, const QString& fp, uint64_t userId, bool removePosts, bool removeReactions, bool deleted) {
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        hostStore_.setLeft(hub, fp, userId);
        if (removeReactions) hostStore_.deleteReactionsOf(hub, fp, userId);
        if (removePosts) hostStore_.deletePostsOf(hub, fp, userId);

        // A deleted account's picture goes; with its posts gone, so does the card nothing needs any more.
        if (removePosts) hostStore_.deleteMember(hub, fp, userId);
        else if (deleted) hostStore_.deleteAvatar(hub, fp, userId);
    }
    infoChanged(hub);
}

void PlexusHubs::takenGone(quint64 linkId, const QString& hub) {
    // Whatever this server's members still had waiting for the host goes with the hub.
    for (const LocalMember& m : localStore_.members(linkId, hub)) dropWaiting(linkId, m.userId, hub);
    if (!localStore_.dropTaken(linkId, hub)) qWarning() << "plexus hub: a hub taken part in could not be dropped";
    adminChanged();
    hubsChanged();
}

// --- Timers and hooks -------------------------------------------------------------------------------------------

void PlexusHubs::onExpired(const PlexusLinks::Expired& e) {
    const QString hostFp = hexOf(e.link);

    // An act that waited its whole life: the author's devices are told.
    if (e.kind == kind::Op) {
        QString hub, opId;
        uint64_t userId = 0;
        if (OpItem::header(e.body, &hub, &userId, &opId)) opState(userId, hostFp, hub, opId, QStringLiteral("expired"), 0, QString());
        return;
    }

    // A join that never reached the host: the member is not joining any more.
    if (e.kind == kind::Join) {
        const auto j = JoinItem::parse(e.body);
        const auto route = routeByFp(hostFp);
        if (!j || !route) return;
        auto lm = localStore_.member(route->linkId, j->hub, j->card.userId);
        if (lm && lm->state == QLatin1String("joining")) {
            localStore_.dropMember(route->linkId, j->hub, j->card.userId);
            if (host_.toAccounts) host_.toAccounts({ j->card.userId }, MAGIC_HUB_CHANGED, QJsonObject{});
        } else if (lm && lm->signPub == j->card.signPub) {
            // A new card that never reached the host: the member's next join sends it again.
            lm->signPub.clear();
            localStore_.putMember(*lm);
        }
        return;
    }

    // A deletion's leave must reach the host whatever the wait: queued again, once per expiry (it is tiny).
    if (e.kind == kind::Leave) {
        const auto l = LeaveItem::parse(e.body);
        const auto route = routeByFp(hostFp);
        if (!l || !route || l->reason != QLatin1String("deleted")) return;
        const QString error = enqueue(*route, kind::Leave, e.body);
        qWarning().noquote() << "plexus hub: a deleted account's leave expired unsent and was queued again"
                             << (error.isEmpty() ? QString() : QStringLiteral("(failed: %1)").arg(error));
    }
}

void PlexusHubs::tick() {
    const qint64 now = steadyNowMs();

    // Live requests past their ten seconds: the host is offline as far as the member can tell.
    std::vector<Pending> late;
    std::vector<QString> dueInfo;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->second.deadlineMs > now) {
                ++it;
                continue;
            }
            if (--pendingPerUser_[it->second.userId] <= 0) pendingPerUser_.remove(it->second.userId);
            late.push_back(std::move(it->second));
            it = pending_.erase(it);
        }
        for (const auto& [hub, due] : infoDue_)
            if (due <= now) dueInfo.push_back(hub);
    }
    for (Pending& p : late) {
        const auto route = routeById(p.linkId);
        QJsonObject out{ {"hostFp", route ? route->fp : QString()}, {"hub", p.hub}, {"error", "HOST_OFFLINE"} };
        if (p.op == QLatin1String("history")) out.insert(QStringLiteral("channel"), p.channel);
        if (p.op == QLatin1String("avatar")) {
            out.insert(QStringLiteral("fp"), p.fp);
            out.insert(QStringLiteral("userId"), QString::number(p.memberId));
            out.insert(QStringLiteral("hash"), p.hash);
        }
        p.reply(1, out);
    }

    // Hosted hubs whose counts or channels changed: their servers told, and this server's members.
    for (const QString& hub : dueInfo) sendInfo(hub);
    if (!dueInfo.empty()) hubsChanged();

    // Invites nobody answered in thirty days: declined, once an hour.
    bool sweep = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (now - lastInviteSweepMs_ >= 3600 * 1000) {
            lastInviteSweepMs_ = now;
            sweep = true;
        }
    }
    if (!sweep) return;
    const qint64 oldest = wallNowMs() - kInviteLifeMs;
    bool dropped = false;
    for (const Taken& t : localStore_.taken()) {
        if (t.state != QLatin1String("invited") || t.invitedAt > oldest) continue;
        if (const auto route = routeById(t.linkId)) enqueue(*route, kind::Answer, AnswerItem{ t.hub, false }.body());
        dropped = localStore_.dropTaken(t.linkId, t.hub) || dropped;
    }
    if (dropped) adminChanged();
}

void PlexusHubs::peersChanged() {
    // A link with hub/v1 that came up or went down: members see the host's state in their list.
    const qint64 now = wallNowMs();
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const Route& r : routes()) {
            const bool up = r.up && r.hub;
            const auto it = wasUp_.find(r.linkId);
            if (it == wasUp_.end() || it->second != up) changed = true;
            wasUp_[r.linkId] = up;
            if (up) downSince_.erase(r.linkId);
            else if (!downSince_.count(r.linkId)) downSince_[r.linkId] = now;
        }
    }
    if (changed) {
        hubsChanged();
        // A key approved or a link back with another key: cards issued under the old one go again.
        checkCardKeys();
    }
}

void PlexusHubs::linkDropping(quint64 linkId) {
    for (const Route& r : routes())
        if (r.linkId == linkId) {
            std::lock_guard<std::mutex> lock(mutex_);
            droppingFp_[linkId] = r.fp;
        }
}

void PlexusHubs::linkDropped(quint64 linkId, bool removed) {
    QString oldFp;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = droppingFp_.find(linkId); it != droppingFp_.end()) {
            oldFp = it->second;
            droppingFp_.erase(it);
        }
        wasUp_.erase(linkId);
        downSince_.erase(linkId);
    }
    if (oldFp.isEmpty()) return;

    if (removed) {
        // Unlinked: the server is out of every hub hosted here; the hubs hosted there went with the link's rows here.
        for (const ServerRow& r : hostStore_.serverIn(oldFp))
            if (r.state != QLatin1String("host")) serverGone(r.hub, oldFp, false);
        adminChanged();
        hubsChanged();
        return;
    }

    // Another key approved: the hubs are kept, under the server's new fingerprint.
    for (const Route& r : routes())
        if (r.linkId == linkId && r.fp != oldFp) {
            std::lock_guard<std::mutex> lock(opMutex_);
            hostStore_.renameServer(oldFp, r.fp);
        }
    adminChanged();
}

void PlexusHubs::linkCut(quint64 linkId) {
    // A server blocked leaves every hub at both ends, as an unlinked one does; a pause or a new key keeps them.
    for (const PlexusLinks::Peer& p : links_.peers()) {
        if (p.linkId != linkId || !p.blocked) continue;
        const QString fp = hexOf(p.fingerprint);
        for (const ServerRow& r : hostStore_.serverIn(fp))
            if (r.state != QLatin1String("host")) serverGone(r.hub, fp, false);
        for (const Taken& t : localStore_.taken())
            if (t.linkId == linkId) takenGone(linkId, t.hub);
    }
}

}
