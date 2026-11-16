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

#include "PlexusHubCalls.h"

#include "UserDatabase.h"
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

    // A server invited to the hub joining or declining changes the hub a move is copying: the move is called off first
    // (protocol 68). Only that server's answer does: one from anyone else changes nothing below.
    if (movingOut(a->hub))
        if (const auto invited = hostStore_.server(a->hub, route->fp); invited && invited->state == QLatin1String("invited"))
            cancelOut(a->hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("answer"));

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
    // A hub copied in here, not open yet: taken once it opens (17g-7, 6d.1: a server that withdrew as it moved).
    if (stagedHere(w->hub)) return holdAtSwitch(w->hub, route->fp, kind::Withdraw, item.body);
    const auto row = hostStore_.server(w->hub, route->fp);
    if (!row || row->state == QLatin1String("host")) return Handled::Dropped;
    if (movingOut(w->hub)) cancelOut(w->hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("withdraw"));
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

    // A hub that moved (protocol 68) or is moving, or that a move is copying in here: not now.
    if (movedTo(QString(), j->hub)) return refuse(QStringLiteral("MOVED"));
    if (movingOut(j->hub) || stagedHere(j->hub)) return refuse(QStringLiteral("MOVING"));

    // Only from a server taking part, within its budget, for one of its own members, signed by it.
    const auto row = hostStore_.server(j->hub, route->fp);
    if (!row || row->state != QLatin1String("member")) return refuse(QStringLiteral("NOT_FOUND"));
    if (!spend(joinsPerServer_, route->fp)) return refuse(QStringLiteral("RATE_LIMITED"));
    if (route->key.isEmpty() || j->card.fp != route->fp || !j->card.signedBy(ownKey_, j->hub, route->key)) {
        links_.strikeLink(route->linkId, "it sent a hub member card that fails its signature");
        return refuse(QStringLiteral("BAD_SIGNATURE"));
    }

    std::unique_lock<std::mutex> lock(opMutex_);

    // Still taking part: the server may have been taken out (or its link cut) since it was read above.
    const auto still = hostStore_.server(j->hub, route->fp);
    if (!still || still->state != QLatin1String("member")) return refuse(QStringLiteral("NOT_FOUND"));

    // Banned from the hub, or blocked by this server's operator (E4, E5).
    const auto banned = hostStore_.banned(j->hub, route->fp, j->card.userId);
    if (!banned) return Handled::Retry;
    if (*banned || hidden(route->fp, j->card.userId)) return refuse(QStringLiteral("BANNED"));

    bool read = false;
    const auto existing = hostStore_.member(j->hub, route->fp, j->card.userId, &read);
    if (!read) return Handled::Retry;
    if (!existing || existing->left) {
        const int members = hostStore_.memberCount(j->hub);
        if (members < 0) return Handled::Retry;
        if (members >= config_.maxMembers) return refuse(QStringLiteral("HUB_FULL"));
    }

    // A new member document: the server's documents, left members' too, stay under a cap (17g-7), so joining and leaving with
    // ever new accounts cannot fill this server's disk. Left members who left no trace make way first.
    if (!existing) {
        const int cap = memberDocsCap(config_.maxMembers);
        int docs = hostStore_.memberDocsOf(j->hub, route->fp);
        if (docs >= cap && hostStore_.pruneLeft(j->hub, route->fp, kPruneLeftAtOnce) > 0) docs = hostStore_.memberDocsOf(j->hub, route->fp);
        if (docs < 0) return Handled::Retry;
        if (docs >= cap) return refuse(QStringLiteral("HUB_FULL"));
    }

    // The card as its server signed it. The picture is rebuilt here and served only when it hashes as the card says (the
    // home server sends the picture it rebuilt the same way); otherwise none is kept, and the member shows none.
    Member m;
    m.hub = j->hub;
    m.card = j->card;
    // Kept with the card: once the server leaves the hub, its members' posts still verify for every other server (17g-6d).
    m.card.serverKey = route->key;
    QString avatar = rebuilt(j->avatar);
    if (avatar.isEmpty() || model::User::avatarHashOf(avatar) != m.card.avatarHash) avatar.clear();
    m.joinedAt = existing && !existing->left ? existing->joinedAt : wallNowMs();
    if (!hostStore_.putMember(m, avatar.toLatin1())) return Handled::Retry;
    // A card under a new key is kept beside the older ones; beyond a few, those that sign nothing kept go (17g-7).
    if (existing && existing->card.signPub != m.card.signPub && !hostStore_.trimCards(j->hub, route->fp, m.card.userId, m.card.signPub, kMaxCardsPerMember))
        qWarning() << "plexus hub: a member's superseded cards could not be trimmed";
    lock.unlock();

    // A call they are in follows a card with another key (protocol 67).
    if (PlexusHubCalls* calls = calls_.load()) calls->cardChanged(j->hub, m.card.fp, m.card.userId, m.card.signPub);

    // A member who joined already takes the new card in place of the old (a key their server re-issued it under); either way the
    // others' members lists get the card.
    memberJoined(j->hub, j->card);
    infoChanged(j->hub);
    return enqueue(*route, kind::Joined, JoinedItem{ j->hub, j->card.userId, true, QString() }.body()).isEmpty() ? Handled::Taken
                                                                                                                 : Handled::Retry;
}

PlexusHubs::Handled PlexusHubs::onLeave(const Item& item) {
    const auto l = LeaveItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!l || !route) return Handled::Dropped;
    // A hub copied in here, not open yet: taken once it opens (17g-7, 6d.1: a member who left as it moved).
    if (stagedHere(l->hub)) return holdAtSwitch(l->hub, route->fp, kind::Leave, item.body);
    if (!hostStore_.server(l->hub, route->fp)) return Handled::Dropped;
    const auto m = hostStore_.member(l->hub, route->fp, l->userId);

    // A member going changes the hub a move is copying: called off first (protocol 68, M3), then the leave as always. A leave
    // of a member who left already changes nothing unless it takes their posts or reactions, or the account went.
    if (m && movingOut(l->hub) && (!m->left || l->removePosts || l->removeReactions || l->reason == QLatin1String("deleted")))
        cancelOut(l->hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("leave"));
    if (!m) {
        // Never in the hub, but maybe banned from it: a deleted account's ban goes with the account.
        if (l->reason == QLatin1String("deleted")) {
            std::lock_guard<std::mutex> lock(opMutex_);
            hostStore_.deleteBan(l->hub, route->fp, l->userId);
        }
        return Handled::Dropped;
    }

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
                                                        why.isEmpty() ? QStringLiteral("INVALID_FORMAT") : why, QString(), {} }.body());
        return Handled::Dropped;
    }

    // What became of the act must reach the home server: one that cannot be queued brings the act again (applying it
    // again changes nothing).
    const auto tell = [&](const OpStateItem& state) {
        return enqueue(*route, kind::OpState, state.body()).isEmpty() ? Handled::Taken : Handled::Retry;
    };
    const auto refuse = [&](const QString& error) {
        return tell(OpStateItem{ o->hub, o->act.opId, o->userId, QStringLiteral("refused"), 0, error, QString(), {} });
    };

    // A hub that moved (protocol 68): the author signs again for the new host; one copied in here, not yet.
    if (const auto to = movedTo(QString(), o->hub)) {
        OpStateItem moved{ o->hub, o->act.opId, o->userId, QStringLiteral("refused"), 0, QStringLiteral("MOVED"), QString(), {} };
        moved.newHostFp = to->isEmpty() ? ownFp_ : *to;
        return tell(moved);
    }
    if (stagedHere(o->hub)) return refuse(QStringLiteral("MOVING"));

    const auto row = hostStore_.server(o->hub, route->fp);
    if (!row || row->state != QLatin1String("member")) return refuse(QStringLiteral("NOT_FOUND"));
    if (!actTimeOk(o->act.time, wallNowMs())) return refuse(QStringLiteral("INVALID_FORMAT"));
    if (route->key.isEmpty()) return Handled::Retry;

    const Applied a = apply(o->hub, route->fp, o->userId, route->key, o->act);
    if (!a.error.isEmpty()) {
        // Forged only when it fails under the key the home server says it checked too: one signed under the member's
        // newer key (its new card still on the way) is refused without a strike. Only a few times, and never under the key
        // held already (17g-7): a server naming a key of its own choosing for every forged act is struck all the same.
        if (a.error == QLatin1String("BAD_SIGNATURE")) {
            const auto held = hostStore_.member(o->hub, route->fp, o->userId);
            const bool newerKey = !o->signPub.isEmpty() && (!held || held->card.signPub != o->signPub)
                               && o->act.signedBy(o->signPub, ownKey_, o->hub, route->key, o->userId);
            if (!newerKey || !spend(newKeyRefusals_, route->fp + QLatin1Char(':') + QString::number(o->userId)))
                links_.strikeLink(route->linkId, "it sent a hub act that fails its signature");
        }
        // A file whose blob is not the one signed for: its home server checks that before it queues anything.
        if (a.error == QLatin1String("INVALID_FORMAT") && !o->act.files.empty())
            links_.strikeLink(route->linkId, "it sent a hub act naming a file that is not the one it signed");
        if (a.error == QLatin1String("SERVER_ERROR")) return Handled::Retry;
        // Its files, parked a moment ago for it alone, go with it (a Retry uploads them again).
        if (o->act.op != QLatin1String("edit")) dropParked(o->hub, route->fp, o->userId, o->act.files);
        return refuse(a.error);
    }

    // The owner's move acts (protocol 68): a start asks its target first and tells the outcome then; a cancel at once.
    if (!a.moveTarget.isEmpty()) {
        const QString hub = o->hub, opId = o->act.opId;
        const uint64_t userId = o->userId;
        const Route home = *route;
        startMove(hub, a.moveTarget, QStringLiteral("owner"), route->fp, userId, model::kAuditConsole,
                  [this, hub, opId, userId, home](const QString& error, const QStringList& unlinked) {
                      OpStateItem state{ hub, opId, userId, error.isEmpty() ? QStringLiteral("stored") : QStringLiteral("refused"), 0, error,
                                         QString(), {} };
                      state.unlinked = unlinked;   // The servers that leave at the switch (header: like HUB_ADMIN_MOVE's answer).
                      const QString queued = enqueue(home, kind::OpState, state.body());
                      if (!queued.isEmpty()) qWarning() << "plexus hub: a move's outcome could not be told to the owner's server:" << queued;
                  });
        return Handled::Taken;
    }
    if (a.moveCancel) {
        const QString error = cancelOut(o->hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("owner"), route->fp, o->userId);
        return error.isEmpty() ? tell(OpStateItem{ o->hub, o->act.opId, o->userId, QStringLiteral("stored"), 0, QString(), QString(), {} }) : refuse(error);
    }

    publish(o->hub, a, route->fp, o->userId);
    return tell(OpStateItem{ o->hub, o->act.opId, o->userId, QStringLiteral("stored"), a.seq, QString(), QString(), {} });
}

PlexusHubs::Handled PlexusHubs::onFile(const Item& item) {
    const auto route = routeByFp(hexOf(item.link));
    if (!route || !attachments_) return Handled::Dropped;

    // Read strictly; one larger than this host takes is noted, so the act naming it is refused FILE_TOO_LARGE.
    bool tooLarge = false;
    const auto c = FileChunk::parse(item.body, hostBlobLimit(route->fp), &tooLarge);
    if (!c) {
        QString hub, fileId;
        uint64_t userId = 0;
        if (tooLarge && FileChunk::header(item.body, &hub, &fileId, &userId)) {
            refuseFile(plexusdm::parkedFileId(QByteArray::fromHex(route->fp.toLatin1()), plexusdm::fileIdOf(fileId)), QStringLiteral("FILE_TOO_LARGE"));
            return Handled::Dropped;
        }
        links_.strikeLink(route->linkId, "it sent a hub file chunk that does not read");
        return Handled::Dropped;
    }

    // Only from a server taking part, for one of its members who joined and may act there; anything else is dropped.
    const auto row = hostStore_.server(c->hub, route->fp);
    if (!row || row->state != QLatin1String("member")) return Handled::Dropped;
    if (!joinedHere(c->hub, route->fp, c->userId) || hidden(route->fp, c->userId)) return Handled::Dropped;
    const auto banned = hostStore_.banned(c->hub, route->fp, c->userId);
    if (!banned) return Handled::Retry;
    if (*banned) return Handled::Dropped;

    // Parked under the id both ends derive; refused once, the rest of it is dropped too. A file whole already is not written
    // again (pushed again after a lost acknowledgement).
    const QString id = plexusdm::parkedFileId(QByteArray::fromHex(route->fp.toLatin1()), plexusdm::fileIdOf(c->fileId));
    if (id.isEmpty()) return Handled::Dropped;
    if (!refusalOf(id).isEmpty()) return Handled::Dropped;
    if (attachments_->find(id)) return Handled::Taken;

    // One size for every chunk of a file: the first chunk stored pins it; a chunk that says otherwise refuses the file (its
    // home server would never send one) and its chunks so far go.
    const auto discard = [&](const QString& why) {
        refuseFile(id, why);
        attachments_->removeHubFiles(c->hub, { id });
        forgetLoose(c->hub);
        return Handled::Dropped;
    };
    const qint64 pinned = attachments_->hubChunkSize(id);
    if (pinned < 0) return Handled::Retry;
    if (pinned > 0 && pinned != c->size) {
        links_.strikeLink(route->linkId, "it sent chunks of one hub file that disagree on its size");
        return discard(QStringLiteral("INVALID_FORMAT"));
    }

    // The pieces of this chunk not stored yet (all of them, but for a chunk delivered again after a failure part way).
    std::vector<int> missing;
    qint64 missingBytes = 0;
    for (int j = 0; j * plexusdm::kLocalChunkBytes < c->data.size(); ++j) {
        if (attachments_->hasChunk(id, c->index * plexusdm::kLocalPerLinkChunk + j)) continue;
        missing.push_back(j);
        missingBytes += std::min<qint64>(plexusdm::kLocalChunkBytes, c->data.size() - static_cast<qint64>(j) * plexusdm::kLocalChunkBytes);
    }

    if (!missing.empty()) {
        // What the hub may hold (MAX_HUB_FILES_MB), counted with what is parked and not whole yet and uploads under way here.
        const qint64 held = hubFileBytes(c->hub);
        if (held < 0) return Handled::Retry;
        if (held + missingBytes > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024) return discard(QStringLiteral("HUB_STORAGE_FULL"));

        // Bytes an hour per member there and per link; past them the file is refused whole, its chunks so far let go.
        const int units = static_cast<int>((missingBytes + plexusdm::kFileBudgetUnit - 1) / plexusdm::kFileBudgetUnit);
        bool within = true;
        for (int i = 0; i < units && within; ++i)
            within = spend(parkBytesPerMember_, route->fp + QLatin1Char(':') + QString::number(c->userId)) && spend(parkBytesPerLink_, route->fp);
        if (!within) return discard(QStringLiteral("RATE_LIMITED"));

        // In the store's own chunks, a day to live until the act binds the file to its post.
        const QDateTime orphanedAt = QDateTime::currentDateTimeUtc().addSecs(kParkedFileLifetimeSecs);
        for (const int j : missing) {
            const QByteArray piece = c->data.mid(j * plexusdm::kLocalChunkBytes, plexusdm::kLocalChunkBytes);
            if (!attachments_->putHubChunk(id, c->index * plexusdm::kLocalPerLinkChunk + j, piece, orphanedAt, c->hub, c->size)) {
                forgetLoose(c->hub);
                return Handled::Retry;
            }
        }
        looseChanged(c->hub, missingBytes);
    }

    // Whole: exactly its chunks, exactly its bytes; its hash taken here from what was stored (the act's word for it is checked
    // against this), and its record written. Run whenever it has no record, so a delivery again finishes what a failure left.
    const int local = plexusdm::localChunksFor(c->size);
    const int stored = attachments_->storedChunkCount(id);
    if (stored < 0) return Handled::Retry;
    if (stored < local) return Handled::Taken;
    const qint64 bytes = attachments_->storedBytes(id);
    if (bytes < 0) return Handled::Retry;
    if (stored != local || bytes != c->size) return discard(QStringLiteral("INVALID_FORMAT"));
    const QString hash = attachments_->hashOf(id, local);
    if (hash.isEmpty()) return Handled::Retry;

    AttachmentRecord record;
    record.id = id;
    record.owner = 0;
    record.hub = c->hub;
    record.hubFp = route->fp;
    record.hubUser = c->userId;
    record.hash = hash;
    record.size = c->size;
    record.chunkCount = local;
    record.expiresAt = QDateTime::currentDateTimeUtc().addSecs(kParkedFileLifetimeSecs);
    if (!attachments_->finish(record)) {
        forgetLoose(c->hub);   // finish() deletes the chunks when it fails; a delivery again parks them anew.
        return Handled::Retry;
    }
    looseChanged(c->hub, -c->size);
    return Handled::Taken;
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
        // A hub id this server knows under another host already (hosted here, copied in, or taken part in over another link) is
        // another host's (17g-7): one hub id is one hub here, so a server cannot pass its own off as a third host's.
        bool known = false;
        const bool hosted = hostStore_.hub(i->hub, &known, true).has_value();
        if (!known && hostStore_.ready()) return Handled::Retry;
        bool elsewhere = hosted;
        for (const Taken& other : localStore_.taken())
            if (other.hub == i->hub && other.linkId != route->linkId) elsewhere = true;
        if (taking >= kMaxTakenPart || waiting >= kMaxInvitesPerLink || elsewhere)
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

    // Moved to a host this server has no link to (protocol 68): its members who joined are told why they are out.
    QSet<uint64_t> joined;
    if (r->reason == QLatin1String("moved"))
        for (const LocalMember& m : localStore_.members(route->linkId, r->hub))
            if (m.state == QLatin1String("joined")) joined.insert(m.userId);
    takenGone(route->linkId, r->hub);
    if (host_.toAccounts && !joined.isEmpty())
        host_.toAccounts(joined, MAGIC_HUB_OUT, QJsonObject{ {"hostFp", route->fp}, {"hub", r->hub}, {"reason", "moved"} });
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

    // A move under way, as the host tells it (protocol 68): members' writes wait for it here.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        if (i->moving.isEmpty()) takenMoving_.erase({ route->linkId, i->hub });
        else takenMoving_[{ route->linkId, i->hub }] = i->moving;
    }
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

    // An act that reached the old host after the hub moved on (protocol 68): its author is told, the rows here are the new host's.
    if (st->error == QLatin1String("MOVED") && movedTo(route->fp, st->hub)) {
        opMoved(st->userId, route->fp, st->hub, st->opId, st->newHostFp == ownFp_ ? QString() : st->newHostFp);
        return Handled::Taken;
    }
    if (!localStore_.taken(route->linkId, st->hub) || !localStore_.member(route->linkId, st->hub, st->userId)) return Handled::Dropped;
    opState(st->userId, route->fp, st->hub, st->opId, st->state, st->seq, st->error.isEmpty() ? QString() : knownError(st->error), st->unlinked);
    return Handled::Taken;
}

PlexusHubs::Handled PlexusHubs::onOut(const Item& item) {
    const auto o = OutItem::parse(item.body);
    const auto route = routeByFp(hexOf(item.link));
    if (!o || !route) return Handled::Dropped;
    if (!localStore_.taken(route->linkId, o->hub)) return Handled::Dropped;
    if (!localStore_.member(route->linkId, o->hub, o->userId)) return Handled::Taken;

    // The host took the member out: their row goes, what they had waiting for the hub with it, and their devices are told.
    if (!localStore_.dropMember(route->linkId, o->hub, o->userId)) return Handled::Retry;
    dropWaiting(route->linkId, o->userId, o->hub);
    if (PlexusHubCalls* calls = calls_.load())
        calls->homeGone(route->linkId, o->hub, o->userId, o->reason == QLatin1String("banned") ? QStringLiteral("banned") : QStringLiteral("left"));
    if (host_.toAccounts) {
        host_.toAccounts({ o->userId }, MAGIC_HUB_OUT, QJsonObject{ {"hostFp", route->fp}, {"hub", o->hub}, {"reason", o->reason} });
        host_.toAccounts({ o->userId }, MAGIC_HUB_CHANGED, QJsonObject{});
    }
    return Handled::Taken;
}

void PlexusHubs::opState(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId, const QString& state, qint64 seq,
                         const QString& error, const QStringList& unlinked) {
    if (!host_.toAccounts) return;
    QJsonObject payload{ {"hostFp", hostFp}, {"hub", hub}, {"opId", opId}, {"state", state} };
    if (seq > 0) payload.insert(QStringLiteral("seq"), static_cast<double>(seq));
    if (!error.isEmpty()) payload.insert(QStringLiteral("error"), error);
    if (state == QLatin1String("stored") && !unlinked.isEmpty()) payload.insert(QStringLiteral("unlinked"), QJsonArray::fromStringList(unlinked));
    host_.toAccounts({ userId }, MAGIC_HUB_OP_STATE, payload);
}

// --- The hub lane -----------------------------------------------------------------------------------------------

void PlexusHubs::onLive(quint64 linkId, const QJsonObject& frame) {
    const auto route = routeById(linkId);
    if (!route || !route->hub) return;
    const QString op = frame.value(QLatin1String("op")).toString();

    // Moving a hub (protocol 68): the start's question, the copy's pages, and files in move mode.
    if (op == QLatin1String("moveProbe")) return answerProbe(*route, frame);
    if (op == QLatin1String("moveProbeAnswer")) return takeProbe(*route, frame);
    if (op == QLatin1String("moveExport")) return answerExport(*route, frame);
    if (op == QLatin1String("moveExportAnswer")) return takeExport(*route, frame);
    if (op == QLatin1String("file") && frame.value(QLatin1String("move")).toBool(false)) return answerMoveFile(*route, frame);
    if (op == QLatin1String("fileAnswer") && takeMoveFile(*route, frame)) return;

    static const QStringList asks{ QStringLiteral("history"), QStringLiteral("members"), QStringLiteral("avatar"), QStringLiteral("pins"),
                                   QStringLiteral("threads"), QStringLiteral("roles"), QStringLiteral("file"), QStringLiteral("search") };
    if (asks.contains(op)) answerLive(*route, frame);
    else if (op.endsWith(QLatin1String("Answer")) && asks.contains(op.chopped(6))) takeAnswer(*route, frame);
    else if (op == QLatin1String("event")) forwardEvent(*route, frame);
    else if (op.startsWith(QLatin1String("call")))
        if (PlexusHubCalls* calls = calls_.load()) calls->onLive(route->linkId, frame);   // Protocol 67.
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

    // A hub that moved on (protocol 68), or one a move is copying in here.
    if (const auto to = movedTo(QString(), hub)) {
        answer.insert(QStringLiteral("newHostFp"), to->isEmpty() ? ownFp_ : *to);
        return send(QStringLiteral("MOVED"));
    }
    if (stagedHere(hub)) return send(QStringLiteral("MOVING"));

    // Only a server taking part, only for a member of its own who joined.
    const auto row = hostStore_.server(hub, route.fp);
    if (!row || row->state != QLatin1String("member")) return send(QStringLiteral("NOT_FOUND"));
    if (!joinedHere(hub, route.fp, *userId)) return send(QStringLiteral("NOT_MEMBER"));

    // Within the member's budget for reads; pictures, pieces of files and searches have their own.
    const QString who = route.fp + QLatin1Char(':') + QString::number(*userId);
    RateLimiter& budget = op == QLatin1String("avatar") ? avatarsPerMember_
                        : op == QLatin1String("file")   ? filePiecesPerMember_
                        : op == QLatin1String("search") ? searchesPerMember_ : readsPerMember_;
    if (!spend(budget, who) || (op == QLatin1String("search") && !spend(searchesPerServer_, route.fp))) {
        answer.insert(QStringLiteral("retryAfterSeconds"), 1);
        return send(QStringLiteral("RATE_LIMITED"));
    }

    QString error;

    // One piece of one chunk of a hub's file (protocol 66).
    if (op == QLatin1String("file")) {
        const QString fileId = frame.value(QLatin1String("fileId")).toString();
        const auto index = countIn(frame.value(QLatin1String("index")), 1 << 20);
        const auto part = countIn(frame.value(QLatin1String("part")), 64);
        if (!isId(fileId) || !index || !part) return send(QStringLiteral("INVALID_FORMAT"));
        const QJsonObject piece = fileAnswer(hub, route.fp, *userId, fileId, *index, *part, &error);
        if (!error.isEmpty()) return send(error);
        QJsonObject full = answer;
        for (auto it = piece.begin(); it != piece.end(); ++it) full.insert(it.key(), it.value());
        if (links_.sendHubLive(route.linkId, full)) return;

        // The files' budget towards that server is spent for now: said in a few bytes, so the member asks again shortly
        // rather than waiting out the request.
        answer.insert(QStringLiteral("retryAfterSeconds"), 1);
        return send(QStringLiteral("RATE_LIMITED"));
    }

    // A search (protocol 66).
    if (op == QLatin1String("search")) {
        const auto query = SearchQuery::parse(frame, &error);
        if (!query) return send(error);
        const QJsonObject page = searchAnswer(hub, route.fp, *userId, *query, &error);
        if (!error.isEmpty()) {
            if (page.contains(QLatin1String("retryAfterSeconds"))) answer.insert(QStringLiteral("retryAfterSeconds"), page.value(QLatin1String("retryAfterSeconds")));
            return send(error);
        }
        for (auto it = page.begin(); it != page.end(); ++it) answer.insert(it.key(), it.value());
        return send(QString());
    }
    if (op == QLatin1String("history")) {
        const QString channel = frame.value(QLatin1String("channel")).toString();
        const auto limit = countIn(frame.value(QLatin1String("limit")), kMaxHistoryPage);
        qint64 before = 0;
        if (frame.contains(QLatin1String("before"))) {
            const auto b = timeIn(frame.value(QLatin1String("before")));
            if (!b) return send(QStringLiteral("INVALID_FORMAT"));
            before = *b;
        }
        const QJsonValue thread = frame.value(QLatin1String("thread"));
        if (!isId(channel) || !limit || *limit < 1 || (!thread.isUndefined() && !isId(thread.toString())))
            return send(QStringLiteral("INVALID_FORMAT"));
        const QJsonObject page = historyAnswer(hub, route.fp, *userId, channel, before, *limit, &error, thread.toString());
        if (!error.isEmpty()) return send(error);
        for (auto it = page.begin(); it != page.end(); ++it) answer.insert(it.key(), it.value());
        return send(QString());
    }

    if (op == QLatin1String("pins") || op == QLatin1String("threads") || op == QLatin1String("roles")) {
        QJsonObject page;
        if (op == QLatin1String("roles")) {
            int bansOffset = 0;
            if (frame.contains(QLatin1String("bansOffset"))) {
                const auto o = countIn(frame.value(QLatin1String("bansOffset")), kMaxBans);
                if (!o) return send(QStringLiteral("INVALID_FORMAT"));
                bansOffset = *o;
            }
            page = rolesAnswer(hub, route.fp, *userId, false, bansOffset, &error);
        } else {
            const QString channel = frame.value(QLatin1String("channel")).toString();
            if (!isId(channel)) return send(QStringLiteral("INVALID_FORMAT"));
            if (op == QLatin1String("pins")) {
                const auto offset = countIn(frame.value(QLatin1String("offset")), kMaxPins);
                if (!offset) return send(QStringLiteral("INVALID_FORMAT"));
                page = pinsAnswer(hub, route.fp, *userId, channel, *offset, &error);
            } else {
                const auto limit = countIn(frame.value(QLatin1String("limit")), kMaxThreadsPage);
                qint64 before = 0;
                if (frame.contains(QLatin1String("before"))) {
                    const auto b = timeIn(frame.value(QLatin1String("before")));
                    if (!b) return send(QStringLiteral("INVALID_FORMAT"));
                    before = *b;
                }
                if (!limit || *limit < 1) return send(QStringLiteral("INVALID_FORMAT"));
                page = threadsAnswer(hub, route.fp, *userId, channel, before, *limit, &error);
            }
        }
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
    Pending asking;
    std::vector<int> toAsk;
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
        // A chunk of a file in pieces: the first says how many; the rest are asked for kPiecesInFlight at a time, under the same req.
        if (op == QLatin1String("fileAnswer") && !frame.contains(QLatin1String("error"))) {
            bool failed = false;
            toAsk = takePiece(it->second, frame, &failed, &done);
            if (failed) {
                it->second.parts = -1;   // Answered as an error below.
                done = true;
            } else if (!done) {
                it->second.deadlineMs = steadyNowMs() + kLiveTimeoutMs;
                asking = it->second;
                asking.reply = nullptr;
                asking.pieces.clear();
            }
        }
        if (!done && toAsk.empty()) return;
        if (done) {
            p = std::move(it->second);
            if (p.op != QLatin1String("file") && --pendingPerUser_[p.userId] <= 0) pendingPerUser_.remove(p.userId);
            pending_.erase(it);
        }
    }

    // The next pieces of a chunk, a few at a time; a link whose files' budget is spent leaves the member's fetch RATE_LIMITED.
    if (!done) {
        for (const int part : toAsk) {
            if (links_.sendHubLive(route.linkId, QJsonObject{ {"hub", asking.hub}, {"op", "file"}, {"req", req},
                                                              {"userId", QString::number(asking.userId)}, {"fileId", asking.fileId},
                                                              {"index", asking.index}, {"part", part} }))
                continue;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const auto it = pending_.find(req);
                if (it == pending_.end()) return;
                p = std::move(it->second);
                pending_.erase(it);
            }
            p.reply(1, QJsonObject{ {"attachmentId", p.fileId}, {"index", p.index}, {"hostFp", route.fp}, {"hub", p.hub},
                                    {"error", "RATE_LIMITED"}, {"retryAfterSeconds", 1} });
            return;
        }
        return;
    }

    QJsonObject out{ {"hostFp", route.fp}, {"hub", p.hub} };
    const auto fail = [&](const QString& error) {
        out.insert(QStringLiteral("error"), error);
        p.reply(1, out);
    };
    // The hub's former hosts (protocol 68), passed on as the host sent them when they read; the client checks them.
    if (const QJsonValue hosts = frame.value(QLatin1String("hosts")); hosts.isArray() && move::chainIn(hosts))
        out.insert(QStringLiteral("hosts"), hosts);
    if (p.op == QLatin1String("file")) {
        out.insert(QStringLiteral("attachmentId"), p.fileId);
        out.insert(QStringLiteral("index"), p.index);
    }
    if (frame.contains(QLatin1String("error"))) {
        const auto retry = countIn(frame.value(QLatin1String("retryAfterSeconds")), 60);
        if (retry && (p.op == QLatin1String("file") || p.op == QLatin1String("search")))
            out.insert(QStringLiteral("retryAfterSeconds"), std::max(1, *retry));
        // Moved on (protocol 68): where to, as this server names hosts.
        const QString newHost = frame.value(QLatin1String("newHostFp")).toString();
        if (frame.value(QLatin1String("error")).toString() == QLatin1String("MOVED") && isFp(newHost))
            out.insert(QStringLiteral("newHostFp"), newHost == ownFp_ ? QString() : newHost);
        return fail(knownError(frame.value(QLatin1String("error")).toString()));
    }

    // A chunk of a hub's file, put together from its pieces (protocol 66).
    if (p.op == QLatin1String("file")) {
        if (p.parts <= 0 || p.got != p.parts) return fail(QStringLiteral("SERVER_ERROR"));
        QByteArray data;
        for (const QByteArray& piece : p.pieces) data += piece;
        out.insert(QStringLiteral("chunkCount"), p.chunkCount);
        out.insert(QStringLiteral("size"), static_cast<double>(p.size));
        out.insert(QStringLiteral("data"), QString::fromLatin1(data.toBase64()));
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

    // A search: posts as the host found them, each with its channel; nothing by people this server's operator blocked.
    if (p.op == QLatin1String("search")) {
        const QJsonValue posts = frame.value(QLatin1String("posts"));
        const QJsonValue cards = frame.value(QLatin1String("cards"));
        const auto total = timeIn(frame.value(QLatin1String("total")));
        if (!posts.isArray() || posts.toArray().size() > kMaxSearchPage || !cards.isArray() || cards.toArray().size() > kMaxSearchPage * 3 || !total)
            return fail(QStringLiteral("SERVER_ERROR"));
        for (const QJsonValue& v : posts.toArray())
            if (!v.isObject() || !isId(v.toObject().value(QLatin1String("channel")).toString())) return fail(QStringLiteral("SERVER_ERROR"));
        out.insert(QStringLiteral("offset"), p.offset);
        out.insert(QStringLiteral("total"), static_cast<double>(*total));
        out.insert(QStringLiteral("posts"), posts);
        out.insert(QStringLiteral("cards"), cards);
        out.insert(QStringLiteral("more"), frame.value(QLatin1String("more")).toBool(false));
        hideBlocked(out, "posts");
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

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
        if (!p.thread.isEmpty()) out.insert(QStringLiteral("thread"), p.thread);
        hideBlocked(out, "posts");
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

    if (p.op == QLatin1String("pins") || p.op == QLatin1String("threads")) {
        const QString listKey = p.op == QLatin1String("pins") ? QStringLiteral("posts") : QStringLiteral("roots");
        out.insert(QStringLiteral("channel"), p.channel);
        const QJsonValue posts = frame.value(listKey);
        const QJsonValue cards = frame.value(QLatin1String("cards"));
        const int most = p.op == QLatin1String("pins") ? kMaxPins : kMaxThreadsPage;
        if (!posts.isArray() || posts.toArray().size() > most || !cards.isArray() || cards.toArray().size() > most * 3)
            return fail(QStringLiteral("SERVER_ERROR"));
        for (const QJsonValue& v : posts.toArray())
            if (!v.isObject()) return fail(QStringLiteral("SERVER_ERROR"));
        out.insert(listKey, posts);
        out.insert(QStringLiteral("cards"), cards);
        out.insert(QStringLiteral("more"), frame.value(QLatin1String("more")).toBool(false));
        hideBlocked(out, qPrintable(listKey));
        out.insert(QStringLiteral("status"), QStringLiteral("success"));
        p.reply(0, out);
        return;
    }

    if (p.op == QLatin1String("roles")) {
        const QJsonValue roles = frame.value(QLatin1String("roles"));
        const QJsonValue bans = frame.value(QLatin1String("bans"));
        const QJsonValue cards = frame.value(QLatin1String("cards"));
        if (!roles.isArray() || roles.toArray().size() > kMaxRoleHolders + 1 || !bans.isArray() || bans.toArray().size() > kMaxBansShown
            || !cards.isArray() || cards.toArray().size() > kMaxRoleHolders + 1 + kMaxBansShown)
            return fail(QStringLiteral("SERVER_ERROR"));
        out.insert(QStringLiteral("roles"), roles);
        out.insert(QStringLiteral("bans"), bans);
        out.insert(QStringLiteral("bansTotal"), countIn(frame.value(QLatin1String("bansTotal")), kMaxBans).value_or(bans.toArray().size()));
        // Where the page starts as the host says (protocol 69); a host before it sends the first page and says nothing.
        out.insert(QStringLiteral("bansOffset"), countIn(frame.value(QLatin1String("bansOffset")), kMaxBans).value_or(0));
        out.insert(QStringLiteral("cards"), cards);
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
        for (const QJsonValue& v : servers.toArray())
            if (isFp(v.toObject().value(QLatin1String("fp")).toString())) shown.append(seenHere(route, v.toObject(), byFp));
        out.insert(QStringLiteral("total"), *total);
        out.insert(QStringLiteral("offset"), p.offset);   // The offset this server asked for, whatever the host echoes.
        out.insert(QStringLiteral("admins"), frame.value(QLatin1String("admins")).toArray());
        const QJsonArray roles = frame.value(QLatin1String("roles")).toArray();
        out.insert(QStringLiteral("roles"), roles.size() <= kMaxRoleHolders + 1 ? roles : QJsonArray());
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
    const QString kindName = frame.value(QLatin1String("kind")).toString();
    if (!isId(hub)) return;
    static const QStringList onPosts{ QStringLiteral("post"), QStringLiteral("edit"), QStringLiteral("delete"), QStringLiteral("react"),
                                      QStringLiteral("remove"), QStringLiteral("pin"), QStringLiteral("unpin") };
    static const QStringList onHub{ QStringLiteral("role"), QStringLiteral("out"), QStringLiteral("channels"), QStringLiteral("joined"),
                                    QStringLiteral("left"), QStringLiteral("members"), QStringLiteral("reload") };

    QJsonObject event{ {"hostFp", route.fp}, {"hub", hub}, {"kind", kindName} };
    QJsonObject author, actor;
    if (const QJsonValue hosts = frame.value(QLatin1String("hosts")); hosts.isArray() && move::chainIn(hosts))
        event.insert(QStringLiteral("hosts"), hosts);
    if (onPosts.contains(kindName)) {
        const QString channel = frame.value(QLatin1String("channel")).toString();
        const QJsonValue post = frame.value(QLatin1String("post"));
        if (!isId(channel) || !post.isObject() || jsonSize(post.toObject()) > kMaxLiveAnswerBytes) return;
        event.insert(QStringLiteral("channel"), channel);
        event.insert(QStringLiteral("post"), post);
        author = post.toObject().value(QLatin1String("author")).toObject();
        actor = frame.value(QLatin1String("actor")).toObject();
        for (const char* extra : { "card", "cards", "actor", "emoji", "on" })
            if (frame.contains(QLatin1String(extra))) event.insert(QLatin1String(extra), frame.value(QLatin1String(extra)));
        const QJsonObject root = frame.value(QLatin1String("root")).toObject();
        if (isId(root.value(QLatin1String("postId")).toString()) && root.value(QLatin1String("replies")).isObject())
            event.insert(QStringLiteral("root"), root);
    } else if (kindName == QLatin1String("joined")) {
        // A card as strict as a join's, and its server as this server names it.
        const auto card = Card::parse(frame.value(QLatin1String("card")));
        const QJsonObject server = frame.value(QLatin1String("server")).toObject();
        if (!card || server.value(QLatin1String("fp")).toString() != card->fp) return;
        std::map<QString, Route> byFp;
        for (Route& r : routes()) byFp[r.fp] = r;
        QJsonObject shownCard = card->json();
        if (const QString host = frame.value(QLatin1String("card")).toObject().value(QLatin1String("host")).toString(); isFp(host))
            shownCard.insert(QStringLiteral("host"), host);
        event.insert(QStringLiteral("card"), shownCard);
        event.insert(QStringLiteral("server"), seenHere(route, server, byFp));
        author = QJsonObject{ {"fp", card->fp}, {"userId", QString::number(card->userId)} };
    } else if (onHub.contains(kindName)) {
        // Whole-hub news (reload, protocol 69: content went in bulk) names nobody.
        if (kindName != QLatin1String("channels") && kindName != QLatin1String("members") && kindName != QLatin1String("reload")) {
            const QJsonObject target = frame.value(QLatin1String("target")).toObject();
            if (!isFp(target.value(QLatin1String("fp")).toString()) || !plexusdm::userIdIn(target.value(QLatin1String("userId")))) return;
            event.insert(QStringLiteral("target"), target);
        }
        if (kindName == QLatin1String("role")) {
            const QString role = frame.value(QLatin1String("role")).toString();
            if (!validRole(role)) return;
            event.insert(QStringLiteral("role"), role);
        }
        if (kindName == QLatin1String("out")) {
            const QString reason = frame.value(QLatin1String("reason")).toString();
            if (reason != QLatin1String("removed") && reason != QLatin1String("banned")) return;
            event.insert(QStringLiteral("reason"), reason);
        }
        if (kindName == QLatin1String("left")) {
            const QString reason = frame.value(QLatin1String("reason")).toString();
            if (reason != QLatin1String("left") && reason != QLatin1String("deleted")) return;
            event.insert(QStringLiteral("reason"), reason);
        }
    } else {
        return;
    }

    // Nothing by or about the posts of a person this server's operator blocked reaches its members (E5).
    const auto blocked = [&](const QJsonObject& who) {
        const auto userId = plexusdm::userIdIn(who.value(QLatin1String("userId")));
        return userId && hidden(who.value(QLatin1String("fp")).toString(), *userId);
    };
    if (blocked(author) || blocked(actor)) return;

    // Only from the host of a hub this server takes part in, only to its members who joined.
    const auto taken = localStore_.taken(route.linkId, hub);
    if (!taken || taken->state != QLatin1String("member")) return;
    QSet<uint64_t> joined;
    for (const LocalMember& m : localStore_.members(route.linkId, hub))
        if (m.state == QLatin1String("joined")) joined.insert(m.userId);
    if (joined.isEmpty() || !host_.toAccounts) return;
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

    // Read-only while it moves (protocol 68, M3): only the owner's move acts get through (a second move is MOVE_PENDING).
    if (movingOut(hubId)) {
        if (act.op == QLatin1String("move")) return fail("MOVE_PENDING");
        if (act.op != QLatin1String("movecancel")) return fail("MOVING");
    }

    // Banned here, or blocked by this server's operator (E5): refused before anything else.
    const auto banned = hostStore_.banned(hubId, fp, userId);
    if (!banned) return fail("SERVER_ERROR");
    if (*banned || hidden(fp, userId)) return fail("BANNED");

    const auto member = hostStore_.member(hubId, fp, userId);
    if (!member || member->left) return fail("NOT_MEMBER");

    // Acts on the hub name it as their channel; every other act a channel of it.
    std::optional<Channel> channel;
    if (act.onHub()) {
        if (act.channel != hubId) return fail("INVALID_FORMAT");
    } else {
        channel = hostStore_.channel(hubId, act.channel);
        if (!channel) return fail("NOT_FOUND");
    }

    // Within the member's and its server's budgets.
    if (!spend(opsPerMember_, fp + QLatin1Char(':') + QString::number(userId))) return fail("RATE_LIMITED");
    if (fp != ownFp_ && !spend(opsPerServer_, fp)) return fail("RATE_LIMITED");

    // Signed by the key the member's card names, for this hub, channel, post and payload.
    if (!act.signedBy(member->card.signPub, ownKey_, hubId, authorKey, userId)) return fail("BAD_SIGNATURE");

    const Rank rank = rankIn(*hub, fp, userId);
    if (act.onHub()) {
        applyOnHub(*hub, *member, rank, act, &out);
        return out;
    }

    const bool announcement = channel->type == QLatin1String("announcement");
    const bool staff = rank >= Rank::Admin;
    const qint64 now = wallNowMs();

    if (act.op == QLatin1String("post") || act.op == QLatin1String("reply")) {
        const bool reply = act.op == QLatin1String("reply");

        // Announcement channels take posts from hub admins only; every member may reply in their threads (E6).
        if (!reply && announcement && !staff) return fail("NOT_ALLOWED");

        // A post comes once: the same one again (an acknowledgement lost) is stored already; another with its id is refused.
        if (const auto existing = hostStore_.post(hubId, act.postId)) {
            if (existing->fp == fp && existing->userId == userId && existing->sig == act.sig) {
                out.seq = existing->seq;
                return out;
            }
            return fail("NOT_ALLOWED");
        }

        // A reply hangs off a post of the channel that is still there; a reply cannot start a thread.
        std::optional<Post> root;
        if (reply) {
            root = hostStore_.post(hubId, act.thread);
            if (!root || root->channel != act.channel || root->gone()) return fail("NOT_FOUND");
            if (!root->thread.isEmpty()) return fail("NOT_ALLOWED");
        }

        // Its files (protocol 66): each whole here, the author's, on no other post, as signed; bound to the post before it is
        // numbered, and let go again if it is not stored.
        std::vector<FileRef> files;
        QStringList fileIds;
        if (!act.files.empty()) {
            const QString why = checkFiles(hubId, fp, userId, act.files, &files);
            if (!why.isEmpty()) {
                out.error = why;
                return out;
            }
            for (const FileRef& f : files) fileIds << f.id;

            // Within MAX_HUB_FILES_MB once more: uploads that began together may have passed it between them.
            const qint64 held = hubFileBytes(hubId, false);
            if (held < 0) return fail("SERVER_ERROR");
            if (held > static_cast<qint64>(config_.maxHubFilesMb) * 1024 * 1024) return fail("HUB_STORAGE_FULL");
            if (!attachments_->bindHubFiles(fileIds, hubId, act.postId, act.channel)) {
                attachments_->unbindHubFiles(fileIds, hubId, act.postId);
                return fail("SERVER_ERROR");
            }
        }
        const auto unbind = [&] {
            if (!fileIds.isEmpty()) attachments_->unbindHubFiles(fileIds, hubId, act.postId);
        };

        std::optional<qint64> seq;
        if (reply) {
            Post written;
            seq = hostStore_.takeReplySeq(hubId, act.thread, now, &written);
            if (seq) out.root = written;
        } else {
            seq = hostStore_.takeSeq(hubId, act.channel);
        }
        if (!seq) {
            unbind();
            return fail("SERVER_ERROR");
        }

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
        p.thread = reply ? act.thread : QString();
        p.files = files;
        bool duplicate = false;
        if (!hostStore_.insertPost(p, &duplicate)) {
            if (reply) hostStore_.recountReplies(hubId, act.thread, nullptr);
            unbind();
            return fail(duplicate ? "NOT_ALLOWED" : "SERVER_ERROR");
        }
        out.seq = p.seq;
        out.kind = QStringLiteral("post");
        out.post = p;
        search_.added(hubId, searchDoc(p));
        return out;
    }

    // Everything else acts on a post (or reply) of that channel that is still there.
    auto target = hostStore_.post(hubId, act.postId);
    if (!target || target->channel != act.channel) return fail("NOT_FOUND");
    out.seq = target->seq;

    // A reply that went: its root counts its replies again, and the event carries the new count.
    const auto recountRoot = [&] {
        if (target->thread.isEmpty()) return;
        Post root;
        if (hostStore_.recountReplies(hubId, target->thread, &root) && !root.postId.isEmpty()) out.root = root;
    };

    if (act.op == QLatin1String("edit") || act.op == QLatin1String("delete")) {
        QStringList dropped;
        if (target->removed) return fail("NOT_FOUND");
        if (target->fp != fp || target->userId != userId) return fail("NOT_ALLOWED");
        if (act.op == QLatin1String("edit")) {
            if (target->deleted) return fail("NOT_FOUND");
            if (announcement && target->thread.isEmpty() && !staff) return fail("NOT_ALLOWED");
            if (target->edited && target->editSig == act.sig) return out;
            // An edit older than the post or the edit it would replace is a replay: refused, and so is one of equal time.
            if (act.time <= std::max(target->time, target->edited ? target->editTime : 0)) return fail("NOT_ALLOWED");

            // Files (protocol 66): an edit keeps some of those the post shows now, as they were signed, and never adds one;
            // those it does not keep go once it is stored.
            const std::vector<FileRef> current = target->shownFiles();
            std::vector<FileRef> kept;
            for (const FileRef& f : act.files) {
                const auto it = std::find(current.begin(), current.end(), f);
                if (it == current.end()) return fail("NOT_ALLOWED");
                kept.push_back(*it);
            }
            for (const FileRef& f : current)
                if (std::find(kept.begin(), kept.end(), f) == kept.end()) dropped << f.id;
            target->editFiles = kept;
            target->edited = true;
            target->editTime = act.time;
            target->editText = act.text;
            target->editSig = act.sig;
            target->editSignPub = member->card.signPub;
            target->editHostFp.clear();   // Signed for this host (protocol 68).
        } else {
            if (target->deleted) {
                if (target->delSig == act.sig) return out;
                return fail("NOT_FOUND");
            }
            target->deleted = true;
            target->delTime = act.time;
            target->delSig = act.sig;
            target->delSignPub = member->card.signPub;
            target->delHostFp.clear();
        }
        if (!hostStore_.savePost(*target)) return fail("SERVER_ERROR");
        // A deleted post keeps no reactions, no pin and no files; an edit's dropped files go.
        if (target->deleted && !hostStore_.deleteReactionsOn(*target)) qWarning() << "plexus hub: a deleted post's reactions could not be deleted";
        if (target->deleted) recountRoot();
        if (attachments_ && target->deleted) attachments_->removeHubFilesOfPosts(hubId, { target->postId });
        if (attachments_ && !dropped.isEmpty()) attachments_->removeHubFiles(hubId, dropped);
        if (target->deleted) search_.removed(hubId, target->postId);
        else search_.edited(hubId, searchDoc(*target));
        out.kind = act.op;
        out.post = *target;
        return out;
    }

    if (act.op == QLatin1String("remove")) {
        // A moderator takes down a post of a member of a lower rank, once (E2, E3).
        if (target->removed) {
            if (target->removedSig == act.sig) return out;
            return fail("NOT_ALLOWED");
        }
        if (target->deleted) return fail("NOT_FOUND");
        if (!rights(act.op, rank, rankIn(*hub, target->fp, target->userId)).isEmpty()) return fail("NOT_ALLOWED");
        target->removed = true;
        target->removedTime = act.time;
        target->removedByFp = fp;
        target->removedByUserId = userId;
        target->removedSig = act.sig;
        target->removedSignPub = member->card.signPub;
        target->removedHostFp.clear();
        if (!hostStore_.savePost(*target)) return fail("SERVER_ERROR");
        if (!hostStore_.deleteReactionsOn(*target)) qWarning() << "plexus hub: a removed post's reactions could not be deleted";
        recountRoot();
        if (attachments_) attachments_->removeHubFilesOfPosts(hubId, { target->postId });
        search_.removed(hubId, target->postId);
        out.audits.emplace_back(fp == ownFp_ ? userId : model::kAuditConsole, model::audit::PlexusHubRemove,
                                QJsonObject{ {"hub", hubId}, {"name", hub->name}, {"channel", act.channel}, {"postId", act.postId},
                                             {"author", nameOf(hubId, target->fp, target->userId)}, {"by", nameOf(hubId, fp, userId)} });
        target->text.clear();
        target->editText.clear();
        out.kind = act.op;
        out.post = *target;
        return out;
    }

    if (act.op == QLatin1String("pin") || act.op == QLatin1String("unpin")) {
        // Posts of the channel only, by moderators and up; a change older than the last one is a replay (E3, E7).
        if (!target->thread.isEmpty()) return fail("NOT_ALLOWED");
        if (target->gone()) return fail("NOT_FOUND");
        if (!rights(act.op, rank, Rank::Member).isEmpty()) return fail("NOT_ALLOWED");
        if (target->pinTime > 0 && target->pinSig == act.sig) return out;
        if (act.time <= target->pinTime) return fail("NOT_ALLOWED");
        const bool pin = act.op == QLatin1String("pin");
        if (target->pinned == pin) return out;                       // Pinned (or not) already: nothing changes.
        if (pin) {
            const int pinned = hostStore_.pinCount(hubId, act.channel);
            if (pinned < 0) return fail("SERVER_ERROR");
            if (pinned >= kMaxPins) return fail("NOT_ALLOWED");
        }
        target->pinned = pin;
        target->pinnedAt = pin ? now : 0;
        target->pinTime = act.time;
        target->pinSig = act.sig;
        if (!hostStore_.savePost(*target)) return fail("SERVER_ERROR");
        out.kind = act.op;
        out.post = *target;
        return out;
    }

    // react / unreact: the member's last word on that emoji is kept with its time, so an older one is a replay.
    if (target->gone()) return fail("NOT_FOUND");
    const bool on = act.op == QLatin1String("react");
    bool failed = false;
    const auto before = hostStore_.reaction(*target, fp, userId, act.emoji, &failed);
    if (failed) return fail("SERVER_ERROR");
    if (before && before->sig == act.sig) return out;               // The same act again: done already.
    if (before && act.time <= before->time) return fail("NOT_ALLOWED");

    // Taking back what was never there writes nothing (there is nothing to replay); a member keeps a bounded number of reaction
    // documents per post, taken back ones too (17g-7).
    if (!on && !before) return out;
    if (!before) {
        const int docs = hostStore_.reactionDocsOf(*target, fp, userId);
        if (docs < 0) return fail("SERVER_ERROR");
        if (docs >= kMaxReactionDocsPerMember) return fail("NOT_ALLOWED");
    }

    const bool wasOn = before && before->on;
    if (on && !wasOn) {
        const auto present = hostStore_.reactions(hubId, { target->postId });
        bool emojiThere = false;
        if (const auto it = present.find(target->postId); it != present.end())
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

void PlexusHubs::applyOnHub(const Hub& hub, const Member& actor, Rank actorRank, const Act& act, Applied* out) {
    const auto fail = [&](const QString& error) { out->error = error; };

    // Moving the hub, or calling that off (protocol 68): the owner's alone; the move itself is the caller's to start.
    if (moveOp(act.op)) {
        if (actorRank != Rank::Owner) return fail(QStringLiteral("NOT_ALLOWED"));
        // Once, as every act on the hub (E3): a move or cancel signed days ago never starts or calls off another one.
        const int seen = hostStore_.modAct(hub.id, act.opId, act.sig, wallNowMs(), false);
        if (seen == -2) return fail(QStringLiteral("SERVER_ERROR"));
        if (seen == -1) return fail(QStringLiteral("NOT_ALLOWED"));
        if (seen == 0) return fail(act.op == QLatin1String("move") ? QStringLiteral("MOVE_PENDING") : QStringLiteral("NOT_FOUND"));
        if (hostStore_.modAct(hub.id, act.opId, act.sig, wallNowMs(), true) < 0) return fail(QStringLiteral("SERVER_ERROR"));
        if (act.op == QLatin1String("move")) out->moveTarget = act.targetFp;
        else out->moveCancel = true;
        return;
    }

    // An act on the hub comes once: the same one again is done already; another under its opId is a replay (E3).
    const int seen = hostStore_.modAct(hub.id, act.opId, act.sig, wallNowMs(), false);
    if (seen == -2) return fail(QStringLiteral("SERVER_ERROR"));
    if (seen == 0) return;
    if (seen == -1) return fail(QStringLiteral("NOT_ALLOWED"));

    const uint64_t auditActor = actor.card.fp == ownFp_ ? actor.card.userId : model::kAuditConsole;
    if (act.op == QLatin1String("channel")) {
        // Admins keep the channels, as the host's operator does in Settings. Removing one that holds posts takes everyone's with
        // it, the owner's too: the owner's alone (17g-7), as the operator's in Settings.
        if (!rights(act.op, actorRank, Rank::Member).isEmpty()) return fail(QStringLiteral("NOT_ALLOWED"));
        if (act.sub == QLatin1String("remove") && actorRank < Rank::Owner) {
            const auto holds = hostStore_.channelHoldsPosts(hub.id, act.targetChannel);
            if (!holds) return fail(QStringLiteral("SERVER_ERROR"));
            if (!channelRemoveRights(actorRank, *holds).isEmpty()) return fail(QStringLiteral("NOT_ALLOWED"));
        }
        Channel touched;
        bool callEnds = false;
        const QString error = channelChange(hub.id, act.sub, act.targetChannel, act.name, act.type, act.position, &touched, &callEnds);
        if (!error.isEmpty()) return fail(error);
        if (callEnds) out->callsEnded.push_back(touched.id);
        out->hubEvents.push_back(QJsonObject{ {"kind", "channels"} });
        out->info = true;
        out->admin = true;
        out->audits.emplace_back(auditActor, model::audit::PlexusHubChannel,
                                 QJsonObject{ {"hub", hub.id}, {"name", hub.name}, {"op", act.sub}, {"channel", touched.id},
                                              {"channelName", touched.name}, {"by", nameOf(hub.id, actor.card.fp, actor.card.userId)} });
    } else {
        // The target: a member of a server in the hub, of a lower rank than the actor (E2).
        const auto row = hostStore_.server(hub.id, act.targetFp);
        if (!row || row->state == QLatin1String("invited")) return fail(QStringLiteral("NOT_FOUND"));
        if (!rights(act.op, actorRank, rankIn(hub, act.targetFp, act.targetUserId), act.role).isEmpty())
            return fail(QStringLiteral("NOT_ALLOWED"));
        memberChange(hub, act.op, act.targetFp, act.targetUserId, act.role, act.removePosts, actor.card.fp, actor.card.userId, auditActor, out);
        if (!out->error.isEmpty()) return;
    }

    if (hostStore_.modAct(hub.id, act.opId, act.sig, wallNowMs(), true) < 0)
        qWarning() << "plexus hub: an act's id could not be kept; a replay of it within nine days would be taken again";
}

void PlexusHubs::memberChange(const Hub& hub, const QString& op, const QString& fp, uint64_t userId, const QString& role, bool removePosts,
                              const QString& byFp, uint64_t byUserId, uint64_t auditActor, Applied* out) {
    const auto fail = [&](const char* error) { out->error = QString::fromLatin1(error); };
    const bool joined = joinedHere(hub.id, fp, userId);
    const QJsonObject target{ {"fp", fp}, {"userId", QString::number(userId)} };
    QJsonObject details{ {"hub", hub.id}, {"name", hub.name}, {"target", nameOf(hub.id, fp, userId)}, {"fingerprint", fp},
                         {"userId", QString::number(userId)} };
    if (!byFp.isEmpty()) details.insert(QStringLiteral("by"), nameOf(hub.id, byFp, byUserId));

    if (op == QLatin1String("role")) {
        // The owner's rank is not a role; a role goes to a member who is in the hub.
        if (!joined) return fail("NOT_MEMBER");
        if (isOwner(hub, fp, userId)) return fail("NOT_ALLOWED");
        const auto current = hostStore_.role(hub.id, fp, userId);
        const QString was = current ? current->role : QStringLiteral("member");
        if (was == role) return;                                     // Nothing changes.
        if (role == QLatin1String("member")) {
            if (!hostStore_.deleteRole(hub.id, fp, userId)) return fail("SERVER_ERROR");
        } else {
            if (!current && static_cast<int>(hostStore_.roles(hub.id).size()) >= kMaxRoleHolders) return fail("NOT_ALLOWED");
            if (!hostStore_.putRole(RoleRow{ hub.id, fp, userId, role, byFp, byUserId, wallNowMs() })) return fail("SERVER_ERROR");
        }
        out->hubEvents.push_back(QJsonObject{ {"kind", "role"}, {"target", target}, {"role", role} });
        out->admin = true;
        details.insert(QStringLiteral("role"), role);
        details.insert(QStringLiteral("was"), was);
        out->audits.emplace_back(auditActor, model::audit::PlexusHubRole, details);
        return;
    }

    if (op == QLatin1String("kick")) {
        // Out, as by a leave of their own; posts stay, and they may join again (E4).
        if (!joined) return fail("NOT_MEMBER");
        if (!takeOut(hub.id, fp, userId, QStringLiteral("removed"), out)) return fail("SERVER_ERROR");
        out->audits.emplace_back(auditActor, model::audit::PlexusHubKick, details);
        return;
    }

    if (op == QLatin1String("ban")) {
        // Out, and refused BANNED until unbanned; with removePosts every post of theirs here is removed (E4).
        const auto already = hostStore_.banned(hub.id, fp, userId);
        if (!already) return fail("SERVER_ERROR");
        if (!*already) {
            const int bans = hostStore_.banCount(hub.id);
            if (bans < 0) return fail("SERVER_ERROR");
            if (bans >= kMaxBans) return fail("NOT_ALLOWED");
            if (!hostStore_.putBan(BanRow{ hub.id, fp, userId, byFp, byUserId, wallNowMs() })) return fail("SERVER_ERROR");
        }
        if (joined && !takeOut(hub.id, fp, userId, QStringLiteral("banned"), out)) return fail("SERVER_ERROR");
        if (removePosts) {
            out->removal = hostStore_.removePostsOf(hub.id, fp, userId, byFp.isEmpty() ? ownFp_ : byFp, byFp.isEmpty() ? 0 : byUserId,
                                                    wallNowMs());
            // Their files go with their posts; the search index is built again when next searched.
            if (attachments_) attachments_->removeHubFilesBy(hub.id, fp, userId);
            search_.drop(hub.id);
        }
        if (*already && !joined && !removePosts) return;             // Banned already: nothing changes.
        out->admin = true;
        details.insert(QStringLiteral("removePosts"), removePosts);
        out->audits.emplace_back(auditActor, model::audit::PlexusHubBan, details);
        return;
    }

    if (op == QLatin1String("unban")) {
        bool read = false;
        const auto ban = hostStore_.ban(hub.id, fp, userId, &read);
        if (!read) return fail("SERVER_ERROR");
        if (!ban) return fail("NOT_FOUND");
        // The operator's word sticks, and the owner's: only who set a ban, or one above them, lifts it (17g-7).
        const bool byOperator = byFp.isEmpty();
        const bool setByOperator = ban->byFp.isEmpty();
        const bool actorSetIt = !byOperator && !setByOperator && ban->byFp == byFp && ban->byUserId == byUserId;
        if (!unbanRights(byOperator, !byOperator && isOwner(hub, byFp, byUserId), actorSetIt, setByOperator,
                         !setByOperator && isOwner(hub, ban->byFp, ban->byUserId)).isEmpty())
            return fail("NOT_ALLOWED");
        if (!hostStore_.deleteBan(hub.id, fp, userId)) return fail("SERVER_ERROR");
        out->admin = true;
        out->audits.emplace_back(auditActor, model::audit::PlexusHubUnban, details);
        return;
    }
    fail("INVALID_FORMAT");
}

bool PlexusHubs::takeOut(const QString& hub, const QString& fp, uint64_t userId, const QString& reason, Applied* out) {
    // Nothing is told before the member is out for sure: a failure here is retried as a whole.
    if (!hostStore_.setLeft(hub, fp, userId) || !hostStore_.deleteRole(hub, fp, userId)) return false;
    out->outs.push_back(Out{ fp, userId, reason });
    out->hubEvents.push_back(QJsonObject{ {"kind", "out"}, {"target", QJsonObject{ {"fp", fp}, {"userId", QString::number(userId)} }},
                                          {"reason", reason} });
    out->info = true;
    out->admin = true;
    return true;
}

Rank PlexusHubs::rankIn(const Hub& hub, const QString& fp, uint64_t userId) {
    if (isOwner(hub, fp, userId)) return Rank::Owner;
    const auto row = hostStore_.role(hub.id, fp, userId);
    return row ? rankOf(row->role) : Rank::Member;
}

bool PlexusHubs::ownerAlive(const Hub& hub) {
    if (hub.creator == 0) return false;
    // A creator on another server (the hub moved here): theirs to say when the account goes (hub/leave deleted).
    if (!hub.creatorFp.isEmpty() && hub.creatorFp != ownFp_) return hostStore_.member(hub.id, hub.creatorFp, hub.creator).has_value();
    const model::User user = db_.getUser(hub.creator);
    return user.userId() != 0 && user.isActive();
}

QString PlexusHubs::nameOf(const QString& hub, const QString& fp, uint64_t userId) {
    QString alias;
    if (fp == ownFp_) alias = ownName();
    else if (const auto route = routeByFp(fp)) alias = route->alias;
    else alias = fp.left(16);
    const auto m = hostStore_.member(hub, fp, userId);
    const QString name = m && !m->card.username.isEmpty() ? m->card.username : QStringLiteral("#%1").arg(userId);
    return name + QLatin1Char('@') + alias;
}

bool PlexusHubs::hidden(const QString& fp, uint64_t userId) const {
    if (fp == ownFp_ || !isFp(fp) || !host_.operatorBlocked) return false;
    return host_.operatorBlocked(QByteArray::fromHex(fp.toLatin1()), userId);
}

void PlexusHubs::hideBlocked(QJsonObject& page, const char* listKey) const {
    if (!host_.operatorBlocked) return;
    const auto blocked = [&](const QJsonObject& who) {
        const auto userId = plexusdm::userIdIn(who.value(QLatin1String("userId")));
        return userId && hidden(who.value(QLatin1String("fp")).toString(), *userId);
    };
    QJsonArray posts;
    for (const QJsonValue& v : page.value(QLatin1String(listKey)).toArray())
        if (!blocked(v.toObject().value(QLatin1String("author")).toObject())) posts.append(v);
    QJsonArray cards;
    for (const QJsonValue& v : page.value(QLatin1String("cards")).toArray())
        if (!blocked(v.toObject())) cards.append(v);
    page.insert(QLatin1String(listKey), posts);
    page.insert(QStringLiteral("cards"), cards);
}

void PlexusHubs::publish(const QString& hub, const Applied& applied, const QString& actorFp, uint64_t actorUserId) {
    for (const auto& [actor, action, details] : applied.audits) audit(actor, action, details);

    // One post event: the post as everyone sees it, the cards that signed what it shows, and for a reply its root's count.
    const auto postEvent = [&](const QString& kind, const Post& p, const std::optional<Post>& root, const QString& byFp, uint64_t byUserId) {
        const std::map<QString, std::vector<Reaction>> reactions = p.gone() ? std::map<QString, std::vector<Reaction>>()
                                                                             : hostStore_.reactions(hub, { p.postId });
        static const std::vector<Reaction> none;
        const std::vector<Reaction>& onPost = reactions.count(p.postId) ? reactions.at(p.postId) : none;

        QJsonObject base{ {"hub", hub}, {"channel", p.channel}, {"kind", kind} };
        const QJsonArray cards = cardsFor(hub, { p });
        base.insert(QStringLiteral("cards"), cards);
        const QByteArray actKey = kind == QLatin1String("edit") ? p.editSignPub
                                : kind == QLatin1String("delete") ? p.delSignPub
                                : kind == QLatin1String("remove") ? p.removedSignPub : p.signPub;
        for (const QJsonValue& c : cards)
            if (!actKey.isEmpty() && c.toObject().value(QLatin1String("signPub")).toString() == b64(actKey)) base.insert(QStringLiteral("card"), c);
        if (!base.contains(QLatin1String("card")) && !cards.isEmpty()) base.insert(QStringLiteral("card"), cards.first());
        if (kind == QLatin1String("react") || kind == QLatin1String("remove") || kind == QLatin1String("pin") || kind == QLatin1String("unpin"))
            base.insert(QStringLiteral("actor"), QJsonObject{ {"fp", byFp}, {"userId", QString::number(byUserId)} });
        if (kind == QLatin1String("react")) {
            base.insert(QStringLiteral("emoji"), applied.emoji);
            base.insert(QStringLiteral("on"), applied.on);
        }
        if (root)
            base.insert(QStringLiteral("root"), QJsonObject{ {"postId", root->postId},
                                                             {"replies", QJsonObject{ {"count", root->replyCount},
                                                                                      {"last", static_cast<double>(root->replyLast)} }} });
        // Signatures made for a former host (protocol 68): the chain to check them by.
        {
            QJsonObject probe = base;
            probe.insert(QStringLiteral("post"), postJson(p, {}, QString(), 0));
            addHosts(hub, probe);
            if (probe.contains(QLatin1String("hosts"))) base.insert(QStringLiteral("hosts"), probe.value(QLatin1String("hosts")));
        }

        // This server's own members who joined: mine marked for each one who reacted, the rest share one frame. Nothing of a
        // person this server's operator blocked reaches them (E5).
        if (host_.toAccounts && !hidden(p.fp, p.userId) && !hidden(byFp, byUserId)) {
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
    };

    if (!applied.kind.isEmpty()) postEvent(applied.kind, applied.post, applied.root, actorFp, actorUserId);

    // A ban's removed posts: one remove event each, up to a bound (the rest are seen on the next fetch); a reply's carries its
    // root counted again.
    for (const Post& p : applied.removal.shown) {
        std::optional<Post> root;
        for (const Post& r : applied.removal.roots)
            if (!p.thread.isEmpty() && r.postId == p.thread) root = r;
        postEvent(QStringLiteral("remove"), p, root, p.removedByFp, p.removedByUserId);
    }
    // More than that went (protocol 69): one reload, so open clients drop what they hold and fetch again.
    if (applied.removal.count > static_cast<int>(applied.removal.shown.size())) publishHubEvent(hub, QJsonObject{ {"kind", "reload"} });

    for (const QJsonObject& e : applied.hubEvents) publishHubEvent(hub, e);

    // Calls of channels an act removed or changed the type of end (protocol 67), here, outside the act lock.
    if (PlexusHubCalls* calls = calls_.load())
        for (const QString& channel : applied.callsEnded) calls->channelGone(hub, channel);

    // Members taken out: their devices here, or their home server (which tells their devices); a call they are in ends.
    for (const Out& o : applied.outs) {
        if (PlexusHubCalls* calls = calls_.load())
            calls->memberOut(hub, o.fp, o.userId, o.reason == QLatin1String("banned") ? QStringLiteral("banned") : QStringLiteral("left"));
        if (o.fp == ownFp_) {
            if (host_.toAccounts) {
                host_.toAccounts({ o.userId }, MAGIC_HUB_OUT, QJsonObject{ {"hostFp", QString()}, {"hub", hub}, {"reason", o.reason} });
                host_.toAccounts({ o.userId }, MAGIC_HUB_CHANGED, QJsonObject{});
            }
        } else if (const auto route = routeByFp(o.fp)) {
            const QString error = enqueue(*route, kind::Out, OutItem{ hub, o.userId, o.reason }.body());
            if (!error.isEmpty()) qWarning() << "plexus hub: a member's home server could not be told they are out:" << error;
        }
    }
    if (applied.info) infoChanged(hub);
    if (applied.admin) adminChanged();
}

void PlexusHubs::publishHubEvent(const QString& hub, const QJsonObject& event) {
    QJsonObject base = event;
    base.insert(QStringLiteral("hub"), hub);

    if (host_.toAccounts) {
        QSet<uint64_t> joined;
        for (const uint64_t u : hostStore_.memberIdsOf(hub, ownFp_)) joined.insert(u);
        QJsonObject local = base;
        local.insert(QStringLiteral("hostFp"), QString());
        if (!joined.isEmpty()) host_.toAccounts(joined, MAGIC_HUB_EVENT, local);
    }

    QJsonObject live = base;
    live.insert(QStringLiteral("op"), QStringLiteral("event"));
    for (const ServerRow& r : hostStore_.servers(hub)) {
        if (r.state != QLatin1String("member")) continue;
        const auto route = routeByFp(r.fp);
        if (route && route->up && route->hub) links_.sendHubLive(route->linkId, live);
    }
}

// --- The host: answers ------------------------------------------------------------------------------------------

QJsonObject PlexusHubs::postsPage(const QString& hub, std::vector<Post> posts, const QString& listKey, const QString& fp, uint64_t userId,
                                  bool more) {
    std::vector<QString> ids;
    for (const Post& p : posts)
        if (!p.gone()) ids.push_back(p.postId);
    const auto reactions = hostStore_.reactions(hub, ids);
    static const std::vector<Reaction> none;

    QJsonArray shown;
    for (const Post& p : posts) {
        const auto it = reactions.find(p.postId);
        shown.append(postJson(p, it != reactions.end() ? it->second : none, fp, userId));
    }

    // For every post, the card whose key signed it (and its edit, deletion or removal), current or superseded, left or not.
    QJsonObject page{ {listKey, shown}, {"more", more}, {"cards", cardsFor(hub, posts)} };
    addHosts(hub, page);   // Protocol 68: the former hosts, when a signature on the page was made for one.

    // Within the lane's frame cap: the last posts of the page go to the next one.
    while (jsonSize(page) > kMaxLiveAnswerBytes && shown.size() > 1) {
        shown.removeLast();
        page.insert(listKey, shown);
        page.insert(QStringLiteral("more"), true);
    }
    return page;
}

QJsonObject PlexusHubs::historyAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, qint64 before, int limit,
                                      QString* error, const QString& thread) {
    if (!hostStore_.channel(hub, channel)) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }

    // A thread: its root is a post of that channel (a reply has no thread of its own).
    if (!thread.isEmpty()) {
        const auto root = hostStore_.post(hub, thread);
        if (!root || root->channel != channel || !root->thread.isEmpty()) {
            *error = QStringLiteral("NOT_FOUND");
            return {};
        }
    }
    limit = std::clamp(limit, 1, kMaxHistoryPage);
    std::vector<Post> posts = hostStore_.history(hub, channel, before, limit + 1, thread);
    const bool more = static_cast<int>(posts.size()) > limit;
    if (more) posts.resize(static_cast<std::size_t>(limit));
    return postsPage(hub, std::move(posts), QStringLiteral("posts"), fp, userId, more);
}

QJsonObject PlexusHubs::pinsAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, int offset, QString* error) {
    if (!hostStore_.channel(hub, channel)) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }
    std::vector<Post> posts = hostStore_.pins(hub, channel, offset, kMaxPins + 1);
    const bool more = static_cast<int>(posts.size()) > kMaxPins;
    if (more) posts.resize(static_cast<std::size_t>(kMaxPins));
    return postsPage(hub, std::move(posts), QStringLiteral("posts"), fp, userId, more);
}

QJsonObject PlexusHubs::threadsAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, qint64 before, int limit,
                                      QString* error) {
    if (!hostStore_.channel(hub, channel)) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }
    limit = std::clamp(limit, 1, kMaxThreadsPage);
    std::vector<Post> roots = hostStore_.threads(hub, channel, before, limit + 1);
    const bool more = static_cast<int>(roots.size()) > limit;
    if (more) roots.resize(static_cast<std::size_t>(limit));
    return postsPage(hub, std::move(roots), QStringLiteral("roots"), fp, userId, more);
}

QJsonArray PlexusHubs::rolesJson(const Hub& hub) {
    QJsonArray out;
    if (ownerAlive(hub)) out.append(QJsonObject{ {"fp", ownerFpOf(hub)}, {"userId", QString::number(hub.creator)}, {"role", "owner"} });
    for (const RoleRow& r : hostStore_.roles(hub.id))
        out.append(QJsonObject{ {"fp", r.fp}, {"userId", QString::number(r.userId)}, {"role", r.role} });
    return out;
}

QJsonObject PlexusHubs::rolesAnswer(const QString& hubId, const QString& fp, uint64_t userId, bool operatorView, int bansOffset, QString* error) {
    const auto hub = hostStore_.hub(hubId);
    if (!hub) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }

    // Moderators and up see the roles; admins and up the bans too; the host's operator everything (E10).
    Rank rank = Rank::Owner;
    if (!operatorView) {
        if (!joinedHere(hubId, fp, userId)) {
            *error = QStringLiteral("NOT_MEMBER");
            return {};
        }
        rank = rankIn(*hub, fp, userId);
        if (rank < Rank::Moderator) {
            *error = QStringLiteral("NOT_ALLOWED");
            return {};
        }
    }

    const QJsonArray roles = rolesJson(*hub);
    QSet<std::pair<QString, uint64_t>> who;
    for (const QJsonValue& v : roles) who.insert({ v.toObject().value(QLatin1String("fp")).toString(),
                                                   v.toObject().value(QLatin1String("userId")).toString().toULongLong() });
    // Cards of the holders first; then bans newest first, each with its person's card, while the page fits under the frame cap.
    QJsonArray cards;
    QSet<QString> carded;
    const auto cardKey = [](const QString& fp, uint64_t userId) { return fp + QLatin1Char(':') + QString::number(userId); };
    for (const Member& m : hostStore_.cardsOf(hubId, who)) {
        cards.append(m.card.json());
        carded.insert(cardKey(m.card.fp, m.card.userId));
    }
    QJsonArray bans;
    int bansTotal = 0;
    if (rank >= Rank::Admin) {
        const std::vector<BanRow> rows = hostStore_.bans(hubId, kMaxBansShown, bansOffset);
        QSet<std::pair<QString, uint64_t>> banned;
        for (const BanRow& b : rows) banned.insert({ b.fp, b.userId });
        QHash<QString, QJsonObject> bannedCards;
        for (const Member& m : hostStore_.cardsOf(hubId, banned)) bannedCards.insert(cardKey(m.card.fp, m.card.userId), m.card.json());

        int size = jsonSize(QJsonObject{ {"roles", roles}, {"bans", QJsonArray()}, {"bansTotal", kMaxBans}, {"bansOffset", kMaxBans}, {"cards", cards} });
        for (const BanRow& b : rows) {
            const QJsonObject entry{ {"fp", b.fp}, {"userId", QString::number(b.userId)},
                                     {"by", QJsonObject{ {"fp", b.byFp.isEmpty() ? ownFp_ : b.byFp}, {"userId", QString::number(b.byUserId)} }},
                                     {"at", static_cast<double>(b.at)} };
            const QString key = cardKey(b.fp, b.userId);
            const bool newCard = bannedCards.contains(key) && !carded.contains(key);
            const int more = jsonSize(entry) + 1 + (newCard ? jsonSize(bannedCards.value(key)) + 1 : 0);
            if (size + more > kMaxLiveAnswerBytes) break;
            size += more;
            bans.append(entry);
            if (newCard) {
                cards.append(bannedCards.value(key));
                carded.insert(key);
            }
        }
        bansTotal = std::max(0, hostStore_.banCount(hubId));
    }

    QJsonObject page{ {"roles", roles}, {"bans", bans}, {"bansTotal", bansTotal}, {"bansOffset", bansOffset}, {"cards", cards} };
    addHosts(hubId, page);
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
    for (const ServerRow& r : hostStore_.servers(hub))
        if (r.state != QLatin1String("invited")) servers.append(hostServerJson(r, perServer.value(r.fp), byFp));

    QJsonArray cards;
    for (const Member& m : hostStore_.members(hub, offset, std::clamp(limit, 1, kMaxMembersPage))) cards.append(m.card.json());

    // Roles on every page: the owner, admins and moderators; admins names the owner and the admins (as in 17g-5).
    const QJsonArray roles = rolesJson(*h);
    QJsonArray admins;
    for (const QJsonValue& v : roles) {
        const QString role = v.toObject().value(QLatin1String("role")).toString();
        if (role == QLatin1String("owner") || role == QLatin1String("admin"))
            admins.append(QJsonObject{ {"fp", v.toObject().value(QLatin1String("fp"))}, {"userId", v.toObject().value(QLatin1String("userId"))} });
    }
    QJsonObject page{ {"total", std::max(0, hostStore_.memberCount(hub))}, {"offset", offset}, {"admins", admins}, {"roles", roles},
                      {"servers", servers}, {"members", cards} };
    addHosts(hub, page);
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
        if (p.removed) {
            // The moderator's card, when one removed this one post with a signature of their own.
            if (!p.removedSig.isEmpty() && !p.removedSignPub.isEmpty()) {
                const CardKey k{ p.removedByFp, p.removedByUserId, p.removedSignPub };
                if (std::find(keys.begin(), keys.end(), k) == keys.end()) keys.push_back(k);
            }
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
    info.moving = movingJson(hubId, 0);   // Protocol 68.
    // The target's own name (17g-6d), for the servers that have no link to it.
    if (!info.moving.isEmpty())
        if (const auto to = routeByFp(info.moving.value(QLatin1String("to")).toString())) info.moving.insert(QStringLiteral("name"), to->name);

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
        hostStore_.deleteRolesOf(hub, fp);
    }
    if (tell)
        if (const auto route = routeByFp(fp)) enqueue(*route, kind::Removed, RemovedItem{ hub, QStringLiteral("removed") }.body());
    if (PlexusHubCalls* calls = calls_.load()) calls->serverOut(hub, fp);
    // Many members went at once: the others fetch the list again.
    publishHubEvent(hub, QJsonObject{ {"kind", "members"} });
    infoChanged(hub);
    adminChanged();
    hubsChanged();
}

void PlexusHubs::memberGone(const QString& hub, const QString& fp, uint64_t userId, bool removePosts, bool removeReactions, bool deleted) {
    bool wasJoined = false;
    bool postsWent = false;
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        wasJoined = joinedHere(hub, fp, userId);
        hostStore_.setLeft(hub, fp, userId);
        // A role goes with the member; a deleted account's ban too (nobody can come back as it). A creator on another server
        // (the hub moved here, protocol 68) whose account went owns it no more.
        hostStore_.deleteRole(hub, fp, userId);
        if (deleted)
            if (const auto h = hostStore_.hub(hub); h && h->creator == userId && fp != ownFp_ && h->creatorFp == fp) hostStore_.setCreator(hub, fp, 0);
        if (deleted) hostStore_.deleteBan(hub, fp, userId);
        if (removeReactions) hostStore_.deleteReactionsOf(hub, fp, userId);
        if (removePosts) {
            postsWent = !hostStore_.deletePostsOf(hub, fp, userId, ownFp_).isEmpty();
            if (attachments_) attachments_->removeHubFilesBy(hub, fp, userId);
            search_.drop(hub);
        }

        // The picture goes with any leave (17g-7: a left member's picture is kept for nobody); with the posts gone, so does
        // the card nothing needs any more.
        if (removePosts) hostStore_.deleteMember(hub, fp, userId);
        else hostStore_.deleteAvatar(hub, fp, userId);
    }

    // A call they are in ends; the others' members lists lose them (one who had left already is no news).
    if (PlexusHubCalls* calls = calls_.load()) calls->memberOut(hub, fp, userId, QStringLiteral("left"));
    if (wasJoined)
        publishHubEvent(hub, QJsonObject{ {"kind", "left"}, {"target", QJsonObject{ {"fp", fp}, {"userId", QString::number(userId)} }},
                                          {"reason", deleted ? "deleted" : "left"} });
    // Their posts went in bulk (protocol 69): open clients drop what they hold of the hub and fetch the open channel again.
    if (postsWent) publishHubEvent(hub, QJsonObject{ {"kind", "reload"} });
    infoChanged(hub);
}

void PlexusHubs::memberJoined(const QString& hub, const Card& card) {
    const auto row = hostStore_.server(hub, card.fp);
    if (!row) return;
    std::map<QString, Route> byFp;
    for (Route& r : routes()) byFp[r.fp] = r;
    const int members = static_cast<int>(hostStore_.memberIdsOf(hub, card.fp).size());
    publishHubEvent(hub, QJsonObject{ {"kind", "joined"}, {"card", card.json()}, {"server", hostServerJson(*row, members, byFp)} });
}

QJsonObject PlexusHubs::hostServerJson(const ServerRow& r, int members, const std::map<QString, Route>& byFp) const {
    QJsonObject s{ {"fp", r.fp}, {"members", members}, {"host", r.state == QLatin1String("host")}, {"viaHost", false} };
    if (r.fp == ownFp_) {
        s.insert(QStringLiteral("alias"), ownName());
        s.insert(QStringLiteral("name"), ownName());
        s.insert(QStringLiteral("serverKey"), b64(ownKey_));
        s.insert(QStringLiteral("iconHash"), QString());
        return s;
    }
    const auto it = byFp.find(r.fp);
    s.insert(QStringLiteral("alias"), it != byFp.end() ? it->second.alias : QString());
    s.insert(QStringLiteral("name"), it != byFp.end() ? it->second.name : QString());
    s.insert(QStringLiteral("serverKey"), it != byFp.end() ? b64(it->second.key) : QString());
    s.insert(QStringLiteral("iconHash"), it != byFp.end() ? it->second.iconHash : QString());
    return s;
}

QJsonObject PlexusHubs::seenHere(const Route& host, QJsonObject s, const std::map<QString, Route>& byFp) const {
    // Itself and its own links by its own words; any other server only on the host's (viaHost).
    const QString fp = s.value(QLatin1String("fp")).toString();
    s.insert(QStringLiteral("host"), fp == host.fp);
    if (fp == ownFp_) {
        s.insert(QStringLiteral("alias"), ownName());
        s.insert(QStringLiteral("name"), ownName());
        s.insert(QStringLiteral("serverKey"), b64(ownKey_));
        s.insert(QStringLiteral("iconHash"), QString());
        s.insert(QStringLiteral("viaHost"), false);
        return s;
    }
    if (const auto it = byFp.find(fp); it != byFp.end() && !it->second.key.isEmpty()) {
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
    return s;
}

PlexusHubs::Handled PlexusHubs::holdAtSwitch(const QString& hub, const QString& fp, const QString& kind, const QByteArray& body) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Item>& held = heldAtSwitch_[hub];
    if (static_cast<int>(held.size()) >= kMaxHeldAtSwitch) return Handled::Dropped;
    held.push_back(Item{ QByteArray::fromHex(fp.toLatin1()), 0, kind, body });
    return Handled::Taken;
}

void PlexusHubs::takeHeld(const QString& hub, bool take) {
    std::vector<Item> held;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = heldAtSwitch_.find(hub);
        if (it == heldAtSwitch_.end()) return;
        held = std::move(it->second);
        heldAtSwitch_.erase(it);
    }
    if (!take) return;
    for (const Item& item : held) {
        if (item.kind == kind::Leave) onLeave(item);
        else if (item.kind == kind::Withdraw) onWithdraw(item);
    }
}

void PlexusHubs::takenGone(quint64 linkId, const QString& hub) {
    // Whatever this server's members still had waiting for the host goes with the hub, and the calls they are in there.
    for (const LocalMember& m : localStore_.members(linkId, hub)) dropWaiting(linkId, m.userId, hub);
    if (PlexusHubCalls* calls = calls_.load()) calls->homeGone(linkId, hub, 0, QStringLiteral("channel"));
    if (!localStore_.dropTaken(linkId, hub)) qWarning() << "plexus hub: a hub taken part in could not be dropped";
    // A move the host announced for it goes with it (17g-7): taken part in again later, its members are not told MOVING.
    {
        std::lock_guard<std::mutex> lock(moveMutex_);
        takenMoving_.erase({ linkId, hub });
    }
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
            if (it->second.op != QLatin1String("file") && --pendingPerUser_[it->second.userId] <= 0) pendingPerUser_.remove(it->second.userId);
            late.push_back(std::move(it->second));
            it = pending_.erase(it);
        }
        for (const auto& [hub, due] : infoDue_)
            if (due <= now) dueInfo.push_back(hub);
    }
    for (Pending& p : late) {
        const auto route = routeById(p.linkId);
        QJsonObject out{ {"hostFp", route ? route->fp : QString()}, {"hub", p.hub}, {"error", "HOST_OFFLINE"} };
        if (p.op == QLatin1String("history") || p.op == QLatin1String("pins") || p.op == QLatin1String("threads"))
            out.insert(QStringLiteral("channel"), p.channel);
        if (!p.thread.isEmpty()) out.insert(QStringLiteral("thread"), p.thread);
        if (p.op == QLatin1String("members") || p.op == QLatin1String("search")) out.insert(QStringLiteral("offset"), p.offset);
        if (p.op == QLatin1String("file")) {
            out.insert(QStringLiteral("attachmentId"), p.fileId);
            out.insert(QStringLiteral("index"), p.index);
        }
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

    // Moves (protocol 68): starts unanswered, pulls to ask again, copies that stalled, old pointers.
    moveTick();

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

    // Parked bytes of hubs counted again from the store (chunks never made whole expire on their own).
    {
        std::lock_guard<std::mutex> lock(mutex_);
        looseBytes_.clear();
    }

    // Ids of acts on hubs past their nine days: no act that old is taken any more. So are reactions taken back past the act age
    // (17g-7): a react older than that is refused by its time, so they guard nothing.
    if (hostStore_.ready()) {
        hostStore_.sweepModActs(wallNowMs() - kModActLifeMs);
        hostStore_.sweepTakenBack(wallNowMs() - kMaxActAgeMs - kMaxActAheadMs);
    }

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
        // A move this server's link to it took part in, or of a hub it is in, is called off first (protocol 68, M3).
        for (const auto& [hub, role] : movesTouching(oldFp)) {
            if (role == QLatin1String("old")) cancelOut(hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("unlink"));
            else failIn(hub, QStringLiteral("cancelled"), false);
        }

        // Unlinked: the server is out of every hub hosted here; the hubs hosted there went with the link's rows here.
        for (const ServerRow& r : hostStore_.serverIn(oldFp))
            if (r.state != QLatin1String("host") && !stagedHere(r.hub)) serverGone(r.hub, oldFp, false);
        adminChanged();
        hubsChanged();
        return;
    }

    // Another key approved: the hubs are kept, under the server's new fingerprint.
    for (const Route& r : routes())
        if (r.linkId == linkId && r.fp != oldFp) {
            std::lock_guard<std::mutex> lock(opMutex_);
            hostStore_.renameServer(oldFp, r.fp);
            if (attachments_) attachments_->renameHubFp(oldFp, r.fp);
            search_.dropAll();
        }
    adminChanged();
}

void PlexusHubs::linkCut(quint64 linkId) {
    // A server blocked leaves every hub at both ends, as an unlinked one does; a pause or a new key keeps them.
    for (const PlexusLinks::Peer& p : links_.peers()) {
        if (p.linkId != linkId || !p.blocked) continue;
        const QString fp = hexOf(p.fingerprint);
        for (const auto& [hub, role] : movesTouching(fp)) {
            if (role == QLatin1String("old")) cancelOut(hub, QStringLiteral("cancelled"), true, 0, QStringLiteral("block"));
            else failIn(hub, QStringLiteral("cancelled"), false);
        }
        for (const ServerRow& r : hostStore_.serverIn(fp))
            if (r.state != QLatin1String("host") && !stagedHere(r.hub)) serverGone(r.hub, fp, false);
        for (const Taken& t : localStore_.taken())
            if (t.linkId == linkId) takenGone(linkId, t.hub);
    }
}

// --- Files and search on the host (protocol 66) ----------------------------------------------------------------

namespace {
    /** @brief How long a parked file's refusal is kept for the act naming it, and how many are kept. */
    constexpr qint64 kRefusedFileMs = 30 * 60 * 1000;
    constexpr std::size_t kRefusedKept = 4096;

    /** @brief Chunks kept in memory for the pieces asked for one after another. */
    constexpr std::size_t kCachedChunks = 8;
}

qint64 PlexusHubs::hostBlobLimit(const QString& fp) const {
    // This server's own cap, and the member's server's when it said one (the link's cap is the home server's to keep).
    int mb = links_.ownMaxAttachmentMb();
    if (fp != ownFp_)
        if (const auto route = routeByFp(fp); route && route->peerMaxFileMb > 0) mb = std::min(mb, route->peerMaxFileMb);
    return fileBlobLimit(mb);
}

void PlexusHubs::refuseFile(const QString& id, const QString& why) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (refusedFiles_.count(id)) return;
    refusedFiles_[id] = { why, steadyNowMs() };
    refusedOrder_.push_back(id);
    while (refusedOrder_.size() > kRefusedKept) {
        refusedFiles_.erase(refusedOrder_.front());
        refusedOrder_.pop_front();
    }
}

QString PlexusHubs::refusalOf(const QString& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = refusedFiles_.find(id);
    if (it == refusedFiles_.end()) return {};
    if (steadyNowMs() - it->second.second >= kRefusedFileMs) {
        refusedFiles_.erase(it);
        return {};
    }
    return it->second.first;
}

QString PlexusHubs::checkFiles(const QString& hub, const QString& fp, uint64_t userId, const std::vector<FileRef>& files,
                               std::vector<FileRef>* out) {
    if (!attachments_) return QStringLiteral("SERVER_ERROR");
    const qint64 limit = hostBlobLimit(fp);
    for (const FileRef& f : files) {
        // Refused while it was parked (too large, the hub full, past the hour's bytes): the act is refused for it.
        if (const QString why = refusalOf(f.id); !why.isEmpty()) return why;

        // Whole here (a record is written only then), this author's for this hub, on no post yet.
        const auto record = attachments_->find(f.id);
        if (!record || record->hub != hub || record->toLinkId != 0 || record->hubFp != fp || record->hubUser != userId
            || !record->hubPost.isEmpty() || record->chunkCount != plexusdm::localChunksFor(record->size))
            return QStringLiteral("NOT_FOUND");

        // The blob the author signed for, and no larger than this host takes.
        if (record->hash != f.hash) return QStringLiteral("INVALID_FORMAT");
        if (record->size > limit) return QStringLiteral("FILE_TOO_LARGE");
        out->push_back(FileRef{ f.id, f.hash, record->size });
    }
    return QString();
}

void PlexusHubs::dropParked(const QString& hub, const QString& fp, uint64_t userId, const std::vector<FileRef>& files) {
    if (!attachments_ || files.empty()) return;
    QStringList ids;
    for (const FileRef& f : files) {
        const auto record = attachments_->find(f.id);
        if (record && record->hub == hub && record->hubFp == fp && record->hubUser == userId && record->hubPost.isEmpty() && record->owner == 0)
            ids << f.id;
    }
    if (!ids.isEmpty()) attachments_->removeHubFiles(hub, ids);
}

std::optional<AttachmentRecord> PlexusHubs::readableFile(const QString& hub, const QString& fp, uint64_t userId, const QString& fileId) {
    if (!attachments_ || !isId(fileId)) return std::nullopt;

    // A member who joined, not banned, not blocked by this server's operator.
    if (!joinedHere(hub, fp, userId) || hidden(fp, userId)) return std::nullopt;
    const auto banned = hostStore_.banned(hub, fp, userId);
    if (!banned || *banned) return std::nullopt;

    // A file of this hub on a post (a post that goes takes its files with it), or the member's own upload no post holds yet.
    auto record = attachments_->find(fileId);
    if (!record || record->hub != hub || record->toLinkId != 0) return std::nullopt;
    if (record->hubPost.isEmpty() && (record->hubFp != fp || record->hubUser != userId)) return std::nullopt;
    return record;
}

QByteArray PlexusHubs::fileChunk(const QString& id, int index) {
    const QString key = id + QLatin1Char(':') + QString::number(index);
    {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        for (const auto& [k, data] : chunkCache_)
            if (k == key) return data;
    }
    const QByteArray data = attachments_ ? attachments_->chunk(id, index) : QByteArray();
    if (data.isEmpty()) return data;
    std::lock_guard<std::mutex> lock(cacheMutex_);
    chunkCache_.emplace_back(key, data);
    while (chunkCache_.size() > kCachedChunks) chunkCache_.pop_front();
    return data;
}

QJsonObject PlexusHubs::fileAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& fileId, int index, int part,
                                   QString* error) {
    const auto record = readableFile(hub, fp, userId, fileId);
    if (!record || index >= record->chunkCount) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }
    const QByteArray chunk = fileChunk(fileId, index);
    if (chunk.isEmpty()) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }
    const int parts = static_cast<int>((chunk.size() + kFilePieceBytes - 1) / kFilePieceBytes);
    if (part >= parts) {
        *error = QStringLiteral("INVALID_FORMAT");
        return {};
    }
    return QJsonObject{ {"data", QString::fromLatin1(chunk.mid(static_cast<qsizetype>(part) * kFilePieceBytes, kFilePieceBytes).toBase64())},
                        {"part", part}, {"parts", parts}, {"chunkCount", record->chunkCount}, {"size", static_cast<double>(record->size)} };
}

std::vector<int> PlexusHubs::takePiece(Pending& waiting, const QJsonObject& frame, bool* failed, bool* done) {
    std::vector<int> next;
    *failed = true;
    *done = false;
    const auto part = countIn(frame.value(QLatin1String("part")), 63);
    const auto parts = countIn(frame.value(QLatin1String("parts")), 64);
    const auto chunkCount = countIn(frame.value(QLatin1String("chunkCount")), 1 << 20);
    const auto size = timeIn(frame.value(QLatin1String("size")));
    const QJsonValue data = frame.value(QLatin1String("data"));
    if (!part || !parts || *parts < 1 || !chunkCount || *chunkCount < 1 || !size || *size < 1 || !data.isString()
        || data.toString().size() > 4 * ((kFilePieceBytes + 2) / 3))
        return next;

    // The chunk as the first piece says, checked against what a file of that size is: never larger than this server takes.
    const qint64 chunkBytes = std::min<qint64>(plexusdm::kLocalChunkBytes, *size - static_cast<qint64>(waiting.index) * plexusdm::kLocalChunkBytes);
    if (waiting.parts == 0) {
        if (*part != 0 || *size > fileBlobLimit(links_.ownMaxAttachmentMb()) || *chunkCount != plexusdm::localChunksFor(*size)
            || waiting.index >= *chunkCount || chunkBytes <= 0 || *parts != static_cast<int>((chunkBytes + kFilePieceBytes - 1) / kFilePieceBytes))
            return next;
        waiting.parts = *parts;
        waiting.chunkCount = *chunkCount;
        waiting.size = *size;
        waiting.pieces.assign(static_cast<std::size_t>(*parts), QByteArray());
        waiting.nextPart = 1;
    } else if (*parts != waiting.parts || *chunkCount != waiting.chunkCount || *size != waiting.size || *part >= waiting.parts
               || !waiting.pieces[static_cast<std::size_t>(*part)].isEmpty()) {
        return next;
    }

    // Each piece exactly its share of the chunk.
    const QByteArray bytes = QByteArray::fromBase64(data.toString().toLatin1());
    const qint64 expected = std::min<qint64>(kFilePieceBytes, chunkBytes - static_cast<qint64>(*part) * kFilePieceBytes);
    if (bytes.size() != expected) return next;
    waiting.pieces[static_cast<std::size_t>(*part)] = bytes;
    ++waiting.got;
    *failed = false;
    *done = waiting.got >= waiting.parts;

    // Paced: at most kPiecesInFlight asked for and not here yet.
    while (!*done && waiting.nextPart < waiting.parts && waiting.nextPart - waiting.got < kPiecesInFlight) next.push_back(waiting.nextPart++);
    return next;
}

HubSearch::Doc PlexusHubs::searchDoc(const Post& p) {
    return HubSearch::Doc{ p.postId, p.channel, p.fp, p.userId, p.stored, p.edited ? p.editText : p.text };
}

QJsonObject PlexusHubs::searchAnswer(const QString& hub, const QString& fp, uint64_t userId, const SearchQuery& query, QString* error) {
    std::vector<QString> channels;
    for (const Channel& c : hostStore_.channels(hub)) channels.push_back(c.id);
    if (!query.channel.isEmpty() && std::find(channels.begin(), channels.end(), query.channel) == channels.end()) {
        *error = QStringLiteral("NOT_FOUND");
        return {};
    }

    // Its index being built (on the index's own worker, never here): asked again shortly.
    const HubSearch::Found found = search_.search(hub, query, channels);
    if (found.building) {
        *error = QStringLiteral("RATE_LIMITED");
        return QJsonObject{ {"retryAfterSeconds", std::max(1, found.retryAfterSeconds)} };
    }
    if (!found.ok) {
        *error = QStringLiteral("SERVER_ERROR");
        return {};
    }

    // The posts in the order found, still there (one gone since is left out).
    std::vector<Post> read = hostStore_.posts(hub, found.postIds);
    std::vector<Post> posts;
    for (const QString& id : found.postIds)
        for (const Post& p : read)
            if (p.postId == id && !p.gone()) posts.push_back(p);
    std::map<QString, QString> channelOf;
    for (const Post& p : posts) channelOf[p.postId] = p.channel;

    // As any page of posts (under the frame cap), each with its channel: results come from every channel, and the signature
    // covers it.
    QJsonObject page = postsPage(hub, std::move(posts), QStringLiteral("posts"), fp, userId, found.more);
    QJsonArray shown;
    for (const QJsonValue& v : page.value(QLatin1String("posts")).toArray()) {
        QJsonObject o = v.toObject();
        o.insert(QStringLiteral("channel"), channelOf[o.value(QLatin1String("postId")).toString()]);
        shown.append(o);
    }
    page.insert(QStringLiteral("posts"), shown);
    page.insert(QStringLiteral("total"), static_cast<double>(found.total));
    if (static_cast<qint64>(query.offset) + shown.size() < found.total && query.offset + shown.size() < kMaxSearchReach)
        page.insert(QStringLiteral("more"), true);
    return page;
}

}
