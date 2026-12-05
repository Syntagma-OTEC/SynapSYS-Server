/**
 * @file PlexusHubs.h
 * @brief Plexus Hubs: shared channels for members of linked servers, kept on one host.
 *
 * The host (where the hub was created) holds the only copy, sealed like its own channels, and checks every right and
 * signature: the home server signs a member's card, the author's client signs each act with the key it names, viewers
 * check posts again, and a bad signature or parse strikes the link. Reaction counts are the host's word, unsigned.
 * Ranks live on the host (creator = owner; role rows for admins and moderators); its operator has the final say, and an
 * operator block of a remote person bans them from every hub hosted here and hides their posts from members here.
 * A taking-part server keeps only its hubs and which of its members joined; queued acts (up to seven days for a host
 * that is down) are its only hub content on disk, and files it fetches are never kept. A hub file goes up to the home
 * server, which queues its chunks and the act in one all-or-nothing batch and drops its copy; the host checks it whole,
 * the author's, hash and size against the act, and deletes it with its post. Host caps: 10 acts per member and 200 per
 * server in 10 s, 30 joins per server a minute; home servers hold their members' acts to the chat limiter.
 * Moving (PlexusHubMove.cpp): once the target accepts, writes here answer MOVING while the target pulls the hub into
 * staging, out of every read path, each page checked as a fresh write and against the counts frozen at acceptance. The
 * switch is signed, the content here deleted, a pointer kept 30 days; a failed, cancelled or stalled (15 idle minutes)
 * move deletes the staging and the hub opens again where it was.
 * Threads: items and live frames on the link's receiving worker, tick and expiry on the tick thread. mutex_ is never
 * held across a database call, an enqueue or a send; hosted-hub acts run one at a time under opMutex_, so a post's
 * number and its checks never race another act.
 */

#pragma once

#include "src/model/AuditEntry.h"
#include "src/store/mongo/AttachmentDatabase.h"
#include "src/rules/plexus/PlexusHubMoveRules.h"
#include "src/rules/plexus/PlexusHubRules.h"
#include "src/plexus/hubs/PlexusHubSearch.h"
#include "src/plexus/hubs/PlexusHubStore.h"
#include "src/plexus/link/PeerRoute.h"
#include "src/plexus/link/PlexusService.h"
#include "src/services/RateLimiter.h"

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace synapsys::network { class ServerIdentity; }

namespace synapsys::services {

    class UserDatabase;
    class ServerProfile;
    class PlexusHubCalls;

    /** @brief The service: hosted hubs, hubs taken part in, the item kinds, the live lane, the members' and operators' requests. */
    class PlexusHubs : public PlexusService {
    public:
        /** @brief The operator's limits, from the .env. */
        struct Config {
            int maxHosted = plexushub::kDefaultMaxHosted;
            int maxMembers = plexushub::kDefaultMaxMembers;
            int maxServers = plexushub::kDefaultMaxServers;
            int maxHubFilesMb = plexushub::kDefaultMaxHubFilesMb;   ///< MAX_HUB_FILES_MB: files one hosted hub may hold.

            /** @brief Reads MAX_HUBS_PER_SERVER, MAX_HUB_MEMBERS, MAX_HUB_SERVERS and MAX_HUB_FILES_MB, each clamped; @p warnings gets what was out of range. */
            static Config fromEnv(QStringList* warnings);
        };

        /** @brief What the service needs of the connections and the audit log; set by the server's wiring. */
        struct Host {
            /** @brief Sends a frame to every session of these accounts; how many took it. */
            std::function<int(const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload)> toAccounts;

            /** @brief Tells every member online the hub list changed (HUB_CHANGED). */
            std::function<void()> hubsChanged;

            /** @brief Tells those who may see Server Settings › Plexus › Hubs that it changed (HUB_ADMIN_CHANGED). */
            std::function<void()> adminChanged;

            /** @brief Records an audit entry as @p actor (model::kAuditConsole for the console or the server itself). */
            std::function<void(uint64_t actor, model::AuditAction action, const QJsonObject& details)> audit;

            /** @brief Whether this server's operator blocked person @p userId of the server with raw fingerprint @p fingerprint. */
            std::function<bool(const QByteArray& fingerprint, uint64_t userId)> operatorBlocked;
        };

        /** @brief Answers the client that made a live request: called exactly once, on any thread. */
        using Reply = std::function<void(quint8 status, const QJsonObject& payload)>;

        /** @brief How a member's act went: stored here (with its seq), queued for the host, or refused (error). */
        struct OpOutcome {
            QString error;
            QString status;    ///< stored or queued.
            qint64 seq = 0;
        };

        /** @brief Where a member about to go (deleted, erased, banned) is in hubs: read before the rows go. */
        struct LeavePlan {
            uint64_t userId = 0;
            std::vector<std::pair<quint64, QString>> remote;   ///< (link, hub) of hubs hosted elsewhere it joined or is joining.
            std::vector<std::pair<quint64, QString>> taken;    ///< (link, hub) of every hub hosted elsewhere taken part in: a
                                                                ///< deletion goes to each (the host ignores unknown ones).
            std::vector<QString> hosted;                        ///< Hubs hosted here it is or was in.
        };

        PlexusHubs(UserDatabase& database, PlexusLinks& links, const network::ServerIdentity& identity, Config config, Host host);
        ~PlexusHubs();

        PlexusHubs(const PlexusHubs&) = delete;
        PlexusHubs& operator=(const PlexusHubs&) = delete;

        /** @brief The server's own profile (its name, for "hosted on"); set by the wiring before start(). */
        void setServerProfile(ServerProfile* profile) { serverProfile_ = profile; }

        /** @brief The attachment store hub files live in; set by the wiring before start(). Without it hubs take no files. */
        void setFiles(AttachmentDatabase* attachments) { attachments_ = attachments; }

        /** @brief The voice and streaming calls, told of members, servers and channels that go; null: hub channels hold no calls. */
        void setCalls(PlexusHubCalls* calls) { calls_.store(calls); }

        /** @brief Registers the item kinds, the hub lane and the hooks with the links; before they start. */
        void start();

        /** @brief Second Apoptosis or shutdown: nothing more is queued or answered. */
        void stop();

        /** @return Whether the hosted hubs' store could be opened. */
        bool ready() const { return hostStore_.ready(); }

        const Config& config() const { return config_; }

        /** @return This server's fingerprint as hubs name it (64 lower-case hex digits). */
        QString ownFingerprint() const { return ownFp_; }

        // --- Members --------------------------------------------------------------------------------------

        /** @return HUB_LIST_RESPONSE's hubs, as @p userId sees them. */
        QJsonArray listFor(uint64_t userId);

        /** @brief HUB_JOIN; @p status: joined or queued. @return The error, empty when done. */
        QString join(uint64_t userId, const QString& hostFp, const QString& hub, QString* status);

        /** @brief HUB_LEAVE. @return Empty when done; else the error. */
        QString leave(uint64_t userId, const QString& hostFp, const QString& hub);

        /** @brief HUB_HISTORY; @p reply gets it now, or when the host answers or 10 s pass. @p thread: a root post, for its replies. */
        void history(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, qint64 before, int limit, Reply reply,
                     const QString& thread = QString());

        /** @brief HUB_MEMBERS, as history(). @p operatorView: the host's operator, who may read a hub hosted here unjoined. */
        void members(uint64_t userId, const QString& hostFp, const QString& hub, int offset, int limit, Reply reply, bool operatorView = false);

        /** @brief HUB_PINS, as history(). */
        void pins(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, int offset, Reply reply);

        /** @brief HUB_THREADS, as history(): roots with replies, newest reply first. */
        void threads(uint64_t userId, const QString& hostFp, const QString& hub, const QString& channel, qint64 before, int limit, Reply reply);

        /** @brief HUB_ROLES, as history(): moderators and up, or the host's operator (@p operatorView); bans from @p bansOffset, newest first. */
        void roles(uint64_t userId, const QString& hostFp, const QString& hub, Reply reply, bool operatorView = false, int bansOffset = 0);

        /** @brief HUB_AVATAR, as history(). */
        void avatar(uint64_t userId, const QString& hostFp, const QString& hub, const QString& fp, uint64_t memberId, const QString& hash,
                    Reply reply);

        /** @brief HUB_OP. */
        OpOutcome op(uint64_t userId, const QString& hostFp, const QString& hub, const plexushub::Act& act);

        /** @brief HUB_UNSEND. @return Empty when the op went from the queue; NOT_FOUND when it was sent already; else the error. */
        QString unsend(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId);

        // --- Files and search -----------------------------------------------------------------------------

        /** @brief Where an upload for a hub may go: the error, or the link to the host (0 for a hub hosted here). */
        struct UploadCheck {
            QString error;
            quint64 linkId = 0;
        };

        /** @brief ATTACH_BEGIN with scope hub: whether @p userId may upload a file of @p size bytes for the hub. */
        UploadCheck uploadAllowed(uint64_t userId, const QString& hostFp, const QString& hub, qint64 size);

        /** @brief A host-local upload uploadAllowed() let begin has ended (stored, refused or dropped): its reserved bytes go back. */
        void uploadEnded(const QString& hub, qint64 size);

        /** @return The largest file in MB that posts in a hub hosted at @p hostFp may carry (HUB_LIST maxFileMb); 0 for none. */
        int fileCapMb(const QString& hostFp) const;

        /**
         * @brief ATTACH_FETCH of a hub's file: chunk @p index of file @p fileId, from the store here or from the host over the
         *        link; @p reply gets {attachmentId, index, chunkCount, size, data, hostFp, hub} or the error.
         */
        void fetchFile(uint64_t userId, const QString& hostFp, const QString& hub, const QString& fileId, int index, Reply reply);

        /** @brief HUB_SEARCH, as history(). */
        void search(uint64_t userId, const QString& hostFp, const QString& hub, const plexushub::SearchQuery& query, Reply reply);

        // --- The operator (Server Settings › Plexus › Hubs, the console) ----------------------------------

        /** @return HUB_ADMIN_FETCH_RESPONSE's content, without status. */
        QJsonObject adminPage();

        /** @brief Creates a hosted hub; @p creator: the member who owns it (named on the console). */
        QString create(uint64_t actor, uint64_t creator, const QString& name, const QString& description, QString* hubId);
        QString invite(uint64_t actor, const QString& hub, const QString& alias);
        QString answer(uint64_t actor, const QString& hostFp, const QString& hub, bool accept);
        QString withdraw(uint64_t actor, const QString& hostFp, const QString& hub);
        QString removeServer(uint64_t actor, const QString& hub, const QString& fp);
        QString close(uint64_t actor, const QString& hub);
        QString setMayJoin(uint64_t actor, const QString& hostFp, const QString& hub, bool on);

        /** @brief HUB_CHANNEL: add, rename, remove or move a hosted hub's channel, or settings (@p maxStreams, operator only); @p channelOut: the channel. */
        QString channelOp(uint64_t actor, const QString& hub, const QString& op, const QString& channel, const QString& name,
                          const QString& type, int position, QString* channelOut, int maxStreams = 0);

        /** @brief HUB_ADMIN_ROLE: the host's operator gives a role (admin, moderator, member), kicks, bans or unbans a hosted hub's member. */
        QString adminRole(uint64_t actor, const QString& hub, const QString& fp, uint64_t userId, const QString& op, const QString& role,
                          bool removePosts);

        /** @return /plexus hub roles: the owner, admins, moderators and bans of a hub hosted here. */
        QStringList roleLines(const QString& hub);

        /** @return (fp, userId) of a hosted hub's member as the console names them: server alias, fingerprint or "here", then an id or a card's username. */
        std::optional<std::pair<QString, uint64_t>> memberFor(const QString& hub, const QString& server, const QString& person);

        /** @brief The operator blocked a person on another server (called once stored): out of every hosted hub as banned, then refused BANNED. */
        void userBlocked(const QByteArray& fingerprint, uint64_t userId);

        /** @brief A hub as the console names it: its id, or its name (hosted here or taken part in). @return (hostFp, hub). */
        std::optional<std::pair<QString, QString>> resolve(const QString& text);

        /** @brief A server of a hosted hub as the console names it: a link's alias or a fingerprint. @return Its fp, empty for none. */
        QString serverFp(const QString& text) const;

        /** @return /plexus hub status: every hub, or the one named. */
        QStringList statusLines(const QString& hub = QString());

        // --- Accounts ---------------------------------------------------------------------------------------

        /** @return Where @p userId is in hubs. Read before the account's rows go. */
        LeavePlan leavePlan(uint64_t userId);

        /** @brief The member is gone (@p reason deleted or banned): out of every hub, posts and reactions treated as the server treated theirs. */
        void leaveAll(const LeavePlan& plan, const QString& reason, bool removePosts, bool removeReactions);

        /** @brief A member's card changed (a new signing key, name or picture): a new one to every hub they take part in. */
        void cardChanged(uint64_t userId);

        // --- Moving a hub -----------------------------------------------------------------------------------

        /** @brief How a move's start went: the error, or the hub's servers that have no link to the target. */
        using MoveDone = std::function<void(const QString& error, const QStringList& unlinked)>;

        /** @brief HUB_ADMIN_MOVE {hub, target}: moves a hosted hub to a linked server with hub/v1, asking it first (live, 10 s); @p done once, any thread. */
        void adminMove(uint64_t actor, const QString& hub, const QString& target, MoveDone done);

        /** @brief HUB_ADMIN_MOVE {hub, cancel: true}: the host's operator calls off a move of a hub hosted here, until its switch. */
        QString adminMoveCancel(uint64_t actor, const QString& hub);

        /** @brief HUB_OP move by a hosted hub's owner: the act checked as any other, then the move started as adminMove() does. */
        void ownerMove(uint64_t userId, const QString& hub, const plexushub::Act& act, MoveDone done);

        /** @brief HUB_ADMIN_MOVE_ANSWER on the target: accept or decline a move here, or (false after accepting) cancel it before the switch. */
        QString answerMove(uint64_t actor, const QString& hostFp, const QString& hub, bool accept);

        /** @return Where a hub that left @p hostFp lives now ("" for here); nothing when it did not move or its 30-day pointer is gone. */
        std::optional<QString> movedTo(const QString& hostFp, const QString& hub) const;

        /** @return Whether a hub hosted here is read-only for a move (accepted, not switched or failed yet). */
        bool movingOut(const QString& hub) const;

        // --- Test hooks ---------------------------------------------------------------------------------------

        /** @brief PLEXUS_TEST_HOOKS only: the time to live of hub/op items, 0 for the queue's own. */
        void setTestTtl(qint64 ms) { testTtlMs_.store(ms); }

        /** @brief PLEXUS_TEST_HOOKS only: the stall window of moves (0 for 15 minutes) and whether a target holds its pulls. */
        void setTestMove(qint64 stallMs, bool holdPull);

    private:
        /** @brief The hub calls read members, ranks, channels and routes as the hubs keep them, and use the hub lane. */
        friend class PlexusHubCalls;

        using Item = PlexusLinks::Item;
        using Handled = PlexusLinks::Handled;

        /** @brief One linked server as hubs route to it. */
        struct Route : PeerRoute {
            using PeerRoute::PeerRoute;
            bool hub = false;        ///< The link agreed on hub/v1.
            bool cards2 = false;     ///< And profile/v1: it takes version 2 cards.
        };

        /** @brief A live request waiting for the host's answer. */
        struct Pending {
            quint64 linkId = 0;
            uint64_t userId = 0;
            plexushub::LiveOp op = plexushub::LiveOp::History;
            QString hub;
            QString channel;
            QString thread;          ///< history: a thread's root, empty for the channel.
            int offset = 0;          ///< members: the page's offset, echoed in the answer.
            QString fp;              ///< avatar: whose.
            uint64_t memberId = 0;
            QString hash;
            qint64 deadlineMs = 0;   ///< Steady clock.
            Reply reply;
            QString avatarData;      ///< avatar: the pieces so far.
            int avatarParts = 0;
            int avatarNext = 0;

            // file: one chunk of a hub's file, in pieces asked for one by one under one req.
            QString fileId;
            int index = 0;
            int parts = 0;           ///< 0 until the first piece says.
            int chunkCount = 0;
            qint64 size = 0;
            std::vector<QByteArray> pieces;
            int got = 0;
            int nextPart = 0;        ///< The next piece not asked for yet.

            Pending() = default;
            Pending(plexushub::LiveOp o, uint64_t user, QString h, Reply r) : userId(user), op(o), hub(std::move(h)), reply(std::move(r)) {}

            /** @brief What every answer to it names: the host, the hub and what was asked. */
            QJsonObject naming(const QString& hostFp) const;
        };

        // Routes.
        std::optional<Route> routeByFp(const QString& fp) const;
        std::optional<Route> routeById(quint64 linkId) const;
        std::optional<Route> routeByAlias(const QString& alias) const;
        /** @brief The route to a hub @p userId joined on @p hostFp (and their @p member row), else the @p error; @p live wants the link up. */
        std::optional<Route> joinedRoute(const QString& hostFp, const QString& hub, uint64_t userId, bool live, QString* error,
                                         std::optional<plexushub::LocalMember>* member = nullptr);
        std::vector<Route> routes() const;

        QString ownFp() const { return ownFp_; }
        QString ownName() const;

        // Item kinds, on the receiving worker.
        Handled onInvite(const Item& item);
        Handled onAnswer(const Item& item);
        Handled onWithdraw(const Item& item);
        Handled onRemoved(const Item& item);
        Handled onInfo(const Item& item);
        Handled onJoin(const Item& item);
        Handled onJoined(const Item& item);
        Handled onLeave(const Item& item);
        Handled onOp(const Item& item);
        Handled onOpState(const Item& item);
        Handled onOut(const Item& item);
        Handled onFile(const Item& item);

        // Moving a hub, PlexusHubMove.cpp.

        /** @brief A move as both ends keep it in memory: the row, and when a page or chunk last went or came. */
        struct MoveState {
            plexushub::MoveRow row;
            qint64 progressMs = 0;              ///< Steady clock.
            QSet<QString> served;               ///< Old host: the pages and chunks counted into done already.
            qint64 reportedDone = -1;           ///< done when the operators were last told.
        };

        /** @brief A target's pull of a hub: where it is, what it asked, what came. Under pullMutex_. */
        struct Pull {
            quint64 linkId = 0;
            QString hostFp;
            QString section = QStringLiteral("meta");
            QString cursor;
            QString req;                        ///< The request waiting; empty for none.
            qint64 sentMs = 0;                  ///< Steady: when it went.
            qint64 retryAtMs = 0;               ///< Steady: asked to wait until then (RATE_LIMITED).
            plexushub::move::Counts want;       ///< The old host's frozen counts, from meta.
            plexushub::move::Counts got;
            qint64 wantBytes = 0;               ///< The files' bytes meta announced.
            qint64 listedBytes = 0;             ///< The files' bytes listed so far (never beyond wantBytes).
            bool haveMeta = false;
            QSet<QString> channels;             ///< Channel ids staged.
            QString creatorFp;
            uint64_t creator = 0;

            // A picture in pieces.
            QString avatarFp;
            uint64_t avatarUser = 0;
            QString avatarHash;
            int avatarParts = 0;
            int avatarNext = 0;
            QString avatarData;

            // Files: listed by the files section, then fetched chunk by chunk, every piece of a chunk asked at once.
            std::deque<plexushub::move::FileItem> files;
            bool filesListed = false;           ///< The files section's last page came.
            bool fileActive = false;
            plexushub::move::FileItem file;
            int chunk = 0;
            int parts = 0;
            std::vector<QByteArray> pieces;
            int gotPieces = 0;
            bool done = false;                  ///< Everything in: hub/moveready queued.
        };

        /** @brief A start waiting for the target's answer to moveProbe. */
        struct Probe {
            quint64 linkId = 0;
            QString hub;
            QString target;
            QStringList servers;
            QString by;
            QString byFp;
            uint64_t byUserId = 0;
            uint64_t auditActor = 0;
            qint64 deadlineMs = 0;
            MoveDone done;
        };

        Handled onMoveAsk(const Item& item);
        Handled onMoveAnswer(const Item& item);
        Handled onMoveReady(const Item& item);
        Handled onMoved(const Item& item);
        Handled onMoveCancel(const Item& item);

        /** @brief Registers the move's kinds; loads the moves and pointers, finishes a switch a restart cut short. */
        void startMoves();

        /** @brief The start, after the act or the operator's request was checked. */
        void startMove(const QString& hub, const QString& target, const QString& by, const QString& byFp, uint64_t byUserId, uint64_t auditActor,
                       MoveDone done);

        /** @return (hub, role) of every move server @p fp takes part in: as the other end, or as a server of a hub moving from here. */
        std::vector<std::pair<QString, QString>> movesTouching(const QString& fp);

        /**
         * @brief Calls off a move of a hosted hub; @p reason goes to the target. @p cause, for the audit log: owner, operator, answer,
         *        withdraw, leave, account, unlink, block, target, counts, stall, close; @p byFp empty: this server.
         */
        QString cancelOut(const QString& hub, const QString& reason, bool tellPeer, uint64_t auditActor = 0, const QString& cause = QString(),
                          const QString& byFp = QString(), uint64_t byUserId = 0);

        /** @brief A move here fails: staging deleted, @p reason to the old host when @p tellPeer. */
        void failIn(const QString& hub, const QString& reason, bool tellPeer);

        /** @brief The old host's switch: signed, queued, the content deleted, the pointer kept; again after a restart. */
        void finishSwitch(plexushub::MoveRow row);

        /** @brief The target opens the hub (hub/moved from the old host). */
        Handled openMoved(const Route& oldHost, const plexushub::move::MovedItem& moved);

        /** @brief A taking-part server follows the hub to its new host, or leaves it. */
        Handled followMoved(const Route& oldHost, const plexushub::move::MovedItem& moved);

        /** @return What the hub holds as the copy counts it; nothing on failure. @param bytes Set to its files' bytes. */
        std::optional<plexushub::move::Counts> moveCounts(const QString& hub, qint64* bytes);

        // The live lane.
        void answerProbe(const Route& route, const QJsonObject& frame);
        void takeProbe(const Route& route, const QJsonObject& frame);
        void answerExport(const Route& route, const QJsonObject& frame);
        void takeExport(const Route& route, const QJsonObject& frame);
        void answerMoveFile(const Route& route, const QJsonObject& frame);
        /** @return Whether the frame answered a move's file request (else it is a member's). */
        bool takeMoveFile(const Route& route, const QJsonObject& frame);

        /** @brief One page of a section for the target; @p next set to the cursor after it (empty when the section is done). */
        QJsonArray exportPage(const QString& hub, const plexushub::MoveRow& row, const QString& section, const QString& cursor, QString* next,
                              QString* error);

        /** @brief Keeps one page the target received. @return Empty when kept; else the move's failure reason. The caller holds pullMutex_. */
        QString stagePage(const QString& hub, Pull& pull, const QString& section, const QJsonArray& items);

        /** @brief Sends the target's next request for @p hub, if one is due. */
        void pump(const QString& hub);

        /** @brief The pull's chunk is whole: stored, and the file when it is the last. The caller holds pullMutex_. @return The failure reason, or empty. */
        QString storeChunk(const QString& hub, Pull& pull);

        /** @brief Every count matched: the switch asked for. The caller holds pullMutex_. @return The failure reason, or empty. */
        QString pullDone(const QString& hub, Pull& pull);

        /** @brief The move's timers: probes, pulls' requests, stalls; on the tick. */
        void moveTick();

        /** @return HUB_LIST's moving{} for a hub hosted here or taken part in over @p linkId (0: hosted); empty for none. */
        QJsonObject movingJson(const QString& hub, quint64 linkId) const;

        /** @return Whether members' writes to a hub hosted elsewhere wait for its move (the host said so, or it comes here). */
        bool movingAt(quint64 linkId, const QString& hub) const;

        /** @return Whether @p hub is being copied in here (a staged hub: no member reads or writes it). */
        bool stagedHere(const QString& hub) const;

        /** @brief Adds the hub's former hosts (hosts:[...]) to a page or event that shows a signature made for one of them. */
        void addHosts(const QString& hub, QJsonObject& page);

        /** @brief Keeps a pointer (oldFp, hub) -> newFp, and drops one that pointed away from newFp (the hub came back). */
        void keepPointer(const QString& oldFp, const QString& hub, const QString& newFp);

        /** @brief MOVED to a taking-part member's devices for an op that waited for the old host (and was dropped). */
        void opMoved(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId, const QString& newHostFp);

        void onLive(quint64 linkId, const QJsonObject& frame);
        void answerLive(const Route& route, plexushub::LiveOp op, const QJsonObject& frame);
        QJsonObject hostedPage(plexushub::LiveOp op, const QString& hub, const QString& fp, uint64_t userId, const QJsonObject& frame, QString* error);
        void takeAnswer(const Route& route, const QJsonObject& frame);
        QString takePage(const Route& route, const Pending& p, const QJsonObject& frame, QJsonObject& out);
        void forwardEvent(const Route& route, const QJsonObject& frame);

        void onExpired(const PlexusLinks::Expired& expired) override;
        void onTick() override;
        void onPeersChanged() override;
        void onLinkDropping(quint64 linkId) override;
        void onLinkDropped(quint64 linkId, bool removed) override;
        void onLinkCut(quint64 linkId) override;

        /** @brief Queues a post's or reply's files (hub/file) and the act itself for @p route in one batch, all or nothing. */
        QString pushWithFiles(const Route& route, uint64_t userId, const std::vector<AttachmentRecord>& files, const QByteArray& opBody);

        /** @brief Queues an item for @p route; the queue's error, or empty. */
        QString enqueue(const Route& route, const QString& kind, const QByteArray& body, uint64_t owner = 0, qint64 ttlMs = 0);

        // The host's side.

        /** @brief A member taken out of a hosted hub, to be told: their devices (here) or their home server (hub/out). */
        struct Out {
            QString fp;
            uint64_t userId = 0;
            QString reason;          ///< removed or banned.
        };

        /** @brief What applying an act did. */
        struct Applied {
            QString error;
            qint64 seq = 0;
            QString kind;            ///< The post event: post, edit, delete, react, remove, pin, unpin; empty for none (a resend).
            plexushub::Post post;
            QString emoji;
            bool on = false;
            std::optional<plexushub::Post> root;   ///< A reply's root (post, delete, remove of a reply): root {postId, replies}.

            // Acts on the hub.
            std::vector<QJsonObject> hubEvents;          ///< role, out, channels: as they go (hub and hostFp added).
            plexushub::HostStore::Removal removal;       ///< A ban's removePosts: one remove event each for those shown.
            std::vector<Out> outs;
            std::vector<std::tuple<uint64_t, model::AuditAction, QJsonObject>> audits;   ///< (actor, action, details), recorded once applied.
            std::vector<QString> callsEnded;   ///< Channels whose call ends (removed, or another type): told to the calls in publish().
            bool info = false;       ///< Counts or channels changed: hub/info.
            bool admin = false;      ///< Roles or bans changed: HUB_ADMIN_CHANGED.

            // The owner's move acts, checked: the caller starts or calls off the move outside the act lock.
            QString moveTarget;      ///< move: the new host.
            bool moveCancel = false; ///< movecancel.
        };

        /** @brief Checks and applies one act of member (@p fp, @p userId) of a hosted hub; @p authorKey their server's key. */
        Applied apply(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& authorKey, const plexushub::Act& act);

        /** @brief Checks a post's files as held here: whole, this author's for this hub, on no post yet, the act's hash, in the cap; @p out gets them. */
        QString checkFiles(const QString& hub, const QString& fp, uint64_t userId, const std::vector<plexushub::FileRef>& files,
                           std::vector<plexushub::FileRef>* out);

        /** @brief A refused act's files parked from a link and on no post: deleted, they would only wait out their day. */
        void dropParked(const QString& hub, const QString& fp, uint64_t userId, const std::vector<plexushub::FileRef>& files);

        /** @return The largest blob a file of member server @p fp may be on this host (its MAX_ATTACHMENT_MB, and the link's cap). */
        qint64 hostBlobLimit(const QString& fp) const;

        /** @return Bytes a hosted hub's files hold: records, parked partial chunks (a counter, recounted hourly) and uploads under way; -1 on failure. */
        qint64 hubFileBytes(const QString& hub, bool withReserved = true);
        void looseChanged(const QString& hub, qint64 delta);
        void forgetLoose(const QString& hub);

        /** @return A hub's file a member may read: in the hub, on a post (or their own upload), the member joined and not banned. */
        std::optional<AttachmentRecord> readableFile(const QString& hub, const QString& fp, uint64_t userId, const QString& fileId);

        /** @return Chunk @p index of a stored file, through a small cache (a chunk is asked for piece by piece). */
        QByteArray fileChunk(const QString& id, int index);

        /** @brief The host's answer to one piece of a file for a member of server @p fp. */
        QJsonObject fileAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& fileId, int index, int part, QString* error);

        QJsonObject searchAnswer(const QString& hub, const QString& fp, uint64_t userId, const plexushub::SearchQuery& query, QString* error);

        /** @brief A file piece came for a waiting chunk fetch; the caller holds mutex_. @return The parts still to ask for. */
        std::vector<int> takePiece(Pending& waiting, const QJsonObject& frame, bool* failed, bool* done);

        static plexushub::HubSearch::Doc searchDoc(const plexushub::Post& p);

        /** @brief role, kick, ban, unban, channel of an actor of rank @p actorRank (signed and checked already). The caller holds opMutex_. */
        void applyOnHub(const plexushub::Hub& hub, const plexushub::Member& actor, plexushub::Rank actorRank, const plexushub::Act& act,
                        Applied* out);

        /** @brief What a role, kick, ban or unban changes, rights checked already; @p byFp empty for the operator. The caller holds opMutex_. */
        void memberChange(const plexushub::Hub& hub, const QString& op, const QString& fp, uint64_t userId, const QString& role, bool removePosts,
                          const QString& byFp, uint64_t byUserId, uint64_t auditActor, Applied* out);

        /** @brief add, rename, remove, move or settings (@p maxStreams) of a channel; @p callEnds: its call must end. The caller holds opMutex_. */
        QString channelChange(const QString& hub, const QString& sub, const QString& channel, const QString& nameText, const QString& typeText,
                              int position, plexushub::Channel* touched, bool* callEnds = nullptr, int maxStreams = 0);

        /** @brief Takes a member out of a hosted hub and notes whom to tell; false (nothing noted) when the store failed. The caller holds opMutex_. */
        bool takeOut(const QString& hub, const QString& fp, uint64_t userId, const QString& reason, Applied* out);

        /** @brief Tells the hub's joined members the act: those of this server directly, the others' servers over the lane. */
        void publish(const QString& hub, const Applied& applied, const QString& actorFp, uint64_t actorUserId);

        /** @brief One event about the hub itself (role, out, channels) to its joined members here and every member server up. */
        void publishHubEvent(const QString& hub, const QJsonObject& event);

        /** @brief A member joined a hosted hub (or rejoined, or took a new card): the joined event with their card and server. */
        void memberJoined(const QString& hub, const plexushub::Card& card);

        /** @return A server of a hosted hub as HUB_MEMBERS servers[] has it, in this (the host's) words. */
        QJsonObject hostServerJson(const plexushub::ServerRow& r, int members, const std::map<QString, Route>& byFp) const;

        /** @return A server object from the host as this server names it: itself and its links in its own words, others viaHost. */
        QJsonObject seenHere(const Route& host, QJsonObject s, const std::map<QString, Route>& byFp) const;

        /** @return A member's rank in a hosted hub: the creator (while the account is there) is the owner, then role rows. */
        plexushub::Rank rankIn(const plexushub::Hub& hub, const QString& fp, uint64_t userId);

        /** @return Whether the hub's creator still owns it: the account is there (on another server after a move: until it says the account went). */
        bool ownerAlive(const plexushub::Hub& hub);

        /** @return The owner's server: this one, or (after a move) the creator's. */
        QString ownerFpOf(const plexushub::Hub& hub) const { return hub.creatorFp.isEmpty() ? ownFp_ : hub.creatorFp; }

        bool isOwner(const plexushub::Hub& hub, const QString& fp, uint64_t userId) {
            return userId != 0 && userId == hub.creator && fp == ownerFpOf(hub) && ownerAlive(hub);
        }

        /** @return "<username>@<alias>" for a member, as the audit log names them; the fingerprint's start when unknown. */
        QString nameOf(const QString& hub, const QString& fp, uint64_t userId);

        /** @return Whether this server's operator blocked (@p fp, @p userId): never true for this server's own members. */
        bool hidden(const QString& fp, uint64_t userId) const;

        /** @brief Drops from a page this server passes to its members the posts (in @p listKey) and cards of people its operator blocked. */
        void hideBlocked(QJsonObject& page, const char* listKey) const;

        /** @brief A hosted hub's channels, servers and counts changed: hub/info to its servers (at most every kInfoMinGapMs). */
        void infoChanged(const QString& hub);
        void sendInfo(const QString& hub);

        /** @return A joining member's card, signed by this server for @p hub on the host with @p hostKey (version 2 when @p about); nothing without DM keys. */
        std::optional<plexushub::Card> cardFor(uint64_t userId, const QString& hub, const QByteArray& hostKey, bool about, plexushub::Pictures* pictures);

        /** @brief The answers to a history, members or avatar request for a member of a hosted hub. */
        QJsonObject historyAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, qint64 before, int limit,
                                  QString* error, const QString& thread = QString());
        /** @return A members page; it echoes @p offset. */
        QJsonObject membersAnswer(const QString& hub, int offset, int limit, QString* error);
        QJsonObject pinsAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, int offset, QString* error);
        QJsonObject threadsAnswer(const QString& hub, const QString& fp, uint64_t userId, const QString& channel, qint64 before, int limit,
                                  QString* error);
        /** @brief @p operatorView: everything, bans included; @p bansOffset: at most kMaxBansShown bans from there, under the frame cap. */
        QJsonObject rolesAnswer(const QString& hub, const QString& fp, uint64_t userId, bool operatorView, int bansOffset, QString* error);

        /** @return Posts as clients see them, each with its reactions (mine for the viewer), cut to fit under the frame cap. */
        QJsonObject postsPage(const QString& hub, std::vector<plexushub::Post> posts, const QString& listKey, const QString& fp, uint64_t userId,
                              bool more);

        /** @return The roles as clients see them: the owner (while there), then admins and moderators. */
        QJsonArray rolesJson(const plexushub::Hub& hub);

        /** @return The cards whose keys signed each of @p posts, its edit and its deletion or removal, current or superseded. */
        QJsonArray cardsFor(const QString& hub, const std::vector<plexushub::Post>& posts);

        bool joinedHere(const QString& hub, const QString& fp, uint64_t userId);

        /** @return Whether (@p fp, @p userId) is the hub's admin: its creator, on this server. */
        bool isAdmin(const plexushub::Hub& hub, const QString& fp, uint64_t userId) const { return fp == ownFp_ && userId == hub.creator; }

        /** @brief A server left a hosted hub (withdrew, was removed, unlinked or blocked). */
        void serverGone(const QString& hub, const QString& fp, bool tell);

        /** @brief A member left a hosted hub; on deleted, their posts and reactions as @p removePosts / @p removeReactions say. */
        void memberGone(const QString& hub, const QString& fp, uint64_t userId, bool removePosts, bool removeReactions, bool deleted);

        /** @brief A taking-part hub is gone here (removed, closed, withdrawn, unlinked): its rows, and its members told. */
        void takenGone(quint64 linkId, const QString& hub);
        /** @brief Target: keeps a leave or withdraw for a staged hub until it opens (heldAtSwitch_). @return Taken, or Dropped when full. */
        Handled holdAtSwitch(const QString& hub, const QString& fp, const QString& kind, const QByteArray& body);
        /** @brief Target: the items held for @p hub, taken now that it opened (or dropped with a failed copy, @p take false). */
        void takeHeld(const QString& hub, bool take);
        /** @brief Notes a leave or withdraw queued for a host (sentAway_); bounded in number and age. */
        void noteSentAway(quint64 linkId, const QString& kind, const QByteArray& body);
        /** @return The leaves and withdraws queued for @p hub over @p linkId that are remembered, (kind, body); forgotten then. */
        std::vector<std::pair<QString, QByteArray>> takeSentAway(quint64 linkId, const QString& hub);

        /** @brief Tells a member's devices what became of an op (HUB_OP_STATE). */
        void opState(uint64_t userId, const QString& hostFp, const QString& hub, const QString& opId, const QString& state, qint64 seq,
                     const QString& error, const QStringList& unlinked = {});

        /** @return Under which keys cards for @p route's hubs are issued: hex BLAKE2b-256(own key || host key). */
        QString cardKeysFor(const Route& route) const;

        /** @brief Sends @p member a fresh card for a hub hosted elsewhere (hub/join), and records the key it names. */
        QString reissue(const Route& route, const plexushub::LocalMember& member);

        /** @brief Gives this server's members of hosted @p hub cards under its current key. The caller holds opMutex_. */
        void reissueHosted(const QString& hub, uint64_t onlyUserId = 0);

        /** @brief Re-issues the cards of hubs taken part in whose card keys no longer fit (a key of either server changed). */
        void checkCardKeys();

        /** @brief Queues a hub/info for @p route, in place of one for the same hub that waits there still. */
        void enqueueInfo(const Route& route, const QString& hub, const QByteArray& body);

        /** @brief Drops what @p userId still has waiting on @p linkId for @p hub (acts, a join); other hubs' items stay. */
        void dropWaiting(quint64 linkId, uint64_t userId, const QString& hub);

        /** @brief Drops the items of @p kind that @p userId has waiting on @p linkId for @p hub. */
        void dropWaitingFor(quint64 linkId, uint64_t userId, const QString& kind, const QString& hub);

        /** @brief Hosted here: past the row's gate, @p local's page. Elsewhere: the route's checks, then @p frame asked of the host. */
        template <class Local>
        void read(const QString& hostFp, Pending p, QJsonObject frame, const Local& local, bool operatorView = false,
                  const QString& refusal = QString());

        /** @brief Sends a live request and keeps it waiting; @p reply gets HOST_OFFLINE when it cannot go. */
        void ask(const Route& route, Pending pending, QJsonObject frame);

        void audit(uint64_t actor, model::AuditAction action, const QJsonObject& details);
        void hubsChanged();
        void adminChanged();

        UserDatabase& db_;
        PlexusLinks& links_;
        const network::ServerIdentity& identity_;
        const Config config_;
        Host host_;
        plexushub::HostStore hostStore_;
        plexushub::LocalStore localStore_;
        ServerProfile* serverProfile_ = nullptr;
        AttachmentDatabase* attachments_ = nullptr;
        plexushub::HubSearch search_;
        QByteArray ownKey_;
        QString ownFp_;

        std::atomic<bool> stopped_{false};
        std::atomic<qint64> testTtlMs_{0};
        std::atomic<PlexusHubCalls*> calls_{nullptr};   ///< Null: no calls.

        std::mutex opMutex_;   ///< Acts and membership changes on hosted hubs, one at a time.

        mutable std::mutex mutex_;
        std::map<QString, Pending> pending_;            ///< By request id.
        QHash<uint64_t, int> pendingPerUser_;
        std::map<quint64, qint64> downSince_;           ///< Wall ms each link with hub/v1 was first seen down; absent while up.
        std::map<quint64, bool> wasUp_;
        std::map<quint64, QString> droppingFp_;         ///< Noted before a link goes: the fingerprint it had.
        std::map<QString, qint64> infoDue_;             ///< Hosted hub -> steady ms its hub/info may go; 0 for now.
        std::map<QString, qint64> infoSentAt_;

        /** @brief A hub/leave or hub/withdraw this server queued for a host. */
        struct SentAway {
            quint64 linkId = 0;
            QString hub;
            QString kind;
            QByteArray body;
            qint64 atMs = 0;     ///< Steady ms it was queued.
        };
        std::deque<SentAway> sentAway_;                 ///< Kept as long as a queued item lives: one delivered after the host's
                                                        ///< switch goes again to the new host when the hub/moved comes.
        std::map<QString, std::vector<Item>> heldAtSwitch_;   ///< Target: leaves and withdraws that came while the hub was
                                                        ///< staged (switching), taken once it opens.

        RateLimiter opsPerMember_;
        RateLimiter opsPerServer_;
        RateLimiter joinsPerServer_;
        RateLimiter readsPerMember_;     ///< Host: history and members requests per (server, member).
        RateLimiter avatarsPerMember_;   ///< Host: picture requests per (server, member).
        RateLimiter filePiecesPerMember_;   ///< Host: pieces of files per (server, member).
        RateLimiter searchesPerMember_;     ///< Host: searches per (server, member).
        RateLimiter searchesPerServer_;     ///< Host: searches per server.
        std::map<QString, qint64> looseBytes_;   ///< Host: hub -> bytes of parked chunks not whole yet; under mutex_.
        std::map<QString, qint64> reserved_;     ///< Host: hub -> bytes of host-local uploads under way; under mutex_.
        RateLimiter parkBytesPerMember_;    ///< Host: file bytes parked per (server, member) an hour, in pieces of 64 KiB.
        RateLimiter parkBytesPerLink_;      ///< Host: file bytes parked per link an hour.
        RateLimiter newKeyRefusals_;        ///< Host: acts refused under a key not held yet, per (server, member), before a strike.
        std::atomic<int> pushing_{0};       ///< Home: pushes of files being queued now.
        RefusedFiles refusedFiles_;         ///< Host: why parked files were refused, for the act naming them.
        std::mutex cacheMutex_;
        std::deque<std::pair<QString, QByteArray>> chunkCache_;       ///< Host: "id:index" -> chunk, the last few.
        qint64 lastInviteSweepMs_ = 0;   ///< Tick thread: when invites past their 30 days were last dropped.

        // Moving hubs.
        mutable std::mutex moveMutex_;                   ///< moves_, pointers_, probes_, takenMoving_; never held across a call out.
        std::map<QString, MoveState> moves_;             ///< By hub: moves of hubs hosted here and of hubs coming here.
        std::map<QString, plexushub::Pointer> pointers_; ///< By "oldFp:hub".
        std::map<QString, Probe> probes_;                ///< By request id.
        std::map<std::pair<quint64, QString>, QJsonObject> takenMoving_;   ///< (link, hub) -> the host's moving{} (hub/info).
        std::mutex pullMutex_;                           ///< pulls_: a target's pulls, one page or piece at a time.
        std::map<QString, Pull> pulls_;
        RateLimiter moveStarts_;                         ///< Starts per hub.
        RateLimiter moveProbes_;                         ///< Target: move questions answered per asking link.
        RateLimiter movePages_;                          ///< Old host: export pages per target.
        RateLimiter movePieces_;                         ///< Old host: file pieces in move mode per target.
        std::atomic<qint64> stallMs_{plexushub::move::kStallMs};
        std::atomic<bool> holdPull_{false};
        qint64 lastPointerSweepMs_ = 0;  ///< Tick thread.
    };

}
