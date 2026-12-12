/**
 * @file PlexusLinks.h
 * @brief Plexus links: servers linked by their operators, carrying opaque queued items.
 *
 * Linking is curated and pinned: each operator adds the other by alias, address and identity fingerprint, and the
 * link comes up only once both did. There is no discovery, and no trust is passed along.
 *
 * Both sides dial every active link with a backoff (5 s doubling to 5 min, +-20 %, reset when it comes up); the
 * dialer requires the key it reaches to match the pin (PlexusDialer.h). The answerer hands a connection here once it
 * sends LINK_HELLO (answerHello()): the hello must name an added, active, unblocked link by a key not this server's
 * own, signed by that key over this session's binding, checked before anything is sent back; LINK_CONFIRM then signs
 * this side's nonce. Anything else closes with no answer, as a malformed frame does, so a stranger, or a server naming
 * a linked key it does not hold, learns no more than any client would. Of two connections to one peer, the one dialed
 * by the server with the lower fingerprint stays.
 *
 * Each link has a persistent queue of items {seq, kind, body}, bounded in items and bytes and dropped after a time to
 * live (the services told). After every connect the sender resends in order from the oldest unacknowledged, within a
 * window and paced below the lower of its own and the peer's announced limits. The receiver takes an item only as the next in order (or after a
 * jump the sender marks: the items before expired, or it is the first on a connection), hands it to its kind's
 * handler, records the number (sealed), then acknowledges several at once. An unknown kind is acknowledged and
 * dropped, so a newer peer never blocks an older one. A peer whose queue epoch changed removed and added the link
 * again: its numbers start over.
 *
 * Threads: a tick thread of its own (dialing, sending, PINGs, liveness, the expiry sweep, saving changed rows, telling
 * the page); up to four detached dial threads that reach this object only through DialShared (stop() waits three
 * seconds at most for them); and the reactor's workers, which run each connection's receiving side. Nothing here waits
 * on a worker or the reactor: sessionAdopted() and sessionClosed() only note it and wake the tick thread.
 *
 * Lock order: a link's rxMutex, its rowMutex (held across its database writes), then mutex_ (memory only, never
 * across a database call or a send).
 *
 * call/v1: a live lane (PLEXUS_LINK_LIVE) for the signal connections of calls hosted on one side for a member of the
 * other. Its frames are never queued or numbered and are gone with their connection (the live reset hook says so, on
 * the tick thread). They have their own budget each way, and while a call is live queued items wait until what was
 * sealed is nearly out, so a live frame never waits behind more than one large item. A link with a live call pings
 * every 5 s and is down after 15 s of silence. Each side announces its media (call/media/v1) on link up and on change;
 * the other's is kept in memory per link, cut to public unicast, and makes mediaAllowlist(), limited to addresses the
 * link's proved connections used (all with PLEXUS_MEDIA_ANY_ADDRESS=1). Changes are budgeted (kMediaChangeBurst,
 * kMediaChangesPerHour; the latest past it waits) and audited with their addresses; churn past kMediaChurnPerMinute is
 * a strike.
 *
 * hub/v1: live frames carrying "hub" instead of "callId" are the hub lane's (requests, answers, live events), only on a
 * link that agreed on hub/v1, with their own budget each way; hub file frames (plexus::hubFileFrame()) count against a
 * budget of their own, and a frame whose op disagrees with its lane is malformed. Each PlexusService added is told of
 * every hook, in the order added.
 */

#pragma once

#include "src/model/AuditEntry.h"
#include "src/rules/plexus/PlexusCallRules.h"
#include "src/plexus/link/PlexusDialer.h"
#include "src/rules/plexus/PlexusRules.h"
#include "src/plexus/link/PlexusSession.h"
#include "src/plexus/link/PlexusStore.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <tuple>
#include <vector>

namespace synapsys::network { class ServerIdentity; class SecureLayer; class OutboundQueue; }

namespace synapsys::services {

    class UserDatabase;
    class PlexusService;

    /** @brief The links, their connections and their queues. */
    class PlexusLinks {
    public:
        /** @brief The operator's settings, from the .env. */
        struct Config {
            int maxLinks = plexus::kDefaultMaxLinks;
            int queueMaxItems = plexus::kDefaultQueueMaxItems;
            qint64 queueMaxBytes = static_cast<qint64>(plexus::kDefaultQueueMaxMb) * 1024 * 1024;
            qint64 ttlMs = static_cast<qint64>(plexus::kDefaultQueueTtlHours) * 3600 * 1000;
            int linkRate = plexus::kDefaultLinkRate;
            qint64 bytesPerMinute = static_cast<qint64>(plexus::kDefaultLinkMbPerMin) * 1024 * 1024;
            int maxAttachmentMb = 0;    ///< The largest file this server takes, announced in the hello.
            bool testHooks = false;     ///< PLEXUS_TEST_HOOKS=1: the test/echo kind, its trigger, and short timers.
            bool mediaAnyAddress = false; ///< PLEXUS_MEDIA_ANY_ADDRESS=1: the relay sends to any public address a link announces.
            bool allowPrivate = false;  ///< PLEXUS_ALLOW_PRIVATE=1: a service record may point a link's name at a private address.

            /** @brief Reads MAX_PLEXUS_LINKS, PLEXUS_QUEUE_*, PLEXUS_LINK_*, PLEXUS_MEDIA_ANY_ADDRESS, PLEXUS_ALLOW_PRIVATE and PLEXUS_TEST_HOOKS, each clamped. */
            static Config fromEnv();
        };

        /** @brief How an enqueue went. */
        enum class Enqueued {
            Ok,
            NoSuchLink,    ///< No link with that fingerprint.
            Blocked,       ///< The server is blocked: nothing goes to it.
            QueueFull,     ///< PLEXUS_QUEUE_MAX_ITEMS or PLEXUS_QUEUE_MAX_MB reached; nothing was queued.
            TooLarge,      ///< The body is over plexus::kMaxItemBodyBytes.
            InvalidKind,   ///< Not a kind (plexus::validKind()).
            Stopped,       ///< The server is stopping, or Second Apoptosis fired.
            StorageError,  ///< The database did not take it.
        };

        /** @brief An enqueue's result: the item's number when it was queued. */
        struct EnqueueResult {
            Enqueued status = Enqueued::StorageError;
            quint64 seq = 0;
        };

        /** @brief One item handed to the handler of its kind. */
        struct Item {
            QByteArray link;  ///< The raw fingerprint of the server it came from.
            quint64 seq = 0;  ///< Its number on that link, for a handler that wants to recognise a resend.
            QString kind;
            QByteArray body;
        };

        /** @brief What a handler did with an item. */
        enum class Handled {
            Taken,    ///< Done with: recorded and acknowledged.
            Dropped,  ///< Not wanted (malformed, or for nobody here): acknowledged and discarded, logged once per kind.
            Retry,    ///< Not now: not acknowledged, the link is cut and it comes again; the third Retry of one item drops it.
        };

        /** @brief Takes one item. Runs on the receiving connection's worker, items of one link one at a time; an exception counts as Retry. */
        using Handler = std::function<Handled(const Item&)>;

        /** @brief An item that expired before its link took it. */
        struct Expired {
            QByteArray link;
            quint64 seq = 0;
            QString kind;
            QByteArray body;
            qint64 createdAtMs = 0;
        };

        /** @brief Hands a dialed connection to the reactor, on a dial thread; false when not taken, and the adopter closes the descriptor. */
        using Adopter = std::function<bool(int fd, std::shared_ptr<network::SecureLayer> layer,
                                           std::shared_ptr<plexus::Session> session, QByteArray leftover)>;

        /** @brief Records an audit entry: actor, action, details. */
        using AuditSink = std::function<void(uint64_t actor, model::AuditAction action, const QJsonObject& details)>;

        /** @brief What a connection does after a frame. */
        enum class FrameResult { Close, Keep, Up };

        PlexusLinks(UserDatabase& database, const network::ServerIdentity& identity, Config config);
        ~PlexusLinks();

        PlexusLinks(const PlexusLinks&) = delete;
        PlexusLinks& operator=(const PlexusLinks&) = delete;

        /** @brief Reads the links and blocked servers, leaving out rows that fail their seal; false if a table could not be read. */
        bool load(QString* why);

        void setAuditSink(AuditSink sink);

        /** @brief Called on the tick thread, at most once a tick, after anything shown on the page changed. */
        void setChangeListener(std::function<void()> listener);

        /** @brief Adds a service told of every hook (PlexusService), in the order added; at start, before start(). */
        void addService(PlexusService* service) { services_.push_back(service); }

        /** @brief Announces call/v1 in every hello from now on; at start, before start(). */
        void setCallsFeature(bool on) { callsFeature_.store(on); }

        /** @brief The features this server's hellos announce. */
        QStringList features() const { return plexus::ownFeatures(callsFeature_.load()); }

        // The live lane and media.

        /** @brief Takes one live frame from a link: its link and the frame as it came. On the receiving worker, never blocking. */
        using LiveHandler = std::function<void(quint64 linkId, const QJsonObject& frame)>;

        /** @brief Sets the live frame handler; at start. */
        void setLiveHandler(LiveHandler handler) { liveHandler_ = std::move(handler); }

        /** @brief Told on the tick thread when the connection a link's live frames went on is gone or replaced. At start. */
        void setLiveResetHook(std::function<void(quint64 linkId)> hook) { liveResetHook_ = std::move(hook); }

        /** @brief Sets the handler of the hub lane's frames: those that carry "hub"; at start. */
        void setHubLiveHandler(LiveHandler handler) { hubLiveHandler_ = std::move(handler); }

        /** @brief Sends one hub lane frame, any thread; false (the frame is gone) when not up with hub/v1 or the lane's budget is spent. */
        bool sendHubLive(quint64 linkId, const QJsonObject& frame);

        /** @brief A strike on @p linkId for an item or frame that was malformed or forged; the fifth in ten minutes pauses it. */
        void strikeLink(quint64 linkId, const char* why);

        /** @brief Sends one live frame, any thread; false (the frame is gone) when not up with call/v1 or the lane's budget is spent. */
        bool sendLive(quint64 linkId, const QJsonObject& frame);

        /** @brief Says whether a call is live on @p linkId: its liveness checks and the items' pace follow. Any thread. */
        void setCallsLive(quint64 linkId, bool live);

        /** @brief This server's own media, announced to every link with call/v1 when it changes. Any thread. */
        void setOwnMedia(const plexuscall::Media& media);

        /** @brief This server's own media as last set. */
        plexuscall::Media ownMedia() const;

        /** @brief The addresses the relay may send to: those announced by links with call/v1 that host and are not blocked or paused. */
        QStringList mediaAllowlist() const;

        /** @brief Told on the tick thread when mediaAllowlist() changed, and once at the first tick. At start. */
        void setMediaListener(std::function<void(const QStringList& allowlist)> listener) { mediaListener_ = std::move(listener); }

        /** @brief How long an item lives on a queue (PLEXUS_QUEUE_TTL_HOURS), in ms. */
        qint64 queueTtlMs() const { return config_.ttlMs; }

        /** @brief Starts the tick thread and the dial pool. */
        void start(Adopter adopter);

        /** @brief Stops dialing and the tick thread, and cuts every link connection. */
        void stop();

        /** @brief Second Apoptosis: every link cut, and nothing dialed, queued or answered again. Never waits; stop() follows. */
        void stopForGood();

        // The operator's actions, from the console and the Server Settings page: each returns an error code, empty for done.

        QString add(const QString& alias, const QString& address, const QString& fingerprint, uint64_t actor);
        QString remove(const QString& alias, uint64_t actor);
        QString setPaused(const QString& alias, bool paused, uint64_t actor);
        QString approve(const QString& alias, const QString& fingerprint, uint64_t actor);

        /** @brief Blocks or unblocks a server by fingerprint, or by alias with @p aliasAllowed (the console); @p shownFingerprint gets it formatted. */
        QString setBlocked(const QString& target, bool blocked, uint64_t actor, bool aliasAllowed, QString* shownFingerprint = nullptr);

        /** @brief The page's content: {ownFingerprint, max, links, blockedServers} as Magic::PlexusLinksFetchResponse has it. */
        QJsonObject describe() const;

        /** @brief /plexus status: the own fingerprint, then one line per link, or the one named. */
        QStringList statusLines(const QString& alias = QString()) const;

        /** @brief This server's fingerprint, formatted. */
        QString ownFingerprint() const;

        // The queue, for the DM side.

        /** @brief Queues one item for the link to the server with raw fingerprint @p link. Any thread. */
        EnqueueResult enqueue(const QByteArray& link, const QString& kind, const QByteArray& body);

        /** @brief As enqueue(), with a time to live of its own; @p ownerUserId: the member it is for, so deleteOwned() finds it, 0 for none. */
        EnqueueResult enqueueWithTtl(const QByteArray& link, const QString& kind, const QByteArray& body, qint64 ttlMs,
                                     quint64 ownerUserId = 0);

        /**
         * @brief Queues @p count items made by @p make in order, all or none; @p ttlMs: 0 for the queue's own.
         * The queue must have room for @p count items and @p maxBytes first; a failing maker or bodies past @p maxBytes
         * leave nothing queued (StorageError).
         */
        EnqueueResult enqueueBatch(const QByteArray& link, int count, qint64 maxBytes, qint64 ttlMs, quint64 ownerUserId,
                                   const plexus::Store::ItemMaker& make);

        /**
         * @brief Deletes what is queued on @p linkId for @p ownerUserId of kinds starting with @p prefixes; how many went, -1 on failure.
         * What was on the wire is sent again from the oldest left, the first marked as a jump.
         */
        int deleteOwned(quint64 linkId, quint64 ownerUserId, const QStringList& prefixes);

        /** @brief Deletes items of @p kind on @p linkId for @p ownerUserId (0: nobody) that @p match takes; 0 when already acknowledged, -1 on failure. */
        int deleteOwnedItem(quint64 linkId, quint64 ownerUserId, const QString& kind, const std::function<bool(const QByteArray&)>& match);

        /** @brief Body bytes of items of @p kind queued on @p linkId, and of those, for @p ownerUserId. */
        bool queuedKindBytes(quint64 linkId, const QString& kind, quint64 ownerUserId, qint64* linkBytes, qint64* ownerBytes);

        /** @brief The most bytes one link's queue holds (PLEXUS_QUEUE_MAX_MB). */
        qint64 queueMaxBytes() const { return config_.queueMaxBytes; }

        /** @brief The largest file this server takes, in MB, as its hellos say. */
        int ownMaxAttachmentMb() const { return config_.maxAttachmentMb; }

        /**
         * @brief Keeps a linked server's srv/profile/v1 name and icon; false on a write error or when the link is gone.
         * @p iconBase64: the PNG rebuilt here, empty for none; @p iconHash: what members ask for it by.
         */
        bool setPeerProfile(quint64 linkId, const QString& name, const QByteArray& iconBase64, const QString& iconHash);

        /** @brief A linked server's icon (base64) if @p hash is the one it has; empty otherwise. */
        QByteArray peerIcon(quint64 linkId, const QString& hash);

        /** @brief What a member's client is told of one link (PLEXUS_PEERS_FETCH), and what the DM side routes by. */
        struct Peer {
            quint64 linkId = 0;
            QString alias;
            QByteArray fingerprint;   ///< The pinned fingerprint, raw.
            QByteArray peerKey;       ///< Its identity key as its hellos proved it; empty before the first.
            QStringList features;     ///< Agreed at its last hello.
            bool up = false;
            bool blocked = false;
            bool paused = false;
            bool keyChanged = false;  ///< Waiting for the operator to approve another key.
            int peerMaxFileMb = 0;    ///< The largest file it takes, as its last hello said.
            QString peerName;         ///< Its own name for itself, cleaned; empty for none.
            QString peerIconHash;     ///< Its icon's hash; empty for none.
            bool calls = false;       ///< The link agreed on call/v1.
            plexuscall::Media media;  ///< What it announced of its calls since this server started; nothing (all false) before.
        };

        /** @brief Every link, as members may see it. Any thread. */
        std::vector<Peer> peers() const;

        /** @brief Sets the handler of @p kind; at start, before any link is up. */
        void registerKind(const QString& kind, Handler handler);

        /** @brief The largest file the server at @p link takes, as its last hello said; 0 before one. */
        int peerMaxAttachmentMb(const QByteArray& link) const;

        // Connections: ClientConnection in link mode, the reactor.

        /** @brief Checks and answers a LINK_HELLO from a client-like connection; the session awaiting LINK_CONFIRM, or null to close unanswered. */
        std::shared_ptr<plexus::Session> answerHello(const QByteArray& body, int fd, std::shared_ptr<network::SecureLayer> layer,
                                                     std::shared_ptr<network::OutboundQueue> outbound);

        /** @brief One frame of @p wireBytes on a link connection, on its worker; Close ends it, Up when the confirm brought the link up. */
        FrameResult onFrame(const std::shared_ptr<plexus::Session>& session, Magic magic, const QByteArray& body, qint64 wireBytes);

        /** @brief After a batch of frames: sends the acknowledgement it earned, if any. */
        void afterFrames(const std::shared_ptr<plexus::Session>& session);

        /** @brief The reactor took a dialed connection: it may send now. On the reactor's thread; only notes it. */
        void sessionAdopted(const std::shared_ptr<plexus::Session>& session);

        /** @brief A link connection ended. On the reactor's thread; only notes it. */
        void sessionClosed(const std::shared_ptr<plexus::Session>& session);

        // Test hooks: PLEXUS_TEST_HOOKS=1 only.

        bool testHooks() const { return config_.testHooks; }

        /** @brief Queues a test/... item for the link @p alias, @p ttlMs to live (0: the configured one); Stopped without test hooks. */
        EnqueueResult testEnqueue(const QString& alias, const QString& kind, const QByteArray& body, qint64 ttlMs);

        /** @brief {received: [{from, seq, kind, body}], expired: [{alias, seq, kind, body}]}, oldest first. */
        QJsonObject testObserved() const;

    private:
        struct Link;

        /** @return Whether @p adding more items would take @p ownerUserId past plexus::kMaxOwnerQueueItems on @p link (or the count failed). */
        bool ownerShareFull(const Link& link, quint64 ownerUserId, int adding);
        struct Inflight {
            quint64 seq = 0;
            qint64 bytes = 0;
            qint64 createdAtMs = 0;
        };

        /** @brief What one dial was for, as the tick thread started it. */
        void runDial(plexus::DialTarget target);
        void finishDial(quint64 linkId, plexus::DialOutcome outcome);

        void tickLoop();
        void tickOnce();
        void pump(const std::shared_ptr<Link>& link);
        void sweepExpired(qint64 nowWall);
        /** @brief Under test hooks: keeps an expired item for testObserved(). */
        void keepExpired(const Expired& e);
        void saveDirty();
        void wake();

        /** @brief remove() and approve() under the operator's lock; @p droppedId set when the link went or took a new key. */
        QString removeLocked(const QString& alias, uint64_t actor, quint64* droppedId);
        QString approveLocked(const QString& alias, const QString& fingerprint, uint64_t actor, quint64* droppedId);

        /** @brief What became of a connection that came up. */
        enum class Promotion {
            Active,   ///< It carries the link from now on.
            Standby,  ///< The connection up already lost the tie-break but may be half-open: it is PINGed, and this one takes over if it stays silent.
            Refused,  ///< Not wanted: close it.
        };

        /** @brief Makes @p session the link's connection, its standby, or neither (the tie-break and the link's state decide). */
        Promotion promote(const std::shared_ptr<Link>& link, const std::shared_ptr<plexus::Session>& session);

        /** @brief Writes what @p session's hello said (epoch, key, version, features). Takes the rowMutex; caller holds rxMutex. */
        bool adoptFacts(const std::shared_ptr<Link>& link, const std::shared_ptr<plexus::Session>& session);

        /** @brief The standby takes over from a connection that stayed silent. Tick thread. */
        void switchTo(const std::shared_ptr<Link>& link, const std::shared_ptr<plexus::Session>& session);

        /** @brief Sets the link's pace from its own limits and those @p session's hello announced. Caller holds mutex_. */
        void setPace(Link& link, int peerItemsPerSecond, int peerMbPerMinute) const;

        /** @brief Makes @p session the link's connection (under mutex_): its sender, pace and the peer's file cap with it. */
        void makeActive(Link& link, const std::shared_ptr<plexus::Session>& session);

        FrameResult receiveItem(const std::shared_ptr<Link>& link, const std::shared_ptr<plexus::Session>& session, const QByteArray& body);
        FrameResult receiveLive(const std::shared_ptr<Link>& link, const QJsonObject& frame, bool hub);

        /** @brief After items of @p link were deleted from its store: what was on the wire goes again. */
        void afterOwnedDeleted(const std::shared_ptr<Link>& link);

        /** @brief A call/media/v1 item: what the other server says of its calls; on a link with call/v1 only, within a budget of changes. */
        Handled receiveMedia(const Item& item);

        /** @brief Takes the media changes held past their budget whose budget refilled. Tick thread. */
        void takeHeldMedia();

        /** @brief Audits a link's media as taken: its flags, the addresses it announced and those the relay does not take. */
        void auditMedia(const QString& alias, const QByteArray& fingerprint, const plexuscall::Media& media, const QStringList& refused);

        /** @brief Tells the services that @p linkId was cut. Outside every lock. */
        void linkCut(quint64 linkId);
        FrameResult receiveAck(const std::shared_ptr<Link>& link, const std::shared_ptr<plexus::Session>& session, const QByteArray& body);
        FrameResult confirm(const std::shared_ptr<plexus::Session>& session, const QByteArray& body);

        /** @brief A frame over the link's inbound budget: a strike, and the fifth in ten minutes pauses it. */
        void strike(const std::shared_ptr<Link>& link, const char* why);

        /** @brief The state shown for @p link. Caller holds mutex_. */
        QString shownState(const Link& link) const;

        /** @brief Records the shown state, if it changed, to be saved and told. Caller holds mutex_. */
        void noteState(Link& link, qint64 nowWall);

        /** @brief Resets what was sent on the old connection. Caller holds mutex_. */
        static void resetSender(Link& link);

        /** @brief Saves @p link's row as memory has it. Takes its rowMutex; caller holds no mutex_. */
        bool saveRow(const std::shared_ptr<Link>& link);

        std::shared_ptr<Link> byAlias(const QString& alias) const;
        std::shared_ptr<Link> byFingerprint(const QByteArray& fingerprint) const;

        void audit(uint64_t actor, model::AuditAction action, const QJsonObject& details);

        /** @brief The timers, shortened under test hooks. */
        qint64 backoffBaseMs() const;
        qint64 backoffCapMs() const;
        qint64 sweepEveryMs() const;

        plexus::Store store_;
        const network::ServerIdentity& identity_;
        const Config config_;
        QByteArray ownKey_;
        QByteArray ownFingerprint_;

        mutable std::mutex mutex_;
        std::map<quint64, std::shared_ptr<Link>> links_;
        std::map<QByteArray, plexus::BlockedRow> blocked_;
        std::vector<std::weak_ptr<plexus::Session>> pendingHellos_;   ///< Answerer sessions waiting for their confirm.
        bool changed_ = false;

        std::mutex handlersMutex_;
        QHash<QString, Handler> handlers_;
        QSet<QString> unknownKindsLogged_;

        std::mutex opMutex_;   ///< Operator actions, one at a time.

        AuditSink audit_;
        std::function<void()> changeListener_;
        std::vector<PlexusService*> services_;   ///< Added at start, read without a lock after.
        LiveHandler liveHandler_;
        LiveHandler hubLiveHandler_;
        std::function<void(quint64)> liveResetHook_;
        std::function<void(const QStringList&)> mediaListener_;
        std::atomic<bool> callsFeature_{false};
        plexuscall::Media ownMedia_;                     ///< Under mutex_.
        std::optional<QStringList> lastAllowlist_;       ///< Tick thread: what the media listener was last told.
        bool peersChanged_ = false;   ///< Under mutex_: what peers() says changed since the last tick.
        Adopter adopter_;

        std::thread tick_;
        std::mutex wakeMutex_;
        std::condition_variable wakeCv_;
        bool wakeRequested_ = false;
        std::atomic<bool> running_{false};
        std::atomic<bool> stopping_{false};
        std::atomic<bool> gone_{false};

        /** @brief Shared with the dial threads, which are detached and may outlive this object (PlexusDialer.h). */
        std::shared_ptr<plexus::DialShared> dials_;
        qint64 lastSweepMs_ = 0;
        std::atomic<bool> sweepDue_{false};   ///< The sender met an expired item: the sweep runs at the next tick.

        // Test hooks: what the test/echo kind received, and what expired, bounded.
        mutable std::mutex testMutex_;
        std::deque<QJsonObject> testReceived_;
        std::deque<QJsonObject> testExpired_;
    };

}
