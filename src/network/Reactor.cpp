#include "src/network/Reactor.h"
#include "src/utils/AuthUtils.h"

#include "src/utils/SocketUtils.h"
#include "src/plexus/link/PlexusLinks.h"

#include <QDebug>

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <unordered_map>
#include <utility>
#include <cerrno>
#include <cstring>

using synapsys::controller::ClientController;
using synapsys::model::SocketType;

namespace synapsys::network {

namespace {
    /** @brief What a socket is watched for while it may be read. */
    constexpr uint32_t kReadFlags = EPOLLIN | EPOLLRDHUP;

    /** @brief Events that mean a read is due: data, or the peer ending one way or another. */
    constexpr uint32_t kReadableEvents = EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP;

    /** @brief Events that mean a write is due, or that writing has become pointless. */
    constexpr uint32_t kWritableEvents = EPOLLOUT | EPOLLERR | EPOLLHUP;

    /** @brief Evictions are summarised at most this often, however many there are. */
    constexpr auto kEvictLogInterval = std::chrono::seconds(10);
}

Reactor::Reactor(model::ServerContext& context,
                 controller::PresenceController* presence,
                 QThreadPool& workers,
                 QThreadPool& loginWorkers,
                 std::atomic<int>& activeConnections)
    : context_(context), presence_(presence), workers_(workers), loginWorkers_(loginWorkers),
      activeConnections_(activeConnections) {}

Reactor::~Reactor() { stop(); }

bool Reactor::start() {
    epollFd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epollFd_ < 0) {
        qCritical() << "Reactor: epoll_create1 failed:" << strerror(errno);
        return false;
    }

    wakeFd_ = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wakeFd_ < 0) {
        qCritical() << "Reactor: eventfd failed:" << strerror(errno);
        ::close(epollFd_);
        epollFd_ = -1;
        return false;
    }

    // Level-triggered and never disarmed, unlike the client sockets: a missed
    // wakeup here would strand every pending adopt and teardown.
    epoll_event ev{};
    ev.events  = EPOLLIN;
    ev.data.fd = wakeFd_;
    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, wakeFd_, &ev) != 0) {
        qCritical() << "Reactor: could not watch the wakeup descriptor:" << strerror(errno);
        ::close(wakeFd_);
        ::close(epollFd_);
        wakeFd_ = epollFd_ = -1;
        return false;
    }

    running_.store(true, std::memory_order_relaxed);
    thread_ = std::thread([this] { loop(); });
    return true;
}

void Reactor::stop() {
    if (!running_.exchange(false, std::memory_order_relaxed)) return;

    wake();
    if (thread_.joinable()) thread_.join();

    // Workers can still be mid-handler, and they call wake() on the way out.
    // Draining them here is what makes the sweep below, and closing wakeFd_,
    // safe from this thread.
    loginWorkers_.waitForDone();
    workers_.waitForDone();

    // Dialed links that never got as far as the map: theirs to end here.
    std::vector<Outbound> unadopted;
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        unadopted.swap(toAdoptOutbound_);
    }
    for (Outbound& o : unadopted) {
        ::close(o.socket);
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
        if (context_.plexus) context_.plexus->sessionClosed(o.session);
    }

    // The loop has gone, so this thread is now the only one touching the map.
    // finish() also closes each queue, so a broadcast still holding a layer
    // is refused from here on instead of asking a loop that is gone to write.
    for (auto& [socket, conn] : connections_) {
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
    }
    connections_.clear();

    {
        // Under the lock requestWrite() takes, so a queue on another thread
        // cannot signal a descriptor that is being closed here.
        std::lock_guard<std::mutex> lock(requestMutex_);
        stopped_ = true;
        if (wakeFd_ >= 0) { ::close(wakeFd_); wakeFd_ = -1; }
    }

    if (epollFd_ >= 0) { ::close(epollFd_); epollFd_ = -1; }
}

void Reactor::adopt(SocketType socket, const std::string& peerAddress) {
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        toAdopt_.emplace_back(socket, peerAddress);
    }
    wake();
}

bool Reactor::adoptOutbound(SocketType socket, std::shared_ptr<SecureLayer> layer,
                            std::shared_ptr<services::plexus::Session> session, QByteArray leftover) {
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        if (stopped_ || !running_.load(std::memory_order_relaxed)) return false;

        // Counted in as the accept loop counts its own, and out again at teardown.
        activeConnections_.fetch_add(1, std::memory_order_relaxed);
        toAdoptOutbound_.push_back(Outbound{ socket, std::move(layer), std::move(session), std::move(leftover) });
    }
    wake();
    return true;
}

void Reactor::requestWrite(SocketType socket, const OutboundQueue* queue) {
    std::lock_guard<std::mutex> lock(requestMutex_);
    if (stopped_) return;
    toWrite_.emplace_back(socket, queue);
    wake();
}

void Reactor::wake() {
    if (wakeFd_ < 0) return;

    const uint64_t one = 1;
    if (::write(wakeFd_, &one, sizeof(one)) < 0 && errno != EAGAIN)
        qWarning() << "Reactor: could not signal the loop:" << strerror(errno);
}

void Reactor::loop() {
    std::vector<epoll_event> events(64);

    while (running_.load(std::memory_order_relaxed)) {
        // Woken at least once a second, so the idle sweep runs even while
        // nothing is happening, which is exactly when it matters.
        const int n = epoll_wait(epollFd_, events.data(), static_cast<int>(events.size()), 1000);

        if (n < 0) {
            if (errno == EINTR) continue;
            qCritical() << "Reactor: epoll_wait failed:" << strerror(errno);
            break;
        }

        sweepIdle();

        for (int i = 0; i < n; ++i) {
            const SocketType fd = events[i].data.fd;

            if (fd == wakeFd_) {
                uint64_t drained = 0;
                while (::read(wakeFd_, &drained, sizeof(drained)) > 0) {}
                drainRequests();
                continue;
            }

            auto it = connections_.find(fd);
            if (it == connections_.end()) continue;

            // A copy: a failed re-arm below tears the connection down, and
            // with it the map's reference.
            const std::shared_ptr<Connection> conn = it->second;
            const uint32_t got = events[i].events;

            // Writes first, so a peer that has gone is found out by the write
            // and the read that follows finds the end too.
            if (conn->writeArmed && (got & kWritableEvents))
                conn->writeArmed = conn->outbound->flush();

            // And one held back while its peer caught up may go on now.
            if (conn->outputPaused) resumeIfCaughtUp(conn);

            // Read even on RDHUP or ERR. A peer that closed its write side may
            // still have left a whole frame in the buffer, and recv() reporting
            // 0 or -1 is how the connection learns it is over anyway.
            if (conn->readArmed && (got & kReadableEvents)) {
                conn->readArmed = false;
                handleReadable(conn);
            }

            // EPOLLONESHOT disarmed both interests, whichever fired.
            updateInterest(conn);
        }
    }
}

void Reactor::drainRequests() {
    std::vector<std::pair<SocketType, std::string>> adopting;
    std::vector<Outbound> adoptingOutbound;
    std::vector<SocketType> rearming, closing;
    std::vector<std::pair<SocketType, const OutboundQueue*>> writing;
    std::vector<std::pair<SocketType, const Connection*>> holding;
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        adopting.swap(toAdopt_);
        adoptingOutbound.swap(toAdoptOutbound_);
        rearming.swap(toRearm_);
        writing.swap(toWrite_);
        holding.swap(toHold_);
        closing.swap(toClose_);
    }

    for (const auto& [fd, address] : adopting)  adoptNow(fd, address);
    for (Outbound& o : adoptingOutbound) adoptOutboundNow(std::move(o));
    for (SocketType fd : rearming)  rearm(fd);

    for (const auto& [fd, queue] : writing) {
        auto it = connections_.find(fd);
        // A queue outlives its connection while anything holds its layer, and
        // the descriptor stays open for as long, so a request naming a queue
        // that is not this connection's is a stale one and nothing else.
        if (it == connections_.end() || it->second->outbound.get() != queue) continue;
        if (it->second->writeArmed) continue;
        it->second->writeArmed = true;
        updateInterest(it->second);
    }

    // After the writes, so a connection held back is already watched for the
    // room that lets it go on; it may have caught up meanwhile, too.
    for (const auto& [fd, which] : holding) {
        auto it = connections_.find(fd);
        // Gone, or its descriptor already another connection's: nothing to hold.
        if (it == connections_.end() || it->second.get() != which) continue;

        const std::shared_ptr<Connection> conn = it->second;
        conn->outputPaused = true;
        resumeIfCaughtUp(conn);
        updateInterest(conn);
    }

    // Last, so a socket that was re-armed and then closed in the same round
    // ends up closed rather than watched.
    for (SocketType fd : closing)   teardown(fd);
}

void Reactor::adoptNow(SocketType socket, const std::string& peerAddress) {
    // Before this one counts, so it is never its own victim.
    admitPreLogin(peerAddress);

    auto conn = std::make_shared<Connection>();
    conn->socket     = socket;
    conn->address    = peerAddress;
    conn->adoptedAt  = std::chrono::steady_clock::now();
    conn->controller = std::make_unique<ClientController>(socket, context_, presence_, peerAddress);
    conn->controller->begin([this, socket](OutboundQueue* queue) { requestWrite(socket, queue); });
    conn->outbound   = conn->controller->outbound();

    epoll_event ev{};
    ev.events  = kReadFlags | EPOLLONESHOT;
    ev.data.fd = socket;

    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, socket, &ev) != 0) {
        qWarning() << "Reactor: could not watch socket" << socket << ":" << strerror(errno);
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
        return;
    }

    connections_.emplace(socket, std::move(conn));
}

void Reactor::adoptOutboundNow(Outbound o) {
    const SocketType socket = o.socket;
    const std::shared_ptr<services::plexus::Session> session = o.session;

    auto conn = std::make_shared<Connection>();
    conn->socket     = socket;
    conn->address    = "plexus";
    conn->adoptedAt  = std::chrono::steady_clock::now();
    conn->controller = std::make_unique<ClientController>(socket, context_, presence_, conn->address);
    conn->controller->beginOutbound([this, socket](OutboundQueue* queue) { requestWrite(socket, queue); },
                                    std::move(o.layer), session);
    conn->outbound   = conn->controller->outbound();

    epoll_event ev{};
    ev.events  = kReadFlags | EPOLLONESHOT;
    ev.data.fd = socket;

    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, socket, &ev) != 0) {
        qWarning() << "Reactor: could not watch link socket" << socket << ":" << strerror(errno);
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
        return;
    }

    // Shut down with every other socket when the server stops.
    {
        std::lock_guard<std::mutex> lock(context_.state.mutex);
        context_.state.sockets.push_back(socket);
    }

    connections_.emplace(socket, conn);
    if (context_.plexus) context_.plexus->sessionAdopted(session);

    // What the dial read past the hello is handled first, as if just read.
    if (!o.leftover.isEmpty()) {
        {
            std::lock_guard<std::mutex> lock(conn->mutex);
            conn->pending = std::move(o.leftover);
            conn->inFlight = true;
        }
        schedule(conn);
    }
}

void Reactor::admitPreLogin(const std::string& address) {
    /**
     * @brief The connection to evict within one scope: the oldest idle one
     *        that has not finished its handshake, then the oldest idle one,
     *        then the oldest of all.
     *
     * Idle first, because one with a worker on it is more likely a real
     * client in the middle of its login than a socket held for nothing; and
     * one that never even finished the handshake before one that did, which
     * costs whoever holds it something.
     */
    struct Candidate {
        int count = 0;                          ///< Connections in this scope.
        std::shared_ptr<Connection> bare;       ///< Oldest idle one with no handshake.
        std::shared_ptr<Connection> idle;       ///< Oldest with nothing running on it.
        std::shared_ptr<Connection> any;        ///< Oldest of all.

        /** @brief Weighs one more connection. */
        void consider(const std::shared_ptr<Connection>& c, bool busy) {
            ++count;
            if (!any || c->adoptedAt < any->adoptedAt) any = c;
            if (busy) return;
            if (!idle || c->adoptedAt < idle->adoptedAt) idle = c;
            if (!c->controller->handshaken() && (!bare || c->adoptedAt < bare->adoptedAt)) bare = c;
        }

        /** @brief The one to evict. */
        std::shared_ptr<Connection> pick() const { return bare ? bare : idle ? idle : any; }
    };

    // Evicted ones still count while a worker finishes with them: they hold
    // a slot until they are gone, and leaving them out would let the waiting
    // crowd grow past the cap.
    int total = 0;
    std::unordered_map<std::string, Candidate> byAddress;
    for (auto& [socket, conn] : connections_) {
        if (conn->controller->established()) continue;
        ++total;
        if (conn->evicted) continue;

        bool busy = false;
        {
            std::lock_guard<std::mutex> lock(conn->mutex);
            busy = conn->inFlight;
        }
        byAddress[conn->address].consider(conn, busy);
    }

    const auto here = byAddress.find(address);
    if (maxPreLoginPerAddress_ > 0 && here != byAddress.end() && here->second.count >= maxPreLoginPerAddress_) {
        evict(here->second.pick(), "too many from one address waiting to log in");
        return;
    }
    if (maxPreLogin_ <= 0 || total < maxPreLogin_) return;

    // At the overall cap, room is made at the address holding the most: one
    // that spreads its sockets over many addresses holds the most at each,
    // and a client waiting on its own password check is not the one to go.
    const Candidate* crowd = nullptr;
    for (const auto& [where, candidate] : byAddress) {
        if (!crowd || candidate.count > crowd->count
            || (candidate.count == crowd->count && candidate.any->adoptedAt < crowd->any->adoptedAt))
            crowd = &candidate;
    }
    if (crowd) evict(crowd->pick(), "too many waiting to log in");
}

void Reactor::evict(const std::shared_ptr<Connection>& conn, const char* why) {
    if (!conn) return;
    conn->evicted = true;

    // Nothing more of it is worked on: a login it queued would otherwise
    // still take its turn at the password check.
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        conn->dropInput = true;
        conn->pending.clear();
    }

    // Summarised: whoever is causing evictions can cause them as fast as it
    // can open sockets, and one line each would bury everything else.
    ++evictedSinceLog_;
    const auto now = std::chrono::steady_clock::now();
    if (now - lastEvictLog_ >= kEvictLogInterval) {
        qWarning() << "Evicted" << evictedSinceLog_ << "connection(s) that had not logged in, to make room:" << why;
        evictedSinceLog_ = 0;
        lastEvictLog_ = now;
    }

    closeNowOrSoon(conn);
}

bool Reactor::closeNowOrSoon(const std::shared_ptr<Connection>& conn) {
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        if (conn->inFlight) {
            // A worker is on it: it asks for the close itself when it is done.
            conn->closing = true;
            return false;
        }
    }

    // Nothing is running on it and the loop owns the map, so it may come
    // down at once.
    teardown(conn->socket);
    return true;
}

void Reactor::sweepIdle() {
    const auto now = std::chrono::steady_clock::now();
    if (now - lastSweep_ < std::chrono::seconds(1)) return;
    lastSweep_ = now;

    const int stall = SecureLayer::sendStallSeconds();
    const int preLoginStall = std::min(stall, OutboundQueue::kPreLoginStallSeconds);
    const auto handshakeBudget = std::chrono::seconds(std::min(handshakeTimeoutSecs_, preLoginTimeoutSecs_));
    const auto loginBudget = std::chrono::seconds(preLoginTimeoutSecs_);

    std::vector<std::pair<std::shared_ptr<Connection>, const char*>> expired;
    std::vector<std::shared_ptr<Connection>> paused;
    for (auto& [socket, conn] : connections_) {
        const bool loggedIn = conn->controller->established();

        // A peer that has stopped taking what it is sent is ended by its
        // queue, which shuts the socket down; the read side sees the end and
        // the connection comes down like any other that hung up.
        conn->outbound->expireIfStalled(now, loggedIn ? stall : preLoginStall);

        // Taken up from flush() as a rule; looked at here as well, so one
        // whose queue emptied some other way is never left unread.
        if (conn->outputPaused) paused.push_back(conn);

        if (loggedIn || conn->evicted) continue;
        {
            // Not while a worker is on it. That may be the login itself, slow
            // only because the machine is busy, and closing the connection
            // under it would throw away a login that is about to succeed. It
            // is judged again once the worker is done, which before login is
            // never long: every request it may make is small and bounded.
            std::lock_guard<std::mutex> lock(conn->mutex);
            if (conn->inFlight) continue;
        }

        const auto age = now - conn->adoptedAt;
        if (!conn->controller->handshaken() && age >= handshakeBudget)
            expired.emplace_back(conn, "no handshake");
        else if (age >= loginBudget)
            expired.emplace_back(conn, "no login");
    }

    // After the walk: a teardown changes the map.
    for (const auto& [conn, why] : expired) {
        const SocketType socket = conn->socket;
        if (closeNowOrSoon(conn))
            qWarning() << "Dropping socket" << socket << "-" << why << "in time";
    }

    for (const auto& conn : paused) {
        if (!conn->outputPaused || connections_.find(conn->socket) == connections_.end()) continue;
        resumeIfCaughtUp(conn);
        if (!conn->outputPaused) updateInterest(conn);
    }
}

void Reactor::rearm(SocketType socket) {
    auto it = connections_.find(socket);
    if (it == connections_.end()) return;

    it->second->readArmed = true;
    updateInterest(it->second);
}

void Reactor::resumeIfCaughtUp(const std::shared_ptr<Connection>& conn) {
    if (!conn->outputPaused || conn->outbound->pendingBytes() > OutboundQueue::kOwnerCaughtUpBytes) return;
    conn->outputPaused = false;

    // Requests left in its buffer, or the rest of an answer, come before
    // anything new is read; the worker asks for reads back when it is done.
    bool run = false;
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        if (conn->heldBack && !conn->inFlight && !conn->closing) {
            conn->inFlight = true;
            run = true;
        }
    }

    if (run) schedule(conn);
    else conn->readArmed = true;
}

void Reactor::updateInterest(const std::shared_ptr<Connection>& conn) {
    uint32_t mask = 0;
    if (conn->readArmed)  mask |= kReadFlags;
    if (conn->writeArmed) mask |= EPOLLOUT;
    // Nothing wanted is what the one-shot registration already says.
    if (mask == 0) return;

    epoll_event ev{};
    ev.events  = mask | EPOLLONESHOT;
    ev.data.fd = conn->socket;

    if (epoll_ctl(epollFd_, EPOLL_CTL_MOD, conn->socket, &ev) != 0) {
        qWarning() << "Reactor: could not re-arm socket" << conn->socket << ":" << strerror(errno);

        // Not torn down under a worker that may have just been handed it:
        // with one on it, the worker asks for the teardown when it is done.
        // A copy, because the caller's reference may be the map's own.
        const std::shared_ptr<Connection> keep = conn;
        closeNowOrSoon(keep);
    }
}

void Reactor::teardown(SocketType socket) {
    auto it = connections_.find(socket);
    if (it == connections_.end()) return;

    auto conn = it->second;
    connections_.erase(it);

    epoll_ctl(epollFd_, EPOLL_CTL_DEL, socket, nullptr);

    // The descriptor is not closed here. finish() drops this connection's
    // reference to it and it closes once no broadcast is still holding one,
    // which is what stops a reissued descriptor being written to.
    //
    // Safe without any further checking: teardown is only ever requested by a
    // worker that has already put inFlight back to false, or done by this
    // thread when nothing is running on it, and the socket has been disarmed
    // since its last event.
    conn->controller->finish();

    activeConnections_.fetch_sub(1, std::memory_order_relaxed);

    // The controller is destroyed on a worker. Its handlers clean up after
    // themselves when destroyed, and that can mean the database: an upload
    // left half done has its chunks deleted. Nothing that waits on I/O may
    // run on this thread, which every other connection depends on. Taken out
    // of the connection explicitly, because callers up the stack may still
    // hold the connection itself, and whichever reference went last would
    // otherwise decide where this runs.
    std::shared_ptr<ClientController> controller(std::move(conn->controller));
    workers_.start(QRunnable::create([controller]() mutable { controller.reset(); }));
}

void Reactor::handleReadable(const std::shared_ptr<Connection>& conn) {
    char buffer[65536];
    // Never blocking: a readiness report can be spurious, and this is the
    // one thread every connection depends on.
    const int got = ::recv(conn->socket, buffer, sizeof(buffer), MSG_DONTWAIT);

    bool start = false;
    {
        std::lock_guard<std::mutex> lock(conn->mutex);

        if (got > 0) {
            conn->pending.append(buffer, got);
        } else if (got == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            conn->closing = true;
        }

        if (!conn->inFlight) {
            conn->inFlight = true;
            start = true;
        }
    }

    // Deliberately not re-armed here. EPOLLONESHOT has disarmed the socket and
    // the worker asks for it back once it has caught up, so a client cannot
    // outrun its own handler and pile bytes up without bound.
    if (start) schedule(conn);
}

void Reactor::schedule(const std::shared_ptr<Connection>& conn) {
    // TSAN flags this hand-off. QThreadPool does order it. The lock is a futex
    // inside an uninstrumented libQt6Core, which TSAN cannot see. Do not add a
    // suppression - every worker stack passes through qrunnable.h, so it would
    // hide real races too.
    auto held = conn;
    // Not logged in yet, and so maybe about to check a password: on the
    // login pool, where a crowd doing that waits behind itself alone.
    const bool loginPool = !conn->controller->established();
    (loginPool ? loginWorkers_ : workers_).start(QRunnable::create([this, held, loginPool] { runConnection(held, loginPool); }));
}

void Reactor::runConnection(const std::shared_ptr<Connection>& conn, bool loginPool) {
    // A password check waits for its turn on the login pool, where waiting
    // holds up nobody but other logins; on the shared one it answers busy soon.
    const synapsys::auth_detail::HashGate::WaitScope wait(loginPool ? synapsys::auth_detail::HashGate::kWaitSeconds
                                                          : synapsys::auth_detail::HashGate::kMemberWaitSeconds,
                                                          !loginPool);
    // Lock order here: conn->mutex, then the queue's own (pendingBytes()),
    // then requestMutex_. Nothing takes them the other way round.
    const auto finishRun = [this, &conn] {
        conn->inFlight = false;

        // Left ahead of its peer: not read again until that has caught up,
        // which the loop sees from flush(). Its socket stays unwatched for
        // input meanwhile, and no worker waits on it.
        const bool closing = conn->closing;
        // A link is never held back: its output is bounded by its window, and two
        // servers each waiting for the other to read would stall it for good.
        const bool hold = !closing && !conn->controller->isLink() && (conn->heldBack || conn->outbound->ahead());

        std::lock_guard<std::mutex> requestLock(requestMutex_);
        if (closing)   toClose_.push_back(conn->socket);
        else if (hold) toHold_.emplace_back(conn->socket, conn.get());
        else           toRearm_.push_back(conn->socket);
    };

    for (;;) {
        QByteArray chunk;

        {
            std::lock_guard<std::mutex> lock(conn->mutex);
            chunk.swap(conn->pending);
            if (conn->dropInput) {
                chunk.clear();
                conn->heldBack = false;
            }

            // Taken up again after its peer caught up: the controller goes on
            // with what it kept, though nothing new was read.
            const bool resume = std::exchange(conn->heldBack, false);
            if (chunk.isEmpty() && !resume) {
                finishRun();
                break;
            }
        }

        bool keep = false;
        try {
            // Marks this thread as the connection's own, which is what lets
            // an answer that ran ahead of its peer hand the rest of itself over.
            OutboundQueue::OwnerScope owner(conn->outbound.get());
            keep = conn->controller->onBytes(std::move(chunk));
        } catch (const std::exception& e) {
            qWarning() << "Connection on socket" << conn->socket << "failed:" << e.what();
        } catch (...) {
            qWarning() << "Connection on socket" << conn->socket << "failed with a non-standard exception";
        }

        std::lock_guard<std::mutex> lock(conn->mutex);
        if (!keep) conn->closing = true;

        // Stopped early: the run ends here and goes on once its peer has caught up.
        if (keep && conn->controller->heldBack()) {
            conn->heldBack = true;
            finishRun();
            break;
        }
    }

    wake();
}

} // namespace synapsys::network
