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

using synapsys::controller::ClientConnection;

namespace synapsys::network {

namespace {
    /** @brief What a socket is watched for while it may be read. */
    constexpr uint32_t kReadFlags = EPOLLIN | EPOLLRDHUP;

    /** @brief Events that mean a read is due: data, or the peer ending one way or another. */
    constexpr uint32_t kReadableEvents = EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP;

    /** @brief Events that mean a write is due, or that writing has become pointless. */
    constexpr uint32_t kWritableEvents = EPOLLOUT | EPOLLERR | EPOLLHUP;

    /** @brief Evictions are summarised at most this often. */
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

    // Level-triggered and never disarmed: a missed wakeup would strand every pending adopt and teardown.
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

    // Workers may be mid-handler and call wake() on the way out; draining them
    // makes the sweep below and closing wakeFd_ safe from this thread.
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

    // The loop has gone, so only this thread touches the map. finish() closes each queue,
    // so a broadcast still holding a layer is refused rather than asking a dead loop to write.
    for (auto& [socket, conn] : connections_) {
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
    }
    connections_.clear();

    {
        // Under requestWrite()'s lock, so no queue signals a descriptor being closed here.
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
        // At least once a second, so the idle sweep runs when nothing else happens.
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

            // A copy: a failed re-arm below tears down the map's reference.
            const std::shared_ptr<Connection> conn = it->second;
            const uint32_t got = events[i].events;

            // Writes first, so a peer that has gone is found by the write and the read sees the end.
            if (conn->writeArmed && (got & kWritableEvents))
                conn->writeArmed = conn->outbound->flush();

            // One held back while its peer caught up may go on now.
            if (conn->outputPaused) resumeIfCaughtUp(conn);

            // Read even on RDHUP or ERR: a half-closed peer may have left a whole frame,
            // and recv() returning 0 or -1 is how the connection learns it is over.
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
        // A queue, and its descriptor, outlive the connection while anything holds its
        // layer, so a request naming another queue is stale.
        if (it == connections_.end() || it->second->outbound.get() != queue) continue;
        if (it->second->writeArmed) continue;
        it->second->writeArmed = true;
        updateInterest(it->second);
    }

    // After the writes, so a held-back connection is already watched for room; it may have caught up too.
    for (const auto& [fd, which] : holding) {
        auto it = connections_.find(fd);
        // Gone, or its descriptor already another connection's: nothing to hold.
        if (it == connections_.end() || it->second.get() != which) continue;

        const std::shared_ptr<Connection> conn = it->second;
        conn->outputPaused = true;
        resumeIfCaughtUp(conn);
        updateInterest(conn);
    }

    // Last, so a socket re-armed and closed in one round ends up closed.
    for (SocketType fd : closing)   teardown(fd);
}

void Reactor::adoptNow(SocketType socket, const std::string& peerAddress) {
    // Before this one counts, so it is never its own victim.
    admitPreLogin(peerAddress);

    auto conn = std::make_shared<Connection>();
    conn->socket     = socket;
    conn->address    = peerAddress;
    conn->adoptedAt  = std::chrono::steady_clock::now();
    conn->controller = std::make_unique<ClientConnection>(socket, context_, presence_, peerAddress);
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
    conn->controller = std::make_unique<ClientConnection>(socket, context_, presence_, conn->address);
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
    /** @brief Picks whom to evict in one scope: oldest idle without handshake, then oldest idle, then oldest. A busy one is more likely a real client logging in; a bare one cost its holder nothing. */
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

    // Evicted ones still count toward the total while a worker finishes with them: they hold a
    // slot until gone, and leaving them out would let the crowd grow past the cap.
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

    // At the overall cap, room is made at the address holding the most: a spreader
    // holds the most at each, and a client busy with its own password check goes last there.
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

    // Nothing more is worked on: a queued login would still take its turn at the password check.
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        conn->dropInput = true;
        conn->pending.clear();
    }

    // Summarised: evictions come as fast as sockets open, and a line each would bury the log.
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

    // Nothing runs on it and the loop owns the map, so it may come down at once.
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

        // A peer that stopped taking output is ended by its queue shutting the socket
        // down; the read side sees the end like any hang-up.
        conn->outbound->expireIfStalled(now, loggedIn ? stall : preLoginStall);

        // Usually taken up from flush(); checked here too, so one whose queue emptied otherwise is never left unread.
        if (conn->outputPaused) paused.push_back(conn);

        if (loggedIn || conn->evicted) continue;
        {
            // Not while a worker is on it: that may be a login slow only because the
            // machine is busy. It is judged again once the worker is done, which before
            // login is never long, since every request it may make is small and bounded.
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

    // Requests left, or the rest of an answer, come before anything new is read;
    // the worker asks for reads back when done.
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

        // Not torn down under a worker just handed it; that worker asks when done.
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

    // The descriptor is not closed here: the controller, destroyed below, drops this reference and it closes
    // once no broadcast holds one, so a reissued descriptor is never written to.
    // Safe unchecked: only a worker that has cleared inFlight requests teardown, or this
    // thread does it with nothing running, and the socket is disarmed since its last event.
    conn->controller->finish();

    activeConnections_.fetch_sub(1, std::memory_order_relaxed);

    // Destroyed on a worker: handler cleanup can hit the database (a half-done upload's
    // chunks are deleted), and nothing that waits on I/O may run on this thread. Moved
    // out explicitly, as callers up the stack may still hold the connection.
    std::shared_ptr<ClientConnection> controller(std::move(conn->controller));
    workers_.start(QRunnable::create([controller]() mutable { controller.reset(); }));
}

void Reactor::handleReadable(const std::shared_ptr<Connection>& conn) {
    char buffer[65536];
    // Never blocking: readiness can be spurious, and every connection depends on this thread.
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

    // Not re-armed here: the worker asks for it back once it has handled what was read, so a client
    // cannot outrun its own handler and pile bytes up without bound.
    if (start) schedule(conn);
}

void Reactor::schedule(const std::shared_ptr<Connection>& conn) {
    // TSAN flags this hand-off, but QThreadPool orders it via a futex in uninstrumented
    // libQt6Core. No suppression: every worker stack passes qrunnable.h, so it would hide real races.
    auto held = conn;
    // Not logged in, so maybe about to check a password: the login pool, where such a crowd waits behind itself alone.
    const bool loginPool = !conn->controller->established();
    (loginPool ? loginWorkers_ : workers_).start(QRunnable::create([this, held, loginPool] { runConnection(held, loginPool); }));
}

void Reactor::runConnection(const std::shared_ptr<Connection>& conn, bool loginPool) {
    // On the login pool a password check waits its turn, holding up only logins; on the shared one it soon answers busy.
    const synapsys::auth_detail::HashGate::WaitScope wait(loginPool ? synapsys::auth_detail::HashGate::kWaitSeconds
                                                          : synapsys::auth_detail::HashGate::kMemberWaitSeconds,
                                                          !loginPool);
    // Lock order here: conn->mutex, then the queue's own (pendingBytes()),
    // then requestMutex_. Nothing takes them the other way round.
    const auto finishRun = [this, &conn] {
        conn->inFlight = false;

        // Left ahead of its peer: unread until it catches up (the loop sees it from flush()), and no worker waits.
        const bool closing = conn->closing;
        // A link is never held back: its window bounds its output, and two servers each waiting to be read would stall.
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

            // Resumed after its peer caught up: goes on with what it kept, though nothing new was read.
            const bool resume = std::exchange(conn->heldBack, false);
            if (chunk.isEmpty() && !resume) {
                finishRun();
                break;
            }
        }

        bool keep = false;
        try {
            // Marks this thread as the connection's own, so an answer that ran ahead can hand its rest over.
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
