#include "Reactor.h"

#include "../utils/SocketUtils.h"

#include <QDebug>

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

using synapsys::controller::ClientController;
using synapsys::model::SocketType;

namespace synapsys::network {

namespace {
    /** @brief What a socket is watched for: one read, then silence until re-armed. */
    constexpr uint32_t kWatchFlags = EPOLLIN | EPOLLRDHUP | EPOLLONESHOT;
}

Reactor::Reactor(model::ServerContext& context,
                 controller::PresenceController* presence,
                 QThreadPool& workers,
                 std::atomic<int>& activeConnections)
    : context_(context), presence_(presence), workers_(workers),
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
    workers_.waitForDone();

    // The loop has gone, so this thread is now the only one touching the map.
    for (auto& [socket, conn] : connections_) {
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
    }
    connections_.clear();

    if (wakeFd_ >= 0)  { ::close(wakeFd_);  wakeFd_  = -1; }
    if (epollFd_ >= 0) { ::close(epollFd_); epollFd_ = -1; }
}

void Reactor::adopt(SocketType socket, const std::string& peerAddress) {
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        toAdopt_.emplace_back(socket, peerAddress);
    }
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

            // Read even on RDHUP or ERR. A peer that closed its write side may
            // still have left a whole frame in the buffer, and recv() reporting
            // 0 or -1 is how the connection learns it is over anyway.
            handleReadable(it->second);
        }
    }
}

void Reactor::drainRequests() {
    std::vector<std::pair<SocketType, std::string>> adopting;
    std::vector<SocketType> rearming, closing;
    {
        std::lock_guard<std::mutex> lock(requestMutex_);
        adopting.swap(toAdopt_);
        rearming.swap(toRearm_);
        closing.swap(toClose_);
    }

    for (const auto& [fd, address] : adopting)  adoptNow(fd, address);
    for (SocketType fd : rearming)  rearm(fd);

    // Last, so a socket that was re-armed and then closed in the same round
    // ends up closed rather than watched.
    for (SocketType fd : closing)   teardown(fd);
}

void Reactor::adoptNow(SocketType socket, const std::string& peerAddress) {
    auto conn = std::make_shared<Connection>();
    conn->socket     = socket;
    conn->adoptedAt  = std::chrono::steady_clock::now();
    conn->controller = std::make_unique<ClientController>(socket, context_, presence_, peerAddress);
    conn->controller->begin();

    epoll_event ev{};
    ev.events  = kWatchFlags;
    ev.data.fd = socket;

    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, socket, &ev) != 0) {
        qWarning() << "Reactor: could not watch socket" << socket << ":" << strerror(errno);
        conn->controller->finish();
        activeConnections_.fetch_sub(1, std::memory_order_relaxed);
        return;
    }

    connections_.emplace(socket, std::move(conn));
}

void Reactor::sweepIdle() {
    const auto now = std::chrono::steady_clock::now();
    if (now - lastSweep_ < std::chrono::seconds(1)) return;
    lastSweep_ = now;

    std::vector<SocketType> expired;
    for (auto& [socket, conn] : connections_) {
        if (conn->controller->loggedIn()) continue;
        if (now - conn->adoptedAt < std::chrono::seconds(preLoginTimeoutSecs_)) continue;

        std::lock_guard<std::mutex> lock(conn->mutex);
        if (conn->inFlight) {
            // A worker is on it: it asks for the close itself when it is done.
            conn->closing = true;
            continue;
        }
        // Disarmed since its last event and nobody running on it, so this
        // thread may take it down directly, after the walk.
        expired.push_back(socket);
    }

    for (SocketType socket : expired) {
        qWarning() << "Dropping socket" << socket << "- no login within" << preLoginTimeoutSecs_ << "seconds";
        teardown(socket);
    }
}

void Reactor::rearm(SocketType socket) {
    auto it = connections_.find(socket);
    if (it == connections_.end()) return;

    epoll_event ev{};
    ev.events  = kWatchFlags;
    ev.data.fd = socket;

    if (epoll_ctl(epollFd_, EPOLL_CTL_MOD, socket, &ev) != 0) {
        qWarning() << "Reactor: could not re-arm socket" << socket << ":" << strerror(errno);
        teardown(socket);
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
    // worker that has already put inFlight back to false, and the socket has
    // been disarmed since its last event, so nothing is running on it.
    conn->controller->finish();

    activeConnections_.fetch_sub(1, std::memory_order_relaxed);
}

void Reactor::handleReadable(const std::shared_ptr<Connection>& conn) {
    char buffer[65536];
    // Never blocking: a readiness report can be spurious, and this is the
    // one thread every connection depends on.
    const int got = ::recv(conn->socket, buffer, sizeof(buffer), MSG_DONTWAIT);

    bool schedule = false;
    {
        std::lock_guard<std::mutex> lock(conn->mutex);

        if (got > 0) {
            conn->pending.append(buffer, got);
        } else if (got == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            conn->closing = true;
        }

        if (!conn->inFlight) {
            conn->inFlight = true;
            schedule = true;
        }
    }

    // Deliberately not re-armed here. EPOLLONESHOT has disarmed the socket and
    // the worker asks for it back once it has caught up, so a client cannot
    // outrun its own handler and pile bytes up without bound.
    // TSAN flags this hand-off. QThreadPool does order it. The lock is a futex
    // inside an uninstrumented libQt6Core, which TSAN cannot see. Do not add a
    // suppression - every worker stack passes through qrunnable.h, so it would
    // hide real races too.
    if (schedule) {
        auto held = conn;
        workers_.start(QRunnable::create([this, held] { runConnection(held); }));
    }
}

void Reactor::runConnection(const std::shared_ptr<Connection>& conn) {
    for (;;) {
        QByteArray chunk;
        bool closing = false;

        {
            std::lock_guard<std::mutex> lock(conn->mutex);
            chunk.swap(conn->pending);
            closing = conn->closing;

            if (chunk.isEmpty()) {
                conn->inFlight = false;

                std::lock_guard<std::mutex> requestLock(requestMutex_);
                (closing ? toClose_ : toRearm_).push_back(conn->socket);
                break;
            }
        }

        bool keep = false;
        try {
            keep = conn->controller->onBytes(chunk.constData(), static_cast<int>(chunk.size()));
        } catch (const std::exception& e) {
            qWarning() << "Connection on socket" << conn->socket << "failed:" << e.what();
        } catch (...) {
            qWarning() << "Connection on socket" << conn->socket << "failed with a non-standard exception";
        }

        if (!keep) {
            std::lock_guard<std::mutex> lock(conn->mutex);
            conn->closing = true;
        }
    }

    wake();
}

} // namespace synapsys::network
