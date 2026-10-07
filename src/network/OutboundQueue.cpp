#include "OutboundQueue.h"

#include "SecureProtocol.h"
#include "SocketCompat.h"

#include <QDebug>

#include <algorithm>

using namespace std::chrono;

namespace synapsys::network {

namespace {
    /** @brief Why a queue ends when a write fails outright. Not worth a warning: peers leave. */
    constexpr char kPeerGone[] = "the peer has gone";
}

OutboundQueue::OutboundQueue(std::shared_ptr<model::SocketHandle> handle, WantWrite wantWrite)
    : handle_(std::move(handle)), wantWrite_(std::move(wantWrite)) {}

bool OutboundQueue::enqueue(quint32 /*magic*/, QByteArray&& frame) {
    bool notify = false;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ok = pushLocked(std::move(frame), notify);
    }

    // Outside the lock: the reactor takes its own, and a sender holding this
    // one while it waits for that would be a lock order nobody else follows.
    if (notify && wantWrite_) wantWrite_(this);
    return ok;
}

bool OutboundQueue::enqueueRaw(QByteArray&& bytes) {
    return enqueue(0, std::move(bytes));
}

bool OutboundQueue::pushLocked(QByteArray&& bytes, bool& notify) {
    if (closed_) return false;
    if (bytes.isEmpty()) return true;

    // Measured before this frame rather than after it, so a single answer
    // larger than the cap, such as an avatar batch, still reaches a peer
    // that is keeping up. What it bounds is a peer falling behind, and one
    // over the cap with more on the way has.
    if (pending_ >= capBytes()) {
        failLocked("its peer is too far behind");
        return false;
    }

    const auto now = steady_clock::now();
    if (pending_ == 0) {
        // The stall clock starts when output starts waiting, not when the
        // connection last had any.
        lastProgress_ = now;
        headSince_    = now;
        headOffset_   = 0;
    }
    pending_ += static_cast<std::size_t>(bytes.size());
    frames_.push_back(std::move(bytes));

    // Straight out when nothing was waiting ahead of it, which is nearly
    // always: most frames to most peers never wait at all. Behind a backlog it
    // waits its turn, and the reactor writes it when there is room.
    if (frames_.size() == 1 && writeLocked() == WriteResult::Failed) {
        failLocked(kPeerGone);
        return false;
    }

    if (pending_ > 0 && !armed_) {
        armed_ = true;
        notify = true;
    }
    return true;
}

OutboundQueue::WriteResult OutboundQueue::writeLocked() {
    const SocketType fd = handle_ ? handle_->fd : -1;
    if (fd < 0) return WriteResult::Failed;

    while (!frames_.empty()) {
        const QByteArray& head = frames_.front();
        const long sent = platformSend(fd, head.constData() + headOffset_,
                                       static_cast<std::size_t>(head.size()) - headOffset_);
        if (sent > 0) {
            headOffset_ += static_cast<std::size_t>(sent);
            pending_    -= static_cast<std::size_t>(sent);
            lastProgress_ = steady_clock::now();
            if (headOffset_ == static_cast<std::size_t>(head.size())) {
                frames_.pop_front();
                headOffset_ = 0;
                headSince_  = lastProgress_;
            }
            continue;
        }

        if (sent < 0 && sendInterrupted()) continue;
        if (sent < 0 && sendTimedOut()) return WriteResult::Blocked;
        return WriteResult::Failed;
    }
    return WriteResult::Drained;
}

bool OutboundQueue::settle(quint32 magic) {
    if (owner_ == this) {
        // Before login the cap alone is enough: nothing a connection may ask
        // for then is large, and its handler must never wait on it.
        if (!loggedIn_.load(std::memory_order_relaxed)) return !closedNow();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return false;
            if (pending_ <= kOwnerAheadBytes) return true;
        }

        return waitUntilAtMost(kOwnerAheadBytes, seconds(SecureLayer::kSendDeadlineSeconds),
                               SecureLayer::sendStallSeconds(), true);
    }

    // The one frame its senders follow with a shutdown: a kick, a ban, an
    // account deleted elsewhere. Given a moment to leave, so the client can
    // say why it was disconnected, but not long enough to matter if it will
    // not be read.
    if (magic == MAGIC_ERROR)
        return waitUntilAtMost(0, milliseconds(kFinalFlushMs), kFinalFlushMs / 1000 + 1, false);

    return !closedNow();
}

bool OutboundQueue::waitUntilAtMost(std::size_t atMost, milliseconds budget, int stallSeconds,
                                    bool failOnTimeout) {
    const auto deadline = steady_clock::now() + budget;
    const SocketType fd = handle_ ? handle_->fd : -1;

    for (;;) {
        steady_clock::time_point stallAt;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return false;
            if (pending_ <= atMost) return true;
            if (writeLocked() == WriteResult::Failed) {
                failLocked(kPeerGone);
                return false;
            }
            if (pending_ <= atMost) return true;
            stallAt = lastProgress_ + seconds(stallSeconds);
        }

        const auto now = steady_clock::now();
        const auto until = std::min(deadline, stallAt);
        if (now >= until) {
            if (!failOnTimeout) return true;
            fail("its peer is not reading");
            return false;
        }

        // Without the lock, so the reactor and other senders carry on. A wait
        // that ends early is simply checked again above.
        waitWritable(fd, static_cast<int>(std::min<milliseconds::rep>(
            duration_cast<milliseconds>(until - now).count() + 1, 1000)));
    }
}

bool OutboundQueue::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
        armed_ = false;
        return false;
    }

    switch (writeLocked()) {
        case WriteResult::Blocked:
            return true;
        case WriteResult::Failed:
            failLocked(kPeerGone);
            break;
        case WriteResult::Drained:
            break;
    }

    armed_ = false;
    return false;
}

bool OutboundQueue::expireIfStalled(steady_clock::time_point now, int stallSeconds) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || pending_ == 0) return false;

    if (now - lastProgress_ >= seconds(stallSeconds)) {
        failLocked("its peer is not reading");
        return true;
    }

    // A peer taking a byte now and then keeps the stall clock from running
    // out; this is what stops it holding one frame open indefinitely.
    if (now - headSince_ >= seconds(SecureLayer::kSendDeadlineSeconds)) {
        failLocked("one frame took longer than the frame budget");
        return true;
    }
    return false;
}

void OutboundQueue::fail(const char* why) {
    std::lock_guard<std::mutex> lock(mutex_);
    failLocked(why);
}

void OutboundQueue::failLocked(const char* why) {
    if (closed_) return;
    closed_ = true;

    const SocketType fd = handle_ ? handle_->fd : -1;
    if (why == kPeerGone) {
        qDebug() << "Send to socket" << fd << "failed (recipient likely disconnected)";
    } else {
        qWarning().nospace() << "Dropping socket " << fd << ": " << why << ", with "
                             << pending_ << " bytes still waiting";
    }

    frames_.clear();
    pending_ = 0;
    headOffset_ = 0;

    // Both halves, so the reactor's read of this socket sees the end and the
    // connection is torn down the usual way, from the reactor's own thread.
    // A frame left half-written cannot be finished or taken back on a stream,
    // so there is nothing to keep the connection open for.
    if (fd >= 0) shutdownBoth(fd);
}

void OutboundQueue::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    closed_ = true;
    frames_.clear();
    pending_ = 0;
    headOffset_ = 0;
}

std::size_t OutboundQueue::pendingBytes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return pending_;
}

bool OutboundQueue::closedNow() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return closed_;
}

} // namespace synapsys::network
