#include "src/network/OutboundQueue.h"

#include "src/shared/SecureProtocol.h"
#include "src/shared/SocketCompat.h"

#include <QDebug>

#include <algorithm>
#include <utility>

using namespace std::chrono;

namespace synapsys::network {

namespace {
    const char* textOf(OutboundQueue::FailReason why) {
        switch (why) {
            case OutboundQueue::FailReason::PeerGone:     return "the peer has gone";
            case OutboundQueue::FailReason::FarBehind:    return "its peer is too far behind";
            case OutboundQueue::FailReason::NotReading:   return "its peer is not reading";
            case OutboundQueue::FailReason::NoticeLate:   return "its last notice was not taken in time";
            case OutboundQueue::FailReason::FrameTooSlow: return "one frame took longer than the frame budget";
        }
        return "";
    }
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
    // An ending connection's last notice is the last thing it is sent.
    if (closed_ || ending_) return false;
    if (bytes.isEmpty()) return true;

    // Measured before this frame rather than after it, so a single answer
    // larger than the cap, such as an avatar batch, still reaches a peer
    // that is keeping up. What it bounds is a peer falling behind, and one
    // over the cap with more on the way has.
    if (pending_ >= capBytes()) {
        failLocked(FailReason::FarBehind);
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
        failLocked(FailReason::PeerGone);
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
    // The connection's own handler never waits for its peer: a peer that
    // stops reading would hold a shared worker for the whole stall budget.
    // Once it is ahead, the reactor stops reading it and the controller stops
    // handling it until this queue drains, which bounds what it can cost.
    // Nor does anyone else: a connection ended from elsewhere gets its last
    // notice through endAfterFlush(), and whoever ended it goes on at once.
    (void)magic;
    return !closedNow();
}

void OutboundQueue::endAfterFlush(milliseconds budget) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || ending_) return;

    ending_ = true;
    endBy_ = steady_clock::now() + budget;

    // Usually it has all left already, and the socket is shut now. If not,
    // the reactor is already watching for room, and shuts it from flush().
    endIfDoneLocked();
}

bool OutboundQueue::ending() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ending_;
}

void OutboundQueue::endIfDoneLocked() {
    if (!ending_ || closed_ || pending_ != 0) return;
    closed_ = true;
    later_ = nullptr;

    // As failLocked() does: the reactor's read sees the end and tears the
    // connection down the usual way, from its own thread.
    const SocketType fd = handle_ ? handle_->fd : -1;
    if (fd >= 0) shutdownBoth(fd);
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
                failLocked(FailReason::PeerGone);
                return false;
            }
            if (pending_ <= atMost) return true;
            stallAt = lastProgress_ + seconds(stallSeconds);
        }

        const auto now = steady_clock::now();
        const auto until = std::min(deadline, stallAt);
        if (now >= until) {
            if (!failOnTimeout) return true;
            fail(FailReason::NotReading);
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
            failLocked(FailReason::PeerGone);
            break;
        case WriteResult::Drained:
            endIfDoneLocked();
            break;
    }

    armed_ = false;
    return false;
}

bool OutboundQueue::expireIfStalled(steady_clock::time_point now, int stallSeconds) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || pending_ == 0) return false;

    // Its last notice had its chance.
    if (ending_ && now >= endBy_) {
        failLocked(FailReason::NoticeLate);
        return true;
    }

    if (now - lastProgress_ >= seconds(stallSeconds)) {
        failLocked(FailReason::NotReading);
        return true;
    }

    // A peer taking a byte now and then keeps the stall clock from running
    // out; this is what stops it holding one frame open indefinitely.
    if (now - headSince_ >= seconds(SecureLayer::kSendDeadlineSeconds)) {
        failLocked(FailReason::FrameTooSlow);
        return true;
    }
    return false;
}

void OutboundQueue::fail(FailReason why) {
    std::lock_guard<std::mutex> lock(mutex_);
    failLocked(why);
}

void OutboundQueue::failLocked(FailReason why) {
    if (closed_) return;
    closed_ = true;

    const SocketType fd = handle_ ? handle_->fd : -1;
    if (why == FailReason::PeerGone) {
        qDebug() << "Send to socket" << fd << "failed (recipient likely disconnected)";
    } else {
        qWarning().nospace() << "Dropping socket " << fd << ": " << textOf(why) << ", with "
                             << pending_ << " bytes still waiting";
    }

    frames_.clear();
    pending_ = 0;
    headOffset_ = 0;
    later_ = nullptr;

    // Both halves, so the reactor's read of this socket sees the end and the
    // connection is torn down the usual way, from the reactor's own thread.
    // A frame left half-written cannot be finished or taken back on a stream,
    // so there is nothing to keep the connection open for.
    if (fd >= 0) shutdownBoth(fd);
}

void OutboundQueue::close() {
    Later dropped;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        frames_.clear();
        pending_ = 0;
        headOffset_ = 0;

        // Destroyed outside the lock: what it holds is the answer's, not the queue's.
        dropped = std::move(later_);
    }
}

bool OutboundQueue::finishLaterIfAhead(Later rest) {
    OutboundQueue* const queue = owner_;
    if (!queue || !rest) return false;

    Later dropped;
    {
        std::lock_guard<std::mutex> lock(queue->mutex_);

        // Over already: nothing more of the answer can reach anyone.
        if (queue->closed_) {
            dropped = std::move(rest);
            return true;
        }
        if (queue->pending_ <= kOwnerAheadBytes) return false;

        // One answer is handled at a time, and the controller runs what is
        // here before anything else, so there is never a second one to keep.
        dropped = std::move(queue->later_);
        queue->later_ = std::move(rest);
    }
    return true;
}

OutboundQueue::Later OutboundQueue::takeLater() {
    std::lock_guard<std::mutex> lock(mutex_);
    return std::exchange(later_, Later());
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
