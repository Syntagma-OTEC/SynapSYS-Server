/**
 * @file SocketCompat.h
 * @brief The platform differences SecureLayer would otherwise have to carry.
 * @author SashexSRB
 *
 * Kept byte-identical between the server and the client, like SecureProtocol.h,
 * so SecureLayer.h can be too. Everything that differs between Windows and
 * POSIX lives here and nowhere else.
 *
 * The server builds only for POSIX today, so its Windows branches are dead
 * code there. They stay anyway: one shared file with an unused branch is
 * cheaper to maintain than two files that drift.
 */

#pragma once

#ifdef _WIN32
#include <winsock2.h>
#else
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <cerrno>

namespace synapsys::network {

    /** @brief Socket descriptor type. */
#ifdef _WIN32
    using SocketType = SOCKET;
#else
    using SocketType = int;
#endif

    /**
     * @brief Flags every send() uses.
     *
     * MSG_NOSIGNAL keeps a write to an already-closed peer from raising
     * SIGPIPE and killing the process. Windows never raises it.
     */
#ifdef _WIN32
    inline constexpr int kSendFlags = 0;
#else
    inline constexpr int kSendFlags = MSG_NOSIGNAL;
#endif

    /** @brief How long one write may block on Windows before it gives up. */
    inline constexpr int kSendTimeoutSeconds = 20;

    /**
     * @brief One send() that never waits for room.
     *
     * MSG_DONTWAIT makes the attempt non-blocking without touching the
     * socket's own mode, which matters because the reactor thread is reading
     * the same descriptor and expects its recv() to keep blocking. Windows has
     * no such flag, so there @ref prepareSend bounds the wait instead.
     *
     * @param sock Socket to write to.
     * @param data Bytes to write.
     * @param length How many of them.
     * @return What send() returned: bytes written, or negative on failure.
     */
    inline long platformSend(SocketType sock, const char* data, size_t length) {
#ifdef _WIN32
        return ::send(sock, data, static_cast<int>(length), kSendFlags);
#else
        return ::send(sock, data, length, kSendFlags | MSG_DONTWAIT);
#endif
    }

    /**
     * @brief Waits until @p sock has room, or the wait runs out.
     * @param sock Socket to wait on.
     * @param milliseconds How long to wait at most.
     * @return false on timeout or error; true if a send is worth attempting.
     */
    inline bool waitWritable(SocketType sock, int milliseconds) {
#ifdef _WIN32
        WSAPOLLFD p{};
        p.fd     = sock;
        p.events = POLLWRNORM;
        return ::WSAPoll(&p, 1, milliseconds) > 0;
#else
        pollfd p{};
        p.fd     = sock;
        p.events = POLLOUT;
        const int ready = ::poll(&p, 1, milliseconds);
        // EINTR counts as writable so the caller re-checks its own deadline
        // rather than restarting this wait with a fresh full timeout.
        return ready > 0 || (ready < 0 && errno == EINTR);
#endif
    }

    /**
     * @brief Closes the writing half of @p sock, leaving reads alone.
     * @param sock Socket to half-close.
     */
    inline void shutdownWrite(SocketType sock) {
#ifdef _WIN32
        ::shutdown(sock, SD_SEND);
#else
        ::shutdown(sock, SHUT_WR);
#endif
    }

    /**
     * @brief Shuts both halves down, so whoever reads the socket sees it end.
     *
     * For a peer that has stopped taking what is sent to it: closing only the
     * write side would leave it able to keep the connection, and its slot,
     * for as long as it liked.
     *
     * @param sock The socket.
     */
    inline void shutdownBoth(SocketType sock) {
#ifdef _WIN32
        ::shutdown(sock, SD_BOTH);
#else
        ::shutdown(sock, SHUT_RDWR);
#endif
    }

    /**
     * @brief Whether the last send() failed only because it timed out.
     *
     * On Windows a socket Qt has made non-blocking says WSAEWOULDBLOCK
     * where a blocking one would have waited: no room yet, not an error.
     *
     * @return true if the peer simply is not reading.
     */
    inline bool sendTimedOut() {
#ifdef _WIN32
        const int error = WSAGetLastError();
        return error == WSAETIMEDOUT || error == WSAEWOULDBLOCK;
#else
        return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
    }

    /**
     * @brief Whether the last send() was interrupted and should be retried.
     * @return true on EINTR; never true on Windows.
     */
    inline bool sendInterrupted() {
#ifdef _WIN32
        return false;
#else
        return errno == EINTR;
#endif
    }

    /**
     * @brief Bounds how long one send() to @p sock may block.
     *
     * Nothing to do on POSIX, where @ref platformSend never blocks. On Windows
     * there is no MSG_DONTWAIT, so SO_SNDTIMEO is what stops a single write
     * waiting forever on a peer that has stopped reading. Cheap enough to do
     * per frame, which is why it is here rather than at a connection setup
     * site someone can forget.
     *
     * @param sock Socket to configure.
     */
    inline void prepareSend(SocketType sock) {
#ifdef _WIN32
        DWORD ms = static_cast<DWORD>(kSendTimeoutSeconds) * 1000;
        ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO,
                     reinterpret_cast<const char*>(&ms), sizeof(ms));
#else
        (void)sock;
#endif
    }
}
