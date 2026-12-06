/**
 * @file SocketCompat.h
 * @brief The platform differences SecureLayer would otherwise have to carry.
 * Byte-identical in server and client, so SecureLayer.h can be too. All Windows/POSIX
 * differences live here; the Windows branches are unused on the POSIX-only server.
 * @author SashexSRB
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

    /** @brief Flags every send() uses: MSG_NOSIGNAL stops a write to a closed peer raising SIGPIPE (Windows never does). */
#ifdef _WIN32
    inline constexpr int kSendFlags = 0;
#else
    inline constexpr int kSendFlags = MSG_NOSIGNAL;
#endif

    /** @brief How long one write may block on Windows before it gives up. */
    inline constexpr int kSendTimeoutSeconds = 20;

    /**
     * @brief One send() that never waits for room.
     * MSG_DONTWAIT leaves the socket's mode alone: the reactor thread reads the same descriptor
     * and expects recv() to keep blocking. Windows lacks the flag, so @ref prepareSend bounds the wait.
     */
    inline long platformSend(SocketType sock, const char* data, size_t length) {
#ifdef _WIN32
        return ::send(sock, data, static_cast<int>(length), kSendFlags);
#else
        return ::send(sock, data, length, kSendFlags | MSG_DONTWAIT);
#endif
    }

    /** @brief Waits until @p sock has room, or the wait runs out. @return false on timeout or error. */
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
        // EINTR counts as writable so the caller re-checks its deadline instead of a fresh full wait.
        return ready > 0 || (ready < 0 && errno == EINTR);
#endif
    }

    /** @brief Closes the writing half of @p sock, leaving reads alone. */
    inline void shutdownWrite(SocketType sock) {
#ifdef _WIN32
        ::shutdown(sock, SD_SEND);
#else
        ::shutdown(sock, SHUT_WR);
#endif
    }

    /**
     * @brief Shuts both halves down, so whoever reads the socket sees it end.
     * For a peer that stopped reading: closing only the write side would let it keep the connection, and its slot.
     */
    inline void shutdownBoth(SocketType sock) {
#ifdef _WIN32
        ::shutdown(sock, SD_BOTH);
#else
        ::shutdown(sock, SHUT_RDWR);
#endif
    }

    /**
     * @brief Whether the last send() failed only for want of room (EAGAIN, or a Windows timeout), not an error.
     * On Windows a socket Qt made non-blocking says WSAEWOULDBLOCK for "no room yet", not an error.
     */
    inline bool sendTimedOut() {
#ifdef _WIN32
        const int error = WSAGetLastError();
        return error == WSAETIMEDOUT || error == WSAEWOULDBLOCK;
#else
        return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
    }

    /** @brief Whether the last send() was interrupted and should be retried. @return true on EINTR; never on Windows. */
    inline bool sendInterrupted() {
#ifdef _WIN32
        return false;
#else
        return errno == EINTR;
#endif
    }

    /**
     * @brief Bounds how long one send() to @p sock may block.
     * No-op on POSIX, where @ref platformSend never blocks. On Windows SO_SNDTIMEO stops a write waiting
     * forever on a peer that stopped reading; set per frame so no connection setup site can forget it.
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
