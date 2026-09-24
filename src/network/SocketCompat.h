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

    /**
     * @brief One send(), with the length type each platform wants.
     * @param sock Socket to write to.
     * @param data Bytes to write.
     * @param length How many of them.
     * @return What send() returned: bytes written, or negative on failure.
     */
    inline long platformSend(SocketType sock, const char* data, size_t length) {
#ifdef _WIN32
        return ::send(sock, data, static_cast<int>(length), kSendFlags);
#else
        return ::send(sock, data, length, kSendFlags);
#endif
    }

    /**
     * @brief Whether the last send() failed only because it timed out.
     * @return true if the peer simply is not reading.
     */
    inline bool sendTimedOut() {
#ifdef _WIN32
        return WSAGetLastError() == WSAETIMEDOUT;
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
     * @brief Bounds how long a single write to @p sock may block.
     *
     * Call once per connection, before anything is written. Without it a peer
     * that stops reading blocks send() forever.
     *
     * @param sock Socket to configure.
     * @param seconds How long a single write may block.
     * @return false if the option could not be set.
     */
    inline bool setSendTimeout(SocketType sock, int seconds) {
#ifdef _WIN32
        DWORD ms = static_cast<DWORD>(seconds) * 1000;
        return ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO,
                            reinterpret_cast<const char*>(&ms), sizeof(ms)) == 0;
#else
        timeval tv{};
        tv.tv_sec = seconds;
        tv.tv_usec = 0;
        return ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
#endif
    }

    /** @brief How long a single write may block before it is abandoned. */
    inline constexpr int kSendTimeoutSeconds = 20;

}
