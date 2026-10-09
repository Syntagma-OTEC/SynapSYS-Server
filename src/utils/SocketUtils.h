/**
 * @file SocketUtils.h
 * @brief Utility functions for creating, configuring, and managing sockets.
 * @author SashexSRB
 */

#pragma once
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <iostream>
#include <string>

/** @brief Type alias for socket descriptors. */
using SocketType = int;

/**
 * @namespace SocketUtils
 * @brief Collection of helper functions for socket operations.
 */
namespace SocketUtils {

    /**
     * @brief Creates a TCP socket.
     * @return SocketType The file descriptor of the created socket, or -1 on error.
     */
    inline SocketType createSocket() {
        SocketType sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock == -1) {
            std::cerr << "Error creating socket!\n";
        }
        return sock;
    }

    /**
     * @brief Sets SO_REUSEADDR on a socket.
     * @param sock The socket descriptor.
     * @return true on success, false on failure.
     */
    inline bool setReuseAddr(SocketType sock) {
        int opt = 1;
        if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
            std::cerr << "setsockopt(SO_REUSEADDR) failed\n";
            return false;
        }
        return true;
    }

    /**
     * @brief Binds a socket to the specified port, on one address or on all of them.
     * @param sock The socket descriptor.
     * @param port The TCP port number to bind.
     * @param address An IPv4 address to listen on only, such as 127.0.0.1
     *        behind a proxy; empty for every interface.
     * @return true on success, false on failure, a malformed address included.
     */
    inline bool bindSocket(SocketType sock, int port, const std::string& address = {}) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = INADDR_ANY;
        if (!address.empty() && inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1) {
            std::cerr << "BIND_ADDRESS is not an IPv4 address: " << address << "\n";
            return false;
        }

        if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == -1) {
            std::cerr << "Error binding socket!\n";
            return false;
        }
        return true;
    }

    /**
     * @brief Puts the socket into listening mode.
     * @param sock The socket descriptor.
     * @param backlog Maximum number of pending connections (default SOMAXCONN).
     * @return true on success, false on failure.
     */
    inline bool listenSocket(SocketType sock, int backlog = SOMAXCONN) {
        if (listen(sock, backlog) == -1) {
            std::cerr << "Can't listen!\n";
            return false;
        }
        return true;
    }

    /**
     * @brief Settings every accepted socket gets.
     *
     * Keepalive, so a peer that vanished without a FIN is noticed by the
     * kernel within a couple of minutes instead of holding its slot until
     * something is sent to it. No Nagle: every frame is written whole in one
     * send, and a small one (a typing notice, a reaction) must not wait for
     * the peer's delayed acknowledgement. And a bounded send buffer, so a
     * peer that stops reading fills it quickly and is dropped by the send
     * path's stall budget, rather than absorbing megabytes first.
     *
     * @param sock The accepted socket.
     * @param sendBufferBytes Size to ask the kernel for; 0 leaves its default.
     */
    inline void tuneAcceptedSocket(SocketType sock, int sendBufferBytes) {
        int on = 1;
        setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));

#ifdef TCP_KEEPIDLE
        int idle = 60, interval = 15, count = 4;
        setsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
        setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
        setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
#endif

        if (sendBufferBytes > 0)
            setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sendBufferBytes, sizeof(sendBufferBytes));
    }

    /**
     * @brief The peer's address as text, for rate limiting and the per-address cap.
     * @param addr What accept() filled in.
     * @return Dotted quad, or "unknown".
     */
    inline std::string peerAddressText(const sockaddr_in& addr) {
        char buf[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &addr.sin_addr, buf, sizeof(buf))) return "unknown";
        return buf;
    }

    /**
     * @brief Closes a socket if it is valid.
     * @param sock The socket descriptor.
     */
    inline void closeSocket(SocketType sock) {
        if (sock >= 0) close(sock);
    }

}