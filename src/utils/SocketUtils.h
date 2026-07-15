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
#include <iostream>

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
     * @brief Binds a socket to all interfaces on the specified port.
     * @param sock The socket descriptor.
     * @param port The TCP port number to bind.
     * @return true on success, false on failure.
     */
    inline bool bindSocket(SocketType sock, int port) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = INADDR_ANY;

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
     * @brief Closes a socket if it is valid.
     * @param sock The socket descriptor.
     */
    inline void closeSocket(SocketType sock) {
        if (sock >= 0) close(sock);
    }

}