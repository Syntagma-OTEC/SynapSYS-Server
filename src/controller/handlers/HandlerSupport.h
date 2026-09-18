/**
* @file HandlerSupport.h
 * @brief Guards shared by every command handler.
 * @author SashexSRB
 *
 * These were private members of CommandController. As its request clusters
 * move out into handlers/, the ones they all share become free functions
 * taking ServerContext explicitly, rather than a base class nobody would
 * otherwise need to inherit.
 */

#pragma once

#include "../../model/ServerContext.h"

using synapsys::model::ServerContext;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @brief Rejects the request unless this socket belongs to a logged-in,
     *        active client.
     *
     * Sends MAGIC_ERROR / NOT_CONNECTED to the caller when it fails, so
     * handlers can simply `if (!requireLogin(...)) return;`.
     *
     * Named requireLogin rather than loginCheck, the name it had as a
     * CommandController member: during the decomposition an unqualified
     * loginCheck inside that class would have found the member and hidden
     * this function, so the forwarder would have recursed into itself. The
     * class is gone now, but the name is the clearer of the two and stays.
     *
     * @return true if the request may proceed.
     */
    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer);

}
