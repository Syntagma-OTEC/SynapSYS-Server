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
#include "src/model/Role.h"

#include <QString>

using synapsys::model::ServerContext;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @brief Rejects the request unless this socket belongs to a logged-in,
     *        active client.
     *
     * Answers the caller when it fails, so handlers can simply
     * `if (!requireLogin(...)) return;`. A request that has a response the
     * client waits on is answered on that response, so the wait ends; one that
     * has none falls back to MAGIC_ERROR, because a refusal the client never
     * sees would make the request look like it succeeded.
     *
     * Named requireLogin rather than loginCheck, the name it had as a
     * CommandController member: during the decomposition an unqualified
     * loginCheck inside that class would have found the member and hidden
     * this function, so the forwarder would have recursed into itself. The
     * class is gone now, but the name is the clearer of the two and stays.
     *
     * @param ctx The server's shared state and services.
     * @param clientSocket The connection the request arrived on.
     * @param secureLayer That connection's session crypto.
     * @param responseMagic The response this request expects, or 0 for a
     *        request the client does not wait on.
     * @return true if the request may proceed.
     */
    bool requireLogin(ServerContext& ctx, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic = 0);


    /**
     * @brief The user's role as the database currently has it.
     *
     * Every authorisation check must go through here rather than reading
     * Client::user::role(). That field is a snapshot taken at login and copied
     * per connection, so a user demoted mid-session keeps their old powers
     * until they reconnect - which is a privilege-escalation window, not a
     * staleness annoyance.
     *
     * Costs one indexed column read. Authorisation happens on moderation
     * actions and message sends, not in any hot loop, and correctness here is
     * worth more than the query.
     *
     * Fails closed: an unknown, deleted or deactivated user comes back as
     * Role::Member, the lowest privilege, never as their last known role.
     */
    model::Role currentRole(ServerContext& ctx, uint64_t userId);

    /**
     * @brief Writes @p newRole into every live Client record for @p userId.
     *
     * ServerState::clients holds copies made at login (see AuthHandler's
     * push_back), and they drive the roster broadcast - both who is listed with
     * which role, and who counts as an administrator for the unredacted copy.
     * Changing a role in the database does not touch them, so this does.
     *
     * Not a substitute for currentRole(): this keeps the display correct, that
     * one keeps authorisation correct.
     *
     * @return How many live connections were updated. Zero is normal - the
     *         target may simply be offline.
     */
    int syncRoleToLiveClients(ServerContext& ctx, uint64_t userId, const QString& newRole);


    /**
     * @brief Replaces the whole cached User record for every live connection
     *        belonging to @p userId.
     *
     * Same problem as syncRoleToLiveClients and the same reason - the copies in
     * ServerState::clients are what the roster is built from - but for a change
     * the caller already holds a fresh record for. Use this when you have the
     * updated User in hand; use syncRoleToLiveClients when only the role moved
     * and re-reading the row would be wasted work.
     *
     * @return How many live connections were updated.
     */
    int syncUserToLiveClients(ServerContext& ctx, uint64_t userId, const model::User& user);
}
