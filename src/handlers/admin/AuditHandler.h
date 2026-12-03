/**
 * @file AuditHandler.h
 * @brief Reading the audit log.
 * @author SashexSRB
 *
 * The log is written where things happen (see recordAudit()) and only read
 * here, by whoever holds View Audit Log. Nothing in the protocol changes or
 * removes an entry; they expire after AUDIT_LOG_DAYS.
 *
 * What a reader is told follows what they may see: a channel or category
 * hidden from them is named as neither, and what changed in it is left out.
 * The name a deleted one had is for administrators alone, since nobody can
 * now tell who could once see it. People are named as they are called now,
 * looked up at read time; an account that is gone has no name at all.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Answers MAGIC_AUDIT_LOG_REQUEST. */
    class AuditHandler : public FramesOf<AuditHandler> {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        using FramesOf::FramesOf;

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_AUDIT_LOG_REQUEST, MAGIC_AUDIT_LOG_RESPONSE, kAnyBody, Access::LoggedIn },
        };

        /**
         * @brief Sends one page of entries, newest first, filtered as asked.
         *
         * Answers on MAGIC_AUDIT_LOG_RESPONSE with FORBIDDEN without View
         * Audit Log, and INVALID_FORMAT for a filter that is not one there is.
         */
        void handleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);
    };

}
