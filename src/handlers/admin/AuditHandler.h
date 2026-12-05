/**
 * @file AuditHandler.h
 * @brief Reading the audit log.
 * @author SashexSRB
 *
 * Nothing in the protocol changes or removes an entry; they expire after AUDIT_LOG_DAYS. A channel hidden from
 * the reader is not named, a deleted one's name is for administrators alone, and a gone account has no name.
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
        using FramesOf::FramesOf;

        /** @brief Sends one page of entries, newest first, filtered as asked; FORBIDDEN without View Audit Log, INVALID_FORMAT for a filter there is not. */
        void handleRequest(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_AUDIT_LOG_REQUEST, MAGIC_AUDIT_LOG_RESPONSE, kAnyBody, Access::LoggedIn, on<&AuditHandler::handleRequest> },
        };
    };

}
