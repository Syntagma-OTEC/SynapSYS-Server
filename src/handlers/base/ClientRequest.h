/** @file ClientRequest.h @brief One request as its handler sees it: who sent it, its body read once, and its answers. */
#pragma once

#include "src/handlers/base/ErrorCode.h"
#include "src/handlers/base/FrameTable.h"
#include "src/services/RateLimiter.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

namespace synapsys::controller {

    /** @brief A request on its way through a handler: answered on its row's response, refusals naming what it echoes. */
    struct ClientRequest {
        explicit ClientRequest(const Request& request);

        model::ServerContext& ctx;
        quint32 magic;     ///< The request's.
        SocketType socket;
        model::Client& client;
        SecureLayer* layer;
        quint32 response;
        const QString& peerIp;
        uint64_t userId;   ///< The signed-in account when the request came; 0 before login.
        const QJsonObject body;  ///< Parsed once; empty for a body that is not an object.
        const bool wellFormed;   ///< Whether the body was a JSON object.

        /** @brief Refuses a request from a connection not signed in (NOT_CONNECTED). @return Whether it is signed in. */
        bool loggedIn();

        /** @brief For a row with no response of its own: its answers from here on go on @p reply. */
        void answersOn(quint32 reply) { response = reply; }

        /** @brief A field every refusal from here on carries, so the client knows which request it was. */
        void echo(const char* key, const QJsonValue& value) { echo_.insert(QLatin1String(key), value); }

        /** @brief The id under @p key, echoed from here on as the request's name. @return 0 for no id. */
        uint64_t named(const char* key);

        /** @brief The text under @p key, echoed from here on as the request's name. */
        QString echoed(const char* key);

        /** @brief Refuses with @p code (or a code a service gave, as given), the echo fields and any @p extra; the echo wins a clash. */
        void fail(ErrorCode code, QJsonObject extra = {}) { fail(text(code), std::move(extra)); }
        void fail(const QString& code, QJsonObject extra = {});
        /** @brief Refuses a request that cannot be read, on status 3 as login and registration answer one. */
        void malformed(ErrorCode code);

        void ok(const QJsonObject& payload);

        /** @brief Spends one of the account's requests of a kind; past the budget, refuses with the wait. */
        bool budget(services::RateLimiter& limiter) { return budget(limiter, QString::number(userId)); }
        bool budget(services::RateLimiter& limiter, const QString& key);

    private:
        ClientRequest(const Request& request, const QJsonDocument& parsed);
        QJsonObject echo_;
    };

}
