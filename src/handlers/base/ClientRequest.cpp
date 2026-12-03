#include "src/handlers/base/ClientRequest.h"
#include "src/handlers/base/HandlerSupport.h"

namespace synapsys::controller {

ClientRequest::ClientRequest(const Request& request)
    : ctx(request.ctx), socket(request.socket), client(request.client), layer(request.layer), response(request.response),
      userId(static_cast<uint64_t>(request.client.user.userId())), body(json::parseObject(request.body)) {}

uint64_t ClientRequest::named(const char* key) {
    const uint64_t id = json::idFrom(body.value(QLatin1String(key)));
    echo(key, QString::number(id));
    return id;
}

bool ClientRequest::loggedIn() { return requireLogin(ctx, socket, layer, response); }

void ClientRequest::fail(const QString& code, QJsonObject extra) {
    QJsonObject refusal = std::move(extra);
    for (auto it = echo_.constBegin(); it != echo_.constEnd(); ++it) refusal.insert(it.key(), it.value());
    refusal.insert(QStringLiteral("error"), code);
    layer->sendSecure(socket, response, 1, refusal);
}

void ClientRequest::ok(const QJsonObject& payload) { layer->sendSecure(socket, response, 0, payload); }

bool ClientRequest::budget(services::RateLimiter& limiter, const QString& key) {
    return requestBudget(limiter, key, socket, layer, response);
}

}
