#include "src/handlers/base/ClientRequest.h"
#include "src/handlers/base/HandlerSupport.h"

namespace synapsys::controller {

ClientRequest::ClientRequest(const Request& request)
    : ClientRequest(request, QJsonDocument::fromJson(QByteArray::fromStdString(request.body))) {}

ClientRequest::ClientRequest(const Request& request, const QJsonDocument& parsed)
    : ctx(request.ctx), socket(request.socket), client(request.client), layer(request.layer), response(request.response),
      peerIp(request.peerIp), userId(static_cast<uint64_t>(request.client.user.userId())), body(parsed.object()),
      wellFormed(parsed.isObject()) {}

uint64_t ClientRequest::named(const char* key) {
    const uint64_t id = json::idFrom(body.value(QLatin1String(key)));
    echo(key, QString::number(id));
    return id;
}

QString ClientRequest::echoed(const char* key) {
    const QString text = body.value(QLatin1String(key)).toString();
    echo(key, text);
    return text;
}

bool ClientRequest::loggedIn() { return requireLogin(ctx, socket, layer, response); }

void ClientRequest::fail(const QString& code, QJsonObject extra) {
    QJsonObject refusal = std::move(extra);
    for (auto it = echo_.constBegin(); it != echo_.constEnd(); ++it) refusal.insert(it.key(), it.value());
    refusal.insert(QStringLiteral("error"), code);
    layer->sendSecure(socket, response, 1, refusal);
}

void ClientRequest::malformed(ErrorCode code) { layer->sendSecure(socket, response, 3, {{"error", text(code)}}); }

void ClientRequest::ok(const QJsonObject& payload) { layer->sendSecure(socket, response, 0, payload); }

bool ClientRequest::budget(services::RateLimiter& limiter, const QString& key) {
    return requestBudget(limiter, key, socket, layer, response);
}

}
