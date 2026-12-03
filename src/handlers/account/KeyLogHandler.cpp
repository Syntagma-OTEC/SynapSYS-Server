#include "src/handlers/account/KeyLogHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/integrity/KeyLog.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <cmath>
#include <optional>

namespace synapsys::controller {

namespace {
    /** @brief Largest size a JSON number carries exactly. */
    constexpr double kLargestExact = 9007199254740991.0;

    /** @brief A tree size as a request names it: a JSON integer from 1; nullopt for anything else. */
    std::optional<uint64_t> sizeIn(const QJsonValue& v) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d < 1.0 || d > kLargestExact || std::floor(d) != d) return std::nullopt;
        return static_cast<uint64_t>(d);
    }

    /** @brief The account's one budget for both frames: the queries' refilling one, under a key of its own. */
    QString budgetKey(Client& client) {
        return QStringLiteral("keylog:") + QString::number(client.user.userId());
    }
}

KeyLogHandler::KeyLogHandler(ServerContext& context)
    : ctx(context) {}

void KeyLogHandler::handleHead(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_KEYLOG_HEAD_RESPONSE)) return;
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], budgetKey(client), clientSocket, secureLayer, MAGIC_KEYLOG_HEAD_RESPONSE)) return;

    // Nothing to ask: an empty object, and nothing else.
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (!doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    const services::KeyLog::Head head = ctx.keyLog ? ctx.keyLog->latestHead() : services::KeyLog::Head{};
    if (head.size == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 1, {{"error", "NO_HEAD"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_HEAD_RESPONSE, 0, {{"status", "success"}, {"sth", head.toJson()}});
}

void KeyLogHandler::handleConsistency(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_KEYLOG_CONSISTENCY_RESPONSE)) return;
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], budgetKey(client), clientSocket, secureLayer, MAGIC_KEYLOG_CONSISTENCY_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const auto from = sizeIn(obj.value("from"));
    const auto to = sizeIn(obj.value("to"));
    if (!from || !to || *from >= *to) {
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    // Only between heads the server signed: up to the latest.
    QJsonObject sizes{ {"from", static_cast<qint64>(*from)}, {"to", static_cast<qint64>(*to)} };
    const uint64_t latest = ctx.keyLog ? ctx.keyLog->latestHead().size : 0;
    if (*to > latest) {
        sizes["error"] = "OUT_OF_RANGE";
        sizes["size"] = static_cast<qint64>(latest);
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 1, sizes);
        return;
    }

    const auto proof = ctx.keyLog->consistency(*from, *to);
    if (!proof) {
        sizes["error"] = "SERVER_ERROR";
        secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 1, sizes);
        return;
    }

    QJsonArray hashes;
    for (const QByteArray& h : *proof) hashes.append(QString::fromLatin1(h.toBase64()));
    sizes["status"] = "success";
    sizes["proof"] = hashes;
    secureLayer->sendSecure(clientSocket, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 0, sizes);
}

} // namespace synapsys::controller
