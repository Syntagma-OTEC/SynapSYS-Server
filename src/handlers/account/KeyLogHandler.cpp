#include "src/handlers/account/KeyLogHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/integrity/KeyLog.h"

#include <QJsonArray>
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
    bool spendBudget(ClientRequest& r) {
        return r.budget(r.ctx.services.limiters[app::Limit::Query], QStringLiteral("keylog:") + QString::number(r.userId));
    }
}

void KeyLogHandler::handleHead(ClientRequest& r) {
    if (!r.loggedIn() || !spendBudget(r)) return;

    // Nothing to ask: an empty object, and nothing else.
    if (!r.wellFormed) return r.fail(ErrorCode::InvalidFormat);

    const services::KeyLog::Head head = ctx.keyLog ? ctx.keyLog->latestHead() : services::KeyLog::Head{};
    if (head.size == 0) return r.fail(ErrorCode::NoHead);

    r.ok({{"status", "success"}, {"sth", head.toJson()}});
}

void KeyLogHandler::handleConsistency(ClientRequest& r) {
    if (!r.loggedIn() || !spendBudget(r)) return;

    const auto from = sizeIn(r.body.value("from"));
    const auto to = sizeIn(r.body.value("to"));
    if (!from || !to || *from >= *to) return r.fail(ErrorCode::InvalidFormat);

    // Only between heads the server signed: up to the latest.
    r.echo("from", static_cast<qint64>(*from));
    r.echo("to", static_cast<qint64>(*to));
    const uint64_t latest = ctx.keyLog ? ctx.keyLog->latestHead().size : 0;
    if (*to > latest) return r.fail(ErrorCode::OutOfRange, { {"size", static_cast<qint64>(latest)} });

    const auto proof = ctx.keyLog->consistency(*from, *to);
    if (!proof) return r.fail(ErrorCode::ServerError);

    QJsonArray hashes;
    for (const QByteArray& h : *proof) hashes.append(QString::fromLatin1(h.toBase64()));
    r.ok({ {"status", "success"}, {"from", static_cast<qint64>(*from)}, {"to", static_cast<qint64>(*to)}, {"proof", hashes} });
}

} // namespace synapsys::controller
