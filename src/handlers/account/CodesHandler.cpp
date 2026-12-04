#include "src/handlers/account/CodesHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"

#include <QJsonObject>

#include <algorithm>

namespace synapsys::controller {

using model::DeviceState;
using services::UserDatabase;

ListStanding listStanding(ServerContext& ctx, const Client& client) {
    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(static_cast<uint64_t>(client.user.userId()));

    ListStanding out;
    out.hasList = list.found;
    out.linked = list.found && client.deviceState == DeviceState::Linked && list.devices.contains(client.deviceId);
    return out;
}

QString codesWriterRefusal(ServerContext& ctx, const Client& client, codes::Writer writer) {
    const ListStanding standing = listStanding(ctx, client);

    // The recovery key decides only a provision from a device not linked, on an account with a list: read only then.
    const bool decides = writer == codes::Writer::Provision && standing.hasList && !standing.linked;
    const bool hasRecoveryKey = !decides || ctx.userDatabase.hasRecoveryKey(static_cast<uint64_t>(client.user.userId()));
    return codes::writerRefusal(writer, standing.hasList, standing.linked, hasRecoveryKey);
}

void CodesHandler::handleOpen(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // A linked device holds the code key already: nothing counted, nothing spent.
    if (const char* refusal = codes::openRefusal(r.client.deviceState)) return r.fail(QString::fromLatin1(refusal));

    // Counted as it comes in, from the recovery budget per address and per account: a password buys no more code guesses than recovery.
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Recovery];
    const QString accountKey = QStringLiteral("codeopen:") + QString::number(r.userId);
    if (!limiter.isAllowed(r.peerIp) || !limiter.isAllowed(accountKey)) {
        const int wait = std::max(limiter.secondsUntilUnlocked(r.peerIp), limiter.secondsUntilUnlocked(accountKey));
        return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", wait}});
    }
    limiter.recordFailure(r.peerIp);
    limiter.recordFailure(accountKey);

    // The code itself stays on the device; this is its verifier.
    const QString verifier = r.body.value("verifier").toString().trimmed().toLower();
    if (UserDatabase::backupCodeDigest(verifier).isEmpty()) return r.fail(ErrorCode::MissingFields);

    UserDatabase::CodeOpening opening;
    int left = 0;
    switch (ctx.userDatabase.openWithBackupCode(r.userId, verifier, &opening, &left)) {
        case UserDatabase::CodeOpen::Opened:
            break;
        case UserDatabase::CodeOpen::InvalidCode:
            return r.fail(ErrorCode::InvalidCode);
        case UserDatabase::CodeOpen::NoWrap:
            return r.fail(ErrorCode::NoWrap);
        case UserDatabase::CodeOpen::Failed:
            return r.fail(ErrorCode::ServerError);
    }

    QJsonObject out{ {"status", "success"} };
    addOpening(out, opening);
    r.ok(out);

    // A code spent without a password reset: if it was not the account's holder, this is where it shows.
    recordAudit(ctx, r.userId, model::AuditAction::CodesOpened, model::AuditTarget::User, r.userId, { {"left", left} });
}

void CodesHandler::handleWrapsSet(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("codes:") + QString::number(r.userId))) return;

    // Only a device that holds the code key, which a linked one does.
    if (const QString refusal = codesWriterRefusal(ctx, r.client, codes::Writer::WrapsSet); !refusal.isEmpty()) return r.fail(refusal);

    // Read whole first: a request with one bad part changes nothing.
    QByteArray setId;
    QVector<codes::Wrap> wraps;
    codes::Keyring keyring;
    if (const QString error = codes::parseSetId(r.body, &setId); !error.isEmpty()) return r.fail(error);
    if (const QString error = codes::parseWraps(r.body.value("wraps"), &wraps); !error.isEmpty()) return r.fail(error);
    if (const QString error = codes::parseKeyring(r.body.value("keyring"), &keyring); !error.isEmpty()) return r.fail(error);

    quint32 storedVersion = 0;
    switch (ctx.userDatabase.setCodeWraps(r.userId, setId, storedWraps(wraps), storedKeyring(keyring), codesAuthorOf(r.client),
                                          &storedVersion)) {
        case UserDatabase::WrapsWrite::Stored:
            break;
        case UserDatabase::WrapsWrite::NotLinked:
            return r.fail(ErrorCode::DeviceNotLinked);
        case UserDatabase::WrapsWrite::AlreadySet:
            return r.fail(ErrorCode::AlreadySet);
        case UserDatabase::WrapsWrite::NoCodes:
            return r.fail(ErrorCode::NoCodes);
        case UserDatabase::WrapsWrite::SetMismatch:
            return r.fail(ErrorCode::SetMismatch);
        case UserDatabase::WrapsWrite::KeyringTooNew:
            return r.fail(ErrorCode::VersionTooNew, { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::WrapsWrite::StaleKeyring:
            return r.fail(ErrorCode::StaleVersion, { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::WrapsWrite::Failed:
            return r.fail(ErrorCode::ServerError);
    }

    r.ok({{"status", "success"}});
}

void CodesHandler::handleKeyringSet(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("codes:") + QString::number(r.userId))) return;
    if (const QString refusal = codesWriterRefusal(ctx, r.client, codes::Writer::KeyringSet); !refusal.isEmpty()) return r.fail(refusal);

    // The request is the keyring itself: {version, blob}.
    codes::Keyring keyring;
    if (const QString error = codes::parseKeyring(r.body, &keyring); !error.isEmpty()) return r.fail(error);

    quint32 storedVersion = 0;
    switch (ctx.userDatabase.setKeyringWrap(r.userId, storedKeyring(keyring), codesAuthorOf(r.client), &storedVersion)) {
        case UserDatabase::KeyringWrite::Stored:
            break;
        case UserDatabase::KeyringWrite::NotLinked:
            return r.fail(ErrorCode::DeviceNotLinked);
        case UserDatabase::KeyringWrite::Stale:
            return r.fail(ErrorCode::StaleVersion, { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::KeyringWrite::TooNew:
            return r.fail(ErrorCode::VersionTooNew, { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::KeyringWrite::Failed:
            return r.fail(ErrorCode::ServerError);
    }

    r.ok({{"status", "success"}, {"version", static_cast<qint64>(keyring.version)}});
}

}
