#include "src/handlers/account/CodesHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"

#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

namespace synapsys::controller {

using model::DeviceState;
using services::UserDatabase;

CodesHandler::CodesHandler(ServerContext& context)
    : ctx(context) {}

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

void CodesHandler::handleOpen(const std::string& message, SocketType clientSocket, Client& client, const QString& peerIp,
                              SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_BACKUP_CODE_OPEN_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto refuse = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_CODE_OPEN_RESPONSE, 1, {{"error", error}});
    };

    // A linked device holds the code key already: nothing counted, nothing spent.
    if (const char* refusal = codes::openRefusal(client.deviceState)) return refuse(refusal);

    // Counted as it comes in, as a recovery is, from the same budget: per
    // address, and per account, so a password alone buys no more guesses at
    // the codes than the recovery page gives.
    RateLimiter& limiter = ctx.services.limiters[app::Limit::Recovery];
    const QString accountKey = QStringLiteral("codeopen:") + QString::number(userId);
    if (!limiter.isAllowed(peerIp) || !limiter.isAllowed(accountKey)) {
        const int wait = std::max(limiter.secondsUntilUnlocked(peerIp), limiter.secondsUntilUnlocked(accountKey));
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_CODE_OPEN_RESPONSE, 1,
                                {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", wait}});
        return;
    }
    limiter.recordFailure(peerIp);
    limiter.recordFailure(accountKey);

    // The code itself stays on the device; this is its verifier.
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString verifier = obj.value("verifier").toString().trimmed().toLower();
    if (UserDatabase::backupCodeDigest(verifier).isEmpty()) return refuse("MISSING_FIELDS");

    UserDatabase::CodeOpening opening;
    int left = 0;
    switch (ctx.userDatabase.openWithBackupCode(userId, verifier, &opening, &left)) {
        case UserDatabase::CodeOpen::Opened:
            break;
        case UserDatabase::CodeOpen::InvalidCode:
            return refuse("INVALID_CODE");
        case UserDatabase::CodeOpen::NoWrap:
            return refuse("NO_WRAP");
        case UserDatabase::CodeOpen::Failed:
            return refuse("SERVER_ERROR");
    }

    QJsonObject out{ {"status", "success"} };
    addOpening(out, opening);
    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_CODE_OPEN_RESPONSE, 0, out);

    // A code spent without a password reset: if it was not the account's holder, this is where it shows.
    recordAudit(ctx, userId, model::audit::CodesOpened, model::AuditTarget::User, userId, { {"left", left} });
}

void CodesHandler::handleWrapsSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CODE_WRAPS_SET_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto refuse = [&](const QString& error, const QJsonObject& extra = {}) {
        QJsonObject refusal = extra;
        refusal["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_CODE_WRAPS_SET_RESPONSE, 1, refusal);
    };

    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QStringLiteral("codes:") + QString::number(userId), clientSocket, secureLayer,
                       MAGIC_CODE_WRAPS_SET_RESPONSE)) return;

    // Only a device that holds the code key, which a linked one does.
    if (const QString refusal = codesWriterRefusal(ctx, client, codes::Writer::WrapsSet); !refusal.isEmpty()) return refuse(refusal);

    // Read whole first: a request with one bad part changes nothing.
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    QByteArray setId;
    QVector<codes::Wrap> wraps;
    codes::Keyring keyring;
    if (const QString error = codes::parseSetId(obj, &setId); !error.isEmpty()) return refuse(error);
    if (const QString error = codes::parseWraps(obj.value("wraps"), &wraps); !error.isEmpty()) return refuse(error);
    if (const QString error = codes::parseKeyring(obj.value("keyring"), &keyring); !error.isEmpty()) return refuse(error);

    quint32 storedVersion = 0;
    switch (ctx.userDatabase.setCodeWraps(userId, setId, storedWraps(wraps), storedKeyring(keyring), codesAuthorOf(client),
                                          &storedVersion)) {
        case UserDatabase::WrapsWrite::Stored:
            break;
        case UserDatabase::WrapsWrite::NotLinked:
            return refuse(QStringLiteral("DEVICE_NOT_LINKED"));
        case UserDatabase::WrapsWrite::AlreadySet:
            return refuse(QStringLiteral("ALREADY_SET"));
        case UserDatabase::WrapsWrite::NoCodes:
            return refuse(QStringLiteral("NO_CODES"));
        case UserDatabase::WrapsWrite::SetMismatch:
            return refuse(QStringLiteral("SET_MISMATCH"));
        case UserDatabase::WrapsWrite::KeyringTooNew:
            return refuse(QStringLiteral("VERSION_TOO_NEW"), { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::WrapsWrite::StaleKeyring:
            return refuse(QStringLiteral("STALE_VERSION"), { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::WrapsWrite::Failed:
            return refuse(QStringLiteral("SERVER_ERROR"));
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CODE_WRAPS_SET_RESPONSE, 0, {{"status", "success"}});
}

void CodesHandler::handleKeyringSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_KEYRING_SET_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto refuse = [&](const QString& error, const QJsonObject& extra = {}) {
        QJsonObject refusal = extra;
        refusal["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_KEYRING_SET_RESPONSE, 1, refusal);
    };

    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QStringLiteral("codes:") + QString::number(userId), clientSocket, secureLayer,
                       MAGIC_KEYRING_SET_RESPONSE)) return;
    if (const QString refusal = codesWriterRefusal(ctx, client, codes::Writer::KeyringSet); !refusal.isEmpty()) return refuse(refusal);

    // The request is the keyring itself: {version, blob}.
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    codes::Keyring keyring;
    if (const QString error = codes::parseKeyring(obj, &keyring); !error.isEmpty()) return refuse(error);

    quint32 storedVersion = 0;
    switch (ctx.userDatabase.setKeyringWrap(userId, storedKeyring(keyring), codesAuthorOf(client), &storedVersion)) {
        case UserDatabase::KeyringWrite::Stored:
            break;
        case UserDatabase::KeyringWrite::NotLinked:
            return refuse(QStringLiteral("DEVICE_NOT_LINKED"));
        case UserDatabase::KeyringWrite::Stale:
            return refuse(QStringLiteral("STALE_VERSION"), { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::KeyringWrite::TooNew:
            return refuse(QStringLiteral("VERSION_TOO_NEW"), { {"version", static_cast<qint64>(storedVersion)} });
        case UserDatabase::KeyringWrite::Failed:
            return refuse(QStringLiteral("SERVER_ERROR"));
    }

    secureLayer->sendSecure(clientSocket, MAGIC_KEYRING_SET_RESPONSE, 0,
                            {{"status", "success"}, {"version", static_cast<qint64>(keyring.version)}});
}

}
