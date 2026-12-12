#include "src/voice/LiveKit.h"
#include "src/utils/BlockingHttp.h"
#include "src/utils/dotenv.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageAuthenticationCode>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSslConfiguration>
#include <QSslError>
#include <QThreadStorage>

using synapsys::services::LiveKit;

namespace {
    QByteArray base64Url(const QByteArray& bytes) {
        return bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    }

    /** @return Whether @p url is a bare address of one of @p schemes: a host, maybe a port, nothing else. */
    bool isBareAddress(const QUrl& url, const QStringList& schemes) {
        return url.isValid() && schemes.contains(url.scheme()) && !url.host().isEmpty() && url.userInfo().isEmpty()
            && !url.hasQuery() && !url.hasFragment() && (url.path().isEmpty() || url.path() == QLatin1String("/"));
    }

    /**
     * @return Whether @p url is close enough for plain http: this machine or the local network.
     * Every server API call carries an admin token; over http across the internet anyone on the way could reuse it for a minute.
     */
    bool isNearby(const QUrl& url) {
        if (url.host() == QLatin1String("localhost")) return true;
        const QHostAddress address(url.host());
        return !address.isNull() && (address.isLoopback() || address.isPrivateUse() || address.isLinkLocal());
    }

    /**
     * @return This thread's network manager, made on first use and ended with the thread.
     * It keeps connections to LiveKit alive. QThreadStorage deletes it while the thread's event data still exists; thread_local could not.
     */
    QNetworkAccessManager& threadManager() {
        static QThreadStorage<QNetworkAccessManager*> managers;
        if (!managers.hasLocalData()) managers.setLocalData(new QNetworkAccessManager());
        return *managers.localData();
    }

    /** @return The sources a ticket lists, as LiveKit's grant spells them. */
    QJsonArray grantSources(quint8 sources) {
        QJsonArray out;
        if (sources & LiveKit::Microphone) out.append(QStringLiteral("microphone"));
        if (sources & LiveKit::ScreenShare) {
            out.append(QStringLiteral("screen_share"));
            out.append(QStringLiteral("screen_share_audio"));
        }
        if (sources & LiveKit::CameraVideo) out.append(QStringLiteral("camera"));
        return out;
    }

    /** @return The same, as the server API's track source enum spells them. */
    QJsonArray apiSources(quint8 sources) {
        QJsonArray out;
        if (sources & LiveKit::Microphone) out.append(QStringLiteral("MICROPHONE"));
        if (sources & LiveKit::ScreenShare) {
            out.append(QStringLiteral("SCREEN_SHARE"));
            out.append(QStringLiteral("SCREEN_SHARE_AUDIO"));
        }
        if (sources & LiveKit::CameraVideo) out.append(QStringLiteral("CAMERA"));
        return out;
    }
}

LiveKit::LiveKit() {
    dotenv::config.load();
    const auto setting = [](const char* key) {
        return QString::fromStdString(dotenv::config.get<std::string>(key, "")).trimmed();
    };
    configure(setting("LIVEKIT_URL"), setting("LIVEKIT_API_URL"), setting("LIVEKIT_API_KEY"),
              setting("LIVEKIT_API_SECRET"), setting("LIVEKIT_TLS_PIN"));
}

LiveKit::LiveKit(const QString& clientUrl, const QString& apiUrl, const QString& apiKey, const QString& apiSecret,
                 const QString& tlsPins) {
    configure(clientUrl, apiUrl, apiKey, apiSecret, tlsPins);
}

void LiveKit::configure(const QString& clientUrl, const QString& apiUrl, const QString& apiKey, const QString& apiSecret,
                        const QString& tlsPins) {
    if (clientUrl.isEmpty() && apiKey.isEmpty() && apiSecret.isEmpty()) {
        whyOff_ = QStringLiteral("no LIVEKIT_URL in the .env");
        return;
    }

    clientUrl_ = QUrl(clientUrl, QUrl::StrictMode);
    if (!isBareAddress(clientUrl_, { QStringLiteral("ws"), QStringLiteral("wss") })) {
        whyOff_ = QStringLiteral("LIVEKIT_URL must be ws:// or wss:// with a host and nothing after it");
        return;
    }
    if (clientUrl_.scheme() == QLatin1String("ws") && !isNearby(clientUrl_)) {
        whyOff_ = QStringLiteral("LIVEKIT_URL needs wss:// unless LiveKit is on this machine or the local network; "
                                 "a self-signed certificate will do with LIVEKIT_TLS_PIN");
        return;
    }

    // Pins: "AB:CD:…" as openssl prints them, or bare hex; one or more, commas between.
    static const QRegularExpression pinShape(QStringLiteral("^[0-9a-f]{64}$"));
    for (QString pin : tlsPins.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        pin = pin.trimmed().remove(QLatin1Char(':')).toLower();
        if (!pinShape.match(pin).hasMatch() || pins_.size() >= kMaxTlsPins) {
            whyOff_ = QStringLiteral("LIVEKIT_TLS_PIN must be up to 4 SHA-256 fingerprints (64 hex digits, colons allowed), "
                                     "commas between them");
            pins_.clear();
            return;
        }
        pins_.append(QByteArray::fromHex(pin.toLatin1()));
    }
    if (!pins_.isEmpty() && clientUrl_.scheme() != QLatin1String("wss")) {
        whyOff_ = QStringLiteral("LIVEKIT_TLS_PIN needs a wss:// LIVEKIT_URL");
        pins_.clear();
        return;
    }

    // The server API sits at the same place over HTTP unless the operator says otherwise.
    if (apiUrl.isEmpty()) {
        apiUrl_ = clientUrl_;
        apiUrl_.setScheme(clientUrl_.scheme() == QLatin1String("wss") ? QStringLiteral("https") : QStringLiteral("http"));
    } else {
        apiUrl_ = QUrl(apiUrl, QUrl::StrictMode);
    }
    if (!isBareAddress(apiUrl_, { QStringLiteral("http"), QStringLiteral("https") })) {
        whyOff_ = QStringLiteral("LIVEKIT_API_URL must be http:// or https:// with a host and nothing after it");
        return;
    }
    if (apiUrl_.scheme() == QLatin1String("http") && !isNearby(apiUrl_)) {
        whyOff_ = QStringLiteral("LiveKit's server API needs https:// unless it is on this machine or the local network; "
                                 "set LIVEKIT_API_URL, e.g. http://127.0.0.1:7880 when LiveKit runs here");
        return;
    }

    static const QRegularExpression keyShape(QStringLiteral("^[A-Za-z0-9_-]{1,128}$"));
    if (!keyShape.match(apiKey).hasMatch()) {
        whyOff_ = QStringLiteral("LIVEKIT_API_KEY is missing or not letters, digits, _ and -");
        return;
    }

    static const QRegularExpression secretShape(QStringLiteral("^[\\x21-\\x7e]{32,256}$"));
    if (!secretShape.match(apiSecret).hasMatch()) {
        whyOff_ = QStringLiteral("LIVEKIT_API_SECRET must be 32 to 256 visible characters");
        return;
    }

    // The server API at the pinned address presents the same certificate.
    pinApi_ = !pins_.isEmpty() && apiUrl_.scheme() == QLatin1String("https") && apiUrl_.host() == clientUrl_.host()
              && apiUrl_.port(443) == clientUrl_.port(443);

    apiKey_ = apiKey;
    apiSecret_ = apiSecret.toLatin1();
    enabled_ = true;
}

QStringList LiveKit::tlsPins() const {
    QStringList out;
    for (const QByteArray& pin : pins_) out.append(QString::fromLatin1(pin.toHex()));
    return out;
}

bool LiveKit::pinned(const QSslCertificate& certificate) const {
    return !certificate.isNull() && pins_.contains(certificate.digest(QCryptographicHash::Sha256));
}

QString LiveKit::sign(const QJsonObject& claims, const QByteArray& secret) {
    const QByteArray header = base64Url(R"({"alg":"HS256","typ":"JWT"})");
    const QByteArray payload = base64Url(QJsonDocument(claims).toJson(QJsonDocument::Compact));
    const QByteArray signedPart = header + '.' + payload;
    const QByteArray mac = QMessageAuthenticationCode::hash(signedPart, secret, QCryptographicHash::Sha256);
    return QString::fromLatin1(signedPart + '.' + base64Url(mac));
}

QString LiveKit::joinToken(const QString& room, const QString& identity, quint8 sources, bool canSubscribe,
                           qint64 nowSeconds) const {
    if (!enabled_) return {};

    // canPublish with no sources listed would allow every source: a listener says false.
    const QJsonObject video{
        { "roomJoin", true },
        { "room", room },
        { "canPublish", sources != 0 },
        { "canPublishSources", grantSources(sources) },
        { "canSubscribe", canSubscribe },
        { "canPublishData", false },
        { "canUpdateOwnMetadata", false },
    };

    quint64 nonce[2];
    QRandomGenerator::system()->fillRange(nonce);
    return sign({
        { "iss", apiKey_ },
        { "sub", identity },
        { "exp", nowSeconds + kTicketSeconds },
        { "jti", QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(nonce), sizeof nonce).toHex()) },
        { "video", video },
    }, apiSecret_);
}

QByteArray LiveKit::call(const QString& method, const QString& room, const QJsonObject& body, int* status, qint64 maxBytes) const {
    *status = 0;
    if (!enabled_) return {};

    // Down a moment ago, twice running: no waiting for a third answer that will not come.
    if (QDateTime::currentMSecsSinceEpoch() < downUntilMs_.load()) return {};

    // Each call carries a short admin token for its one room, or one that may only list the rooms.
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QJsonObject grant = room.isEmpty() ? QJsonObject{ { "roomList", true } }
                                             : QJsonObject{ { "roomAdmin", true }, { "room", room } };
    const QString token = sign({
        { "iss", apiKey_ },
        { "exp", now + 60 },
        { "video", grant },
    }, apiSecret_);

    QUrl url = apiUrl_;
    url.setPath(QStringLiteral("/twirp/livekit.RoomService/") + method);
    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("SynapSYS-Server"));
    request.setRawHeader("Authorization", "Bearer " + token.toLatin1());

    // No redirects: the server API answers where it was configured, or not at all.
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setTransferTimeout(kTimeoutMs);
    QNetworkReply* reply = threadManager().post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));

    // A pinned certificate is the one trusted, signed by anyone or nobody; no other gets the token.
    if (pinApi_) {
        QObject::connect(reply, &QNetworkReply::sslErrors, reply, [this, reply](const QList<QSslError>& errors) {
            if (pinned(reply->sslConfiguration().peerCertificate())) reply->ignoreSslErrors(errors);
        });
        QObject::connect(reply, &QNetworkReply::encrypted, reply, [this, reply] {
            if (!pinned(reply->sslConfiguration().peerCertificate())) reply->abort();
        });
    }

    // Past the transfer timeout already; the deadline only keeps the worker from hanging.
    const bool tooLarge = synapsys::utils::awaitReplies({ reply }, maxBytes, kTimeoutMs * 2).front();

    QByteArray answer;
    if (reply->isFinished() && !tooLarge) {
        *status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        answer = reply->read(maxBytes);
    } else {
        reply->abort();
    }

    // Not deleteLater(): this thread runs no loop but the wait's, and the manager is kept.
    delete reply;

    // Two calls running with no answer at all mean LiveKit is down; any answer, even a refusal, means it is not.
    if (*status == 0) {
        if (failedInARow_.fetch_add(1) + 1 >= 2) downUntilMs_.store(QDateTime::currentMSecsSinceEpoch() + kBreakerMs);
    } else {
        failedInARow_.store(0);
        downUntilMs_.store(0);
    }
    return answer;
}

LiveKit::Presence LiveKit::presence(const QString& room, const QString& identity) const {
    int status = 0;
    call(QStringLiteral("GetParticipant"), room, { { "room", room }, { "identity", identity } }, &status);
    if (status == 200) return Presence::Present;
    if (status == 404) return Presence::Absent;
    return Presence::Unreachable;
}

std::optional<QStringList> LiveKit::participants(const QString& room) const {
    int status = 0;
    const QByteArray answer = call(QStringLiteral("ListParticipants"), room, { { "room", room } }, &status);
    if (status == 404) return QStringList();
    if (status != 200) return std::nullopt;

    QStringList out;
    for (const QJsonValue& p : QJsonDocument::fromJson(answer).object().value(QStringLiteral("participants")).toArray()) {
        const QString identity = p.toObject().value(QStringLiteral("identity")).toString();
        if (!identity.isEmpty() && identity.size() <= 128) out << identity;
    }
    return out;
}

std::optional<std::map<QString, QStringList>> LiveKit::listed(bool (*wanted)(const QString&), int maxRooms) const {
    const auto all = rooms();
    if (!all) return std::nullopt;

    std::map<QString, QStringList> seen;
    int asked = 0;
    for (const QString& room : *all) {
        if (!wanted(room)) continue;
        if (++asked > maxRooms) break;
        if (const auto present = participants(room)) seen[room] = *present;
    }
    return seen;
}

void LiveKit::removeStrays(const std::map<QString, QStringList>& seen, const std::set<std::pair<QString, QString>>& held, QChar prefix) const {
    for (const auto& [room, present] : seen)
        for (const QString& identity : present)
            if (identity.startsWith(prefix) && !held.count(std::make_pair(room, identity))) remove(room, identity);
}

std::optional<QStringList> LiveKit::rooms() const {
    int status = 0;
    const QByteArray answer = call(QStringLiteral("ListRooms"), QString(), QJsonObject{}, &status, kMaxRoomListBytes);
    if (status != 200) return std::nullopt;

    QStringList out;
    for (const QJsonValue& r : QJsonDocument::fromJson(answer).object().value(QStringLiteral("rooms")).toArray()) {
        const QString name = r.toObject().value(QStringLiteral("name")).toString();
        if (!name.isEmpty() && name.size() <= 256) out << name;
    }
    return out;
}

bool LiveKit::remove(const QString& room, const QString& identity) const {
    int status = 0;
    call(QStringLiteral("RemoveParticipant"), room, { { "room", room }, { "identity", identity } }, &status);
    return status == 200 || status == 404;
}

bool LiveKit::setPermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const {
    return updatePermissions(room, identity, sources, canSubscribe) != Change::Failed;
}

LiveKit::Change LiveKit::updatePermissions(const QString& room, const QString& identity, quint8 sources, bool canSubscribe) const {
    const QJsonObject permission{
        { "canSubscribe", canSubscribe },
        { "canPublish", sources != 0 },
        { "canPublishSources", apiSources(sources) },
        { "canPublishData", false },
        { "canUpdateMetadata", false },
    };

    int status = 0;
    call(QStringLiteral("UpdateParticipant"), room,
         { { "room", room }, { "identity", identity }, { "permission", permission } }, &status);
    return status == 200 ? Change::Applied : status == 404 ? Change::Absent : Change::Failed;
}
