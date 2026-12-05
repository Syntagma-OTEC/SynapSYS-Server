#include "src/security/integrity/KeyAnswers.h"

#include "src/rules/DeviceRules.h"
#include "src/security/ServerIdentity.h"
#include "src/security/integrity/KeyLog.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/Clock.h"

#include <QJsonArray>

namespace synapsys::services {

QJsonObject KeyAnswers::identityKeys(uint64_t userId, const QString& userIdStr, const UserDatabase::DmIdentityKeys& keys) const {
    const qint64 timestampMs = utils::nowMs();
    const QByteArray dh = QByteArray::fromHex(keys.dhPublicKey.toLatin1());
    const QByteArray sign = QByteArray::fromBase64(keys.signPublicKey.toLatin1());
    const QByteArray signature = identity.sign(network::dmIdentityTranscript(userIdStr.toUtf8(), dh, sign, timestampMs));
    QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"dhPublicKey", keys.dhPublicKey},
                     {"signPublicKey", keys.signPublicKey}, {"timestamp", QString::number(timestampMs)},
                     {"serverSignature", QString::fromLatin1(signature.toBase64())} };
    if (const QJsonObject proof = log ? log->identityProof(userId, dh, sign) : QJsonObject(); !proof.isEmpty())
        out.insert(QStringLiteral("log"), proof);
    return out;
}

QJsonObject KeyAnswers::deviceList(uint64_t userId, const UserDatabase::DeviceList& list) const {
    const QString userIdStr = QString::number(userId);
    const qint64 timestampMs = utils::nowMs();
    const QByteArray listSignature = QByteArray::fromBase64(list.signature.toLatin1());
    const QByteArray transcript = network::deviceListTranscript(userIdStr.toUtf8(), list.version,
                                                                controller::devices::idBytes(list.devices), listSignature, timestampMs);
    QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"version", static_cast<qint64>(list.version)},
                     {"devices", QJsonArray::fromStringList(list.devices)}, {"signature", list.signature},
                     {"timestamp", QString::number(timestampMs)}, {"serverSignature", QString::fromLatin1(identity.sign(transcript).toBase64())} };
    if (const QJsonObject proof = log ? log->deviceListProof(userId, list.version, list.devices, listSignature) : QJsonObject();
        !proof.isEmpty())
        out.insert(QStringLiteral("log"), proof);
    return out;
}

QJsonObject KeyAnswers::bundle(uint64_t userId, const UserDatabase::DeviceList& list, const UserDatabase::DmBundles& bundles) const {
    QList<network::DmDeviceBundle> framed;
    QJsonArray parts;
    for (const UserDatabase::DmDevicePrekeys& d : bundles.devices) {
        network::DmDeviceBundle b;
        b.deviceId = d.deviceId.toLatin1();
        b.spkPublicKey = QByteArray::fromBase64(d.spkPublicKey.toLatin1());
        b.spkSignature = QByteArray::fromBase64(d.spkSignature.toLatin1());
        b.spkKeyId = d.spkKeyId;
        if (d.hasOpk) {
            b.opkPublicKey = QByteArray::fromBase64(d.opkPublicKey.toLatin1());
            b.opkKeyId = d.opkKeyId;
        }
        framed.append(b);

        QJsonObject part{ {"deviceId", d.deviceId},
                          {"spk", QJsonObject{ {"keyId", QString::number(d.spkKeyId)}, {"publicKey", d.spkPublicKey},
                                               {"signature", d.spkSignature} }} };
        if (d.hasOpk) part.insert(QStringLiteral("opk"), QJsonObject{ {"keyId", QString::number(d.opkKeyId)}, {"publicKey", d.opkPublicKey} });
        parts.append(part);
    }

    const QString userIdStr = QString::number(userId);
    const qint64 timestampMs = utils::nowMs();
    const QByteArray dh = QByteArray::fromHex(bundles.dhPublicKey.toLatin1());
    const QByteArray sign = QByteArray::fromBase64(bundles.signPublicKey.toLatin1());
    const QByteArray listSignature = QByteArray::fromBase64(list.signature.toLatin1());
    const QByteArray transcript = network::dmBundleTranscript(userIdStr.toUtf8(), dh, sign, list.version, listSignature, framed, timestampMs);

    QJsonObject listOut{ {"version", static_cast<qint64>(list.version)}, {"devices", QJsonArray::fromStringList(list.devices)},
                         {"signature", list.signature} };
    QJsonObject identityLog;
    if (log) {
        const auto [keysLog, listLog] = log->bundleProofs(userId, dh, sign, list.version, list.devices, listSignature);
        identityLog = keysLog;
        if (!listLog.isEmpty()) listOut.insert(QStringLiteral("log"), listLog);
    }

    QJsonObject out{ {"status", "success"}, {"userId", userIdStr}, {"dhPublicKey", bundles.dhPublicKey},
                     {"signPublicKey", bundles.signPublicKey}, {"list", listOut}, {"bundles", parts},
                     {"timestamp", QString::number(timestampMs)}, {"serverSignature", QString::fromLatin1(identity.sign(transcript).toBase64())} };
    if (!identityLog.isEmpty()) out.insert(QStringLiteral("log"), identityLog);
    return out;
}

}
