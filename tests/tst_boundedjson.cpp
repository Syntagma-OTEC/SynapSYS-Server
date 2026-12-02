// Runs the readers of untrusted input on an edge corpus and compares each answer with the one today's code gave.
// tests/data/boundedjson_corpus.txt holds the inputs and those answers; a reader still file-local is named in kNotCallableYet.

#include <QtTest>

#include <sodium.h>

#include <array>
#include <functional>
#include <map>

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Reflex.h"
#include "src/plexus/link/PlexusWire.h"
#include "src/model/Media.h"
#include "src/rules/BoundedJson.h"
#include "src/rules/DeviceRules.h"
#include "src/rules/SyncRules.h"
#include "src/rules/plexus/PlexusCallRules.h"
#include "src/rules/plexus/PlexusDmRules.h"
#include "src/rules/plexus/PlexusHubRules.h"

namespace devices = synapsys::controller::devices;
namespace plexus = synapsys::services::plexus;
namespace plexusdm = synapsys::services::plexusdm;
namespace plexushub = synapsys::services::plexushub;
namespace plexuscall = synapsys::services::plexuscall;
namespace reflex = synapsys::model::reflex::detail;
namespace json = synapsys::json;
using synapsys::model::media::kMaxAlbumItems;

namespace {

// A reader local to one handler's .cpp, out of a test's reach.
const QStringList kNotCallableYet = { "isMessageId@ChatHandler" };

QString U(uint64_t v) { return QString::number(v); }
template <class T> QString O(const std::optional<T>& v) { return v ? QString::number(*v) : QStringLiteral("none"); }
QString Y(bool b) { return b ? QStringLiteral("true") : QStringLiteral("false"); }
QString B(const std::optional<QByteArray>& v) { return v ? QString::fromLatin1(v->toBase64()) : QStringLiteral("none"); }
QString L(const std::optional<QVector<quint64>>& v) {
    if (!v) return QStringLiteral("none");
    QStringList s;
    for (quint64 x : *v) s << QString::number(x);
    return QLatin1Char('[') + s.join(QLatin1Char(',')) + QLatin1Char(']');
}
QString Oo(const std::optional<QJsonObject>& o) {
    return o ? QString::fromUtf8(QJsonDocument(*o).toJson(QJsonDocument::Compact)) : QStringLiteral("none");
}

using Value = std::function<QString(const QJsonValue&)>;
using Text = std::function<QString(const QString&)>;
using Sig = std::function<QString(const QByteArray&, const QByteArray&, const QByteArray&)>;

const std::map<QString, Value> kValues = {
    { "userIdIn@PlexusDmRules", [](const QJsonValue& v) { return O(plexusdm::userIdIn(v)); } },
    { "unsignedIn@DeviceRules", [](const QJsonValue& v) { return O(json::unsignedInCastFirst(v)); } },
    { "unsignedIn1000@DeviceRules", [](const QJsonValue& v) { return O(json::unsignedInCastFirst(v, 1000)); } },
    { "unsignedIn@PlexusDmRules", [](const QJsonValue& v) { return O(plexusdm::unsignedIn(v)); } },
    { "unsignedIn1000@PlexusDmRules", [](const QJsonValue& v) { return O(plexusdm::unsignedIn(v, 1000)); } },
    { "wholeNumber@PlexusWire", [](const QJsonValue& v) { return O(plexus::wholeNumber(v, -5, 100)); } },
    { "intIn@Reflex", [](const QJsonValue& v) { return O(json::wholeNumber(v, -5, 100)); } },
    { "idFrom@handlers", [](const QJsonValue& v) { return U(json::idFrom(v)); } },
    { "accountIn@handlers", [](const QJsonValue& v) { return U(json::accountIn(v)); } },
    { "intIn@CallHandler", [](const QJsonValue& v) { return O(json::intIn(v, -5, 100)); } },
    { "wholeNumber@ChatHandler", [](const QJsonValue& v) { const auto n = json::intIn(v, -5, 100); return n ? QString::number(*n) : QStringLiteral("false"); } },
    { "idsFrom@ThreadHandler", [](const QJsonValue& v) { return L(json::idListIn(v, 3)); } },
    { "idsFrom@MediaHandler", [](const QJsonValue& v) { const auto ids = json::idListIn(v, kMaxAlbumItems); return ids ? L(ids) : QStringLiteral("false"); } },
    { "idOf@Reflex", [](const QJsonValue& v) { return U(reflex::idOf(v)); } },
    { "idsOf@Reflex", [](const QJsonValue& v) { return L(reflex::idsOf(v, 3)); } },
    { "exactBase64@PlexusWire", [](const QJsonValue& v) { return B(plexus::exactBase64(v, 32)); } },
};

const std::map<QString, Text> kTexts = {
    { "isDeviceId@DeviceRules", [](const QString& s) { return Y(devices::isDeviceId(s)); } },
    { "isDeviceId@PlexusDmRules", [](const QString& s) { return Y(plexusdm::isDeviceId(s)); } },
    { "isId@PlexusHubRules", [](const QString& s) { return Y(plexushub::isId(s)); } },
    { "isFp@PlexusHubRules", [](const QString& s) { return Y(plexushub::isFp(s)); } },
    { "isHex32@PlexusCallRules", [](const QString& s) { return Y(plexuscall::isHex32(s)); } },
    { "isTransportHash@HandlerSupport", [](const QString& s) { return Y(synapsys::controller::isTransportHash(s)); } },
    { "isHexId@SyncRules", [](const QString& s) { return Y(synapsys::controller::sync::isHexId(s)); } },
    { "isKeyId@PlexusDmRules", [](const QString& s) { return Y(plexusdm::isKeyId(s)); } },
    { "isBase64Of32@DeviceRules", [](const QString& s) { return Y(devices::isBase64Of(s, 32)); } },
    { "isBase64Of32@PlexusDmRules", [](const QString& s) { return Y(plexusdm::isBase64Of(s, 32)); } },
    { "isBase64UpTo48@DeviceRules", [](const QString& s) { return Y(devices::isBase64UpTo(s, 48)); } },
    { "isBase64UpTo48@PlexusDmRules", [](const QString& s) { return Y(plexusdm::isBase64UpTo(s, 48)); } },
    { "isDeviceId@KeyLog", [](const QString& s) { return Y(json::hexIn(s, 32)); } },
    { "isHexOf16@DMHandler", [](const QString& s) { return Y(json::isHexOf(s, 16)); } },
};

const std::map<QString, std::function<QString(const QByteArray&)>> kDocs = {
    { "objectIn@PlexusDmRules", [](const QByteArray& doc) { return Oo(plexusdm::objectIn(doc)); } },
    { "parse@plain", [](const QByteArray& doc) { return Oo(json::parseObject(doc.toStdString())); } },
    { "parse@objectOnly", [](const QByteArray& doc) { return Oo(json::parseObject(doc.toStdString())); } },
};

const std::map<QString, Sig> kSigs = {
    { "verified@PlexusHubRules", [](const QByteArray& k, const QByteArray& s, const QByteArray& m) { return Y(plexus::verifySignature(k, s, m)); } },
    { "verifySignature@PlexusWire", [](const QByteArray& k, const QByteArray& s, const QByteArray& m) { return Y(plexus::verifySignature(k, s, m)); } },
};

// The signature cases, from the fixed seed the corpus was written with.
std::map<QString, std::array<QByteArray, 3>> signatureCases() {
    unsigned char seed[crypto_sign_SEEDBYTES], pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
    std::fill(seed, seed + sizeof seed, 7);
    crypto_sign_seed_keypair(pk, sk, seed);
    const auto sign = [&](const QByteArray& m) {
        QByteArray s(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(s.data()), nullptr, reinterpret_cast<const unsigned char*>(m.constData()),
                             static_cast<unsigned long long>(m.size()), sk);
        return s;
    };
    const QByteArray key(reinterpret_cast<const char*>(pk), sizeof pk), msg("corpus");
    return { { "sig_valid", { key, sign(msg), msg } }, { "sig_tampered", { key, sign(msg), QByteArray("corpuS") } },
             { "sig_shortkey", { key.left(31), sign(msg), msg } }, { "sig_shortsig", { key, sign(msg).left(63), msg } },
             { "sig_emptymsg", { key, sign(QByteArray()), QByteArray() } } };
}

QJsonValue literal(const QString& text) {
    if (text == QLatin1String("Inf")) return QJsonValue(std::numeric_limits<double>::infinity());
    if (text == QLatin1String("NaN")) return QJsonValue(std::numeric_limits<double>::quiet_NaN());
    return QJsonDocument::fromJson(("[" + text + "]").toUtf8()).array().at(0);
}

}

class TestBoundedJson : public QObject {
    Q_OBJECT

private slots:
    void everyReaderAnswersAsBefore();
};

void TestBoundedJson::everyReaderAnswersAsBefore() {
    QVERIFY(sodium_init() >= 0);
    QFile file(QFINDTESTDATA("data/boundedjson_corpus.txt"));
    QVERIFY(file.open(QIODevice::ReadOnly | QIODevice::Text));

    // The inputs first: each "expect" line names one of them.
    std::map<QString, QJsonValue> values;
    std::map<QString, QByteArray> docs;
    const auto sigs = signatureCases();
    QStringList expects;
    for (const QString& line : QString::fromUtf8(file.readAll()).split(QLatin1Char('\n'))) {
        const QString type = line.section(QLatin1Char(' '), 0, 0), label = line.section(QLatin1Char(' '), 1, 1);
        if (type == QLatin1String("in")) values[label] = literal(line.section(QLatin1Char(' '), 2));
        else if (type == QLatin1String("doc")) docs[label] = line.section(QLatin1Char(' '), 2).toUtf8();
        else if (type == QLatin1String("expect")) expects << line;
    }
    QVERIFY(expects.size() > 1000);

    int checked = 0;
    QSet<QString> named;
    for (const QString& line : std::as_const(expects)) {
        const QString fn = line.section(QLatin1Char(' '), 1, 1), label = line.section(QLatin1Char(' '), 2, 2);
        const QString want = line.section(QLatin1Char(' '), 3);
        named.insert(fn);

        QString got;
        if (const auto v = kValues.find(fn); v != kValues.end()) got = v->second(values.at(label));
        else if (const auto t = kTexts.find(fn); t != kTexts.end()) got = t->second(values.at(label).toString());
        else if (const auto d = kDocs.find(fn); d != kDocs.end()) got = d->second(docs.at(label));
        else if (const auto s = kSigs.find(fn); s != kSigs.end()) got = s->second(sigs.at(label)[0], sigs.at(label)[1], sigs.at(label)[2]);
        else continue;

        QVERIFY2(got == want, qPrintable(QStringLiteral("%1 on %2: %3, was %4").arg(fn, label, got, want)));
        ++checked;
    }

    // Every reader the corpus names is checked here, or is one still out of reach.
    for (const QString& fn : std::as_const(named))
        QVERIFY2(kValues.count(fn) || kTexts.count(fn) || kDocs.count(fn) || kSigs.count(fn) || kNotCallableYet.contains(fn), qPrintable(fn));
    QVERIFY(checked > 800);
}

QTEST_GUILESS_MAIN(TestBoundedJson)
#include "tst_boundedjson.moc"
