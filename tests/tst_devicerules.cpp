/**
 * @file tst_devicerules.cpp
 * @brief The rules of linked devices that need no database (DeviceRules.h).
 *
 * What a device id is and how a device proves it is that device, how a
 * published list is read and when it may replace
 * the one on file, that only the account's identity key signs a list, which
 * frames a connection may send in each state, what a hello answer tells,
 * and how a per-device message is read and matched against the devices
 * that can read it.
 */

#include <QtTest>
#include "src/controller/handlers/DeviceRules.h"

namespace devices = synapsys::controller::devices;
using synapsys::model::DeviceState;

namespace {
    QString id(char c) { return QString(32, QLatin1Char(c)); }

    QString b64(int bytes, char fill = 'x') { return QString::fromLatin1(QByteArray(bytes, fill).toBase64()); }

    QJsonObject publish(quint32 version, const QStringList& ids, const QJsonValue& removed = QJsonValue::Undefined) {
        QJsonObject o{ {"version", static_cast<qint64>(version)}, {"devices", QJsonArray::fromStringList(ids)},
                       {"signature", b64(crypto_sign_BYTES)} };
        if (!removed.isUndefined()) o["removed"] = removed;
        return o;
    }

    QJsonObject key(const QString& device, bool own) {
        return QJsonObject{ {"deviceId", device}, {"own", own}, {"ratchetKey", b64(32)}, {"prevChain", "0"}, {"msgNum", 3},
                            {"nonce", b64(24)}, {"ciphertext", b64(48)} };
    }

    QJsonObject envelope(const QJsonArray& keys) {
        return QJsonObject{ {"body", QJsonObject{ {"ciphertext", b64(100)}, {"nonce", b64(24)} }}, {"keys", keys},
                            {"listVersion", 2}, {"ownListVersion", "4"} };
    }
}

class TestDeviceRules : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void deviceIds() {
        QVERIFY(devices::isDeviceId(id('a')));
        QVERIFY(devices::isDeviceId(QStringLiteral("0123456789abcdef0123456789abcdef")));
        QVERIFY(!devices::isDeviceId(id('A')));
        QVERIFY(!devices::isDeviceId(id('g')));
        QVERIFY(!devices::isDeviceId(QString(31, QLatin1Char('a'))));
        QVERIFY(!devices::isDeviceId(QString(33, QLatin1Char('a'))));
        QVERIFY(!devices::isDeviceId(QString()));
    }

    void deviceIdIsTheHashOfTheDeviceKey() {
        // A fixed vector, for the client to match: BLAKE2b-128 over the tag and the key 00 01 .. 1f.
        QByteArray counting(32, '\0');
        for (int i = 0; i < 32; ++i) counting[i] = static_cast<char>(i);
        QCOMPARE(devices::deviceIdOf(counting), QStringLiteral("d5a98daf260cd8446590e131e7eca535"));

        // Always a well-formed id, a different one for a different key; nothing for a key of another length.
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(pk, sk);
        const QByteArray key(reinterpret_cast<const char*>(pk), sizeof pk);
        QVERIFY(devices::isDeviceId(devices::deviceIdOf(key)));
        QVERIFY(devices::deviceIdOf(key) != devices::deviceIdOf(counting));
        QVERIFY(devices::deviceIdOf(QByteArray(31, 'x')).isEmpty());
        QVERIFY(devices::deviceIdOf(QByteArray(33, 'x')).isEmpty());
    }

    void helloProvesTheDeviceKey() {
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(pk, sk);
        const QByteArray key(reinterpret_cast<const char*>(pk), sizeof pk);
        const QString deviceId = devices::deviceIdOf(key);
        const QByteArray server(32, '\x11');
        const QByteArray nonce(32, '\x22');

        const QByteArray message = synapsys::network::deviceHelloMessage(server, "42", deviceId.toLatin1(), nonce);
        QByteArray signature(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(signature.data()), nullptr,
                             reinterpret_cast<const unsigned char*>(message.constData()), static_cast<unsigned long long>(message.size()), sk);

        const QJsonObject good{ {"deviceId", deviceId}, {"devicePub", QString::fromLatin1(key.toBase64())},
                                {"signature", QString::fromLatin1(signature.toBase64())} };
        devices::Hello hello;
        QVERIFY(devices::parseHello(good, &hello).isEmpty());
        QCOMPARE(hello.deviceId, deviceId);
        QVERIFY(devices::helloSignatureValid(hello, server, "42", nonce));

        // Another nonce (a spent one, another connection's, or none), account or server: not what was signed.
        QVERIFY(!devices::helloSignatureValid(hello, server, "42", QByteArray(32, '\x23')));
        QVERIFY(!devices::helloSignatureValid(hello, server, "42", QByteArray()));
        QVERIFY(!devices::helloSignatureValid(hello, server, "43", nonce));
        QVERIFY(!devices::helloSignatureValid(hello, QByteArray(32, '\x12'), "42", nonce));

        // Another device's key signing for this id: the id is not that key's hash.
        unsigned char otherPk[crypto_sign_PUBLICKEYBYTES], otherSk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(otherPk, otherSk);
        QJsonObject borrowed = good;
        borrowed["devicePub"] = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(otherPk), sizeof otherPk).toBase64());
        QCOMPARE(devices::parseHello(borrowed, &hello), QStringLiteral("INVALID_FORMAT"));

        // A flipped signature reads, and fails.
        QByteArray flipped = signature;
        flipped[7] = static_cast<char>(flipped[7] ^ 1);
        QJsonObject bad = good;
        bad["signature"] = QString::fromLatin1(flipped.toBase64());
        QVERIFY(devices::parseHello(bad, &hello).isEmpty());
        QVERIFY(!devices::helloSignatureValid(hello, server, "42", nonce));

        // Malformed: no key, a short signature, an id in capitals, the old shape with the id alone.
        QJsonObject noKey = good;
        noKey.remove("devicePub");
        QCOMPARE(devices::parseHello(noKey, &hello), QStringLiteral("INVALID_FORMAT"));
        QJsonObject shortSig = good;
        shortSig["signature"] = b64(63);
        QCOMPARE(devices::parseHello(shortSig, &hello), QStringLiteral("INVALID_FORMAT"));
        QJsonObject upper = good;
        upper["deviceId"] = deviceId.toUpper();
        QCOMPARE(devices::parseHello(upper, &hello), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(devices::parseHello(QJsonObject{ {"deviceId", deviceId} }, &hello), QStringLiteral("INVALID_FORMAT"));
    }

    void maxDevicesIsHeldToFive() {
        QCOMPARE(devices::maxDevicesFrom(0), 1);
        QCOMPARE(devices::maxDevicesFrom(3), 3);
        QCOMPARE(devices::maxDevicesFrom(50), 5);
        QCOMPARE(devices::maxDevicesFrom(-7), 1);
    }

    void listIsRead() {
        devices::ListPublish p;
        QVERIFY(devices::parseListPublish(publish(3, { id('b'), id('a') }), 5, &p).isEmpty());
        QCOMPARE(p.version, 3u);
        QCOMPARE(p.devices, (QStringList{ id('a'), id('b') }));   // sorted, as signed
        QCOMPARE(p.signature.size(), crypto_sign_BYTES);
        QVERIFY(!p.hasRemoved);

        QJsonObject asText = publish(3, { id('a') });
        asText["version"] = QStringLiteral("3");
        QVERIFY(devices::parseListPublish(asText, 5, &p).isEmpty());

        QVERIFY(devices::parseListPublish(publish(2, { id('a') }, QJsonArray{}), 5, &p).isEmpty());
        QVERIFY(p.hasRemoved && p.removed.isEmpty());

        QVERIFY(devices::parseListPublish(publish(2, { id('a') }, QJsonArray{ id('c') }), 5, &p).isEmpty());
        QCOMPARE(p.removed, QStringList{ id('c') });
    }

    void badListsAreRefused() {
        devices::ListPublish p;
        const QString invalid = QStringLiteral("INVALID_FORMAT");
        QCOMPARE(devices::parseListPublish(publish(0, { id('a') }), 5, &p), invalid);
        QCOMPARE(devices::parseListPublish(publish(1, {}), 5, &p), invalid);
        QCOMPARE(devices::parseListPublish(publish(1, { id('a'), id('a') }), 5, &p), invalid);
        QCOMPARE(devices::parseListPublish(publish(1, { id('A') }), 5, &p), invalid);
        QCOMPARE(devices::parseListPublish(publish(1, { id('a') }, QJsonArray{ id('Z') }), 5, &p), invalid);
        QCOMPARE(devices::parseListPublish(publish(1, { id('a') }, QStringLiteral("x")), 5, &p), invalid);

        QJsonObject fraction = publish(1, { id('a') });
        fraction["version"] = 1.5;
        QCOMPARE(devices::parseListPublish(fraction, 5, &p), invalid);

        QJsonObject shortSignature = publish(1, { id('a') });
        shortSignature["signature"] = b64(10);
        QCOMPARE(devices::parseListPublish(shortSignature, 5, &p), invalid);

        QCOMPARE(devices::parseListPublish(publish(1, { id('1'), id('2'), id('3') }), 2, &p), QStringLiteral("TOO_MANY_DEVICES"));
    }

    void firstDevicePublishesOnlyItself() {
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList none;

        QVERIFY(devices::parseListPublish(publish(1, { id('a') }), 5, &p).isEmpty());
        QVERIFY(devices::checkListPublish(p, none, DeviceState::First, id('a'), &removed).isEmpty());
        QVERIFY(removed.isEmpty());

        // Not another device, not more than itself, not at another version.
        QCOMPARE(devices::checkListPublish(p, none, DeviceState::First, id('b'), &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(1, { id('a'), id('b') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, none, DeviceState::First, id('a'), &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(2, { id('a') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, none, DeviceState::First, id('a'), &removed), QStringLiteral("STALE_VERSION"));

        // Someone published first: its list is not replaced by a "first" device.
        const devices::StoredList taken{ true, 1, { id('c') } };
        QVERIFY(devices::parseListPublish(publish(2, { id('a') }, QJsonArray{ id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, taken, DeviceState::First, id('a'), &removed), QStringLiteral("STALE_VERSION"));
    }

    void linkedDeviceRules() {
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList stored{ true, 4, { id('a'), id('b') } };

        // Adding a device: the next version.
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QVERIFY(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed).isEmpty());
        QVERIFY(removed.isEmpty());

        // Any other version is stale.
        QVERIFY(devices::parseListPublish(publish(4, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("STALE_VERSION"));
        QVERIFY(devices::parseListPublish(publish(7, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("STALE_VERSION"));

        // Removing one, said exactly.
        QVERIFY(devices::parseListPublish(publish(5, { id('a') }, QJsonArray{ id('b') }), 5, &p).isEmpty());
        QVERIFY(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed).isEmpty());
        QCOMPARE(removed, QStringList{ id('b') });

        // Not said, or said wrong.
        QVERIFY(devices::parseListPublish(publish(5, { id('a') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("INVALID_FORMAT"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a') }, QJsonArray{ id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("INVALID_FORMAT"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b') }, QJsonArray{ id('b') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("INVALID_FORMAT"));

        // No device removes itself.
        QVERIFY(devices::parseListPublish(publish(5, { id('b') }, QJsonArray{ id('a') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Linked, id('a'), &removed), QStringLiteral("NOT_ALLOWED"));

        // A device removed since it said hello is linked no more: it cannot put itself back.
        const devices::StoredList without{ true, 4, { id('b'), id('c') } };
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, without, DeviceState::Linked, id('a'), &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b') }, QJsonArray{ id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, without, DeviceState::Linked, id('a'), &removed), QStringLiteral("NOT_ALLOWED"));

        // Only a linked device, or the first one, publishes at all.
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Unlinked, id('c'), &removed), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::None, id('a'), &removed), QStringLiteral("NOT_ALLOWED"));
    }

    void onlyTheIdentityKeySignsAList() {
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(pk, sk);
        const QString signPublic = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(pk), sizeof pk).toBase64());
        const QByteArray server(32, '\x11');
        const QStringList ids{ id('a'), id('b') };

        const QByteArray message = synapsys::network::deviceListMessage(server, "42", 3, devices::idBytes(ids));
        QByteArray signature(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(signature.data()), nullptr,
                             reinterpret_cast<const unsigned char*>(message.constData()), static_cast<unsigned long long>(message.size()), sk);

        QVERIFY(devices::listSignatureValid(signPublic, server, "42", 3, ids, signature));

        // Another version, account, server, or set: not what was signed.
        QVERIFY(!devices::listSignatureValid(signPublic, server, "42", 4, ids, signature));
        QVERIFY(!devices::listSignatureValid(signPublic, server, "43", 3, ids, signature));
        QVERIFY(!devices::listSignatureValid(signPublic, QByteArray(32, '\x12'), "42", 3, ids, signature));
        QVERIFY(!devices::listSignatureValid(signPublic, server, "42", 3, { id('a'), id('b'), id('c') }, signature));

        // Another key, or none.
        unsigned char otherPk[crypto_sign_PUBLICKEYBYTES], otherSk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(otherPk, otherSk);
        const QString other = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(otherPk), sizeof otherPk).toBase64());
        QVERIFY(!devices::listSignatureValid(other, server, "42", 3, ids, signature));
        QVERIFY(!devices::listSignatureValid(QString(), server, "42", 3, ids, signature));

        QByteArray flipped = signature;
        flipped[5] = static_cast<char>(flipped[5] ^ 1);
        QVERIFY(!devices::listSignatureValid(signPublic, server, "42", 3, ids, flipped));
    }

    void framesByState() {
        // Before a device is named, nothing of direct messages but naming it and the mailbox switch.
        QVERIFY(devices::gateRefusal(MAGIC_DEVICE_HELLO, DeviceState::None) == nullptr);
        QVERIFY(devices::gateRefusal(MAGIC_DM_MAILBOX_PREF_UPDATE, DeviceState::None) == nullptr);
        QCOMPARE(QString::fromLatin1(devices::gateRefusal(MAGIC_DM_MESSAGE_SEND, DeviceState::None)), QStringLiteral("DEVICE_REQUIRED"));
        QCOMPARE(QString::fromLatin1(devices::gateRefusal(MAGIC_PREKEY_UPLOAD, DeviceState::None)), QStringLiteral("DEVICE_REQUIRED"));

        // The key log's heads and proofs are public: any state may ask (17b-2).
        for (const DeviceState state : { DeviceState::None, DeviceState::First, DeviceState::Unlinked, DeviceState::Linked }) {
            QVERIFY(devices::gateRefusal(MAGIC_KEYLOG_HEAD, state) == nullptr);
            QVERIFY(devices::gateRefusal(MAGIC_KEYLOG_CONSISTENCY, state) == nullptr);
        }

        // Other categories are never this rule's.
        QVERIFY(devices::gateRefusal(MAGIC_CHAT_SEND, DeviceState::None) == nullptr);
        QVERIFY(devices::gateRefusal(MAGIC_BLOCK_SET, DeviceState::Unlinked) == nullptr);
        QVERIFY(!devices::isDmRequest(MAGIC_DM_MESSAGE_RECEIVE));
        QVERIFY(devices::isDmRequest(MAGIC_LINK_MSG));

        // The first device sets itself up.
        for (const quint32 allowed : { MAGIC_DM_KEY_UPLOAD, MAGIC_DEVICE_LIST_PUBLISH, MAGIC_PREKEY_UPLOAD })
            QVERIFY(devices::gateRefusal(allowed, DeviceState::First) == nullptr);
        for (const quint32 refused : { MAGIC_DM_MESSAGE_SEND, MAGIC_PREKEY_BUNDLE_REQUEST, MAGIC_LINK_WAIT, MAGIC_LINK_JOIN,
                                       MAGIC_DEVICE_LIST_FETCH, MAGIC_DM_REQUEST })
            QCOMPARE(QString::fromLatin1(devices::gateRefusal(refused, DeviceState::First)), QStringLiteral("DEVICE_NOT_LINKED"));

        // A device the list does not hold links, looks at its own list, or starts over; it may
        // send a list too, which the handler takes only with a backup code's admit token (17d-3).
        for (const quint32 allowed : { MAGIC_LINK_WAIT, MAGIC_LINK_MSG, MAGIC_LINK_END, MAGIC_DEVICE_LIST_FETCH, MAGIC_DM_KEY_UPLOAD,
                                       MAGIC_DEVICE_LIST_PUBLISH })
            QVERIFY(devices::gateRefusal(allowed, DeviceState::Unlinked) == nullptr);
        for (const quint32 refused : { MAGIC_LINK_JOIN, MAGIC_PREKEY_UPLOAD, MAGIC_DM_MESSAGE_SEND,
                                       MAGIC_DM_MAILBOX_ACK, MAGIC_PREKEY_BUNDLE_REQUEST })
            QCOMPARE(QString::fromLatin1(devices::gateRefusal(refused, DeviceState::Unlinked)), QStringLiteral("DEVICE_NOT_LINKED"));

        // A linked device does everything but wait to be linked.
        for (const quint32 allowed : { MAGIC_DM_MESSAGE_SEND, MAGIC_LINK_JOIN, MAGIC_LINK_MSG, MAGIC_DEVICE_LIST_PUBLISH,
                                       MAGIC_PREKEY_BUNDLE_REQUEST, MAGIC_DM_MAILBOX_ACK })
            QVERIFY(devices::gateRefusal(allowed, DeviceState::Linked) == nullptr);
        QCOMPARE(QString::fromLatin1(devices::gateRefusal(MAGIC_LINK_WAIT, DeviceState::Linked)), QStringLiteral("DEVICE_NOT_LINKED"));
    }

    void helloTellsLastActivityToTheAccountsOwnDevices() {
        // A linked device shows it; one recovering into a full list picks by it which device makes room.
        QVERIFY(devices::helloCarriesLastActive(DeviceState::Linked));
        QVERIFY(devices::helloCarriesLastActive(DeviceState::Unlinked));

        // A first device has no list, and a connection not named yet is answered nothing.
        QVERIFY(!devices::helloCarriesLastActive(DeviceState::First));
        QVERIFY(!devices::helloCarriesLastActive(DeviceState::None));
    }

    void aListAtTheLimitMayNameOneThatLeaves() {
        // What a recovery that makes room sends reads: the full length, one removed.
        devices::ListPublish p;
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 3, &p).isEmpty());
        QCOMPARE(p.devices.size(), 3);
        QVERIFY(p.hasRemoved);
        QCOMPARE(p.removed, QStringList{ id('b') });

        // Without the admit token the rules of any publish still refuse it from a device not listed.
        QStringList removed;
        const devices::StoredList full{ true, 7, { id('a'), id('b'), id('c') } };
        QCOMPARE(devices::checkListPublish(p, full, DeviceState::Unlinked, id('d'), &removed), QStringLiteral("NOT_ALLOWED"));
    }

    void messageIsRead() {
        devices::Envelope e;
        QVERIFY(devices::parseEnvelope(envelope({ key(id('a'), false), key(id('b'), false), key(id('c'), true) }), 5, &e).isEmpty());
        QCOMPARE(e.listVersion, 2u);
        QCOMPARE(e.ownListVersion, 4u);
        QCOMPARE(e.keys.size(), 3);
        QCOMPARE(e.keys[0].msgNum, 3u);
        QCOMPARE(e.devicesFor(false), (QStringList{ id('a'), id('b') }));
        QCOMPARE(e.devicesFor(true), QStringList{ id('c') });

        // A device of each side may share nothing with the other, but appear once on its own.
        QVERIFY(devices::parseEnvelope(envelope({ key(id('a'), false), key(id('a'), true) }), 5, &e).isEmpty());
        QCOMPARE(devices::parseEnvelope(envelope({ key(id('a'), false), key(id('a'), false) }), 5, &e), QStringLiteral("INVALID_FORMAT"));
    }

    void badMessagesAreRefused() {
        devices::Envelope e;
        const QString invalid = QStringLiteral("INVALID_FORMAT");

        QCOMPARE(devices::parseEnvelope(envelope({}), 5, &e), invalid);

        // 1 + 2 x MAX_DEVICES keys at most.
        QJsonArray many;
        for (int i = 0; i < 4; ++i) many.append(key(QString(31, QLatin1Char('a')) + QChar(u'0' + i), false));
        QVERIFY(devices::parseEnvelope(envelope(many), 3, &e).isEmpty());
        QCOMPARE(devices::parseEnvelope(envelope(many), 1, &e), invalid);

        QJsonObject bigKey = key(id('a'), false);
        bigKey["ciphertext"] = b64(devices::kMaxKeyCiphertextBytes + 1);
        QCOMPARE(devices::parseEnvelope(envelope({ bigKey }), 5, &e), invalid);

        QJsonObject badRatchet = key(id('a'), false);
        badRatchet["ratchetKey"] = b64(31);
        QCOMPARE(devices::parseEnvelope(envelope({ badRatchet }), 5, &e), invalid);

        QJsonObject badCounter = key(id('a'), false);
        badCounter["msgNum"] = -1;
        QCOMPARE(devices::parseEnvelope(envelope({ badCounter }), 5, &e), invalid);

        QJsonObject badOwn = key(id('a'), false);
        badOwn["own"] = QStringLiteral("yes");
        QCOMPARE(devices::parseEnvelope(envelope({ badOwn }), 5, &e), invalid);

        QJsonObject tooLong = envelope({ key(id('a'), false) });
        tooLong["body"] = QJsonObject{ {"ciphertext", b64(devices::kMaxBodyBytes + 1)}, {"nonce", b64(24)} };
        QCOMPARE(devices::parseEnvelope(tooLong, 5, &e), QStringLiteral("MESSAGE_TOO_LONG"));

        QJsonObject badNonce = envelope({ key(id('a'), false) });
        badNonce["body"] = QJsonObject{ {"ciphertext", b64(10)}, {"nonce", b64(12)} };
        QCOMPARE(devices::parseEnvelope(badNonce, 5, &e), invalid);

        QJsonObject noVersion = envelope({ key(id('a'), false) });
        noVersion.remove("ownListVersion");
        QCOMPARE(devices::parseEnvelope(noVersion, 5, &e), invalid);
    }

    void keysMustReachExactlyTheReachableDevices() {
        devices::Envelope e;
        QVERIFY(devices::parseEnvelope(envelope({ key(id('a'), false), key(id('b'), false), key(id('c'), true) }), 5, &e).isEmpty());

        QVERIFY(devices::keysMatch(e, { id('a'), id('b') }, 2, { id('c') }, 4));

        // A device more or less on either side, or a list that moved on.
        QVERIFY(!devices::keysMatch(e, { id('a') }, 2, { id('c') }, 4));
        QVERIFY(!devices::keysMatch(e, { id('a'), id('b'), id('d') }, 2, { id('c') }, 4));
        QVERIFY(!devices::keysMatch(e, { id('a'), id('b') }, 2, {}, 4));
        QVERIFY(!devices::keysMatch(e, { id('a'), id('b') }, 3, { id('c') }, 4));
        QVERIFY(!devices::keysMatch(e, { id('a'), id('b') }, 2, { id('c') }, 5));
    }
};

QTEST_MAIN(TestDeviceRules)
#include "tst_devicerules.moc"
