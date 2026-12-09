/**
 * @file tst_transcripts.cpp
 * @brief Golden vectors for every signed transcript in SecureProtocol.h.
 *
 * Computed apart from this code from the documented field order. Byte-identical in both repos (src/shared/SHA256SUMS):
 * a change to any label or field fails here first.
 */

#include <QCryptographicHash>
#include <QtTest>
#include "src/shared/SecureProtocol.h"

namespace net = synapsys::network;

namespace {

/** @brief Byte i is (seed + 7 * i) mod 256. */
QByteArray fill(int n, int seed) {
    QByteArray out(n, '\0');
    for (int i = 0; i < n; ++i) out[i] = static_cast<char>((seed + 7 * i) % 256);
    return out;
}

const QByteArray kDevice1 = "0123456789abcdef0123456789abcdef";
const QByteArray kDevice2 = "fedcba9876543210fedcba9876543210";
const QByteArray kHub = "00112233445566778899aabbccddeeff";
const QByteArray kChannel = "ffeeddccbbaa99887766554433221100";

}

class TestTranscripts : public QObject {
    Q_OBJECT

private slots:
    void framing();
    void frameAssociatedData();
    void vectors_data();
    void vectors();
    void protocolRange_data();
    void protocolRange();
};

void TestTranscripts::framing() {
    QByteArray out;
    net::appendFramed(out, "abc");
    net::appendFramed(out, QByteArray());
    QCOMPARE(out, QByteArray::fromHex("0000000361626300000000"));
}

void TestTranscripts::frameAssociatedData() {
    QCOMPARE(net::frame::associatedData(), QByteArray("SynapSYS-frame-v3\0", 18));
}

void TestTranscripts::vectors_data() {
    QTest::addColumn<QByteArray>("bytes");
    QTest::addColumn<QByteArray>("label");
    QTest::addColumn<int>("size");
    QTest::addColumn<QByteArray>("sha256");

    const QList<net::DmDeviceBundle> devices = {
        { kDevice1, fill(32, 8), fill(64, 9), 1700000000001, fill(32, 10), 17 },
        { kDevice2, fill(32, 11), fill(64, 12), 1700000000002, QByteArray(), 99 },
    };
    const QList<QByteArray> ids = { kDevice1, kDevice2 };

    QTest::newRow("handshake")
        << net::handshakeTranscript(fill(32, 1), fill(32, 2), fill(32, 3), "Test Server", fill(32, 4), 70)
        << QByteArray("SynapSYS-handshake-v3") << 185
        << QByteArray("213547921c22dec1d90a6bb13044fd4dbb0f257c35e8908b43b1296c3be846e6");
    QTest::newRow("handshake no icon")
        << net::handshakeTranscript(fill(32, 1), fill(32, 2), fill(32, 3), "Test Server", QByteArray(), 70)
        << QByteArray("SynapSYS-handshake-v3") << 153
        << QByteArray("2b83d05f6335e8b25c232fe0acb6410cfd82505d0c6b4415656ec7ad91d26635");
    QTest::newRow("dm identity")
        << net::dmIdentityTranscript("42", fill(32, 5), fill(32, 6), 1700000000000)
        << QByteArray("SynapSYS-dm-identity-v1") << 118
        << QByteArray("f9b5929a79925586797b5a35129e2b3412aa9937aeade0eabcc471808bb50696");
    QTest::newRow("dm bundle")
        << net::dmBundleTranscript("42", fill(32, 5), fill(32, 6), 3, fill(64, 7), devices, 1700000000003)
        << QByteArray("SynapSYS-dm-bundle-v2") << 558
        << QByteArray("b928fc7ce21639b92d171a4e9292e28aebe03629eaf72a7b05487781a72aa539");
    QTest::newRow("signed prekey")
        << net::signedPrekeyMessage(fill(32, 13), "42", kDevice1, 1700000000001, fill(32, 8))
        << QByteArray("SynapSYS-dm-signed-prekey-v2") << 159
        << QByteArray("f377f0419091082ecf93db8ffd7b576311f8f4e8984b9415d29ad33b3f49ecce");
    QTest::newRow("device list")
        << net::deviceListMessage(fill(32, 13), "42", 3, ids)
        << QByteArray("SynapSYS/dm/device-list/v1") << 150
        << QByteArray("9928e911bd65c900c85f10ddf0ca99b79a922a98a0aad9af854aac57b236a6e8");
    QTest::newRow("device list empty")
        << net::deviceListMessage(fill(32, 13), "42", 1, {})
        << QByteArray("SynapSYS/dm/device-list/v1") << 78
        << QByteArray("b6f25bbdd6823c4fe048c3a58cd0ba2f4a9a05cf31de4bc2659db2c0239e0274");
    QTest::newRow("plexus link")
        << net::plexusLinkMessage(fill(32, 14), fill(32, 15), fill(32, 16), fill(32, 17))
        << QByteArray("SynapSYS/plexus/link/v1") << 167
        << QByteArray("09378d0561e10c1ff24adcce7a8988afc4ad860a6bea6e8e76e1ce991dda3e96");
    QTest::newRow("hub member")
        << net::hubMemberMessage(fill(32, 18), kHub, fill(32, 19), 42, "user1", "User \xC5\x8Cne", fill(32, 20),
                                 fill(32, 6), 1700000000004)
        << QByteArray("SynapSYS/plexus/hub/member/v1") << 254
        << QByteArray("aa11b190206c8f55a529892760388afdf349c80eadbb6064376913bd05ef8303");
    QTest::newRow("hub member v2")
        << net::hubMemberMessage(fill(32, 18), kHub, fill(32, 19), 42, "user1", "User \xC5\x8Cne", fill(32, 20),
                                 fill(32, 6), 1700000000004, QByteArray(64, 'b'), "Makes\nbenches", "At the workshop")
        << QByteArray("SynapSYS/plexus/hub/member/v2") << 358
        << QByteArray("7945127b2c37e4068ea9e668038403257570b1d3387b07a0fa32cc54e72b0a43");
    QTest::newRow("hub post")
        << net::hubPostMessage(fill(32, 18), kHub, kChannel, fill(32, 19), 18446744073709551615ULL, "post", kDevice1,
                               1700000000005, fill(32, 21))
        << QByteArray("SynapSYS/plexus/hub/post/v1") << 292
        << QByteArray("845828c3b371b827c8352f051ebf6ad048ae869bffa3445eb213ff4bf53a2424");
    QTest::newRow("hub call key")
        << net::hubCallKeyMessage(fill(32, 18), kHub, kChannel, kDevice2, 7, fill(32, 22))
        << QByteArray("SynapSYS/plexus/hub/callkey/v1") << 215
        << QByteArray("85f632891f3b07ae1231236c161ac951ab3adf3826dffe274095829b5129c106");
    QTest::newRow("hub moved")
        << net::hubMovedMessage(fill(32, 18), kHub, fill(32, 23), 1700000000006)
        << QByteArray("SynapSYS/plexus/hub/moved/v1") << 153
        << QByteArray("705c290a5b0842d2f50892857306dd5e5db68cc49c6abf49b074457f5a537091");
    QTest::newRow("key log head")
        << net::keyLogHeadMessage(fill(32, 13), 1234567, fill(32, 24), 1700000000007)
        << QByteArray("SynapSYS/keylog/sth/v1") << 122
        << QByteArray("cfdf06f2b1f2bf624bb1b566240b155aafeac5ca557bdc3498987ef85dbf9d34");
    QTest::newRow("device hello")
        << net::deviceHelloMessage(fill(32, 13), "42", kDevice1, fill(32, 25))
        << QByteArray("SynapSYS/dm/device-hello/v1") << 141
        << QByteArray("c9d96cbdbe4c76e241ede1bdf5f34d530392a406bc44382c220c4d611e8367bc");
    QTest::newRow("device list transcript")
        << net::deviceListTranscript("42", 3, ids, fill(64, 26), 1700000000008)
        << QByteArray("SynapSYS-dm-device-list-v1") << 199
        << QByteArray("84429cad574b6f625dc88c9e808e6c255a6a9cded3e75824de0f1ac3253c7ebc");
}

void TestTranscripts::vectors() {
    QFETCH(QByteArray, bytes);
    QFETCH(QByteArray, label);
    QFETCH(int, size);
    QFETCH(QByteArray, sha256);

    QVERIFY(bytes.startsWith(label));
    QCOMPARE(bytes.size(), size);
    QCOMPARE(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex(), sha256);
}

void TestTranscripts::protocolRange_data() {
    QTest::addColumn<int>("version");
    QTest::addColumn<int>("min");
    QTest::addColumn<bool>("accepted");

    const int v = net::kProtocolVersion;
    QTest::newRow("same") << v << int(net::kProtocolMin) << true;
    QTest::newRow("newer peer, still talks down to us") << v + 1 << v << true;
    QTest::newRow("newer peer, needs a newer us") << v + 1 << v + 1 << false;
    QTest::newRow("older than we talk to") << net::kProtocolMin - 1 << net::kProtocolMin - 1 << false;
    QTest::newRow("no min, as before 1.0") << 72 << -1 << false;
    QTest::newRow("min above its version") << v << v + 1 << false;
    QTest::newRow("version past a byte") << 256 << v << false;
}

void TestTranscripts::protocolRange() {
    QFETCH(int, version);
    QFETCH(int, min);
    QFETCH(bool, accepted);
    QCOMPARE(net::protocolAccepts(version, min), accepted);
}

QTEST_APPLESS_MAIN(TestTranscripts)
#include "tst_transcripts.moc"
