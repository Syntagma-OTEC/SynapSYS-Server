/**
 * @file tst_plexushubcall.cpp
 * @brief Calls in hub voice and streaming channels (17g-6c): the key's sealing, the names LiveKit knows, participants, rights.
 *
 * Everything here is rules/plexus/PlexusHubCallRules.h, which needs no socket: a
 * call key sealed to a card's Ed25519 key opens with that account's key pair
 * (the X25519 forms a member's client derives) and no other; the room and
 * identities a hub call uses; a participant as the wire has it, read
 * strictly; what each state may send to LiveKit; who may moderate whom; a
 * member's own changes read strictly; the host's refusals a home server
 * passes on.
 */

#include <QtTest>

#include "src/rules/plexus/PlexusHubCallRules.h"

#include <sodium.h>

using namespace synapsys::services;
using namespace synapsys::services::plexushubcall;

namespace {
    /** @brief An account's identity signing key pair, as the client's DM identity holds it. */
    struct KeyPair {
        QByteArray pub;
        QByteArray secret;
    };

    KeyPair newPair() {
        KeyPair k;
        k.pub.resize(crypto_sign_PUBLICKEYBYTES);
        k.secret.resize(crypto_sign_SECRETKEYBYTES);
        crypto_sign_keypair(reinterpret_cast<unsigned char*>(k.pub.data()), reinterpret_cast<unsigned char*>(k.secret.data()));
        return k;
    }

    const QString kHub = QStringLiteral("0123456789abcdef0123456789abcdef");
    const QString kChannel = QStringLiteral("fedcba9876543210fedcba9876543210");
    const QString kFp = QString(64, QLatin1Char('a'));
}

class TestPlexusHubCall : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void aSealedKeyOpensWithTheCardsAccountOnly() {
        const KeyPair member = newPair();
        const KeyPair other = newPair();
        const QByteArray key = freshKey();
        QCOMPARE(key.size(), kKeyBytes);
        QVERIFY(freshKey() != key);

        // Sealed to the card's signPub: the account's own key pair opens it, by the X25519 forms of both halves.
        const QByteArray sealed = sealKey(member.pub, key);
        QCOMPARE(sealed.size(), kKeyBytes + static_cast<int>(crypto_box_SEALBYTES));
        QCOMPARE(openKey(member.pub, member.secret, sealed), key);

        // The same by hand, as a client does it with libsodium.
        unsigned char pk[crypto_box_PUBLICKEYBYTES], sk[crypto_box_SECRETKEYBYTES];
        QCOMPARE(crypto_sign_ed25519_pk_to_curve25519(pk, reinterpret_cast<const unsigned char*>(member.pub.constData())), 0);
        QCOMPARE(crypto_sign_ed25519_sk_to_curve25519(sk, reinterpret_cast<const unsigned char*>(member.secret.constData())), 0);
        QByteArray opened(kKeyBytes, '\0');
        QCOMPARE(crypto_box_seal_open(reinterpret_cast<unsigned char*>(opened.data()), reinterpret_cast<const unsigned char*>(sealed.constData()),
                                      static_cast<unsigned long long>(sealed.size()), pk, sk), 0);
        QCOMPARE(opened, key);

        // Each sealing is its own (an ephemeral key), and nobody else opens one; a changed byte opens nothing.
        QVERIFY(sealKey(member.pub, key) != sealed);
        QVERIFY(openKey(other.pub, other.secret, sealed).isEmpty());
        QByteArray tampered = sealed;
        tampered[tampered.size() - 1] = static_cast<char>(tampered.at(tampered.size() - 1) ^ 0x01);
        QVERIFY(openKey(member.pub, member.secret, tampered).isEmpty());

        // A key of the wrong size, or one that is no curve point, seals nothing.
        QVERIFY(sealKey(member.pub.left(31), key).isEmpty());
        QVERIFY(sealKey(QByteArray(32, '\0'), key).isEmpty());
        QVERIFY(sealKey(member.pub, QByteArray()).isEmpty());
        QVERIFY(openKey(member.pub, member.secret, sealed.left(crypto_box_SEALBYTES)).isEmpty());
    }

    void theCallKeyVector() {
        // The host's identity key from a fixed seed; a fixed sealed blob (sealing is randomized, the signature covers its hash).
        QByteArray seed(32, '\0');
        for (int i = 0; i < 32; ++i) seed[i] = static_cast<char>(0x40 + i);
        QByteArray hostPub(crypto_sign_PUBLICKEYBYTES, '\0'), hostSecret(crypto_sign_SECRETKEYBYTES, '\0');
        crypto_sign_seed_keypair(reinterpret_cast<unsigned char*>(hostPub.data()), reinterpret_cast<unsigned char*>(hostSecret.data()),
                                 reinterpret_cast<const unsigned char*>(seed.constData()));
        QByteArray sealed(kKeyBytes + static_cast<int>(crypto_box_SEALBYTES), '\0');
        for (int i = 0; i < sealed.size(); ++i) sealed[i] = static_cast<char>(i);
        const QString callId = QStringLiteral("00112233445566778899aabbccddeeff");
        const int keyIndex = 3;

        const QByteArray message = keyMessage(hostPub, kHub, kChannel, callId, keyIndex, sealed);
        QByteArray sig(crypto_sign_BYTES, '\0');
        crypto_sign_detached(reinterpret_cast<unsigned char*>(sig.data()), nullptr, reinterpret_cast<const unsigned char*>(message.constData()),
                             static_cast<unsigned long long>(message.size()), reinterpret_cast<const unsigned char*>(hostSecret.constData()));
        // The vector of workbench/17G6C-SPEC.md "Call key vector" (the client tests against the same).
        QCOMPARE(hostPub.toHex(), QByteArray("2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d"));
        QCOMPARE(plexushub::payloadHash(sealed).toHex(), QByteArray("066de1009daca2b8390a9dc734bce547ac4e3cc4531645bb8b9cbc0070941d88"));
        QCOMPARE(message.toHex(), QByteArray("53796e61705359532f706c657875732f6875622f63616c6c6b65792f7631000000202543b92ff1095511476adc8369db6ddc93"
                                             "3665a11978dda1404ee1066ca9559d0000002030313233343536373839616263646566303132333435363738396162"
                                             "636465660000002066656463626139383736353433323130666564636261393837363534333231300000002030303131"
                                             "3232333334343535363637373838393961616262636364646565666600000001330000002006"
                                             "6de1009daca2b8390a9dc734bce547ac4e3cc4531645bb8b9cbc0070941d88"));
        QCOMPARE(sig.toHex(), QByteArray("4a4235adacad2de925ec2734f2b4150979d396e4aa5a093d0cb0869207cdd87c"
                                         "4c72983cf06dc9ce90ed882d13a2274a9cee2067855f1c5cb16329373b22af08"));
        QVERIFY(keySigned(hostPub, kHub, kChannel, callId, keyIndex, sealed, sig));

        // Another session, index, call, blob or host: refused (a home server cannot pass one key off as another).
        QByteArray changed = sealed;
        changed[0] = static_cast<char>(0x7f);
        QVERIFY(!keySigned(hostPub, kHub, kChannel, QString(32, QLatin1Char('f')), keyIndex, sealed, sig));
        QVERIFY(!keySigned(hostPub, kHub, kChannel, callId, keyIndex + 1, sealed, sig));
        QVERIFY(!keySigned(hostPub, kChannel, kHub, callId, keyIndex, sealed, sig));
        QVERIFY(!keySigned(hostPub, kHub, kChannel, callId, keyIndex, changed, sig));
        QVERIFY(!keySigned(newPair().pub, kHub, kChannel, callId, keyIndex, sealed, sig));
        QVERIFY(!keySigned(hostPub, kHub, kChannel, callId, keyIndex, sealed, sig.left(63)));
    }

    void theNamesLiveKitKnows() {
        // The room of a hub's channel, and only that shape is swept as one.
        const QString room = roomFor(kHub, kChannel);
        QCOMPARE(room, QStringLiteral("h%1_%2").arg(kHub, kChannel));
        QVERIFY(isHubRoom(room));
        QVERIFY(!isHubRoom(QStringLiteral("x1_2_3")));
        QVERIFY(!isHubRoom(QStringLiteral("c42")));
        QVERIFY(!isHubRoom(room.toUpper()));
        QVERIFY(!isHubRoom(room + QLatin1Char('0')));
        QVERIFY(!isHubRoom(QStringLiteral("h%1-%2").arg(kHub, kChannel)));

        // A member here as their device; one of another server as the store key their client names them by, and the slot.
        QCOMPARE(LiveKit::identityForDevice(7, QString(32, QLatin1Char('d'))), QStringLiteral("u7.") + QString(32, QLatin1Char('d')));
        const KeyPair server = newPair();
        const QString tag = plexuscall::serverTag(server.pub);
        QCOMPARE(tag.size(), 32);
        const QString slot = plexuscall::randomHex32();
        QCOMPARE(plexuscall::remoteIdentity(tag, 42, slot), QStringLiteral("r%1-42.%2").arg(tag, slot));
    }

    void aParticipantIsReadStrictly() {
        Participant p;
        p.fp = kFp;
        p.userId = 9;
        QCOMPARE(p.json(), (QJsonObject{ {"fp", kFp}, {"userId", "9"} }));

        // Fields only when not their default, and back the same.
        p.muted = p.serverMuted = p.screen = p.watching = true;
        p.voice = false;
        p.title = QStringLiteral("Slides");
        p.liveSince = 1767225600000LL;
        const QJsonObject full = p.json();
        QCOMPARE(full.value("voice").toBool(true), false);
        QVERIFY(!full.contains("deafened") && !full.contains("camera"));
        const auto back = Participant::parse(full);
        QVERIFY(back);
        QCOMPARE(back->json(), full);

        // Hostile ones: a short fingerprint, a bad id, a flag of the wrong type, a title too long, a time that is none.
        const auto with = [&full](const char* key, const QJsonValue& v) {
            QJsonObject o = full;
            o.insert(QLatin1String(key), v);
            return o;
        };
        QVERIFY(!Participant::parse(with("fp", QString(63, QLatin1Char('a')))));
        QVERIFY(!Participant::parse(with("userId", "0")));
        QVERIFY(!Participant::parse(with("userId", 9)));
        QVERIFY(!Participant::parse(with("muted", "yes")));
        QVERIFY(!Participant::parse(with("voice", 1)));
        QVERIFY(!Participant::parse(with("title", QString(kMaxTitleChars + 1, QLatin1Char('t')))));
        QVERIFY(!Participant::parse(with("liveSince", -5)));
        QVERIFY(!Participant::parse(QJsonValue("x")));

        // A list: nobody twice, at most kMaxListed.
        QVERIFY(participantsIn(QJsonArray{ full }));
        QVERIFY(!participantsIn(QJsonArray{ full, full }));
        QJsonArray many;
        for (int i = 1; i <= kMaxListed + 1; ++i) {
            Participant each;
            each.fp = kFp;
            each.userId = static_cast<uint64_t>(i);
            many.append(each.json());
        }
        QVERIFY(!participantsIn(many));
        many.removeLast();
        QVERIFY(participantsIn(many));
        QVERIFY(!participantsIn(QJsonObject{}));
    }

    void whatEachStateMaySend() {
        Participant p;
        p.fp = kFp;
        p.userId = 1;

        // A voice channel: the microphone always, a screen once granted, never a camera.
        QCOMPARE(sourcesFor(QStringLiteral("voice"), p), quint8(LiveKit::Microphone));
        p.voice = false;   // Means nothing in a voice channel.
        QCOMPARE(sourcesFor(QStringLiteral("voice"), p), quint8(LiveKit::Microphone));
        p.screen = p.camera = true;
        QCOMPARE(sourcesFor(QStringLiteral("voice"), p), quint8(LiveKit::Microphone | LiveKit::ScreenShare));

        // A streaming channel: a watcher only listens; streams as granted.
        QCOMPARE(sourcesFor(QStringLiteral("streaming"), p), quint8(LiveKit::ScreenShare | LiveKit::CameraVideo));
        p.voice = true;
        p.screen = p.camera = false;
        QCOMPARE(sourcesFor(QStringLiteral("streaming"), p), quint8(LiveKit::Microphone));

        // A moderator's mute takes the microphone.
        p.serverMuted = true;
        QCOMPARE(sourcesFor(QStringLiteral("streaming"), p), quint8(0));
        QCOMPARE(sourcesFor(QStringLiteral("voice"), p), quint8(0));
    }

    void moderatorsActOnLowerRanksOnly() {
        using plexushub::Rank;
        QVERIFY(mayModerate(Rank::Moderator, Rank::Member));
        QVERIFY(mayModerate(Rank::Admin, Rank::Moderator));
        QVERIFY(mayModerate(Rank::Owner, Rank::Admin));
        QVERIFY(!mayModerate(Rank::Member, Rank::Member));
        QVERIFY(!mayModerate(Rank::Moderator, Rank::Moderator));
        QVERIFY(!mayModerate(Rank::Moderator, Rank::Admin));
        QVERIFY(!mayModerate(Rank::Admin, Rank::Owner));
        QVERIFY(!mayModerate(Rank::Owner, Rank::Owner));

        for (const char* a : { "mute", "unmute", "disconnect", "stopstream" }) QVERIFY(validAction(QLatin1String(a)));
        for (const char* a : { "deafen", "ban", "", "Mute" }) QVERIFY(!validAction(QLatin1String(a)));
        for (const char* r : { "disconnected", "left", "banned", "host", "link", "time", "channel" }) QVERIFY(validEndReason(QLatin1String(r)));
        QVERIFY(!validEndReason(QStringLiteral("whatever")));
    }

    void ownChangesAreReadStrictly() {
        QString why;
        const auto r = SetRequest::parse(QJsonObject{ {"hostFp", ""}, {"hub", kHub}, {"muted", true}, {"screen", false}, {"title", " Talk "} }, &why);
        QVERIFY2(r, qPrintable(why));
        QCOMPARE(*r->muted, true);
        QCOMPARE(*r->screen, false);
        QCOMPARE(*r->title, QStringLiteral("Talk"));
        QVERIFY(!r->deafened && !r->voice && !r->camera && !r->watching);
        QCOMPARE(r->json(), (QJsonObject{ {"muted", true}, {"screen", false}, {"title", "Talk"} }));

        // Nothing to change, a flag of the wrong type, a title too long.
        QVERIFY(!SetRequest::parse(QJsonObject{ {"hub", kHub} }, &why));
        QCOMPARE(why, QStringLiteral("INVALID_FORMAT"));
        QVERIFY(!SetRequest::parse(QJsonObject{ {"camera", "on"} }, &why));
        QCOMPARE(why, QStringLiteral("INVALID_FORMAT"));
        QVERIFY(!SetRequest::parse(QJsonObject{ {"title", QString(kMaxTitleChars + 1, QLatin1Char('t'))} }, &why));
        QCOMPARE(why, QStringLiteral("TOO_LONG"));
        QVERIFY(!SetRequest::parse(QJsonObject{ {"title", 5} }, &why));
    }

    void aHostSaysOnlyWhatTheHeaderNames() {
        for (const char* e : { "CALL_FULL", "STREAMS_FULL", "ROOM_SHARE_TAKEN", "BANNED", "NOT_MEMBER", "CHANNEL_NOT_FOUND", "NO_TICKET" })
            QCOMPARE(passedError(QLatin1String(e)), QLatin1String(e));
        QCOMPARE(passedError(QStringLiteral("Your call was eaten")), QStringLiteral("CALL_UNAVAILABLE"));
        QCOMPARE(passedError(QString()), QStringLiteral("CALL_UNAVAILABLE"));
    }
};

QTEST_APPLESS_MAIN(TestPlexusHubCall)
#include "tst_plexushubcall.moc"
