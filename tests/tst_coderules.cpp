/**
 * @file tst_coderules.cpp
 * @brief The rules of recovery on any device that need no database (CodeRules.h, utils/CodeSet.h).
 *
 * How a set of code wraps and a keyring wrap are read, when a keyring wrap
 * may replace the one on file and how new it may be, what a verifier set's
 * id is and how a code finds its slot, which connections write the codes
 * and open them, what is kept of an admit token, and when a publish with
 * one may add its device to the list (making room in a full one).
 */

#include <QtTest>
#include "src/controller/handlers/CodeRules.h"

namespace codes = synapsys::controller::codes;
namespace devices = synapsys::controller::devices;
using synapsys::model::DeviceState;

namespace {
    QString id(char c) { return QString(32, QLatin1Char(c)); }

    QString b64(int bytes, char fill = 'x') { return QString::fromLatin1(QByteArray(bytes, fill).toBase64()); }

    QJsonObject wrap(char saltFill, int saltBytes = codes::kSaltBytes, int blobBytes = codes::kWrapBlobBytes) {
        return QJsonObject{ {"salt", b64(saltBytes, saltFill)}, {"blob", b64(blobBytes)} };
    }

    QJsonArray wraps(int n = codes::kSlots) {
        QJsonArray out;
        for (int i = 0; i < n; ++i) out.append(wrap(static_cast<char>('a' + i)));
        return out;
    }

    QJsonObject keyring(const QJsonValue& version = 3, int blobBytes = 200) {
        return QJsonObject{ {"version", version}, {"blob", b64(blobBytes)} };
    }

    QJsonObject publish(quint32 version, const QStringList& ids, const QJsonValue& removed = QJsonValue::Undefined) {
        QJsonObject o{ {"version", static_cast<qint64>(version)}, {"devices", QJsonArray::fromStringList(ids)},
                       {"signature", b64(crypto_sign_BYTES)} };
        if (!removed.isUndefined()) o["removed"] = removed;
        return o;
    }

    /** @brief A set as users.backup_codes holds it: "b2:" and 64 hex digits per code. */
    QStringList entries(char first = '0') {
        QStringList out;
        for (int i = 0; i < codes::kSlots; ++i) out << QStringLiteral("b2:") + QString(64, QLatin1Char(static_cast<char>(first + i)));
        return out;
    }
}

class TestCodeRules : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); }

    void sizes() {
        // Nonce, the 32-byte code key, tag.
        QCOMPARE(codes::kWrapBlobBytes, 72);
        QCOMPARE(codes::kSlots, 8);
        QCOMPARE(codes::kAdmitBytes, 32);
        QCOMPARE(codes::kAdmitLifetimeMs, qint64(15 * 60 * 1000));
    }

    void wrapsAreRead() {
        QVector<codes::Wrap> out;
        QVERIFY(codes::parseWraps(wraps(), &out).isEmpty());
        QCOMPARE(out.size(), 8);
        QCOMPARE(out[0].salt, QByteArray(16, 'a'));
        QCOMPARE(out[7].salt, QByteArray(16, 'h'));
        QCOMPARE(out[3].blob.size(), 72);
    }

    void badWrapsAreRefused() {
        QVector<codes::Wrap> out;
        const QString bad = QStringLiteral("INVALID_FORMAT");

        // Exactly one per code.
        QCOMPARE(codes::parseWraps(wraps(7), &out), bad);
        QCOMPARE(codes::parseWraps(wraps(9), &out), bad);
        QCOMPARE(codes::parseWraps(QJsonArray(), &out), bad);
        QCOMPARE(codes::parseWraps(QJsonValue(), &out), bad);
        QCOMPARE(codes::parseWraps(wrap('a'), &out), bad);

        // Each part exactly its size.
        for (const QJsonObject& w : { wrap('z', 15), wrap('z', 17), wrap('z', 16, 71), wrap('z', 16, 73), wrap('z', 16, 0) }) {
            QJsonArray a = wraps();
            a[2] = w;
            QCOMPARE(codes::parseWraps(a, &out), bad);
        }

        // Not base64, not an object, a field missing.
        QJsonArray a = wraps();
        a[0] = QJsonObject{ {"salt", QStringLiteral("!!!!")}, {"blob", b64(72)} };
        QCOMPARE(codes::parseWraps(a, &out), bad);
        a = wraps();
        a[0] = QStringLiteral("x");
        QCOMPARE(codes::parseWraps(a, &out), bad);
        a = wraps();
        a[0] = QJsonObject{ {"salt", b64(16)} };
        QCOMPARE(codes::parseWraps(a, &out), bad);

        // The same salt twice is no set a client makes.
        a = wraps();
        a[5] = wrap('a');
        QCOMPARE(codes::parseWraps(a, &out), bad);
    }

    void keyringIsRead() {
        codes::Keyring k;
        QVERIFY(codes::parseKeyring(keyring(), &k).isEmpty());
        QCOMPARE(k.version, 3u);
        QCOMPARE(k.blob.size(), 200);

        // A version as a string of digits, the sizes at their limits.
        QVERIFY(codes::parseKeyring(keyring(QStringLiteral("7"), codes::kMinKeyringBlobBytes), &k).isEmpty());
        QCOMPARE(k.version, 7u);
        QVERIFY(codes::parseKeyring(keyring(1, codes::kMaxKeyringBlobBytes), &k).isEmpty());
    }

    void badKeyringsAreRefused() {
        codes::Keyring k;
        const QString bad = QStringLiteral("INVALID_FORMAT");
        QCOMPARE(codes::parseKeyring(keyring(0), &k), bad);
        QCOMPARE(codes::parseKeyring(keyring(-1), &k), bad);
        QCOMPARE(codes::parseKeyring(keyring(1.5), &k), bad);
        QCOMPARE(codes::parseKeyring(keyring(QStringLiteral("x")), &k), bad);
        QCOMPARE(codes::parseKeyring(keyring(1, codes::kMinKeyringBlobBytes - 1), &k), bad);
        QCOMPARE(codes::parseKeyring(keyring(1, codes::kMaxKeyringBlobBytes + 1), &k), bad);
        QCOMPARE(codes::parseKeyring(QJsonObject{ {"version", 1} }, &k), bad);
        QCOMPARE(codes::parseKeyring(QJsonObject{ {"version", 1}, {"blob", QStringLiteral("not base64!")} }, &k), bad);
        QCOMPARE(codes::parseKeyring(QJsonValue(QStringLiteral("x")), &k), bad);
    }

    void wrapsAndKeyringComeTogether() {
        bool present = true;
        QVector<codes::Wrap> w;
        codes::Keyring k;

        // Neither: a set without wraps, as at registration.
        QVERIFY(codes::parseOptionalWraps(QJsonObject{ {"verifiers", QJsonArray()} }, &present, &w, &k).isEmpty());
        QVERIFY(!present);
        QVERIFY(codes::parseOptionalWraps(QJsonObject{ {"wraps", QJsonValue::Null}, {"keyring", QJsonValue::Null} }, &present, &w, &k).isEmpty());
        QVERIFY(!present);

        // Both.
        QVERIFY(codes::parseOptionalWraps(QJsonObject{ {"wraps", wraps()}, {"keyring", keyring()} }, &present, &w, &k).isEmpty());
        QVERIFY(present);
        QCOMPARE(w.size(), 8);
        QCOMPARE(k.version, 3u);

        // One without the other, or either malformed.
        QCOMPARE(codes::parseOptionalWraps(QJsonObject{ {"wraps", wraps()} }, &present, &w, &k), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseOptionalWraps(QJsonObject{ {"keyring", keyring()} }, &present, &w, &k), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseOptionalWraps(QJsonObject{ {"wraps", wraps(3)}, {"keyring", keyring()} }, &present, &w, &k),
                 QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseOptionalWraps(QJsonObject{ {"wraps", wraps()}, {"keyring", keyring(0)} }, &present, &w, &k),
                 QStringLiteral("INVALID_FORMAT"));
    }

    void keyringVersionsOnlyGoForward() {
        // Nothing on file: any version.
        QVERIFY(codes::keyringMayReplace(false, 0, 1, false));
        QVERIFY(codes::keyringMayReplace(false, 0, 9, true));
        QVERIFY(!codes::keyringMayReplace(false, 0, 0, true));

        // KEYRING_SET: strictly newer.
        QVERIFY(codes::keyringMayReplace(true, 4, 5, false));
        QVERIFY(!codes::keyringMayReplace(true, 4, 4, false));
        QVERIFY(!codes::keyringMayReplace(true, 4, 3, false));

        // With a new set of wraps: the same version re-wrapped, or newer; never older.
        QVERIFY(codes::keyringMayReplace(true, 4, 4, true));
        QVERIFY(codes::keyringMayReplace(true, 4, 6, true));
        QVERIFY(!codes::keyringMayReplace(true, 4, 3, true));
    }

    void setIdNamesOneSet() {
        const QStringList set = entries();
        const QByteArray id1 = codes::setIdOf(set);
        QCOMPARE(id1.size(), 32);
        QCOMPARE(codes::setIdOf(set), id1);

        // Another set, or the same codes in another order, is another set.
        QVERIFY(codes::setIdOf(entries('1')) != id1);
        QStringList swapped = set;
        swapped.swapItemsAt(0, 1);
        QVERIFY(codes::setIdOf(swapped) != id1);
        QVERIFY(codes::setIdOf(set.mid(0, 7)) != id1);

        // Spending a code keeps the set what it was.
        QStringList spent = set;
        spent[3] = codes::spent(spent[3]);
        QVERIFY(codes::isSpent(spent[3]));
        QCOMPARE(codes::setIdOf(spent), id1);
        QCOMPARE(codes::spent(spent[3]), spent[3]);

        // No set, no id.
        QVERIFY(codes::setIdOf({}).isEmpty());
    }

    void codesFindTheirSlot() {
        QStringList set = entries();
        QCOMPARE(codes::slotOf(set, set[0]), 0);
        QCOMPARE(codes::slotOf(set, set[6]), 6);
        QCOMPARE(codes::unspentCount(set), 8);

        // An entry nobody has, or none.
        QCOMPARE(codes::slotOf(set, QStringLiteral("b2:") + QString(64, QLatin1Char('f'))), -1);
        QCOMPARE(codes::slotOf(set, QString()), -1);
        QCOMPARE(codes::slotOf({}, set[0]), -1);

        // A spent code matches nothing, neither as it was nor with its mark.
        const QString was = set[2];
        set[2] = codes::spent(set[2]);
        QCOMPARE(codes::slotOf(set, was), -1);
        QCOMPARE(codes::slotOf(set, set[2]), -1);
        QCOMPARE(codes::unspentCount(set), 7);
        QCOMPARE(codes::slotOf(set, set[3]), 3);

        // All spent: no codes left.
        for (QString& e : set) e = codes::spent(e);
        QCOMPARE(codes::unspentCount(set), 0);
    }

    void admitTokensAreKeptByTheirHash() {
        const QByteArray token(32, '\x07');
        const QByteArray hash = codes::admitHashOf(token);
        QCOMPARE(hash.size(), 32);
        QCOMPARE(codes::admitHashOf(token), hash);
        QVERIFY(hash != token);
        QVERIFY(codes::admitHashOf(QByteArray(32, '\x08')) != hash);
        QVERIFY(codes::admitHashOf(QByteArray(31, '\x07')).isEmpty());
        QVERIFY(codes::admitHashOf(QByteArray(33, '\x07')).isEmpty());

        // Compared whole, never an empty one.
        QVERIFY(codes::sameBytes(hash, codes::admitHashOf(token)));
        QVERIFY(!codes::sameBytes(hash, hash.left(31)));
        QVERIFY(!codes::sameBytes(QByteArray(), QByteArray()));
    }

    void admitIsRead() {
        bool present = true;
        QByteArray token;
        QVERIFY(codes::parseAdmit(QJsonObject{}, &present, &token).isEmpty());
        QVERIFY(!present);
        QVERIFY(codes::parseAdmit(QJsonObject{ {"admit", b64(32, 'q')} }, &present, &token).isEmpty());
        QVERIFY(present);
        QCOMPARE(token, QByteArray(32, 'q'));
        QCOMPARE(codes::parseAdmit(QJsonObject{ {"admit", b64(31)} }, &present, &token), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseAdmit(QJsonObject{ {"admit", b64(33)} }, &present, &token), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseAdmit(QJsonObject{ {"admit", 5} }, &present, &token), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseAdmit(QJsonObject{ {"admit", QStringLiteral("@@@@")} }, &present, &token), QStringLiteral("INVALID_FORMAT"));

        // Present is any value but null: what decides whether an unlinked publish gets the old answer.
        QVERIFY(!codes::admitPresent(QJsonObject{}));
        QVERIFY(!codes::admitPresent(QJsonObject{ {"admit", QJsonValue::Null} }));
        QVERIFY(codes::admitPresent(QJsonObject{ {"admit", 5} }));
        QVERIFY(codes::admitPresent(QJsonObject{ {"admit", QString()} }));
    }

    void anAdmittedPublishAddsOnlyItself() {
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList stored{ true, 4, { id('a'), id('b') } };

        // Exactly the list on file and the caller, at the next version.
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QVERIFY(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed).isEmpty());
        QVERIFY(devices::parseListPublish(publish(5, { id('c'), id('a'), id('b') }, QJsonArray()), 5, &p).isEmpty());
        QVERIFY(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed).isEmpty());

        // Any other version.
        QVERIFY(devices::parseListPublish(publish(4, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("STALE_VERSION"));
        QVERIFY(devices::parseListPublish(publish(6, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("STALE_VERSION"));

        // Removing anyone (said or not, in a list with room), adding anyone else, or leaving itself out.
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('c') }, QJsonArray{ id('b') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(removed.isEmpty());
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c'), id('d') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('d') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
    }

    void onlyAnUnlinkedDeviceIsAdmitted() {
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList stored{ true, 4, { id('a'), id('b') } };
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());

        // A linked device, a first one, one not named, or one malformed.
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Linked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::First, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::None, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QCOMPARE(codes::checkAdmittedPublish(p, stored, DeviceState::Unlinked, QStringLiteral("C"), 5, &removed), QStringLiteral("NOT_ALLOWED"));

        // One the list holds already, and an account with no list.
        const devices::StoredList holding{ true, 4, { id('a'), id('c') } };
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, holding, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(1, { id('c') }), 5, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, devices::StoredList{}, DeviceState::Unlinked, id('c'), 5, &removed), QStringLiteral("NOT_ALLOWED"));
    }

    void aFullListMakesRoomForOne() {
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList full{ true, 7, { id('a'), id('b'), id('c') } };

        // Full at MAX_DEVICES 3: one of it leaves, said, and the caller comes in.
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 3, &p).isEmpty());
        QVERIFY(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed).isEmpty());
        QCOMPARE(removed, QStringList{ id('b') });

        // A MAX_DEVICES lowered since: still one out, one in (the parser holds the length).
        QVERIFY(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 2, &removed).isEmpty());
        QCOMPARE(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 2, &p),
                 QStringLiteral("TOO_MANY_DEVICES"));

        // Without making room, a full list takes nobody: the parser says so first.
        QCOMPARE(devices::parseListPublish(publish(8, { id('a'), id('b'), id('c'), id('d') }), 3, &p),
                 QStringLiteral("TOO_MANY_DEVICES"));

        // Not said, or said but still listed.
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }), 3, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('b'), id('c'), id('d') }, QJsonArray{ id('b') }), 4, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));

        // Two leaving, one not on the list, or itself.
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('d') }, QJsonArray{ id('b'), id('c') }), 3, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('b'), id('c'), id('d') }, QJsonArray{ id('e') }), 4, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('b'), id('c') }, QJsonArray{ id('d') }), 3, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));

        // One out and someone else in beside the caller.
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d'), id('e') }, QJsonArray{ id('b') }), 4, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));

        // The version rule and the caller's state hold as ever.
        QVERIFY(devices::parseListPublish(publish(9, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 3, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed), QStringLiteral("STALE_VERSION"));
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 3, &p).isEmpty());
        QCOMPARE(codes::checkAdmittedPublish(p, full, DeviceState::Linked, id('d'), 3, &removed), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(removed.isEmpty());
    }

    void onlyLinkedDevicesWriteCodes() {
        using codes::Writer;
        const QString refused = QStringLiteral("DEVICE_NOT_LINKED");

        // A device the list holds writes them all.
        for (const Writer w : { Writer::Regenerate, Writer::Provision, Writer::WrapsSet, Writer::KeyringSet }) {
            QVERIFY(codes::writerRefusal(w, true, true, true).isEmpty());
            QVERIFY(codes::writerRefusal(w, true, true, false).isEmpty());
        }

        // The wrap writers: only such a device, list or not.
        for (const Writer w : { Writer::WrapsSet, Writer::KeyringSet }) {
            QCOMPARE(codes::writerRefusal(w, true, false, true), refused);
            QCOMPARE(codes::writerRefusal(w, false, false, true), refused);
            QCOMPARE(codes::writerRefusal(w, false, false, false), refused);
        }

        // Before any list (registration): new codes and a provision from any device.
        QVERIFY(codes::writerRefusal(Writer::Regenerate, false, false, true).isEmpty());
        QVERIFY(codes::writerRefusal(Writer::Provision, false, false, true).isEmpty());
        QVERIFY(codes::writerRefusal(Writer::Provision, false, false, false).isEmpty());

        // With a list, a device it does not hold (removed, or recovering) makes no codes.
        QCOMPARE(codes::writerRefusal(Writer::Regenerate, true, false, true), refused);
        QCOMPARE(codes::writerRefusal(Writer::Regenerate, true, false, false), refused);
        QCOMPARE(codes::writerRefusal(Writer::Provision, true, false, true), refused);

        // Flow A: a credential reset left no recovery key, and the recovering device provisions it.
        QVERIFY(codes::writerRefusal(Writer::Provision, true, false, false).isEmpty());
    }

    void aRemovalTakesTheCodesOfTheDeviceThatWroteThem() {
        // The writer removed, alone or among others: the set goes.
        QVERIFY(codes::removalClearsCodes(id('b'), { id('b') }));
        QVERIFY(codes::removalClearsCodes(id('b'), { id('a'), id('b') }));

        // Another device removed, nothing removed, or a writer unknown (registration, no device named).
        QVERIFY(!codes::removalClearsCodes(id('b'), { id('a') }));
        QVERIFY(!codes::removalClearsCodes(id('b'), {}));
        QVERIFY(!codes::removalClearsCodes(QString(), { id('a'), id('b') }));
        QVERIFY(!codes::removalClearsCodes(QString(), { QString() }));

        // The race it closes: a device being removed regenerates while still listed, so it may write;
        // the list that then removes it takes what it wrote. Written after the list, it is refused.
        QVERIFY(codes::writerRefusal(codes::Writer::Regenerate, true, true, true).isEmpty());
        QVERIFY(codes::removalClearsCodes(id('c'), { id('c') }));
        QCOMPARE(codes::writerRefusal(codes::Writer::Regenerate, true, false, true), QStringLiteral("DEVICE_NOT_LINKED"));

        // A recovery that made room removes a device: the same rule, when that device wrote the set.
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList full{ true, 7, { id('a'), id('b'), id('c') } };
        QVERIFY(devices::parseListPublish(publish(8, { id('a'), id('c'), id('d') }, QJsonArray{ id('b') }), 3, &p).isEmpty());
        QVERIFY(codes::checkAdmittedPublish(p, full, DeviceState::Unlinked, id('d'), 3, &removed).isEmpty());
        QVERIFY(codes::removalClearsCodes(id('b'), removed));
        QVERIFY(!codes::removalClearsCodes(id('a'), removed));
    }

    void aLinkedDeviceOpensNoCode() {
        QCOMPARE(QString::fromLatin1(codes::openRefusal(DeviceState::Linked)), QStringLiteral("NOT_ALLOWED"));
        QVERIFY(codes::openRefusal(DeviceState::Unlinked) == nullptr);
        QVERIFY(codes::openRefusal(DeviceState::First) == nullptr);
        QVERIFY(codes::openRefusal(DeviceState::None) == nullptr);
    }

    void keyringVersionsAreCapped() {
        // At most one past the list on file: a removal wraps its keys before it publishes.
        QVERIFY(codes::keyringWithinCap(4, true, 4));
        QVERIFY(codes::keyringWithinCap(5, true, 4));
        QVERIFY(codes::keyringWithinCap(1, true, 4));
        QVERIFY(!codes::keyringWithinCap(6, true, 4));
        QVERIFY(!codes::keyringWithinCap(0xFFFFFFFFu, true, 4));

        // No list yet: version 1 only.
        QVERIFY(codes::keyringWithinCap(1, false, 0));
        QVERIFY(!codes::keyringWithinCap(2, false, 0));
        QVERIFY(!codes::keyringWithinCap(2, false, 7));

        // Never 0, and no overflow at the top.
        QVERIFY(!codes::keyringWithinCap(0, true, 4));
        QVERIFY(codes::keyringWithinCap(0xFFFFFFFFu, true, 0xFFFFFFFFu));
        QVERIFY(codes::keyringWithinCap(0xFFFFFFFFu, true, 0xFFFFFFFEu));
    }

    void wrapsNameTheirSet() {
        const QStringList set = entries();
        const QByteArray id1 = codes::setIdOf(set);
        QByteArray sent;

        // Read as base64 of 32 bytes, required.
        QVERIFY(codes::parseSetId(QJsonObject{ {"setId", QString::fromLatin1(id1.toBase64())} }, &sent).isEmpty());
        QCOMPARE(sent, id1);
        QCOMPARE(codes::parseSetId(QJsonObject{}, &sent), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseSetId(QJsonObject{ {"setId", b64(31)} }, &sent), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseSetId(QJsonObject{ {"setId", b64(33)} }, &sent), QStringLiteral("INVALID_FORMAT"));
        QCOMPARE(codes::parseSetId(QJsonObject{ {"setId", 7} }, &sent), QStringLiteral("INVALID_FORMAT"));
        QVERIFY(sent.isEmpty());

        // The set it was made for, spent codes and all; another set, or none, is not it.
        QVERIFY(codes::isSetOf(set, id1));
        QStringList spent = set;
        spent[0] = codes::spent(spent[0]);
        QVERIFY(codes::isSetOf(spent, id1));
        QVERIFY(!codes::isSetOf(entries('1'), id1));
        QVERIFY(!codes::isSetOf({}, id1));
        QVERIFY(!codes::isSetOf({}, QByteArray()));
        QVERIFY(!codes::isSetOf(set, id1.left(31)));

        // The client's formula: "b2:" and the hex BLAKE2b-256 of each verifier, a newline after each.
        QStringList made;
        for (int i = 0; i < codes::kSlots; ++i) {
            const QByteArray verifier(32, static_cast<char>(i + 1));
            unsigned char digest[32];
            crypto_generichash(digest, sizeof(digest), reinterpret_cast<const unsigned char*>(verifier.constData()),
                               static_cast<unsigned long long>(verifier.size()), nullptr, 0);
            made << QStringLiteral("b2:") + QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(digest), 32).toHex());
        }
        QByteArray input = QByteArrayLiteral("SynapSYS/codes/set/v1") + '\0';
        for (const QString& e : made) input += e.toLatin1() + '\n';
        QByteArray expected(32, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(expected.data()), 32,
                           reinterpret_cast<const unsigned char*>(input.constData()),
                           static_cast<unsigned long long>(input.size()), nullptr, 0);
        QVERIFY(codes::isSetOf(made, expected));
    }

    void anUnlinkedDeviceMaySendAList() {
        // The gate lets it through; the handler takes it only with an admit token.
        QVERIFY(devices::gateRefusal(MAGIC_DEVICE_LIST_PUBLISH, DeviceState::Unlinked) == nullptr);

        // Without one, the rules of any publish refuse it as before.
        devices::ListPublish p;
        QStringList removed;
        const devices::StoredList stored{ true, 4, { id('a'), id('b') } };
        QVERIFY(devices::parseListPublish(publish(5, { id('a'), id('b'), id('c') }), 5, &p).isEmpty());
        QCOMPARE(devices::checkListPublish(p, stored, DeviceState::Unlinked, id('c'), &removed), QStringLiteral("NOT_ALLOWED"));

        // The code frames are no direct-message frames: the gate is not theirs.
        for (const quint32 magic : { quint32(MAGIC_BACKUP_CODE_OPEN), quint32(MAGIC_CODE_WRAPS_SET), quint32(MAGIC_KEYRING_SET) })
            QVERIFY(devices::gateRefusal(magic, DeviceState::Unlinked) == nullptr);
    }

    void anOpeningAnswersItsThreeParts() {
        QJsonObject out{ {"status", "success"} };
        codes::addOpening(out, 5, codes::Wrap{ QByteArray(16, 's'), QByteArray(72, 'w') },
                          codes::Keyring{ 9, QByteArray(100, 'k') }, QByteArray(32, 'a'));

        const QJsonObject wrapOut = out.value("codeWrap").toObject();
        QCOMPARE(wrapOut.value("slot").toInt(), 5);
        QCOMPARE(QByteArray::fromBase64(wrapOut.value("salt").toString().toLatin1()), QByteArray(16, 's'));
        QCOMPARE(QByteArray::fromBase64(wrapOut.value("blob").toString().toLatin1()), QByteArray(72, 'w'));

        const QJsonObject ring = out.value("keyring").toObject();
        QCOMPARE(ring.value("version").toInt(), 9);
        QCOMPARE(QByteArray::fromBase64(ring.value("blob").toString().toLatin1()), QByteArray(100, 'k'));

        QCOMPARE(QByteArray::fromBase64(out.value("admit").toString().toLatin1()), QByteArray(32, 'a'));

        // What it answers reads back as the client sends it.
        codes::Keyring k;
        QVERIFY(codes::parseKeyring(ring, &k).isEmpty());
        codes::Wrap w;
        QVERIFY(codes::wrapIn(wrapOut, &w));
    }
};

QTEST_MAIN(TestCodeRules)
#include "tst_coderules.moc"
