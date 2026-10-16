/**
 * @file tst_forward.cpp
 * @brief A forward's header, and the check that a forward is a true copy of its source.
 *
 * The server keeps a forward into a channel only when isCopyOf() says the copy
 * is the source with its files renamed, so what it lets through is what a
 * reader is told they are reading.
 */

#include <QtTest>
#include "src/model/Forward.h"
#include "src/model/Message.h"

namespace fwd = synapsys::model::forward;

namespace {
    const QString kIdA = QStringLiteral("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const QString kIdB = QStringLiteral("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    const QString kIdC = QStringLiteral("cccccccccccccccccccccccccccccccc");
    const QString kIdD = QStringLiteral("dddddddddddddddddddddddddddddddd");
    const QString kKey1 = QString(43, QLatin1Char('k'));
    const QString kKey2 = QString(43, QLatin1Char('q'));
    const QString kKey3 = QString(43, QLatin1Char('z'));
    const QString kKey4 = QString(43, QLatin1Char('w'));

    QString image(const QString& id, const QString& key, int w = 640) {
        return QStringLiteral("<img:%1:%2:png:%3x480:12345:cat.png>").arg(id, key).arg(w);
    }

    QString video(const QString& id, const QString& key, const QString& poster) {
        return QStringLiteral("<video:%1:%2:1280x720:9000:777777:%3:clip.mp4>").arg(id, key, poster);
    }

    fwd::Header fromChannel() {
        fwd::Header h;
        h.channelId = 11;
        h.messageId = 22;
        h.authorId = 33;
        h.sentMs = 1700000000000;
        h.name = QStringLiteral("jo");
        return h;
    }
}

class TestForward : public QObject {
    Q_OBJECT

private slots:
    void aHeaderRoundTrips();
    void aChannelHeaderNeedsItsIds();
    void longNamesAreCut();
    void aCopyIsItsSource();
    void changedWordsAreNoCopy();
    void changedFilesAreNoCopy();
    void postersAndPicturesFollowTheirImage();
    void aForwardOfAForwardKeepsItsHeader();
    void stampsRoundTrip();
    void aCopyPingsNobody();
    void aMessageCarriesItsStamp();
};

void TestForward::aHeaderRoundTrips() {
    const fwd::Header c = fromChannel();
    int length = 0;
    const QString text = fwd::token(c) + QStringLiteral("hello");
    const auto back = fwd::header(text, &length);
    QVERIFY(back.has_value());
    QCOMPARE(*back, c);
    QCOMPARE(text.mid(length), QStringLiteral("hello"));

    fwd::Header d;
    d.dm = true;
    d.sentMs = 5;
    d.name = QStringLiteral("rö bin:>");
    const auto dm = fwd::header(fwd::token(d));
    QVERIFY(dm.has_value());
    QVERIFY(dm->dm);
    QCOMPARE(dm->name, d.name);
    QCOMPARE(dm->channelId, quint64(0));

    // Only at the very start.
    QVERIFY(!fwd::header(QStringLiteral(" ") + fwd::token(c)).has_value());
}

void TestForward::aChannelHeaderNeedsItsIds() {
    QVERIFY(!fwd::header(QStringLiteral("<fwd:c:0:22:33:5:jo>")).has_value());
    QVERIFY(!fwd::header(QStringLiteral("<fwd:c:11:22:5:jo>")).has_value());
    QVERIFY(!fwd::header(QStringLiteral("<fwd:x:5:jo>")).has_value());
    QVERIFY(!fwd::header(QStringLiteral("<fwd:d:5:j o>")).has_value());
}

void TestForward::longNamesAreCut() {
    fwd::Header h = fromChannel();
    h.name = QString(500, QChar(0x00e9));
    const QString token = fwd::token(h);
    QVERIFY(token.size() <= fwd::kHeaderMax);
    const auto back = fwd::header(token);
    QVERIFY(back.has_value());
    QVERIFY(back->name.size() <= fwd::kNameMax);
    QVERIFY(h.name.startsWith(back->name));

    // An astral character is never cut in half.
    h.name = QString::fromUcs4(std::u32string(200, U'\U0001F600').data(), 200);
    const auto astral = fwd::header(fwd::token(h));
    QVERIFY(astral.has_value());
    QVERIFY(!astral->name.isEmpty());
    QVERIFY(!astral->name.back().isHighSurrogate());
}

void TestForward::aCopyIsItsSource() {
    const QString source = QStringLiteral("<reply:9@4>") + image(kIdA, kKey1)
                         + QStringLiteral("<file:%1:%2:4096:notes.txt>").arg(kIdB, kKey2) + QStringLiteral("look <@4> **here**");
    const QHash<QString, QPair<QString, QString>> renamed{ { kIdA, { kIdC, kKey3 } }, { kIdB, { kIdD, kKey4 } } };
    const QString copy = fwd::copyOf(source, fromChannel(), renamed);
    QVERIFY(!copy.isEmpty());
    QVERIFY(copy.startsWith(fwd::token(fromChannel())));
    QVERIFY(!copy.contains(QStringLiteral("<reply:")));
    QVERIFY(!copy.contains(kIdA) && !copy.contains(kKey1));

    QStringList ids;
    QVERIFY(fwd::isCopyOf(copy, source, &ids));
    QCOMPARE(ids, (QStringList{ kIdC, kIdD }));

    // A file without a new name is no copy at all.
    QVERIFY(fwd::copyOf(source, fromChannel(), { { kIdA, { kIdC, kKey3 } } }).isEmpty());

    // Without a header it is not a forward.
    QVERIFY(!fwd::isCopyOf(copy.mid(fwd::token(fromChannel()).size()), source));
}

void TestForward::changedWordsAreNoCopy() {
    const QString source = QStringLiteral("the call is on Thursday");
    const QString head = fwd::token(fromChannel());
    QVERIFY(fwd::isCopyOf(head + source, source));
    QVERIFY(!fwd::isCopyOf(head + QStringLiteral("the call is on Friday"), source));
    QVERIFY(!fwd::isCopyOf(head + source + QStringLiteral(" "), source));
    QVERIFY(!fwd::isCopyOf(head + image(kIdC, kKey3) + source, source));
}

void TestForward::changedFilesAreNoCopy() {
    const QString source = image(kIdA, kKey1) + QStringLiteral("x");
    const QString head = fwd::token(fromChannel());
    QVERIFY(fwd::isCopyOf(head + image(kIdC, kKey3) + QStringLiteral("x"), source));
    QVERIFY(!fwd::isCopyOf(head + image(kIdC, kKey3, 320) + QStringLiteral("x"), source));
    QVERIFY(!fwd::isCopyOf(head + QStringLiteral("x"), source));

    // One upload named twice is not two.
    const QString two = image(kIdA, kKey1) + image(kIdB, kKey2);
    QVERIFY(!fwd::isCopyOf(head + image(kIdC, kKey3) + image(kIdC, kKey4), two));
}

void TestForward::postersAndPicturesFollowTheirImage() {
    const QString source = image(kIdA, kKey1) + video(kIdB, kKey2, kIdA)
                         + QStringLiteral("<link:https%3A%2F%2Fexample.org:Example:Title:Words:%1>").arg(kIdA) + QStringLiteral("see");
    const QHash<QString, QPair<QString, QString>> renamed{ { kIdA, { kIdC, kKey3 } }, { kIdB, { kIdD, kKey4 } } };
    const QString copy = fwd::copyOf(source, fromChannel(), renamed);
    QVERIFY(!copy.isEmpty());
    QVERIFY(fwd::isCopyOf(copy, source));
    QVERIFY(copy.contains(video(kIdD, kKey4, kIdC)));

    // A poster pointing at something else is not the same video.
    const QString wrong = fwd::token(fromChannel()) + image(kIdC, kKey3) + video(kIdD, kKey4, kIdD)
                        + QStringLiteral("<link:https%3A%2F%2Fexample.org:Example:Title:Words:%1>").arg(kIdC) + QStringLiteral("see");
    QVERIFY(!fwd::isCopyOf(wrong, source));
}

void TestForward::aForwardOfAForwardKeepsItsHeader() {
    fwd::Header first = fromChannel();
    const QString forwarded = fwd::token(first) + QStringLiteral("hi");

    fwd::Header second = fromChannel();
    second.messageId = 99;
    const QString again = fwd::copyOf(forwarded, second, {});
    QCOMPARE(again, forwarded);
    QVERIFY(fwd::isCopyOf(again, forwarded));
    QVERIFY(!fwd::isCopyOf(fwd::token(second) + QStringLiteral("hi"), forwarded));
}

void TestForward::stampsRoundTrip() {
    const fwd::Header c = fromChannel();
    const auto back = fwd::fromStamp(fwd::stamp(c));
    QVERIFY(back.has_value());
    QVERIFY(fwd::agree(*back, c));
    QVERIFY(back->name.isEmpty());

    fwd::Header d;
    d.dm = true;
    QVERIFY(fwd::fromStamp(fwd::stamp(d))->dm);
    QVERIFY(!fwd::agree(*back, d));

    QVERIFY(!fwd::fromStamp(QJsonValue()).has_value());
    QVERIFY(!fwd::fromStamp(QJsonObject{ {"channelId", "1"} }).has_value());

    fwd::Header other = c;
    other.authorId = 34;
    QVERIFY(!fwd::agree(*back, other));
}

void TestForward::aCopyPingsNobody() {
    const QString words = QStringLiteral("<@4> <@&7> <@everyone> hello");
    const auto plain = synapsys::model::search::searchable(words);
    QCOMPARE(plain.mentions.size(), 1);
    QVERIFY(plain.everyone);

    const auto copied = synapsys::model::search::searchable(fwd::token(fromChannel()) + words);
    QVERIFY(copied.mentions.isEmpty());
    QVERIFY(copied.roles.isEmpty());
    QVERIFY(!copied.everyone);
    QVERIFY(copied.text.contains(QStringLiteral("hello")));
}

void TestForward::aMessageCarriesItsStamp() {
    synapsys::model::Message m(QStringLiteral("a"), QStringLiteral("b"), QStringLiteral("1"));
    m.setForward(fwd::stamp(fromChannel()));
    const auto back = synapsys::model::Message::fromJsonObject(m.toJsonObject());
    QCOMPARE(back.forward(), fwd::stamp(fromChannel()));

    // Anything else in its place is no stamp.
    QJsonObject obj = m.toJsonObject();
    obj["forward"] = QJsonObject{ {"channelId", "x"} };
    QVERIFY(synapsys::model::Message::fromJsonObject(obj).forward().isEmpty());
}

QTEST_APPLESS_MAIN(TestForward)
#include "tst_forward.moc"
