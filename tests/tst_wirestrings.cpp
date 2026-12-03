// Pins every upper-case string literal of the server, the error codes it answers with among them: one that changes or
// goes while the handlers move to ErrorCode fails here, and a new one is added to data/wire-strings.txt on purpose.

#include <QtTest>
#include <QDirIterator>
#include <QRegularExpression>

class TestWireStrings : public QObject {
    Q_OBJECT

private slots:
    void everyLiteralAsListed();
};

void TestWireStrings::everyLiteralAsListed() {
    // Outside src/shared, which the client holds byte for byte and pins on its own.
    QSet<QString> found;
    const QString root = QFINDTESTDATA("../src");
    QDirIterator it(root, { QStringLiteral("*.cpp"), QStringLiteral("*.h") }, QDir::Files, QDirIterator::Subdirectories);
    const QRegularExpression literal(QStringLiteral("\"([A-Z][A-Z0-9_]{2,})\""));
    while (it.hasNext()) {
        const QString path = it.next();
        if (path.contains(QLatin1String("/src/shared/"))) continue;
        QFile f(path);
        QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Text));
        for (const auto& m : literal.globalMatch(QString::fromUtf8(f.readAll()))) found.insert(m.captured(1));
    }

    QFile file(QFINDTESTDATA("data/wire-strings.txt"));
    QVERIFY(file.open(QIODevice::ReadOnly | QIODevice::Text));
    QStringList pinned;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (!line.isEmpty() && !line.startsWith(QLatin1Char('#'))) pinned << line;
    }
    const QSet<QString> listed(pinned.cbegin(), pinned.cend());
    QCOMPARE(listed.size(), pinned.size());
    QCOMPARE(found - listed, QSet<QString>());
    QCOMPARE(listed - found, QSet<QString>());
}

QTEST_GUILESS_MAIN(TestWireStrings)
#include "tst_wirestrings.moc"
