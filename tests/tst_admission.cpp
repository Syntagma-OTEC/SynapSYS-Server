// Pins what a connection does with each request before any handler sees it, as today's code decides it: the response
// it is answered with, whether it may come before login, the largest body it may have, whether only a link sends it,
// and whether it passes while a password change is due. data/admission.txt holds one row per SecureProtocol.h magic.

#include <QtTest>
#include <QRegularExpression>

#include "src/network/ClientConnection.h"

using synapsys::controller::ClientConnection;

namespace {

QString source(const QString& path) {
    QFile file(QFINDTESTDATA(path));
    return file.open(QIODevice::ReadOnly | QIODevice::Text) ? QString::fromUtf8(file.readAll()) : QString();
}

QString hex(quint32 v) { return QStringLiteral("0x%1").arg(v, 8, 16, QLatin1Char('0')); }

/** @brief One row per magic, in the order SecureProtocol.h defines them. */
QStringList rows() {
    QList<QPair<QString, quint32>> magics;
    QHash<QString, quint32> byName;
    for (const auto& m : QRegularExpression(QStringLiteral("^#define (MAGIC_\\w+)\\s+(0x[0-9A-Fa-f]+)u?\\b"),
                                            QRegularExpression::MultilineOption)
                             .globalMatch(source(QStringLiteral("../src/shared/SecureProtocol.h")))) {
        magics.append({ m.captured(1), m.captured(2).toUInt(nullptr, 16) });
        byName.insert(m.captured(1), m.captured(2).toUInt(nullptr, 16));
    }

    // The requests dispatch() lets through while a password change is due.
    QSet<quint32> duringChange;
    const QString connection = source(QStringLiteral("../src/network/ClientConnection.cpp"));
    const auto gate = QRegularExpression(QStringLiteral("mustChangePassword\\(\\)([^{]*)\\{")).match(connection);
    for (const auto& m : QRegularExpression(QStringLiteral("magic != (MAGIC_\\w+)")).globalMatch(gate.captured(1)))
        duringChange.insert(byName.value(m.captured(1)));

    QStringList out;
    for (const auto& [name, magic] : magics)
        out << QStringLiteral("%1 %2 %3 %4 %5 %6 %7").arg(name, hex(magic), hex(ClientConnection::responseMagicFor(magic)))
                   .arg(int(ClientConnection::allowedBeforeLogin(magic))).arg(ClientConnection::maxBodyFor(magic))
                   .arg(int(ClientConnection::isLinkMagic(magic))).arg(int(duringChange.contains(magic)));
    return out;
}

}

class TestAdmission : public QObject {
    Q_OBJECT

private slots:
    void everyMagicAsToday();
};

void TestAdmission::everyMagicAsToday() {
    const QStringList now = rows();
    QFile file(QFINDTESTDATA("data/admission.txt"));
    QVERIFY(file.open(QIODevice::ReadOnly | QIODevice::Text));
    QStringList pinned;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (!line.isEmpty() && !line.startsWith(QLatin1Char('#'))) pinned << line;
    }
    QCOMPARE(pinned.size(), 606);
    QCOMPARE(now.size(), pinned.size());
    for (qsizetype i = 0; i < now.size(); ++i) QCOMPARE(now[i], pinned[i]);
}

QTEST_GUILESS_MAIN(TestAdmission)
#include "tst_admission.moc"
