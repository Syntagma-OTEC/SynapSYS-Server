// Holds the frame rows to what a connection did with each request before the table: the response it is answered with,
// whether it may come before login, the largest body it may have, whether only a link sends it, and whether it passes
// while a password change is due. data/admission.txt holds one row per SecureProtocol.h magic.

#include <QtTest>
#include <QRegularExpression>

#include "src/network/ClientConnection.h"

using namespace synapsys::controller;

namespace {

QString source(const QString& path) {
    QFile file(QFINDTESTDATA(path));
    return file.open(QIODevice::ReadOnly | QIODevice::Text) ? QString::fromUtf8(file.readAll()) : QString();
}

QString hex(Magic v) { return QStringLiteral("0x%1").arg(static_cast<quint32>(v), 8, 16, QLatin1Char('0')); }

/** @brief One row per magic, in the order SecureProtocol.h defines them. */
QStringList rows() {
    QList<QPair<QString, Magic>> magics;
    for (const auto& m : QRegularExpression(QStringLiteral("^    ([A-Z][a-z0-9]\\w*)\\s*= (0x[0-9A-Fa-f]+),"),
                                            QRegularExpression::MultilineOption)
                             .globalMatch(source(QStringLiteral("../src/shared/SecureProtocol.h")))) {
        magics.append({ QStringLiteral("Magic::") + m.captured(1), static_cast<Magic>(m.captured(2).toUInt(nullptr, 16)) });
    }

    // Every row a connection adds: its own, then each handler's; one a magic, each with its handler.
    FrameTable table;
    std::size_t count = 0;
    bool runs = true;
    const auto add = [&](const auto& frames) {
        table.add(frames, nullptr);
        count += std::size(frames);
        for (const FrameSpec& row : frames) runs = runs && row.run;
    };
    add(ClientConnection::kOwnFrames);
    add(AccountHandler::kFrames); add(AttachmentHandler::kFrames); add(AuditHandler::kFrames); add(AuthHandler::kFrames); add(ChannelBatchHandler::kFrames); add(ChatHandler::kFrames);
    add(DMHandler::kFrames); add(DeviceHandler::kFrames); add(KeyLogHandler::kFrames);
    add(DeviceLinkHandler::kFrames); add(SyncHandler::kFrames); add(GifHandler::kFrames);
    add(ModerationHandler::kFrames); add(RecoveryHandler::kFrames); add(CodesHandler::kFrames);
    add(RoleHandler::kFrames); add(ThreadHandler::kFrames); add(CardHandler::kFrames); add(RulesHandler::kFrames);
    add(RoleMenuHandler::kFrames); add(WatchHandler::kFrames); add(ForumHandler::kFrames); add(DocsHandler::kFrames);
    add(PostScheduleHandler::kFrames); add(PostAckHandler::kFrames); add(ListsHandler::kFrames);
    add(MediaHandler::kFrames); add(CallHandler::kFrames); add(EventsHandler::kFrames);
    add(SchedulingHandler::kFrames); add(TemplateHandler::kFrames); add(ReflexHandler::kFrames);
    add(PlexusHandler::kFrames); add(PlexusDmHandler::kFrames); add(HubHandler::kFrames);
    if (table.size() != count || !runs) return {};

    QStringList out;
    for (const auto& [name, magic] : magics) {
        const FrameTable::Route* route = table.find(magic);
        const FrameSpec* row = route ? route->spec : nullptr;
        for (const FrameSpec& link : ClientConnection::kLinkFrames)
            if (!row && link.magic == magic) row = &link;
        out << QStringLiteral("%1 %2 %3 %4 %5 %6 %7").arg(name, hex(magic), hex(row ? row->response : Magic::None))
                   .arg(int(row && row->access == Access::PreLogin)).arg(row ? row->maxBody : kAnyBody)
                   .arg(int(ClientConnection::isPlexusLinkMagic(magic))).arg(int(row && row->access == Access::DuringPasswordChange));
    }
    return out;
}

}

class TestAdmission : public QObject {
    Q_OBJECT

private slots:
    void everyMagicAsToday();
    void theRowsAreTheConnectionsHandlers();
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
    QCOMPARE(pinned.size(), 609);
    QCOMPARE(now.size(), pinned.size());
    for (qsizetype i = 0; i < now.size(); ++i) QCOMPARE(now[i], pinned[i]);
}

void TestAdmission::theRowsAreTheConnectionsHandlers() {
    // The handlers rows() adds are those a connection's constructor routes, by type.
    const QString header = source(QStringLiteral("../src/network/ClientConnection.h"));
    const QString cpp = source(QStringLiteral("../src/network/ClientConnection.cpp"));
    const QString list = QRegularExpression(QStringLiteral("initializer_list<FrameHandler\\*>\\{([^}]*)\\}")).match(cpp).captured(1);
    QSet<QString> routed;
    for (const auto& m : QRegularExpression(QStringLiteral("&(\\w+_)")).globalMatch(list))
        routed.insert(QRegularExpression(QStringLiteral("(\\w+) %1;").arg(m.captured(1))).match(header).captured(1));

    QSet<QString> added;
    for (const auto& m : QRegularExpression(QStringLiteral("add\\((\\w+)::kFrames\\)")).globalMatch(source(QStringLiteral("tst_admission.cpp"))))
        added.insert(m.captured(1));
    QCOMPARE(routed.size(), 35);
    QCOMPARE(added, routed);
}

QTEST_GUILESS_MAIN(TestAdmission)
#include "tst_admission.moc"
