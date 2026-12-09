#include "src/services/ServerProfile.h"

#include "src/store/sql/UserDatabase.h"
#include "src/utils/dotenv.h"

#include <QDebug>
#include <QFile>

#include <sodium.h>

namespace synapsys::services {

ServerProfile::ServerProfile(UserDatabase& db) : db_(db) {
    if (const auto saved = db_.serverProfile()) {
        // Held to the bounds a save is held to: the still goes to every peer before it has proved anything.
        QByteArray icon = saved->icon;
        QByteArray animated = saved->iconAnimated;
        if (icon.size() > kMaxIconBytes) {
            qWarning() << "The saved server picture is over" << kMaxIconBytes << "bytes; no picture will be shown";
            icon.clear();
        }
        if (icon.isEmpty() || animated.size() > kMaxAnimatedBytes) animated.clear();
        current_ = make(saved->name.left(kMaxName), saved->motd.left(kMaxMotd), icon, animated);
        return;
    }

    // Never saved from the app: the .env, as before there was a profile.
    const QString name = QString::fromStdString(dotenv::config.get<std::string>("SERVER_NAME", "Unnamed Server"));
    const QString motd = QString::fromStdString(dotenv::config.get<std::string>("MOTD", "Welcome!"));
    const QString path = QString::fromStdString(dotenv::config.get<std::string>("SERVER_ICON_PATH", "server_icon.png"));

    QByteArray icon;
    QFile file(path);
    if (file.exists() && file.open(QIODevice::ReadOnly)) icon = file.read(kMaxIconBytes + 1);

    // Sent whole to every peer that connects, before it proves anything, so the cost is bounded here, not by the file.
    if (icon.size() > kMaxIconBytes) {
        qWarning() << "Server icon" << path << "is over" << kMaxIconBytes << "bytes; no icon will be shown";
        icon.clear();
    }
    current_ = make(name, motd, icon, QByteArray());
}

std::shared_ptr<const ServerProfile::Snapshot> ServerProfile::current() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return current_;
}

bool ServerProfile::store(const QString& name, const QString& motd, const QByteArray& icon, const QByteArray& animated) {
    // Saved first: what the database does not hold is not the profile.
    const UserDatabase::ServerProfileRow row{ name, motd, icon, icon.isEmpty() ? QByteArray() : animated };
    if (!db_.storeServerProfile(row)) return false;

    auto next = make(row.name, row.motd, row.icon, row.iconAnimated);
    std::lock_guard<std::mutex> lock(mutex_);
    current_ = std::move(next);
    return true;
}

QByteArray ServerProfile::hashOf(const QByteArray& bytes) {
    if (bytes.isEmpty()) return QByteArray();

    QByteArray hash(crypto_generichash_BYTES, 0);
    crypto_generichash(reinterpret_cast<unsigned char*>(hash.data()), hash.size(),
                       reinterpret_cast<const unsigned char*>(bytes.constData()), bytes.size(), nullptr, 0);
    return hash;
}

QString ServerProfile::sourceLink() {
    static const QString link = [] {
        QString given = QString::fromStdString(dotenv::config.get<std::string>("SOURCE_URL", ""));
        if (given.isEmpty()) given = QStringLiteral(SYNAPSYS_SOURCE_URL);
        const bool web = given.startsWith(QLatin1String("https://")) || given.startsWith(QLatin1String("http://"));
        return web && given.size() <= kMaxSourceLink ? given : QString();
    }();
    return link;
}

std::shared_ptr<const ServerProfile::Snapshot> ServerProfile::make(const QString& name, const QString& motd,
                                                                    const QByteArray& icon, const QByteArray& animated) {
    auto s = std::make_shared<Snapshot>();
    s->name = name;
    s->motd = motd;
    s->icon = icon;

    // Encoded once, here: every connection's answer is made from this one copy.
    s->iconBase64 = QString::fromLatin1(icon.toBase64());
    s->iconHash = hashOf(icon);
    s->animated = animated;
    s->animatedHash = QString::fromLatin1(hashOf(animated).toHex());
    return s;
}
}
