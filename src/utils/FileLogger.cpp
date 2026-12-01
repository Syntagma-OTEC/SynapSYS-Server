#include "src/utils/FileLogger.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>

#include <iostream>

namespace synapsys::utils {

namespace {
    constexpr QFile::Permissions kOwnerOnly = QFile::ReadOwner | QFile::WriteOwner;
}

FileLogger& FileLogger::instance() {
    static FileLogger logger;
    return logger;
}

void FileLogger::configure(const QString& path, qint64 maxBytes, int keep) {
    std::lock_guard<std::mutex> lock(mutex_);

    enabled_ = false;
    if (file_.isOpen()) file_.close();

    if (path.isEmpty()) return;

    // Create the directory rather than failing on a path the operator clearly
    // meant, e.g. LOG_FILE=/var/log/synapsys/server.log on a fresh machine.
    // The one made for the log is the owner's alone; the ones above it are
    // ordinary directories.
    const QString dir = QFileInfo(path).absolutePath();
    if (!dir.isEmpty() && !QDir(dir).exists()) {
        QDir().mkpath(QFileInfo(dir).absolutePath());
        QDir().mkdir(dir, kOwnerOnly | QFile::ExeOwner);
    }

    file_.setFileName(path);
    if (!openOwnerOnly()) {
        // Straight to cerr: this runs before the console exists, and routing it
        // through the log would be asking the thing that just failed to report
        // its own failure.
        std::cerr << "FileLogger: cannot open " << path.toStdString()
                  << " for appending - file logging is off\n";
        return;
    }

    // One made before this server kept its logs owner-only.
    file_.setPermissions(kOwnerOnly);

    path_     = path;
    maxBytes_ = maxBytes;
    keep_     = keep;
    enabled_  = true;
}

void FileLogger::write(const std::string& line) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!enabled_) return;

    // Full date, unlike the console's HH:mm:ss. A file outlives the day it was
    // written on, which is the whole reason it exists.
    const QByteArray stamped =
        QDateTime::currentDateTime().toString(Qt::ISODate).toUtf8()
        + ' ' + QByteArray::fromStdString(line) + '\n';

    file_.write(stamped);
    file_.flush();

    if (maxBytes_ > 0 && file_.size() >= maxBytes_) rotate();
}

void FileLogger::rotate() {
    file_.close();

    // Oldest first, so nothing is overwritten before it has been moved on.
    if (keep_ > 0) {
        QFile::remove(path_ + QStringLiteral(".%1").arg(keep_));
        for (int i = keep_ - 1; i >= 1; --i) {
            const QString from = path_ + QStringLiteral(".%1").arg(i);
            const QString to   = path_ + QStringLiteral(".%1").arg(i + 1);
            if (QFile::exists(from)) QFile::rename(from, to);
        }
        QFile::rename(path_, path_ + QStringLiteral(".1"));
    } else {
        QFile::remove(path_);
    }

    if (!openOwnerOnly()) {
        std::cerr << "FileLogger: could not reopen " << path_.toStdString()
                  << " after rotating - file logging is off\n";
        enabled_ = false;
        return;
    }
}

bool FileLogger::openOwnerOnly() {
    // Made owner-only as it is created, not narrowed afterwards: in between,
    // another user on the host could open it and read every later line
    // through that descriptor. Rotation makes a new file at a time anyone
    // can predict.
    return file_.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text, kOwnerOnly);
}

} // namespace synapsys::utils
