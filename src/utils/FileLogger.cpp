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

    // Create a missing directory rather than fail on a path clearly meant; only the log's own one is owner-only.
    const QString dir = QFileInfo(path).absolutePath();
    if (!dir.isEmpty() && !QDir(dir).exists()) {
        QDir().mkpath(QFileInfo(dir).absolutePath());
        QDir().mkdir(dir, kOwnerOnly | QFile::ExeOwner);
    }

    file_.setFileName(path);
    if (!openOwnerOnly()) {
        // Straight to cerr: the console does not exist yet, and the log cannot report its own failure.
        std::cerr << "FileLogger: cannot open " << path.toStdString()
                  << " for appending - file logging is off\n";
        return;
    }

    // An existing file may have looser permissions.
    file_.setPermissions(kOwnerOnly);

    path_     = path;
    maxBytes_ = maxBytes;
    keep_     = keep;
    enabled_  = true;
}

void FileLogger::write(const std::string& line) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!enabled_) return;

    // Full date, unlike the console's HH:mm:ss: a file outlives the day it was written on.
    const QByteArray stamped =
        QDateTime::currentDateTime().toString(Qt::ISODate).toUtf8()
        + ' ' + QByteArray::fromStdString(line) + '\n';

    file_.write(stamped);
    file_.flush();

    if (maxBytes_ <= 0 || file_.size() < maxBytes_ || rotate()) return;

    // After the lock: cerr may come back here through the console, and this lock is not recursive.
    const std::string path = path_.toStdString();
    lock.unlock();
    std::cerr << "FileLogger: could not reopen " << path << " after rotating - file logging is off\n";
}

bool FileLogger::rotate() {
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

    enabled_ = openOwnerOnly();
    return enabled_;
}

bool FileLogger::openOwnerOnly() {
    // Owner-only at creation, not narrowed after: in between, another user could open it and read every later
    // line through that descriptor, and rotation makes new files at times anyone can predict.
    return file_.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text, kOwnerOnly);
}

} // namespace synapsys::utils
