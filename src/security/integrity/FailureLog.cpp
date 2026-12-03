#include "src/security/integrity/FailureLog.h"

#include <QDebug>

namespace synapsys::security {

void FailureLog::report(const QString& name) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (reported_.size() > 10000 || reported_.contains(name)) return;
        reported_.insert(name);
        if (first_.size() < 20) first_ << name;
    }
    qWarning().noquote() << "[INTEGRITY]" << name << "does not carry the seal this server gives it; it is ignored";
}

int FailureLog::count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int>(reported_.size());
}

QStringList FailureLog::first() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return first_;
}

}
