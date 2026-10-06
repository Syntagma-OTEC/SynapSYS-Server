#include "ServerSettings.h"

#include "UserDatabase.h"
#include "../model/Expressions.h"
#include "../utils/dotenv.h"

#include <algorithm>

namespace synapsys::services {

const QVector<ServerSettings::Spec>& ServerSettings::specs() {
    static const QVector<Spec> all = {
        { kMaxPinsPerChannel, 1, 1000, 50, "MAX_PINS_PER_CHANNEL" },
        // Slots for the server's own pictures; none at all is a choice too.
        { model::expressions::kMaxStillEmojiSetting,    0, 500, 50, "MAX_EMOJI" },
        { model::expressions::kMaxAnimatedEmojiSetting, 0, 500, 50, "MAX_ANIMATED_EMOJI" },
        { model::expressions::kMaxStickersSetting,      0, 500, 30, "MAX_STICKERS" },
    };
    return all;
}

const ServerSettings::Spec* ServerSettings::specOf(const QString& name) {
    for (const Spec& s : specs())
        if (s.name == name) return &s;
    return nullptr;
}

ServerSettings::ServerSettings(UserDatabase& db) : db_(db) {
    const QHash<QString, QString> stored = db_.serverSettings();
    for (const Spec& s : specs()) {
        const int fromEnv = std::clamp(dotenv::config.get<int>(s.envKey, s.fallback), s.min, s.max);
        defaults_.insert(s.name, fromEnv);
        bool ok = false;
        const int kept = stored.value(s.name).toInt(&ok);
        values_.insert(s.name, ok && kept >= s.min && kept <= s.max ? kept : fromEnv);
    }
}

int ServerSettings::value(const QString& name) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return values_.value(name, 0);
}

bool ServerSettings::set(const QString& name, int value, int* previous) {
    const Spec* spec = specOf(name);
    if (!spec || value < spec->min || value > spec->max) return false;
    // Written before it takes effect, so what runs is what the next start reads.
    if (!db_.storeServerSetting(name, QString::number(value))) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (previous) *previous = values_.value(name);
    values_.insert(name, value);
    return true;
}

QJsonObject ServerSettings::describe() const {
    std::lock_guard<std::mutex> lock(mutex_);
    QJsonObject out;
    for (const Spec& s : specs())
        out.insert(s.name, QJsonObject{ {"value", values_.value(s.name)}, {"min", s.min}, {"max", s.max},
                                        {"default", defaults_.value(s.name)} });
    return out;
}

QJsonObject ServerSettings::values() const {
    std::lock_guard<std::mutex> lock(mutex_);
    QJsonObject out;
    for (const Spec& s : specs()) out.insert(s.name, values_.value(s.name));
    return out;
}

}
