/** @file Ids.h @brief The one rule for each kind of id, the same in client and server. */
#pragma once

#include <QJsonArray>
#include <QJsonValue>
#include <QString>
#include <QStringList>

#include <optional>

namespace synapsys::model::ids {

    /** @return Whether @p id is a decimal id as a server writes it (user, channel, message): 1..20 digits, one spelling (no leading zero), not 0, fits 64 bits. */
    inline bool isDecimalId(const QString& id) {
        if (id.isEmpty() || id.size() > 20 || id.at(0) == u'0') return false;
        for (const QChar c : id)
            if (c < u'0' || c > u'9') return false;

        bool ok = false;
        id.toULongLong(&ok);
        return ok;
    }

    /** @return Whether @p id is a userId as a server writes it (isDecimalId()). */
    inline bool isUserId(const QString& id) { return isDecimalId(id); }

    /** @return Whether @p text is exactly @p length lower-case hex digits. */
    inline bool isLowerHex(const QString& text, qsizetype length) {
        if (text.size() != length) return false;
        for (const QChar c : text) {
            const char16_t u = c.unicode();
            if (!((u >= u'0' && u <= u'9') || (u >= u'a' && u <= u'f'))) return false;
        }
        return true;
    }

    /** @return Whether @p id is a random 128-bit id (hub, channel, post, file, attachment): 32 lower-case hex digits. */
    inline bool isHexId(const QString& id) { return isLowerHex(id, 32); }

    /** @return Whether @p id is a device id: 32 lower-case hex digits, made by each device for itself. */
    inline bool isDeviceId(const QString& id) { return isHexId(id); }

    /** @return Whether @p tag is a server tag (LocalVault::serverTag()): 32 lower-case hex digits. */
    inline bool isTag(const QString& tag) { return isHexId(tag); }

    inline constexpr int kMaxShortIdChars = 16;  ///< A short id: a forum tag, a list's column or label.

    /** @return Whether @p id is a short id: 1..kMaxShortIdChars of a-z and 0-9. */
    inline bool isShortId(const QString& id) {
        if (id.isEmpty() || id.size() > kMaxShortIdChars) return false;
        for (const QChar c : id)
            if (!((c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))))
                return false;
        return true;
    }

    /** @return The short ids in @p value, if it is a list of @p min to @p max distinct ones; nothing for anything else. */
    inline std::optional<QStringList> shortIdsFrom(const QJsonValue& value, int min, int max) {
        if (!value.isArray()) return std::nullopt;
        const QJsonArray list = value.toArray();
        if (list.size() < min || list.size() > max) return std::nullopt;

        QStringList ids;
        for (const QJsonValue& v : list) {
            const QString id = v.toString();
            if (!v.isString() || !isShortId(id) || ids.contains(id)) return std::nullopt;
            ids << id;
        }
        return ids;
    }

}
