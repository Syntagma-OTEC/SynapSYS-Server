/**
 * @file BoundedJson.h
 * @brief Readers for untrusted JSON values: each takes its cap as an argument and answers nothing for anything else.
 * @author SashexSRB
 */
#pragma once

#include <QByteArray>
#include <QChar>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QString>
#include <QVector>

#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>

namespace synapsys::json {

    /** @brief A positive id as a decimal string, read leniently (sign, spaces and leading zeros pass); 0 for anything else. */
    inline uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @brief The ids idFrom() reads from a JSON array of at most @p max, each once; nothing if one is not an id. */
    inline std::optional<QVector<quint64>> idListIn(const QJsonValue& v, int max) {
        if (!v.isArray() || v.toArray().size() > max) return std::nullopt;
        QVector<quint64> ids;
        for (const QJsonValue& one : v.toArray()) {
            const uint64_t id = idFrom(one);
            if (id == 0) return std::nullopt;
            if (!ids.contains(id)) ids.append(id);
        }
        return ids;
    }

    /** @brief An account id of up to 20 digits, spaces around it ignored; 0 for anything else. */
    inline uint64_t accountIn(const QJsonValue& v) {
        const QString s = v.toString().trimmed();
        bool ok = false;
        const uint64_t id = s.size() <= 20 ? s.toULongLong(&ok) : 0;
        return ok ? id : 0;
    }

    /** @brief A user id as the wire carries one: 1 to 20 decimal digits as a string, not zero, nothing else. */
    inline std::optional<uint64_t> userIdIn(const QJsonValue& v) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.isEmpty() || text.size() > 20) return std::nullopt;
        for (const QChar c : text)
            if (c < QLatin1Char('0') || c > QLatin1Char('9')) return std::nullopt;
        bool ok = false;
        const uint64_t id = text.toULongLong(&ok);
        if (!ok || id == 0) return std::nullopt;
        return id;
    }

    /** @brief A whole number in [low, high], as JSON has numbers; nothing for anything else. */
    inline std::optional<qint64> wholeNumber(const QJsonValue& v, qint64 low, qint64 high) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d != std::floor(d) || d < static_cast<double>(low) || d > static_cast<double>(high)) return std::nullopt;
        return static_cast<qint64>(d);
    }

    /** @brief wholeNumber() for an int range. */
    inline std::optional<int> intIn(const QJsonValue& v, int low, int high) {
        const auto n = wholeNumber(v, low, high);
        if (!n) return std::nullopt;
        return static_cast<int>(*n);
    }

    /** @brief The string half of unsignedIn(): 1 to 10 decimal digits, up to @p max. */
    inline std::optional<quint32> digitsIn(const QJsonValue& v, quint32 max) {
        if (!v.isString()) return std::nullopt;
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 10) return std::nullopt;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return std::nullopt;
        const quint64 n = s.toULongLong();
        if (n > max) return std::nullopt;
        return static_cast<quint32>(n);
    }

    /** @brief A count or version as a number or a string of digits, up to @p max. */
    inline std::optional<quint32> unsignedIn(const QJsonValue& v, quint32 max = std::numeric_limits<quint32>::max()) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (!std::isfinite(d) || d < 0 || d > max || d != std::floor(d)) return std::nullopt;
            return static_cast<quint32>(d);
        }
        return digitsIn(v, max);
    }

    /** @brief unsignedIn() as the device rules read it: the number is cast before it is checked. */
    inline std::optional<quint32> unsignedInCastFirst(const QJsonValue& v, quint32 max = std::numeric_limits<quint32>::max()) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (d < 0 || d > max || d != static_cast<double>(static_cast<quint64>(d))) return std::nullopt;
            return static_cast<quint32>(d);
        }
        return digitsIn(v, max);
    }

    /** @brief Base64 that decodes to exactly @p bytes bytes, or nothing. */
    inline std::optional<QByteArray> exactBase64(const QJsonValue& v, int bytes) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.size() > (bytes / 3 + 2) * 4) return std::nullopt;

        const auto decoded = QByteArray::fromBase64Encoding(text.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.size() != bytes) return std::nullopt;
        return decoded.decoded;
    }

    /** @brief Base64 of exactly @p bytes bytes. */
    inline bool isBase64Of(const QString& s, int bytes) {
        if (s.isEmpty() || s.size() > 4 * ((bytes + 2) / 3) + 4) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == bytes;
    }

    /** @brief Base64 of 1..@p maxBytes bytes. */
    inline bool isBase64UpTo(const QString& s, int maxBytes) {
        if (s.isEmpty() || s.size() > 4 * ((maxBytes + 2) / 3)) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && !decoded.decoded.isEmpty() && decoded.decoded.size() <= maxBytes;
    }

    /** @brief Whether @p s is exactly @p chars lower-case hex digits. */
    inline bool hexIn(const QString& s, int chars) {
        if (s.size() != chars) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /** @brief Whether @p s is hex of exactly @p bytes bytes, either case. */
    inline bool isHexOf(const QString& s, int bytes) {
        if (s.size() != 2 * bytes) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    /** @brief Text of at most @p max characters, empty only when @p mayBeEmpty; nothing for anything else. */
    inline std::optional<QString> textIn(const QJsonValue& v, int max, bool mayBeEmpty = false) {
        if (!v.isString() || (!mayBeEmpty && v.toString().isEmpty()) || v.toString().size() > max) return std::nullopt;
        return v.toString();
    }

    /** @brief A request body as a JSON object; an empty one for anything else. */
    inline QJsonObject parseObject(const std::string& message) {
        const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
        return doc.isObject() ? doc.object() : QJsonObject();
    }

    /** @brief Parses @p body as a JSON object; nothing for anything else. */
    inline std::optional<QJsonObject> objectIn(const QByteArray& body) {
        QJsonParseError error{};
        const QJsonDocument doc = QJsonDocument::fromJson(body, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return std::nullopt;
        return doc.object();
    }

}
