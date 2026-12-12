/**
 * @file DbTimeouts.h
 * @brief Wire timeouts added to the database connect options and URIs, each unless the operator set it already.
 * @author SashexSRB
 */
#pragma once

#include <QString>
#include <QStringList>

#include <initializer_list>
#include <string>

namespace synapsys::services::dbtimeouts {

    /** @brief How long a runtime query may leave the database silent; MySQL reads try three times. */
    inline constexpr int kRuntimeSeconds = 120;

    /** @brief @p opts plus each "KEY=value" of @p add whose key @p opts does not name. */
    inline QString mysqlOptions(QString opts, const QStringList& add) {
        for (const QString& kv : add) {
            if (opts.contains(kv.section(QLatin1Char('='), 0, 0) + QLatin1Char('='))) continue;
            if (!opts.isEmpty()) opts += QLatin1Char(';');
            opts += kv;
        }
        return opts;
    }

    /** @brief @p uri plus each "key=value" of @p add whose key @p uri does not name. */
    inline std::string mongoUri(std::string uri, std::initializer_list<std::string> add) {
        for (const std::string& kv : add) {
            if (uri.find(kv.substr(0, kv.find('=') + 1)) != std::string::npos) continue;
            uri += (uri.find('?') == std::string::npos) ? '?' : '&';
            uri += kv;
        }
        return uri;
    }

}
