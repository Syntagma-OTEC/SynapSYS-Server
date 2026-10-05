/**
 * @file ServerSettings.h
 * @brief The server's own limits, which its owner can change while it runs.
 * @author SashexSRB
 *
 * Each setting is a whole number in a fixed range. What the .env says is the
 * default; a value set from the app is kept in the database and wins over
 * it, until it is set back. Unknown names and values out of range are
 * refused, so nothing here takes what a client says on trust.
 */

#pragma once

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <mutex>

namespace synapsys::services {

    class UserDatabase;

    /**
     * @class ServerSettings
     * @brief The values of the server's settings, read from the database once and kept in step with it.
     */
    class ServerSettings {
    public:
        /** @brief How many messages a channel may have pinned at once. */
        static inline const QString kMaxPinsPerChannel = QStringLiteral("maxPinsPerChannel");

        /**
         * @struct Spec
         * @brief One setting: its name, its range, and where its default comes from.
         */
        struct Spec {
            QString     name;     ///< As the protocol and the database name it.
            int         min;      ///< The smallest value it takes.
            int         max;      ///< The largest.
            int         fallback; ///< The default when the .env does not say.
            const char* envKey;   ///< The .env line that sets the default.
        };

        /** @return Every setting there is. */
        static const QVector<Spec>& specs();

        /**
         * @brief Reads the defaults from the .env and the values set from the app from the database.
         * @param db Where set values are kept.
         */
        explicit ServerSettings(UserDatabase& db);

        /**
         * @brief One setting's value now.
         * @param name One of specs().
         * @return Its value; 0 for a name that is none.
         */
        int value(const QString& name) const;

        /**
         * @brief Changes a setting, for this run and the next ones.
         * @param name One of specs().
         * @param value The new value, within the setting's range.
         * @param previous Set to what it was.
         * @return false for an unknown name, a value out of range, or a write that failed.
         */
        bool set(const QString& name, int value, int* previous = nullptr);

        /**
         * @brief Every setting, for those who may change them.
         * @return Name to {value, min, max, default}.
         */
        QJsonObject describe() const;

        /**
         * @brief Every setting's value, for every client.
         * @return Name to value.
         */
        QJsonObject values() const;

    private:
        /** @return The spec of a setting, or nullptr for a name that is none. */
        static const Spec* specOf(const QString& name);

        UserDatabase& db_;
        mutable std::mutex mutex_;
        QHash<QString, int> defaults_;
        QHash<QString, int> values_;
    };

}
