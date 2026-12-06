/**
 * @file ServerSettings.h
 * @brief The server's own limits, which its owner can change while it runs.
 * @author SashexSRB
 *
 * Each setting is a whole number in a fixed range. The .env gives the default; a value set from the app is kept in the
 * database and wins until set back. Unknown names and out-of-range values are refused: nothing a client says is trusted.
 */

#pragma once

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <mutex>

namespace synapsys::services {

    class UserDatabase;

    /** @brief The values of the server's settings, read from the database once and kept in step with it. */
    class ServerSettings {
    public:
        /** @brief One setting: its name, its range, and where its default comes from. */
        struct Spec {
            QString     name;     ///< As the protocol and the database name it.
            int         min;
            int         max;
            int         fallback; ///< The default when the .env does not say.
            const char* envKey;   ///< The .env line that sets the default.
        };

        static const QVector<Spec>& specs();

        /** @brief Reads the defaults from the .env and the values set from the app from the database. */
        explicit ServerSettings(UserDatabase& db);

        /** @brief A setting's value now; 0 for an unknown name. */
        int value(const QString& name) const;

        /**
         * @brief Changes a setting for this run and the next; @p previous gets the old value.
         * @return false for an unknown name, a value out of its range, or a failed write.
         */
        bool set(const QString& name, int value, int* previous = nullptr);

        /** @brief Every setting, for those who may change them. @return Name to {value, min, max, default}. */
        QJsonObject describe() const;

        /** @brief Every setting's value, for every client. @return Name to value. */
        QJsonObject values() const;

    private:
        /** @brief A setting's spec, or nullptr for an unknown name. */
        static const Spec* specOf(const QString& name);

        UserDatabase& db_;
        mutable std::mutex mutex_;
        QHash<QString, int> defaults_;
        QHash<QString, int> values_;
    };

}
