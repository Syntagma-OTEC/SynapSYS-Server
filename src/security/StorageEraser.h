/**
 * @file StorageEraser.h
 * @brief Drops both databases after Second Apoptosis destroys the key.
 * @author SashexSRB
 *
 * Optional, behind SECOND_APOPTOSIS_DROP in the .env. With the key gone the words
 * are already unreadable; the drop removes what stays readable without it (ids,
 * timestamps, channel and category names, who did what and when) and lets the next
 * start come up as a new server instead of refusing to run over sealed leftovers.
 *
 * Connects for itself with the same USR_DB_* and MSG_DB_* settings: it runs after
 * Server::run's shutdown stopped every writer, with both databases connected but
 * idle (console shutdown) or before either exists (start prompt), so it cannot
 * borrow their connections.
 *
 * MySQL: every table is dropped, not the schema, which the next start must connect
 * to and migrate fresh. MongoDB: the whole database; Mongo recreates it on the first
 * write. Mongo goes first, so a MySQL drop stuck on a metadata lock (the eraser's
 * own lock_wait_timeout is a few seconds) fails bounded without blocking Mongo's.
 *
 * The caller always destroys the key first. A failure here leaves the data
 * unreadable, not half-erased: sealed under a key that no longer exists, which a
 * later start still refuses to run over.
 */

#pragma once

#include <QRegularExpression>
#include <QString>
#include <string>

namespace synapsys::services::storageeraser {

    /** @brief Whether the operator asked for the drop step: SECOND_APOPTOSIS_DROP in the .env. */
    bool dropEnabled();

    /** @brief What a capability check found, for /codes to tell the operator before anything fires. */
    struct Capability {
        bool mysqlChecked = false; ///< Whether the check itself succeeded; false means "could not tell".
        bool mysqlCanDrop = false;
        bool mongoChecked = false;
        bool mongoCanDrop = false;
    };

    /**
     * @brief Best-effort check of whether the configured database users may drop their data; never drops anything.
     * For /codes, so the operator knows beforehand what Second Apoptosis will do while SECOND_APOPTOSIS_DROP is on.
     */
    Capability checkCapability();

    /**
     * @brief Whether one line of SHOW GRANTS lets its user drop tables in @p schema.
     * DROP or ALL PRIVILEGES on every database or this one, by name or by a pattern ("synapsys\\_%", as GRANT ... ON `x`.* writes one).
     */
    inline bool grantAllowsDrop(const QString& grant, const QString& schema) {
        const QString line = grant.trimmed();
        if (!line.startsWith(QLatin1String("GRANT"), Qt::CaseInsensitive)) return false;

        // What it is on: every database, or one named or matched by a pattern.
        static const QRegularExpression on(QStringLiteral("\\sON\\s+(`(?:[^`]|``)*`|[^\\s.]+)\\.\\*"),
                                           QRegularExpression::CaseInsensitiveOption);
        const QRegularExpressionMatch m = on.match(line);
        if (!m.hasMatch()) return false;

        // The privileges are what comes before ON, so a database named "dropbox" grants nothing.
        const QString privileges = line.left(m.capturedStart(0));
        if (!privileges.contains(QLatin1String("DROP"), Qt::CaseInsensitive)
            && !privileges.contains(QLatin1String("ALL PRIVILEGES"), Qt::CaseInsensitive))
            return false;
        QString target = m.captured(1);
        if (target == QLatin1String("*")) return true;
        if (target.startsWith(QLatin1Char('`'))) target = target.mid(1, target.size() - 2).replace(QLatin1String("``"), QLatin1String("`"));

        // A grant's database is a LIKE pattern: % any run, _ any one, a backslash makes either literal (some clients double it).
        QString rx;
        for (int i = 0; i < target.size(); ++i) {
            const QChar c = target[i];
            if (c == QLatin1Char('\\')) {
                while (i + 1 < target.size() && target[i + 1] == QLatin1Char('\\')) ++i;
                if (i + 1 < target.size()) rx += QRegularExpression::escape(QString(target[++i]));
            } else if (c == QLatin1Char('%')) {
                rx += QStringLiteral(".*");
            } else if (c == QLatin1Char('_')) {
                rx += QLatin1Char('.');
            } else {
                rx += QRegularExpression::escape(QString(c));
            }
        }
        const QRegularExpression pattern(QRegularExpression::anchoredPattern(rx), QRegularExpression::CaseInsensitiveOption);
        return pattern.match(schema).hasMatch();
    }

    /** @brief Stores the result of checkCapability(), for cachedCapability() to hand back without reconnecting. */
    void cacheCapability(const Capability& cap);

    /** @brief What cacheCapability() last stored; an unchecked Capability{} if it was never called. */
    Capability cachedCapability();

    /**
     * @brief Claims the process's one chance to run eraseAll(): true for the first caller only.
     * Both Server::run's shutdown and SecretFlow::fireSecondApoptosis's deadline (or a SIGTERM in it) can reach it,
     * so a slow normal shutdown and a forced one never both drop, or both announce having dropped.
     */
    bool claimErase();

    /** @brief What eraseAll() did, for the caller to log. */
    struct Result {
        bool mysqlDropped = false; ///< Every table in the MySQL schema is gone.
        bool mongoDropped = false; ///< The MongoDB database is gone.
        std::string mysqlError;    ///< Set when mysqlDropped is false and a reason is known.
        std::string mongoError;    ///< Set when mongoDropped is false and a reason is known.
    };

    /**
     * @brief Drops the MySQL tables and the MongoDB database, and removes the sealed-text flag file. Only after the key file is gone.
     * A refusal (no DROP or dropDatabase rights) is reported, not thrown; the caller treats it as "key gone,
     * databases left sealed", like a disabled SECOND_APOPTOSIS_DROP.
     */
    Result eraseAll();

}