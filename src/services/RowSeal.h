/**
 * @file RowSeal.h
 * @brief A keyed seal on every row of the MariaDB tables, so a change the server did not make is caught.
 *
 * Whoever can write to the database can still delete rows, but can no longer
 * change one, move it, or make one up without the server noticing: each
 * protected row carries row_mac, a keyed BLAKE2b over its table and every
 * column the server trusts, under a key derived from the data key that the
 * database never holds. The server recomputes it after each of its own
 * writes, inside the same transaction (reseal()), and checks it where a row
 * decides something: when a cache is loaded at start and on the reads made
 * per request (verify()). A row that fails is treated as not there and
 * logged once. Deletions and rollbacks are the anchor's job (17a-3).
 *
 * Not sealed: the DM queues and the one-time prekeys, which are end-to-end
 * authenticated or harmless if swapped and rewritten constantly; pictures
 * fetched by a hash column, which is sealed instead and checked against the
 * picture when it is read, and a sync log entry's sealed bytes, likewise
 * sealed by their hash; columns the database changes by itself (ON UPDATE
 * timestamps, a foreign key's SET NULL). The server icons and an album's
 * cover file are sealed with their rows.
 *
 * Every row present when this first runs is sealed once, at that start, and
 * a flag file beside the key file records it; from then on a row without a
 * seal is a row the server did not write. See startSeals().
 */

#pragma once

#include <QByteArray>
#include <QSqlDatabase>
#include <QSqlRecord>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace synapsys::services::rowseal {

    /** @brief The column a seal is kept in. */
    inline const QString kColumn = QStringLiteral("row_mac");

    /**
     * @brief Derives and keeps the key while the data key is still there; call once at start.
     * @return false without a data key.
     */
    bool prepareKeys();

    /** @brief Second Apoptosis: the key is gone, and every check fails from then on. */
    void wipeKeys();

    /** @brief Whether @p table carries seals. */
    bool isSealed(const QString& table);

    /** @brief Every sealed table, in no particular order. */
    QStringList sealedTables();

    /**
     * @brief Reads which columns each sealed table has, in their order; call at start, after the migrations.
     * @return false if the schema could not be read.
     */
    bool loadColumns(QSqlDatabase& db);

    /**
     * @brief The columns a check of @p table needs, backquoted and comma-separated, row_mac last.
     *
     * For a SELECT whose rows are then given to verify(): "SELECT " + selectList("roles") + " FROM roles".
     */
    QString selectList(const QString& table);

    /**
     * @brief Seals again every row of @p table that @p where matches, after a write to it.
     *
     * Run in the write's own transaction, so no other connection ever sees the
     * row with a seal that does not fit. @p where is the condition the write
     * used, with its named placeholders in @p binds; empty for every row.
     *
     * @return false if a row could not be read or sealed; the caller rolls back.
     */
    bool reseal(QSqlDatabase& db, const QString& table, const QString& where = QString(),
                const QVariantMap& binds = QVariantMap());

    /**
     * @class Hold
     * @brief The rows a partial write is about to change, and which of them still held their seal.
     *
     * reseal() seals a row as it is after a write, columns the write did not
     * set included. Before an UPDATE that changes only some columns of rows
     * already there, a Hold reads those rows, locked, and notes which held
     * their seal; afterwards only those are sealed again. A row someone
     * changed behind the server's back stays without a valid seal, and is
     * still treated as not there, rather than being sealed with the change in.
     *
     * Use it inside the write's transaction: hold.read() before the write,
     * hold.reseal() after it.
     */
    class Hold {
    public:
        /** @return false on a SQL error; the caller fails as on any other. */
        bool read(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds = QVariantMap());

        /** @return false on a SQL error. Seals again only the rows that held before. */
        bool reseal(QSqlDatabase& db) const;

        /** @brief How many matched rows held their seal. */
        int held() const { return int(keys_.size()); }

        /** @brief Whether any matched row did not. */
        bool sawBroken() const { return broken_; }

    private:
        QString table_;
        QList<QVariantMap> keys_;  ///< Key column to value, one per row that held.
        bool broken_ = false;
    };

    /**
     * @brief Deletes the rows of @p table that @p where matches, telling the anchor of each first.
     *
     * Every delete from a sealed table goes through here, in the caller's
     * transaction, and so does every delete whose foreign keys cascade into
     * one: the rows MariaDB then deletes by itself are read first as well.
     * Refused (false) for a table the scrub found changed behind the server's back.
     */
    bool deleteRows(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds = QVariantMap(),
                    int* deleted = nullptr);

    /** @brief For the anchor: the seal stored now for the row @p id names; nullopt if it is gone. Throws if it cannot ask. */
    std::optional<std::string> currentSeal(QSqlDatabase& db, const std::string& table, const std::string& id);

    /** @brief For the anchor's scrub: every seal of @p table, then those of the keys @p pending names, under shared locks. */
    bool scanTable(QSqlDatabase& db, const std::string& table, const std::function<std::vector<std::string>()>& pending,
                   const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                   std::vector<std::optional<std::string>>* status);

    /**
     * @brief Whether @p record, read with selectList(), carries the seal the server would give it.
     *
     * A row that fails is logged once (by table and key) and should be
     * treated as not there. A table that is not sealed always passes.
     */
    bool verify(const QString& table, const QSqlRecord& record);

    /**
     * @brief Brings the seals in line with the database at start, after loadColumns(); runs under the schema lock.
     *
     * The flag file beside the key file records which database the seals
     * belong to (an id also kept, sealed, in server_settings) and which
     * columns each table was sealed over. Without it, every row is sealed as
     * it stands: the first start with seals, or the operator removing it on
     * purpose. A table whose columns changed since is checked under the
     * columns it was sealed over and sealed again under the new ones, so a
     * migration that adds a column breaks no seal; a row that fails the check
     * stays broken. A database that is not the one recorded (cleared and made
     * again, or a backup from before seals put back) is sealed afresh only if
     * its schema was created at this start; otherwise the server does not
     * start, and @p why says what to do.
     *
     * @param freshSchema the migrations created the schema at this start.
     * @return false if the server must not start.
     */
    bool startSeals(QSqlDatabase& db, bool freshSchema, QString* why);

    /** @brief The flag file's name, beside the key file; Second Apoptosis removes it with the tables. */
    inline const char* flagFileName() { return "integrity-rows-v1"; }

    /** @brief The server_settings row that names the database the seals belong to. */
    inline const QString kInstanceSetting = QStringLiteral("row_seal_instance");

    /** @brief How many rows have failed their seal since start, for the console. */
    int failures();

    /** @brief The first rows that failed, by table and key ("roles[5]"), for the operator; at most 20. */
    QStringList failedRows();

    namespace detail {
        /** @brief How one value is sealed: null apart from empty, dates by their wall-clock fields. */
        QByteArray valueBytes(const QVariant& value);

        /** @brief The bytes a row is sealed over, for tests: its table, then each column's name and value. */
        QByteArray canonical(const QString& table, const QStringList& columns, const QSqlRecord& record);

        /** @brief The seal of @p canonicalBytes; empty without a key. */
        QByteArray mac(const QByteArray& canonicalBytes);
    }

} // namespace synapsys::services::rowseal
