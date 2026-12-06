/**
 * @file RowSeal.h
 * @brief A keyed seal on every row of the MariaDB tables, so a change the server did not make is caught.
 *
 * Whoever can write to the database can still delete rows, but cannot change, move or make one up unnoticed: each
 * row carries row_mac, a keyed BLAKE2b over its table and every trusted column, under a key derived from the data
 * key the database never holds. reseal() runs in each write's own transaction; verify() checks where a row decides
 * something (cache loads at start, per-request reads). A failing row reads as absent and is logged once. Deletions
 * and rollbacks are the anchor's job. Not sealed: DM queues and one-time prekeys (end-to-end authenticated or
 * harmless if swapped, rewritten constantly); pictures and sync log bytes (their sealed hash column is checked on
 * read instead); columns the database changes itself (ON UPDATE timestamps, SET NULL). Server icons and album covers
 * are sealed with their rows.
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

    /** @brief Derives and keeps the key while the data key is still there; call once at start. @return false without a data key. */
    bool prepareKeys();

    /** @brief Second Apoptosis: the key is gone, and every check fails from then on. */
    void wipeKeys();

    /** @brief Whether @p table carries seals. */
    bool isSealed(const QString& table);

    /** @brief Every sealed table, in no particular order. */
    QStringList sealedTables();

    /** @brief Reads which columns each sealed table has, in their order; call at start, after the migrations. */
    bool loadColumns(QSqlDatabase& db);

    /** @brief The columns verify() needs for @p table, backquoted and comma-separated, row_mac last: "SELECT " + selectList(t) + " FROM t". */
    QString selectList(const QString& table);

    /**
     * @brief Seals again every row of @p table that @p where matches (the write's condition; empty for all), after a write.
     * Run in the write's own transaction, so no other connection sees a seal that does not fit. False: the caller rolls back.
     */
    bool reseal(QSqlDatabase& db, const QString& table, const QString& where = QString(),
                const QVariantMap& binds = QVariantMap());

    /**
     * @brief The rows a partial UPDATE is about to change, read locked, and which still held their seal.
     *
     * Only those are sealed again afterwards, so a row changed behind the server's back stays broken (read as absent)
     * instead of being sealed with the change in. In the write's transaction: read() before, reseal() after.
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
     * @brief Deletes the rows of @p table that @p where matches, telling the anchor of each first, in the caller's transaction.
     * Every delete from a sealed table, or cascading into one, goes here (cascaded rows are read first too). Refused
     * (false) for a table the scrub found changed behind the server's back.
     */
    bool deleteRows(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds = QVariantMap(),
                    int* deleted = nullptr);

    /** @brief For the anchor: the seal stored now for the row @p id names; nullopt if it is gone. Throws if it cannot ask. */
    std::optional<std::string> currentSeal(QSqlDatabase& db, const std::string& table, const std::string& id);

    /** @brief For the anchor's scrub: every seal of @p table, then those of the keys @p pending names, under shared locks. */
    bool scanTable(QSqlDatabase& db, const std::string& table, const std::function<std::vector<std::string>()>& pending,
                   const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                   std::vector<std::optional<std::string>>* status);

    /** @brief Whether @p record, read with selectList(), carries its seal; a failure is logged once and reads as absent. Unsealed tables pass. */
    bool verify(const QString& table, const QSqlRecord& record);

    /**
     * @brief Brings the seals in line with the database at start, after loadColumns(); runs under the schema lock.
     *
     * The flag file beside the key file records the database the seals belong to (its id also kept, sealed, in
     * server_settings) and each table's sealed columns. Without it every row is sealed as it stands (first start, or
     * the operator removed it); after that an unsealed row is one the server did not write. Changed columns: checked
     * under the old, sealed under the new, so a migration breaks no seal; a failing row stays broken. Another database
     * (remade, or a backup from before row seals put back) is sealed afresh only if @p freshSchema (created at this start); otherwise false, the
     * server does not start, and @p why says what to do.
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
