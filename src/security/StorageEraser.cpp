#include "src/security/StorageEraser.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/mongo/MongoInstance.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/ServerKey.h"
#include "src/utils/dotenv.h"

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QUuid>
#include <QString>
#include <QStringList>

#include <bsoncxx/builder/basic/document.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/uri.hpp>

#include <unistd.h>
#include <atomic>
#include <mutex>

using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

namespace synapsys::services::storageeraser {

namespace {
    /** @brief Where the sealed-text flag file sits: beside the key file, same rule as MessageDatabase.cpp. */
    std::string sealedFlagPath() {
        const std::string key = serverkey::path();
        const auto slash = key.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : key.substr(0, slash));
        return dir + "/sealed-text-v2";
    }

    /** @brief Where the reflex-control flag file sits: beside the key file, same rule as sealedFlagPath(). */
    std::string reflexControlFlagPath() {
        const std::string key = serverkey::path();
        const auto slash = key.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : key.substr(0, slash));
        return dir + "/reflex-control-v1";
    }

    /** @brief The user's own connect options, plus a short connect timeout: a database that is down must not hang the check or the drop. */
    QString withEraserConnectTimeout(const std::string& connectOptions) {
        QString opts = QString::fromStdString(connectOptions);
        if (!opts.isEmpty()) opts += QLatin1Char(';');
        opts += QStringLiteral("MYSQL_OPT_CONNECT_TIMEOUT=5;MYSQL_OPT_READ_TIMEOUT=10;MYSQL_OPT_WRITE_TIMEOUT=10");
        return opts;
    }

    /** @brief A Mongo URI with the operator's own query parameters, plus short timeouts for the eraser's own connection. */
    std::string withEraserMongoTimeouts(const std::string& uriStr) {
        std::string uri = uriStr;
        uri += (uri.find('?') == std::string::npos) ? '?' : '&';
        uri += "connectTimeoutMS=5000&serverSelectionTimeoutMS=5000&socketTimeoutMS=30000";
        return uri;
    }

    std::mutex g_capabilityMutex;
    Capability g_cachedCapability;
    std::atomic<bool> g_eraseClaimed{false};
}

void cacheCapability(const Capability& cap) {
    std::lock_guard<std::mutex> lock(g_capabilityMutex);
    g_cachedCapability = cap;
}

bool claimErase() {
    bool expected = false;
    return g_eraseClaimed.compare_exchange_strong(expected, true);
}

Capability cachedCapability() {
    std::lock_guard<std::mutex> lock(g_capabilityMutex);
    return g_cachedCapability;
}

bool dropEnabled() {
    return apoptosis::parse(dotenv::config.get<std::string>("SECOND_APOPTOSIS_DROP", "off")).value_or(false);
}

Capability checkCapability() {
    Capability cap;

    // MySQL: a brief connection of its own, closed before this returns.
    {
        const auto host = dotenv::config.get<std::string>("USR_DB_HOST", "localhost");
        const auto user = dotenv::config.get<std::string>("USR_DB_USER", "");
        const auto pass = dotenv::config.get<std::string>("USR_DB_PASS", "");
        const auto dbName = dotenv::config.get<std::string>("USR_DB_NAME", "");
        const int dbPort = dotenv::config.get<int>("USR_DB_PORT", 3306);
        const auto connectOptions = dotenv::config.get<std::string>("USR_DB_CONNECT_OPTIONS", "");

        if (!user.empty() && !dbName.empty()) {
            const std::string name = "storage_eraser_check_" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            {
                QSqlDatabase conn = QSqlDatabase::addDatabase("QMYSQL", QString::fromStdString(name));
                conn.setHostName(QString::fromStdString(host));
                conn.setPort(dbPort);
                conn.setUserName(QString::fromStdString(user));
                conn.setPassword(QString::fromStdString(pass));
                conn.setDatabaseName(QString::fromStdString(dbName));
                conn.setConnectOptions(withEraserConnectTimeout(connectOptions));
                if (conn.open()) {
                    QSqlQuery q(conn);
                    if (q.exec(QStringLiteral("SHOW GRANTS FOR CURRENT_USER()"))) {
                        cap.mysqlChecked = true;
                        const QString schema = QString::fromStdString(dbName);
                        while (q.next()) {
                            if (grantAllowsDrop(q.value(0).toString(), schema)) {
                                cap.mysqlCanDrop = true;
                                break;
                            }
                        }
                    }
                    conn.close();
                }
            }
            QSqlDatabase::removeDatabase(QString::fromStdString(name));
        }
    }

    // MongoDB: ask the server what this connection's own privileges are.
    {
        const auto dbName = dotenv::config.get<std::string>("MSG_DB_NAME", "");
        const auto uriStr = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

        if (!dbName.empty()) {
            try {
                mongoInstance();
                mongocxx::uri uri{uriStr};
                mongocxx::client client{uri};
                auto admin = client["admin"];

                const auto reply = admin.run_command(
                    make_document(kvp("connectionStatus", 1), kvp("showPrivileges", true)));
                cap.mongoChecked = true;

                const auto view = reply.view();
                if (auto authInfo = view["authInfo"]; authInfo && authInfo.type() == bsoncxx::type::k_document) {
                    if (auto privs = authInfo.get_document().view()["authenticatedUserPrivileges"];
                        privs && privs.type() == bsoncxx::type::k_array) {
                        for (const auto& p : privs.get_array().value) {
                            if (p.type() != bsoncxx::type::k_document) continue;
                            const auto pd = p.get_document().view();
                            const auto resource = pd["resource"];
                            if (!resource || resource.type() != bsoncxx::type::k_document) continue;
                            const auto rd = resource.get_document().view();

                            std::string resourceDb;
                            if (auto d = rd["db"]; d && d.type() == bsoncxx::type::k_string)
                                resourceDb = std::string(d.get_string().value);
                            if (!resourceDb.empty() && resourceDb != dbName) continue;

                            const auto actions = pd["actions"];
                            if (!actions || actions.type() != bsoncxx::type::k_array) continue;
                            for (const auto& a : actions.get_array().value) {
                                if (a.type() == bsoncxx::type::k_string
                                    && std::string(a.get_string().value) == "dropDatabase") {
                                    cap.mongoCanDrop = true;
                                    break;
                                }
                            }
                            if (cap.mongoCanDrop) break;
                        }
                    }

                    // Access control off: nobody authenticated, nothing restricts this connection.
                    if (auto users = authInfo.get_document().view()["authenticatedUsers"];
                        users && users.type() == bsoncxx::type::k_array && users.get_array().value.empty())
                        cap.mongoCanDrop = true;
                }
            } catch (const std::exception&) {
                // Left as "could not tell": cap.mongoChecked stays false.
            }
        }
    }

    return cap;
}

Result eraseAll() {
    Result result;

    // MongoDB first: it recreates its database on the next write regardless,
    // so there is nothing for a hung MySQL drop to put at risk here, and a
    // short connect/socket timeout bounds how long this can take.
    {
        const auto dbName = dotenv::config.get<std::string>("MSG_DB_NAME", "");
        const auto uriStr = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

        if (dbName.empty()) {
            result.mongoError = "MSG_DB_NAME is not set";
        } else {
            try {
                mongoInstance();
                mongocxx::uri uri{withEraserMongoTimeouts(uriStr)};
                mongocxx::client client{uri};
                client[dbName].drop();
                result.mongoDropped = true;
            } catch (const std::exception& e) {
                result.mongoError = e.what();
            }
        }
    }

    // MySQL: every table, not the schema itself.
    {
        const auto host = dotenv::config.get<std::string>("USR_DB_HOST", "localhost");
        const auto user = dotenv::config.get<std::string>("USR_DB_USER", "");
        const auto pass = dotenv::config.get<std::string>("USR_DB_PASS", "");
        const auto dbName = dotenv::config.get<std::string>("USR_DB_NAME", "");
        const int dbPort = dotenv::config.get<int>("USR_DB_PORT", 3306);
        const auto connectOptions = dotenv::config.get<std::string>("USR_DB_CONNECT_OPTIONS", "");

        if (user.empty() || dbName.empty()) {
            result.mysqlError = "USR_DB_USER or USR_DB_NAME is not set";
        } else {
            const std::string name = "storage_eraser_" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            {
                QSqlDatabase conn = QSqlDatabase::addDatabase("QMYSQL", QString::fromStdString(name));
                conn.setHostName(QString::fromStdString(host));
                conn.setPort(dbPort);
                conn.setUserName(QString::fromStdString(user));
                conn.setPassword(QString::fromStdString(pass));
                conn.setDatabaseName(QString::fromStdString(dbName));
                conn.setConnectOptions(withEraserConnectTimeout(connectOptions));

                if (!conn.open()) {
                    result.mysqlError = conn.lastError().text().toStdString();
                } else {
                    // A few seconds, not MariaDB's day-long default: a DROP TABLE
                    // waiting on another connection's metadata lock - exactly the
                    // stuck-worker case the deadline exists for - fails quickly
                    // instead of sitting past it.
                    QSqlQuery timeouts(conn);
                    timeouts.exec(QStringLiteral("SET SESSION lock_wait_timeout = 5, innodb_lock_wait_timeout = 5"));

                    QSqlQuery fk(conn);
                    fk.exec(QStringLiteral("SET FOREIGN_KEY_CHECKS=0"));

                    QSqlQuery tables(conn);
                    QStringList names;
                    if (tables.exec(QStringLiteral("SHOW TABLES"))) {
                        while (tables.next()) names << tables.value(0).toString();
                    } else {
                        result.mysqlError = tables.lastError().text().toStdString();
                    }

                    bool allDropped = true;
                    for (const QString& table : names) {
                        QString escaped = table;
                        escaped.replace(QLatin1Char('`'), QLatin1String("``"));
                        QSqlQuery drop(conn);
                        if (!drop.exec(QStringLiteral("DROP TABLE `%1`").arg(escaped))) {
                            allDropped = false;
                            if (result.mysqlError.empty()) result.mysqlError = drop.lastError().text().toStdString();
                        }
                    }
                    result.mysqlDropped = allDropped && result.mysqlError.empty();
                    conn.close();
                }
            }
            QSqlDatabase::removeDatabase(QString::fromStdString(name));
        }
    }

    // Worth nothing once Mongo is gone; if the drop failed, the databases
    // are still sealed under a key that no longer exists, and the next
    // start's own check should see the flag as it was.
    if (result.mongoDropped) {
        ::unlink(sealedFlagPath().c_str());
        ::unlink(reflexControlFlagPath().c_str());
        std::string docs = sealedFlagPath();
        docs = docs.substr(0, docs.find_last_of('/') + 1) + docseal::flagFileName();
        ::unlink(docs.c_str());
    }
    // Either database gone, the anchor names what is no longer there: a new
    // server makes its own.
    if (result.mysqlDropped || result.mongoDropped) {
        const std::string base = sealedFlagPath().substr(0, sealedFlagPath().find_last_of('/') + 1);
        for (const std::string& name : { std::string(anchor::anchorFileName()), std::string(anchor::journalFileName()),
                                        std::string(anchor::journalFileName()) + ".settling" })
            ::unlink((base + name).c_str());
    }
    // The tables gone, so are their seals: a new server seals its own rows once more.
    if (result.mysqlDropped) {
        std::string flag = sealedFlagPath();
        flag = flag.substr(0, flag.find_last_of('/') + 1) + rowseal::flagFileName();
        ::unlink(flag.c_str());
    }

    return result;
}

}