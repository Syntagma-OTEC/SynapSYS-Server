#include "StorageEraser.h"
#include "MongoInstance.h"
#include "ApoptosisSwitch.h"
#include "ServerKey.h"
#include "../utils/dotenv.h"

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

    std::mutex g_capabilityMutex;
    Capability g_cachedCapability;
}

void cacheCapability(const Capability& cap) {
    std::lock_guard<std::mutex> lock(g_capabilityMutex);
    g_cachedCapability = cap;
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
                if (!connectOptions.empty()) conn.setConnectOptions(QString::fromStdString(connectOptions));

                if (conn.open()) {
                    QSqlQuery q(conn);
                    if (q.exec(QStringLiteral("SHOW GRANTS FOR CURRENT_USER()"))) {
                        cap.mysqlChecked = true;
                        const QString schema = QString::fromStdString(dbName).toUpper();
                        while (q.next()) {
                            const QString grant = q.value(0).toString().toUpper();
                            if (!grant.startsWith(QLatin1String("GRANT"))) continue;
                            if (!grant.contains(QLatin1String("DROP")) && !grant.contains(QLatin1String("ALL PRIVILEGES")))
                                continue;
                            // Scoped to everything, or to this schema by name.
                            if (grant.contains(QStringLiteral("ON *.*"))
                                || grant.contains(QStringLiteral("ON `") + schema + QStringLiteral("`.*"))
                                || grant.contains(QStringLiteral("ON ") + schema + QStringLiteral(".*"))) {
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
                if (!connectOptions.empty()) conn.setConnectOptions(QString::fromStdString(connectOptions));

                if (!conn.open()) {
                    result.mysqlError = conn.lastError().text().toStdString();
                } else {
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

    // MongoDB: the whole database.
    {
        const auto dbName = dotenv::config.get<std::string>("MSG_DB_NAME", "");
        const auto uriStr = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

        if (dbName.empty()) {
            result.mongoError = "MSG_DB_NAME is not set";
        } else {
            try {
                mongoInstance();
                mongocxx::uri uri{uriStr};
                mongocxx::client client{uri};
                client[dbName].drop();
                result.mongoDropped = true;
            } catch (const std::exception& e) {
                result.mongoError = e.what();
            }
        }
    }

    // Worth nothing once both databases are gone or sealed for good either
    // way, and a stale note here would read wrong against a fresh schema.
    if (result.mongoDropped) ::unlink(sealedFlagPath().c_str());

    return result;
}

}