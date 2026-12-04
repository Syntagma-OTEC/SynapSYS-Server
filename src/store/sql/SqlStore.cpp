#include "src/store/sql/SqlStore.h"

#include "src/security/integrity/RowSeal.h"

#include <stdexcept>
#include <string>

namespace synapsys::services {

void SqlStore::select(QSqlQuery& q, const QString& table, const QString& rest) const {
    if (!q.exec(QStringLiteral("SELECT %1 FROM %2 %3").arg(rowseal::selectList(table), table, rest)))
        throw std::runtime_error(std::string(log_) + " cannot read " + table.toStdString() + ": " + q.lastError().text().toStdString());
}

bool SqlStore::nextSealed(QSqlQuery& q, const QString& table) {
    while (q.next())
        if (rowseal::verify(table, q.record())) return true;
    return false;
}

}
