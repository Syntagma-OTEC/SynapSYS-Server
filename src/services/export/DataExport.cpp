#include "src/services/export/DataExport.h"
#include "src/services/export/ExportSpec.h"

#include "src/app/ServerContext.h"
#include "src/app/ServerServices.h"
#include "src/handlers/base/AuditLog.h"
#include "src/handlers/chat/AttachmentHandler.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/security/ServerKey.h"
#include "src/services/InviteCodeService.h"
#include "src/services/RoleService.h"
#include "src/services/ServerProfile.h"
#include "src/services/export/SealedChunks.h"
#include "src/shared/NCCrypt.h"
#include "src/shared/Zip.h"
#include "src/store/mongo/AttachmentDatabase.h"
#include "src/store/mongo/MessageDatabase.h"
#include "src/store/mongo/MongoStore.h"
#include "src/store/sql/SchemaMigrations.h"
#include "src/store/sql/UserDatabase.h"
#include "src/utils/GifSanitizer.h"

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>

#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services {

using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_array;
using bsoncxx::builder::basic::make_document;
using dataexport::ExportRow;
using dataexport::kExport;
using dataexport::Store;
using dataexport::Use;

namespace {
    constexpr int kPage = 200;

    QStringList listOf(const char* text) { return text ? QString::fromLatin1(text).split(QLatin1Char(',')) : QStringList(); }

    bool isAccountFile(const ExportRow& row) { return row.file && std::strcmp(row.file, "account") == 0; }

    QString what(const ExportRow& row) { return QStringLiteral("%1 (%2)").arg(QLatin1String(row.name), QLatin1String(row.account)); }

    QJsonValue valueAt(const QJsonObject& doc, const QString& path) {
        QJsonValue v = doc;
        for (const QString& part : path.split(QLatin1Char('.'))) {
            if (!v.isObject()) return QJsonValue::Undefined;
            v = v.toObject().value(part);
        }
        return v;
    }

    void putAt(QJsonObject& doc, QStringList parts, const QJsonValue& v) {
        const QString first = parts.takeFirst();
        if (parts.isEmpty()) {
            doc.insert(first, v);
            return;
        }
        QJsonObject inner = doc.value(first).toObject();
        putAt(inner, parts, v);
        doc.insert(first, inner);
    }

    bool names(const QJsonValue& v, const QString& me) {
        if (!v.isArray()) return v.toString() == me;
        for (const QJsonValue& e : v.toArray())
            if (e.toString() == me) return true;
        return false;
    }

    /** @brief The account field is never written; "a.b" into an array keeps only the elements whose b names @p me. */
    void dropAccount(QJsonObject& doc, const QString& account, const QString& me) {
        const QStringList parts = account.split(QLatin1Char('.'));
        const QJsonValue outer = doc.value(parts.first());
        if (parts.size() != 2 || outer.isUndefined()) {
            doc.remove(account);
            return;
        }
        if (outer.isObject()) {
            QJsonObject o = outer.toObject();
            o.remove(parts[1]);
            doc.insert(parts[0], o);
            return;
        }
        QJsonArray kept;
        for (const QJsonValue& e : outer.toArray()) {
            QJsonObject o = e.toObject();
            if (!names(o.value(parts[1]), me)) continue;
            o.remove(parts[1]);
            kept.append(o);
        }
        doc.insert(parts[0], kept);
    }

    /** @brief The server keeps pictures as a still PNG it made, or a GIF it rebuilt. */
    QString extensionOf(const QByteArray& image) { return gif::looksLikeGif(image) ? QStringLiteral("gif") : QStringLiteral("png"); }

    QString isoOf(const QDateTime& t) { return t.toUTC().toString(Qt::ISODate); }

    void need(bool written) {
        if (!written) throw std::runtime_error("the archive could not be written");
    }
}

bool DataExport::write(uint64_t userId, QIODevice& out, QString* why) {
    userId_ = userId;
    ownFp_ = ctx_.plexusHubs ? ctx_.plexusHubs->ownFingerprint() : QString();
    try {
        const model::User user = ctx_.userDatabase.getUserAnyStatus(userId);
        if (user.userId() == 0) throw std::runtime_error("no such account");

        zip::ZipWriter zip(out);
        const QByteArray profile = account(user, zip);
        need(zip.add(QStringLiteral("data/account.json"), profile));

        std::map<const ExportRow*, Tally> tallies;
        for (const ExportRow& row : kExport) {
            if (row.use == Use::Excluded || isAccountFile(row)) continue;
            tallies[&row] = writeRow(row, row.use == Use::Data ? &zip : nullptr);
        }

        QJsonArray invites;
        for (const InviteCode& code : ctx_.services.invites.list())
            if (code.createdBy == QString::number(userId))
                invites.append(QJsonObject{ { "createdAt", isoOf(code.createdAt) }, { "expiresAt", isoOf(code.expiresAt) },
                                            { "used", code.used } });
        need(zip.add(QStringLiteral("data/invites.json"), QJsonDocument(invites).toJson(QJsonDocument::Indented)));

        need(zip.add(QStringLiteral("README.html"), readme(user, tallies, int(invites.size()))));
        need(zip.finish());
        return true;
    } catch (const std::exception& e) {
        if (why) *why = QString::fromUtf8(e.what());
        return false;
    }
}

std::string DataExport::toFile(uint64_t userId, uint64_t actorId, QString* why, const unsigned char* sealKey) {
    const std::string dir = QFileInfo(QString::fromStdString(serverkey::besideKey(serverkey::kExportsFolder))).absoluteFilePath().toStdString();
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
        if (why) *why = QStringLiteral("cannot make %1: %2").arg(QString::fromStdString(dir), QString::fromUtf8(std::strerror(errno)));
        return {};
    }
    const std::string path = dir + "/" + std::to_string(userId) + "-"
                           + QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")).toStdString()
                           + (sealKey ? ".sealed" : ".zip");
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (why) *why = QStringLiteral("cannot make %1: %2").arg(QString::fromStdString(path), QString::fromUtf8(std::strerror(errno)));
        return {};
    }

    QFile file;
    bool ok = file.open(fd, QIODevice::WriteOnly, QFileDevice::AutoCloseHandle);
    if (ok && sealKey) {
        sealedchunks::Writer sealed(file, sealKey, controller::kAttachmentChunkBytes);
        ok = write(userId, sealed, why) && sealed.finish();
    } else if (ok) {
        ok = write(userId, file, why);
    }
    ok = ok && file.flush() && ::fsync(fd) == 0;
    file.close();
    if (!ok) {
        ::unlink(path.c_str());
        if (why && why->isEmpty()) *why = QStringLiteral("cannot write %1").arg(QString::fromStdString(path));
        return {};
    }
    controller::recordAudit(ctx_, actorId, model::AuditAction::MemberExport, model::AuditTarget::User, userId);
    return path;
}

DataExport::Tally DataExport::writeRow(const ExportRow& row, zip::ZipWriter* zip) {
    Tally tally;
    bool first = true;
    const auto take = [&](const QJsonObject& full) {
        ++tally.count;
        if (!zip) return;
        QByteArray line = first ? "\n" : ",\n";
        first = false;
        line += QJsonDocument(shaped(row, full, tally)).toJson(QJsonDocument::Compact);
        need(zip->write(line));
    };

    if (zip) need(zip->begin(QStringLiteral("data/%1.json").arg(QLatin1String(row.file))) && zip->write("["));
    if (row.store == Store::Sql) {
        const UserDatabase::ExportRows rows = ctx_.userDatabase.exportRows(QLatin1String(row.name), QLatin1String(row.account),
                                                                           userId_, listOf(row.fields));
        tally.failed = rows.failed;
        for (const QJsonObject& r : rows.rows) take(r);
    } else {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp(std::string(row.account), mongostore::asB64(userId_)));
        if (row.server)
            filter.append(kvp(std::string(row.server), make_document(kvp("$in", make_array(ownFp_.toStdString(), bsoncxx::types::b_null{}, "")))));
        QString after;
        do {
            const MessageDatabase::ExportPage page = ctx_.messages.exportDocs(row.name, filter.view(), after, kPage);
            tally.failed += page.failed;
            tally.unopened += page.unopened;
            for (const QJsonObject& d : page.docs) take(d);
            after = page.next;
        } while (!after.isEmpty());
    }
    if (zip) need(zip->write("\n]\n") && zip->end());
    return tally;
}

QJsonObject DataExport::shaped(const ExportRow& row, const QJsonObject& full, Tally& tally) {
    QJsonObject out;
    for (const QString& field : listOf(row.fields)) {
        const QJsonValue v = valueAt(full, field);
        if (!v.isUndefined()) putAt(out, field.split(QLatin1Char('.')), v);
    }
    dropAccount(out, QLatin1String(row.account), QString::number(userId_));
    if (!row.wrapped) return out;

    const std::optional<uint32_t> key = channelKey(row, full);
    const auto opened = [&](const QString& wrapped) -> QJsonValue {
        if (key) {
            try {
                const QString plain = QString::fromStdString(NCCrypt(*key).msgDecrypt(wrapped.toStdString()));
                const QJsonDocument parsed = QJsonDocument::fromJson(plain.toUtf8());
                return parsed.isObject() ? QJsonValue(parsed.object()) : QJsonValue(plain);
            } catch (const std::exception&) {
            }
        }
        ++tally.unreadable;
        return QJsonValue::Null;
    };

    for (const QString& w : listOf(row.wrapped)) {
        const qsizetype inArray = w.indexOf(QLatin1String("[]."));
        const QString path = inArray < 0 ? w : w.left(inArray);
        const QJsonValue v = valueAt(out, path);
        if (v.isUndefined() || (v.isString() && v.toString().isEmpty())) continue;
        if (inArray < 0) {
            putAt(out, path.split(QLatin1Char('.')), opened(v.toString()));
            continue;
        }

        // A JSON array, as text or as is, whose elements each wrap one field.
        const QString inner = w.mid(inArray + 3);
        QJsonArray items = v.isString() ? QJsonDocument::fromJson(v.toString().toUtf8()).array() : v.toArray();
        for (qsizetype i = 0; i < items.size(); ++i) {
            QJsonObject item = items.at(i).toObject();
            const QString text = item.value(inner).toString();
            if (!text.isEmpty()) item.insert(inner, opened(text));
            items.replace(i, item);
        }
        putAt(out, path.split(QLatin1Char('.')), items);
    }
    return out;
}

std::optional<uint32_t> DataExport::channelKey(const ExportRow& row, const QJsonObject& full) {
    // "field": the channel's id is there; "field>collection": field names a document of collection, which names it.
    const QStringList spec = QString::fromLatin1(row.channel).split(QLatin1Char('>'));
    uint64_t channel = valueAt(full, spec.first()).toString().toULongLong();
    if (spec.size() == 2 && channel != 0) {
        auto found = lookedUp_.find(channel);
        if (found == lookedUp_.end()) {
            const auto page = ctx_.messages.exportDocs(spec[1].toStdString(),
                                                       make_document(kvp("_id", mongostore::asB64(channel))).view(), QString(), 1);
            found = lookedUp_.emplace(channel, page.docs.isEmpty() ? 0 : page.docs.first().value("channelId").toString().toULongLong()).first;
        }
        channel = found->second;
    }
    if (channel == 0) return std::nullopt;

    auto it = keys_.find(channel);
    if (it == keys_.end()) {
        std::optional<uint32_t> key;
        try {
            key = ctx_.messages.getChannelKey(channel);
        } catch (const std::exception&) {
            // A deleted channel: what was written in it stays, unreadable.
        }
        it = keys_.emplace(channel, key).first;
    }
    return it->second;
}

QByteArray DataExport::account(const model::User& user, zip::ZipWriter& zip) {
    QJsonObject a = user.toJsonObject();
    a.insert("restricted", user.isRestricted());
    QJsonArray roles;
    for (const quint64 id : ctx_.roles.rolesOf(userId_))
        if (const auto role = ctx_.roles.role(id)) roles.append(role->name);
    a.insert("roleNames", roles);
    a.insert("linkedRequests", ctx_.userDatabase.plexusRequestsOn(userId_));
    a.insert("linkedProfileShared", ctx_.userDatabase.plexusProfileShared(userId_));

    const auto picture = [&](const char* name, const QString& base64) {
        const QByteArray bytes = QByteArray::fromBase64(base64.toLatin1());
        if (bytes.isEmpty()) return;
        const QString file = QStringLiteral("pictures/%1.%2").arg(QLatin1String(name), extensionOf(bytes));
        need(zip.add(file, bytes));
        a.insert(QLatin1String(name) + QLatin1String("Picture"), file);
    };
    picture("profile", user.profilePicture());
    picture("banner", ctx_.userDatabase.bannerOf(user));
    return QJsonDocument(a).toJson(QJsonDocument::Indented);
}

QByteArray DataExport::readme(const model::User& user, const std::map<const ExportRow*, Tally>& tallies, int invites) {
    const auto cell = [](const QString& text) { return QStringLiteral("<td>%1</td>").arg(text.toHtmlEscaped()); };
    const auto line = [&](const QStringList& cells) {
        QString r = QStringLiteral("<tr>");
        for (const QString& c : cells) r += cell(c);
        return r + QStringLiteral("</tr>\n");
    };

    QString files, counted, left;
    Tally sum;
    for (const ExportRow& row : kExport) {
        if (row.use == Use::Excluded) {
            left += line({ what(row), QLatin1String(row.note) });
            continue;
        }
        if (isAccountFile(row)) continue;
        const Tally& t = tallies.at(&row);
        sum.failed += t.failed;
        sum.unopened += t.unopened;
        sum.unreadable += t.unreadable;
        if (row.use == Use::Data) files += line({ QStringLiteral("data/%1.json").arg(QLatin1String(row.file)), QString::number(t.count),
                                                  QLatin1String(row.note) });
        else counted += line({ what(row), QString::number(t.count), QLatin1String(row.note) });
    }

    const int resumeDays = ctx_.userDatabase.resumeDays();
    QString h = QStringLiteral("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Your data</title><style>"
                               "body{font-family:sans-serif;max-width:56em;margin:2em auto;line-height:1.5}"
                               "table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:.3em .6em;text-align:left;"
                               "vertical-align:top}</style></head><body>\n");
    h += QStringLiteral("<h1>Your data on %1</h1>\n").arg(ctx_.services.profile.current()->name.toHtmlEscaped());
    h += QStringLiteral("<p>The account <b>%1</b> (id %2), written %3 UTC. Values are as the server keeps them: ids and large numbers "
                        "as text, times as ISO 8601 in UTC, or, given as a number, in milliseconds since 1970.</p>\n")
             .arg(user.username().toHtmlEscaped(), QString::number(userId_), QDateTime::currentDateTimeUtc().toString(Qt::ISODate));

    h += QStringLiteral("<h2>Files</h2>\n<table><tr><th>File</th><th>Entries</th><th>What it holds</th></tr>\n");
    h += line({ QStringLiteral("data/account.json"), QStringLiteral("1"),
                QStringLiteral("Your profile, roles and account settings; pictures/ holds your pictures. Your password, "
                               "codes and keys are left out.") });
    h += files;
    h += line({ QStringLiteral("data/invites.json"), QString::number(invites),
                QStringLiteral("The invites you made: when, until when, and whether each was used. The codes are left out.") });
    h += QStringLiteral("</table>\n<p>Files you uploaded were encrypted on your devices, and the server cannot open them: "
                        "data/files.json lists them. When you download this export in the app, it adds your channel files under "
                        "files/.</p>\n");

    h += QStringLiteral("<h2>Counted only</h2>\n<table><tr><th>What</th><th>How many</th><th>Why only that</th></tr>\n") + counted
       + QStringLiteral("</table>\n");
    h += QStringLiteral("<h2>Left out</h2>\n<table><tr><th>What</th><th>Why</th></tr>\n") + left + QStringLiteral("</table>\n");

    h += QStringLiteral("<h2>How long the server keeps things</h2>\n<ul>\n<li>The audit log: %1 days.</li>\n").arg(controller::auditLogDays());
    h += resumeDays > 0 ? QStringLiteral("<li>A sign-in not used for %1 days ends.</li>\n").arg(resumeDays)
                        : QStringLiteral("<li>Sign-ins end with the connection.</li>\n");
    h += QStringLiteral("<li>Files sent to someone directly: until their devices fetched them, %1 days at most.</li>\n"
                        "<li>Direct messages waiting for a device: until it fetched them.</li>\n"
                        "<li>Everything else: until you, a moderator or the server's rules delete it, or the account is "
                        "deleted.</li>\n</ul>\n").arg(kDmFileLifetimeSecs / (24 * 3600));

    h += QStringLiteral("<h2>Checks</h2>\n<ul>\n<li>Database schema version %1.</li>\n").arg(schemaMigrations().back().version);
    h += sum.failed == 0 ? QStringLiteral("<li>Every entry carried its integrity seal.</li>\n")
                         : QStringLiteral("<li>%1 entries failed their integrity seal (changed outside the server) and are left "
                                          "out.</li>\n").arg(sum.failed);
    if (sum.unopened > 0)
        h += QStringLiteral("<li>%1 values did not open under the server's key and are written empty.</li>\n").arg(sum.unopened);
    if (sum.unreadable > 0)
        h += QStringLiteral("<li>%1 values belong to channels deleted since and are written as null.</li>\n").arg(sum.unreadable);
    h += QStringLiteral("</ul>\n</body></html>\n");
    return h.toUtf8();
}

}
