#include "src/controller/handlers/MediaHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/ChannelType.h"
#include "src/model/Media.h"
#include "src/model/Role.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/MediaAlbums.h"
#include "src/controller/handlers/AttachmentHandler.h"

#include <QHash>
#include <QJsonArray>

#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <functional>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @return Whether @p channel is a media channel: a channel of that kind, not a thread. */
    bool isMedia(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Media;
    }

    using Album = services::MediaAlbums::Album;

    /** @return An album as its list shows it: by count of each kind, not by item. */
    QJsonObject albumSummary(const Album& a) {
        int counts[4] = { 0, 0, 0, 0 };
        for (const services::MediaAlbums::Entry& e : a.items) ++counts[static_cast<int>(e.kind)];
        return QJsonObject{
            {"id", QString::number(a.id)}, {"name", a.name}, {"makerId", QString::number(a.makerId)},
            {"coverId", a.coverId != 0 ? QString::number(a.coverId) : QString()}, {"coverPicture", a.coverPicture},
            {"count", static_cast<int>(a.items.size())},
            {"counts", QJsonObject{ {"picture", counts[static_cast<int>(media::Kind::Picture)]}, {"video", counts[static_cast<int>(media::Kind::Video)]},
                                    {"audio", counts[static_cast<int>(media::Kind::Audio)]}, {"link", counts[static_cast<int>(media::Kind::Link)]} }},
        };
    }

    /** @brief The items that are covers of these albums, by id, as the viewer gets them: a cover need not be in its album. */
    QHash<uint64_t, QJsonObject> coverItems(ServerContext& ctx, const std::vector<Album>& albums, uint64_t viewer) {
        QVector<int64_t> ids;
        for (const Album& a : albums)
            if (a.coverId != 0 && !ids.contains(static_cast<int64_t>(a.coverId))) ids.append(static_cast<int64_t>(a.coverId));
        QHash<uint64_t, QJsonObject> out;
        if (ids.isEmpty()) return out;
        std::vector<Message> found = ctx.messageController.returnMessagesByIds(ids);
        found.erase(std::remove_if(found.begin(), found.end(), [](const Message& m) { return m.deleted(); }), found.end());
        for (const QJsonValue& v : messagesToJson(ctx, found, viewer)) out.insert(v.toObject()["id"].toString().toULongLong(), v.toObject());
        return out;
    }

    /** @return Whether a sealed name is one the server keeps: words as a message has them, short enough. */
    bool acceptableName(const QString& name) {
        return !name.isEmpty() && isAcceptableChatContent(name, media::kMaxSealedAlbumName);
    }

    /** @brief Ids given as text, each once, as many as an album holds at most. @return false for anything that is not a list of ids. */
    bool idsFrom(const QJsonValue& v, QVector<uint64_t>& out) {
        if (!v.isArray()) return false;
        const QJsonArray a = v.toArray();
        if (a.size() > media::kMaxAlbumItems) return false;
        for (const QJsonValue& x : a) {
            const uint64_t id = idFrom(x);
            if (id == 0) return false;
            if (!out.contains(id)) out.append(id);
        }
        return true;
    }

    /** @return Whether every one of @p items is a sound: all an album holds. */
    bool allSounds(const QVector<services::MediaAlbums::Entry>& items) {
        return std::all_of(items.cbegin(), items.cend(), [](const services::MediaAlbums::Entry& e) { return e.kind == media::Kind::Audio; });
    }

    /** @return The items of @p channel among @p ids, each with its kind; nothing if one of them is not one. */
    std::optional<QVector<services::MediaAlbums::Entry>> itemsOf(ServerContext& ctx, uint64_t channel, const QVector<uint64_t>& ids) {
        QVector<services::MediaAlbums::Entry> out;
        if (ids.isEmpty()) return out;

        // One read for all of them, as the album page does: up to two hundred sequential finds were one request.
        QVector<int64_t> wanted;
        wanted.reserve(ids.size());
        for (uint64_t id : ids) wanted.append(static_cast<int64_t>(id));
        QHash<uint64_t, Message> found;
        for (Message& m : ctx.messageController.returnMessagesByIds(wanted)) {
            const uint64_t id = m.id().toULongLong();
            found.insert(id, std::move(m));
        }

        for (uint64_t id : ids) {
            const auto it = found.constFind(id);
            if (it == found.constEnd() || it->deleted() || it->channelId().toULongLong() != channel || it->kind() != media::kMedia)
                return std::nullopt;
            const auto kind = media::kindFromKey(it->target());
            if (!kind) return std::nullopt;
            out.append({ id, *kind });
        }
        return out;
    }
}

MediaHandler::MediaHandler(ServerContext& context) : ctx(context) {}

void MediaHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MEDIA_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const QString ref = obj["ref"].toString().left(32);
    auto fail = [&](const char* error) {
        QJsonObject refusal{ {"channelId", QString::number(channel)}, {"error", error} };
        if (!ref.isEmpty()) refusal["ref"] = ref;
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_LIST_RESPONSE, 1, refusal);
    };

    // Everything, or one kind; and from the newest, or from older than an item.
    const QString filter = obj["filter"].toString(QStringLiteral("all"));
    const bool all = filter == QLatin1String("all");
    const uint64_t before = obj.contains("before") ? idFrom(obj["before"]) : 0;
    if (channel == 0 || (!all && !media::kindFromKey(filter)) || (obj.contains("before") && before == 0)) {
        fail("INVALID_FORMAT");
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_MEDIA_LIST_RESPONSE)) return;

    // One answer for a channel that is not there and one this account may not see.
    if (!isMedia(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        fail("CHANNEL_NOT_FOUND");
        return;
    }

    bool more = false;
    std::vector<Message> items = ctx.messageController.mediaItems(channel, all ? QString() : filter, before,
                                                                         media::kPageSize, more);
    QJsonObject reply{
        {"status", "success"}, {"channelId", QString::number(channel)}, {"filter", filter},
        {"before", before != 0 ? QString::number(before) : QString()},
        {"items", messagesToJson(ctx, items, userId)}, {"more", more}
    };
    if (!ref.isEmpty()) reply["ref"] = ref;
    secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_LIST_RESPONSE, 0, reply);
}

void MediaHandler::handleAlbums(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MEDIA_ALBUMS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUMS_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_MEDIA_ALBUMS_RESPONSE)) return;
    if (!ctx.mediaAlbums || !isMedia(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel))
        return fail("CHANNEL_NOT_FOUND");

    // Each with its cover's item, if it has one, to draw it from.
    const std::vector<Album> all = ctx.mediaAlbums->albums(channel);
    const QHash<uint64_t, QJsonObject> covers = coverItems(ctx, all, userId);
    QJsonArray albums;
    for (const Album& a : all) {
        QJsonObject summary = albumSummary(a);
        if (const auto it = covers.constFind(a.coverId); it != covers.constEnd()) summary["cover"] = *it;
        albums.append(summary);
    }
    secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUMS_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"albums", albums},
        {"mayCreate", hasChannelPermission(ctx, userId, QString::number(channel), CreateMedia)}
    });
}

void MediaHandler::handleAlbum(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MEDIA_ALBUM_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t albumId = idFrom(obj["albumId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUM_RESPONSE, 1, {{"albumId", QString::number(albumId)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_MEDIA_ALBUM_RESPONSE)) return;

    // One answer for an album that is not there and one in a channel this account may not see.
    const std::optional<Album> album = ctx.mediaAlbums ? ctx.mediaAlbums->album(albumId) : std::nullopt;
    if (!album || !isMedia(ctx, album->channelId)
        || !hasChannelPermission(ctx, userId, QString::number(album->channelId), ViewChannel))
        return fail("ALBUM_NOT_FOUND");

    QVector<int64_t> ids;
    QJsonArray order;
    for (const services::MediaAlbums::Entry& e : album->items) {
        ids.append(static_cast<int64_t>(e.itemId));
        order.append(QString::number(e.itemId));
    }
    std::vector<Message> items = ids.isEmpty() ? std::vector<Message>() : ctx.messageController.returnMessagesByIds(ids);

    QJsonObject shown = albumSummary(*album);
    shown["channelId"] = QString::number(album->channelId);
    shown["items"] = order;
    const QHash<uint64_t, QJsonObject> covers = coverItems(ctx, { *album }, userId);
    if (const auto it = covers.constFind(album->coverId); it != covers.constEnd()) shown["cover"] = *it;
    const bool mayEdit = album->makerId == userId
                      || hasChannelPermission(ctx, userId, QString::number(album->channelId), ManageMedia);
    secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUM_RESPONSE, 0, {
        {"status", "success"}, {"album", shown}, {"items", messagesToJson(ctx, items, userId)}, {"mayEdit", mayEdit}
    });
}

void MediaHandler::handleAlbumEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MEDIA_ALBUM_EDIT_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString op = obj["op"].toString();
    uint64_t albumId = idFrom(obj["albumId"]);
    auto fail = [&](const char* error) {
        QJsonObject refusal{ {"op", op.left(16)}, {"error", error} };
        if (albumId != 0) refusal["albumId"] = QString::number(albumId);
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUM_EDIT_RESPONSE, 1, refusal);
    };

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_MEDIA_ALBUM_EDIT_RESPONSE)) return;
    if (!ctx.mediaAlbums) return fail("SERVER_ERROR");

    auto done = [&](uint64_t channel, bool gone) {
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_ALBUM_EDIT_RESPONSE, 0,
                                {{"status", "success"}, {"op", op}, {"albumId", QString::number(albumId)}});
        // Everyone looking asks again.
        QJsonObject change{ {"channelId", QString::number(channel)}, {"albumId", QString::number(albumId)} };
        if (gone) change["gone"] = true;
        ctx.messageController.broadcastToChannel(change, MAGIC_MEDIA_ALBUM_UPDATE, channel);
    };

    // A new one: in a media channel one may add items to, of its own sounds only.
    if (op == QLatin1String("create")) {
        const uint64_t channel = idFrom(obj["channelId"]);
        const QString name = obj["name"].toString();
        QVector<uint64_t> ids;
        if (channel == 0 || !acceptableName(name) || (obj.contains("itemIds") && !idsFrom(obj["itemIds"], ids))) return fail("INVALID_FORMAT");
        if (!isMedia(ctx, channel) || !hasChannelPermission(ctx, actorId, QString::number(channel), ViewChannel)) return fail("CHANNEL_NOT_FOUND");
        if (!hasChannelPermission(ctx, actorId, QString::number(channel), CreateMedia)) return fail("FORBIDDEN");
        if (const QString held = interactionRefusal(ctx, actorId, QString::number(channel)); !held.isEmpty())
            return fail(held.toLatin1().constData());
        if (ctx.messageController.mustAgreeToRules(actorId)) return fail("RULES_NOT_AGREED");

        const auto items = itemsOf(ctx, channel, ids);
        if (!items) return fail("ITEM_NOT_FOUND");
        if (!allSounds(*items)) return fail("AUDIO_ONLY");
        if (const QString error = ctx.mediaAlbums->create(channel, name, actorId, *items, &albumId); !error.isEmpty())
            return fail(error.toLatin1().constData());
        return done(channel, false);
    }

    // Anything else is to one there is, in a channel one sees, by its maker or whoever manages media there.
    std::optional<Album> album = ctx.mediaAlbums->album(albumId);
    if (!album || !isMedia(ctx, album->channelId) || !hasChannelPermission(ctx, actorId, QString::number(album->channelId), ViewChannel))
        return fail("ALBUM_NOT_FOUND");
    const QString channelText = QString::number(album->channelId);
    const bool maker = album->makerId == actorId;
    const bool manages = hasChannelPermission(ctx, actorId, channelText, ManageMedia);
    if (!maker && !manages) return fail("FORBIDDEN");

    // The maker's own changes are as bound by a time-out, a lock and the rules as writing is; a manager's are moderation.
    if (!manages) {
        if (const QString held = interactionRefusal(ctx, actorId, channelText); !held.isEmpty()) return fail(held.toLatin1().constData());
        if (ctx.messageController.mustAgreeToRules(actorId)) return fail("RULES_NOT_AGREED");
    }

    // Somebody else's album, changed by a manager: on the record. The name is sealed, so the record has its id.
    auto record = [&](const QString& action) {
        if (maker) return;
        recordAudit(ctx, actorId, action, AuditTarget::Channel, album->channelId,
                    { {"name", ctx.messageController.itemName(album->channelId, false)}, {"albumId", QString::number(albumId)},
                      {"op", op} });
    };

    if (op == QLatin1String("delete")) {
        if (const QString error = ctx.mediaAlbums->remove(albumId); !error.isEmpty()) return fail(error.toLatin1().constData());
        ctx.messageController.attachments().removeForAlbums({ albumId });
        record(audit::MessageAlbumDelete);
        return done(album->channelId, true);
    }

    // What is asked, checked first; then made to the album as it is when it is changed.
    std::function<QString(Album&)> change;
    QString bound, replaced;   // a cover's file given to it now, and the one it had
    const auto at = [](const Album& a, uint64_t itemId) {
        for (int i = 0; i < a.items.size(); ++i)
            if (a.items.at(i).itemId == itemId) return i;
        return -1;
    };

    if (op == QLatin1String("rename")) {
        const QString name = obj["name"].toString();
        if (!acceptableName(name)) return fail("INVALID_FORMAT");
        change = [name](Album& a) { a.name = name; return QString(); };
    } else if (op == QLatin1String("cover")) {
        // An item of the album, or any picture of its channel; a picture uploaded for it, its own; or none.
        const QString blob = obj["attachmentId"].toString();
        if (!blob.isEmpty()) {
            const QString picture = obj["picture"].toString();
            if (!AttachmentHandler::isAttachmentId(blob) || !isAcceptableChatContent(picture, media::kMaxSealedAlbumCover))
                return fail("INVALID_FORMAT");
            if (!ctx.messageController.attachments().bindToAlbum(blob, actorId, albumId)) return fail("ATTACHMENT_INVALID");
            bound = blob;
            change = [blob, picture, &replaced](Album& a) {
                replaced = a.coverBlob;
                a.coverId = 0;
                a.coverPicture = picture;
                a.coverBlob = blob;
                return QString();
            };
        } else if (obj["itemId"].toString() == QLatin1String("0")) {
            change = [&replaced](Album& a) {
                replaced = a.coverBlob;
                a.coverId = 0;
                a.coverPicture.clear();
                a.coverBlob.clear();
                return QString();
            };
        } else {
            const uint64_t itemId = idFrom(obj["itemId"]);
            if (itemId == 0) return fail("ITEM_NOT_FOUND");
            const auto picture = itemsOf(ctx, album->channelId, { itemId });
            const bool channelPicture = picture && picture->first().kind == media::Kind::Picture;
            change = [itemId, at, channelPicture, &replaced](Album& a) {
                if (at(a, itemId) < 0 && !channelPicture) return QStringLiteral("ITEM_NOT_FOUND");
                replaced = a.coverBlob;
                a.coverId = itemId;
                a.coverPicture.clear();
                a.coverBlob.clear();
                return QString();
            };
        }
    } else if (op == QLatin1String("add")) {
        // Adding is adding to the channel's own: it needs what making an album does.
        QVector<uint64_t> ids;
        if (!idsFrom(obj["itemIds"], ids) || ids.isEmpty()) return fail("INVALID_FORMAT");
        if (!hasChannelPermission(ctx, actorId, channelText, CreateMedia)) return fail("FORBIDDEN");
        const auto items = itemsOf(ctx, album->channelId, ids);
        if (!items) return fail("ITEM_NOT_FOUND");
        if (!allSounds(*items)) return fail("AUDIO_ONLY");
        change = [items = *items, at](Album& a) {
            QVector<services::MediaAlbums::Entry> fresh;
            for (const services::MediaAlbums::Entry& e : items)
                if (at(a, e.itemId) < 0) fresh.append(e);
            if (a.items.size() + fresh.size() > media::kMaxAlbumItems) return QStringLiteral("ALBUM_FULL");
            a.items += fresh;
            return QString();
        };
    } else if (op == QLatin1String("remove")) {
        const uint64_t itemId = idFrom(obj["itemId"]);
        change = [itemId, at](Album& a) {
            const int i = at(a, itemId);
            if (i < 0) return QStringLiteral("ITEM_NOT_FOUND");
            if (a.coverId == itemId) a.coverId = 0;
            a.items.remove(i);
            return QString();
        };
    } else if (op == QLatin1String("move")) {
        const uint64_t itemId = idFrom(obj["itemId"]);
        if (!obj["to"].isDouble()) return fail("INVALID_FORMAT");
        const int to = obj["to"].toInt(-1);
        change = [itemId, to, at](Album& a) {
            const int i = at(a, itemId);
            if (i < 0) return QStringLiteral("ITEM_NOT_FOUND");
            if (to < 0 || to >= a.items.size()) return QStringLiteral("INVALID_FORMAT");
            a.items.move(i, to);
            return QString();
        };
    } else {
        return fail("INVALID_FORMAT");
    }

    if (const QString error = ctx.mediaAlbums->edit(albumId, change); !error.isEmpty()) {
        // A cover uploaded for a change that did not happen is nobody's.
        if (!bound.isEmpty()) ctx.messageController.attachments().remove(bound);
        return fail(error.toLatin1().constData());
    }
    // The cover's own file it had before, let go of.
    if (!replaced.isEmpty() && replaced != bound) ctx.messageController.attachments().remove(replaced);
    record(audit::MessageAlbumEdit);
    done(album->channelId, false);
}

}
