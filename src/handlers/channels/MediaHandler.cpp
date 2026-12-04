#include "src/handlers/channels/MediaHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/ChannelType.h"
#include "src/model/Media.h"
#include "src/model/Role.h"
#include "src/model/AuditEntry.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/MediaAlbums.h"
#include "src/handlers/chat/AttachmentHandler.h"
#include "src/rules/BoundedJson.h"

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
    using synapsys::json::idFrom;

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

    /** @brief An album request's item ids, at most an album's worth; false if one is not an id. */
    bool idsFrom(const QJsonValue& v, QVector<uint64_t>& out) {
        const auto ids = synapsys::json::idListIn(v, media::kMaxAlbumItems);
        if (ids) out = QVector<uint64_t>(ids->cbegin(), ids->cend());
        return ids.has_value();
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

void MediaHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = idFrom(r.body["channelId"]);
    const QString ref = r.body["ref"].toString().left(32);
    r.echo("channelId", QString::number(channel));
    if (!ref.isEmpty()) r.echo("ref", ref);

    // Everything, or one kind; and from the newest, or from older than an item.
    const QString filter = r.body["filter"].toString(QStringLiteral("all"));
    const bool all = filter == QLatin1String("all");
    const uint64_t before = r.body.contains("before") ? idFrom(r.body["before"]) : 0;
    if (channel == 0 || (!all && !media::kindFromKey(filter)) || (r.body.contains("before") && before == 0))
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for a channel that is not there and one this account may not see.
    if (!ctx.messageController.channelOfType(channel, ChannelType::Media) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    bool more = false;
    std::vector<Message> items = ctx.messageController.mediaItems(channel, all ? QString() : filter, before,
                                                                         media::kPageSize, more);
    QJsonObject reply{
        {"status", "success"}, {"channelId", QString::number(channel)}, {"filter", filter},
        {"before", before != 0 ? QString::number(before) : QString()},
        {"items", messagesToJson(ctx, items, r.userId)}, {"more", more}
    };
    if (!ref.isEmpty()) reply["ref"] = ref;
    r.ok(reply);
}

void MediaHandler::handleAlbums(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!ctx.mediaAlbums || !ctx.messageController.channelOfType(channel, ChannelType::Media) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    // Each with its cover's item, if it has one, to draw it from.
    const std::vector<Album> all = ctx.mediaAlbums->albums(channel);
    const QHash<uint64_t, QJsonObject> covers = coverItems(ctx, all, r.userId);
    QJsonArray albums;
    for (const Album& a : all) {
        QJsonObject summary = albumSummary(a);
        if (const auto it = covers.constFind(a.coverId); it != covers.constEnd()) summary["cover"] = *it;
        albums.append(summary);
    }
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"albums", albums},
        {"mayCreate", hasChannelPermission(ctx, r.userId, QString::number(channel), CreateMedia)}
    });
}

void MediaHandler::handleAlbum(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t albumId = r.named("albumId");

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // One answer for an album that is not there and one in a channel this account may not see.
    const std::optional<Album> album = ctx.mediaAlbums ? ctx.mediaAlbums->album(albumId) : std::nullopt;
    if (!album || !ctx.messageController.channelOfType(album->channelId, ChannelType::Media)
        || !hasChannelPermission(ctx, r.userId, QString::number(album->channelId), ViewChannel))
        return r.fail(ErrorCode::AlbumNotFound);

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
    const QHash<uint64_t, QJsonObject> covers = coverItems(ctx, { *album }, r.userId);
    if (const auto it = covers.constFind(album->coverId); it != covers.constEnd()) shown["cover"] = *it;
    const bool mayEdit = album->makerId == r.userId
                      || hasChannelPermission(ctx, r.userId, QString::number(album->channelId), ManageMedia);
    r.ok({
        {"status", "success"}, {"album", shown}, {"items", messagesToJson(ctx, items, r.userId)}, {"mayEdit", mayEdit}
    });
}

void MediaHandler::handleAlbumEdit(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString op = r.body["op"].toString();
    uint64_t albumId = idFrom(r.body["albumId"]);
    r.echo("op", op.left(16));
    if (albumId != 0) r.echo("albumId", QString::number(albumId));

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    if (!ctx.mediaAlbums) return r.fail(ErrorCode::ServerError);

    auto done = [&](uint64_t channel, bool gone) {
        r.ok({{"status", "success"}, {"op", op}, {"albumId", QString::number(albumId)}});
        // Everyone looking asks again.
        QJsonObject change{ {"channelId", QString::number(channel)}, {"albumId", QString::number(albumId)} };
        if (gone) change["gone"] = true;
        ctx.messageController.broadcastToChannel(change, MAGIC_MEDIA_ALBUM_UPDATE, channel);
    };

    // A new one: in a media channel one may add items to, of its own sounds only.
    if (op == QLatin1String("create")) {
        const uint64_t channel = idFrom(r.body["channelId"]);
        const QString name = r.body["name"].toString();
        QVector<uint64_t> ids;
        if (channel == 0 || !acceptableName(name) || (r.body.contains("itemIds") && !idsFrom(r.body["itemIds"], ids))) return r.fail(ErrorCode::InvalidFormat);
        if (!ctx.messageController.channelOfType(channel, ChannelType::Media) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
        if (!hasChannelPermission(ctx, r.userId, QString::number(channel), CreateMedia)) return r.fail(ErrorCode::Forbidden);
        if (const QString held = interactionRefusal(ctx, r.userId, QString::number(channel)); !held.isEmpty())
            return r.fail(held);
        if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);

        const auto items = itemsOf(ctx, channel, ids);
        if (!items) return r.fail(ErrorCode::ItemNotFound);
        if (!allSounds(*items)) return r.fail(ErrorCode::AudioOnly);
        if (const QString error = ctx.mediaAlbums->create(channel, name, r.userId, *items, &albumId); !error.isEmpty())
            return r.fail(error);
        return done(channel, false);
    }

    // Anything else is to one there is, in a channel one sees, by its maker or whoever manages media there.
    std::optional<Album> album = ctx.mediaAlbums->album(albumId);
    if (!album || !ctx.messageController.channelOfType(album->channelId, ChannelType::Media) || !hasChannelPermission(ctx, r.userId, QString::number(album->channelId), ViewChannel))
        return r.fail(ErrorCode::AlbumNotFound);
    const QString channelText = QString::number(album->channelId);
    const bool maker = album->makerId == r.userId;
    const bool manages = hasChannelPermission(ctx, r.userId, channelText, ManageMedia);
    if (!maker && !manages) return r.fail(ErrorCode::Forbidden);

    // The maker's own changes are as bound by a time-out, a lock and the rules as writing is; a manager's are moderation.
    if (!manages) {
        if (const QString held = interactionRefusal(ctx, r.userId, channelText); !held.isEmpty()) return r.fail(held);
        if (ctx.messageController.mustAgreeToRules(r.userId)) return r.fail(ErrorCode::RulesNotAgreed);
    }

    // Somebody else's album, changed by a manager: on the record. The name is sealed, so the record has its id.
    auto record = [&](model::AuditAction action) {
        if (maker) return;
        recordAudit(ctx, r.userId, action, AuditTarget::Channel, album->channelId,
                    { {"name", ctx.messageController.itemName(album->channelId, false)}, {"albumId", QString::number(albumId)},
                      {"op", op} });
    };

    if (op == QLatin1String("delete")) {
        if (const QString error = ctx.mediaAlbums->remove(albumId); !error.isEmpty()) return r.fail(error);
        ctx.messageController.attachments().removeForAlbums({ albumId });
        record(AuditAction::MessageAlbumDelete);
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
        const QString name = r.body["name"].toString();
        if (!acceptableName(name)) return r.fail(ErrorCode::InvalidFormat);
        change = [name](Album& a) { a.name = name; return QString(); };
    } else if (op == QLatin1String("cover")) {
        // An item of the album, or any picture of its channel; a picture uploaded for it, its own; or none.
        const QString blob = r.body["attachmentId"].toString();
        if (!blob.isEmpty()) {
            const QString picture = r.body["picture"].toString();
            if (!AttachmentHandler::isAttachmentId(blob) || !isAcceptableChatContent(picture, media::kMaxSealedAlbumCover))
                return r.fail(ErrorCode::InvalidFormat);
            if (!ctx.messageController.attachments().bindToAlbum(blob, r.userId, albumId)) return r.fail(ErrorCode::AttachmentInvalid);
            bound = blob;
            change = [blob, picture, &replaced](Album& a) {
                replaced = a.coverBlob;
                a.coverId = 0;
                a.coverPicture = picture;
                a.coverBlob = blob;
                return QString();
            };
        } else if (r.body["itemId"].toString() == QLatin1String("0")) {
            change = [&replaced](Album& a) {
                replaced = a.coverBlob;
                a.coverId = 0;
                a.coverPicture.clear();
                a.coverBlob.clear();
                return QString();
            };
        } else {
            const uint64_t itemId = idFrom(r.body["itemId"]);
            if (itemId == 0) return r.fail(ErrorCode::ItemNotFound);
            const auto picture = itemsOf(ctx, album->channelId, { itemId });
            const bool channelPicture = picture && picture->first().kind == media::Kind::Picture;
            change = [itemId, at, channelPicture, &replaced](Album& a) {
                if (at(a, itemId) < 0 && !channelPicture) return text(ErrorCode::ItemNotFound);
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
        if (!idsFrom(r.body["itemIds"], ids) || ids.isEmpty()) return r.fail(ErrorCode::InvalidFormat);
        if (!hasChannelPermission(ctx, r.userId, channelText, CreateMedia)) return r.fail(ErrorCode::Forbidden);
        const auto items = itemsOf(ctx, album->channelId, ids);
        if (!items) return r.fail(ErrorCode::ItemNotFound);
        if (!allSounds(*items)) return r.fail(ErrorCode::AudioOnly);
        change = [items = *items, at](Album& a) {
            QVector<services::MediaAlbums::Entry> fresh;
            for (const services::MediaAlbums::Entry& e : items)
                if (at(a, e.itemId) < 0) fresh.append(e);
            if (a.items.size() + fresh.size() > media::kMaxAlbumItems) return text(ErrorCode::AlbumFull);
            a.items += fresh;
            return QString();
        };
    } else if (op == QLatin1String("remove")) {
        const uint64_t itemId = idFrom(r.body["itemId"]);
        change = [itemId, at](Album& a) {
            const int i = at(a, itemId);
            if (i < 0) return text(ErrorCode::ItemNotFound);
            if (a.coverId == itemId) a.coverId = 0;
            a.items.remove(i);
            return QString();
        };
    } else if (op == QLatin1String("move")) {
        const uint64_t itemId = idFrom(r.body["itemId"]);
        if (!r.body["to"].isDouble()) return r.fail(ErrorCode::InvalidFormat);
        const int to = r.body["to"].toInt(-1);
        change = [itemId, to, at](Album& a) {
            const int i = at(a, itemId);
            if (i < 0) return text(ErrorCode::ItemNotFound);
            if (to < 0 || to >= a.items.size()) return text(ErrorCode::InvalidFormat);
            a.items.move(i, to);
            return QString();
        };
    } else {
        return r.fail(ErrorCode::InvalidFormat);
    }

    if (const QString error = ctx.mediaAlbums->edit(albumId, change); !error.isEmpty()) {
        // A cover uploaded for a change that did not happen is nobody's.
        if (!bound.isEmpty()) ctx.messageController.attachments().remove(bound);
        return r.fail(error);
    }
    // The cover's own file it had before, let go of.
    if (!replaced.isEmpty() && replaced != bound) ctx.messageController.attachments().remove(replaced);
    record(AuditAction::MessageAlbumEdit);
    done(album->channelId, false);
}

}
