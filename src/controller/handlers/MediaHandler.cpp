#include "MediaHandler.h"

#include "HandlerSupport.h"
#include "../../model/ChannelType.h"
#include "../../model/Media.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <QJsonDocument>
#include <QJsonObject>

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
}

MediaHandler::MediaHandler(ServerContext& context) : ctx(context) {}

void MediaHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_MEDIA_LIST_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_LIST_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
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
    secureLayer->sendSecure(clientSocket, MAGIC_MEDIA_LIST_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"filter", filter},
        {"before", before != 0 ? QString::number(before) : QString()},
        {"items", messagesToJson(ctx, items, userId)}, {"more", more}
    });
}

}
