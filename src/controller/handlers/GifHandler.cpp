#include "GifHandler.h"

#include "HandlerSupport.h"
#include "../../network/OutboundQueue.h"
#include "../../network/SecureProtocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <memory>

namespace synapsys::controller {

namespace {
    /** @brief Previews asked for in one request: a page's worth. */
    constexpr int kMaxPreviewsPerRequest = 24;

    QJsonObject parse(const std::string& message) {
        const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
        return doc.isObject() ? doc.object() : QJsonObject();
    }

    /**
     * @brief Sends the files fetched for one request from @p from on, or hands the rest over while the peer is behind.
     *
     * A page of previews can be tens of megabytes. Once the connection is
     * ahead of its peer, the rest goes from its own worker after the peer has
     * caught up, and the worker serves others meanwhile. The layer lives as
     * long as the connection, which is as long as the rest can run.
     */
    void sendMedia(const std::shared_ptr<const QVector<services::GifSearch::Media>>& all, qsizetype from, bool full,
                   SocketType clientSocket, SecureLayer* secureLayer) {
        for (qsizetype i = from; i < all->size(); ++i) {
            if (network::OutboundQueue::finishLaterIfAhead([all, i, full, clientSocket, secureLayer] {
                    sendMedia(all, i, full, clientSocket, secureLayer);
                }))
                return;

            const services::GifSearch::Media& m = all->at(i);
            if (!m.error.isEmpty())
                secureLayer->sendSecure(clientSocket, MAGIC_GIF_MEDIA_RESPONSE, 1, {{"id", m.id}, {"full", full}, {"error", m.error}});
            else
                secureLayer->sendSecure(clientSocket, MAGIC_GIF_MEDIA_RESPONSE, 0,
                                        {{"id", m.id}, {"full", full}, {"data", QString::fromLatin1(m.bytes.toBase64())}});
        }
    }
}

GifHandler::GifHandler(ServerContext& context)
    : ctx(context) {}

void GifHandler::handleSearch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_GIF_SEARCH_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const QString ref = obj["ref"].toString().left(64);
    auto refuse = [&](const QString& code) {
        secureLayer->sendSecure(clientSocket, MAGIC_GIF_SEARCH_RESPONSE, 1, {{"ref", ref}, {"error", code}});
    };

    if (!ctx.services.gifs.enabled()) return refuse(QStringLiteral("GIFS_DISABLED"));
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.gifLimiter.isAllowed(limiterKey)) return refuse(QStringLiteral("RATE_LIMITED"));
    ctx.services.gifLimiter.recordFailure(limiterKey);

    const QString query = obj["q"].toString();
    const int pageNumber = obj["page"].toInt(1);
    const auto page = ctx.services.gifs.search(query, pageNumber);
    if (!page.error.isEmpty()) return refuse(page.error);

    QJsonArray results;
    for (const auto& item : page.items) {
        results.append(QJsonObject{
            {"id", item.id},
            {"title", item.title},
            {"width", item.fullSize.width()},
            {"height", item.fullSize.height()},
            {"size", item.fullBytes},
            {"previewWidth", item.previewSize.width()},
            {"previewHeight", item.previewSize.height()}
        });
    }

    secureLayer->sendSecure(clientSocket, MAGIC_GIF_SEARCH_RESPONSE, 0, {
        {"ref", ref}, {"q", query}, {"page", pageNumber}, {"hasNext", page.hasNext}, {"results", results}
    });
}

void GifHandler::handleMedia(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_GIF_MEDIA_RESPONSE)) return;

    const QJsonObject obj = parse(message);
    const bool full = obj["full"].toBool();
    QStringList ids;
    for (const QJsonValue& v : obj["ids"].toArray()) {
        const QString id = v.toString();
        if (!id.isEmpty() && !ids.contains(id)) ids << id.left(128);
    }
    if (ids.isEmpty()) return;

    // The file to send is one at a time; previews come a page at a time.
    if (ids.size() > (full ? 1 : kMaxPreviewsPerRequest)) ids = ids.mid(0, full ? 1 : kMaxPreviewsPerRequest);

    auto refuseAll = [&](const QString& code) {
        for (const QString& id : ids)
            secureLayer->sendSecure(clientSocket, MAGIC_GIF_MEDIA_RESPONSE, 1, {{"id", id}, {"full", full}, {"error", code}});
    };
    if (!ctx.services.gifs.enabled()) return refuseAll(QStringLiteral("GIFS_DISABLED"));
    const QString limiterKey = QString::number(client.user.userId());
    if (!ctx.services.gifLimiter.isAllowed(limiterKey)) return refuseAll(QStringLiteral("RATE_LIMITED"));
    // Each file is a fetch from the provider and megabytes back, so each
    // counts, not the request that asked for a page of them.
    for (int i = 0; i < ids.size(); ++i) ctx.services.gifLimiter.recordFailure(limiterKey);

    sendMedia(std::make_shared<const QVector<services::GifSearch::Media>>(ctx.services.gifs.media(ids, full)), 0, full,
              clientSocket, secureLayer);
}

}
