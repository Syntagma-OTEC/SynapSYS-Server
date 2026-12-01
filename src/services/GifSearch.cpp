#include "src/services/GifSearch.h"
#include "src/utils/dotenv.h"

#include <QDebug>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrlQuery>
#include <functional>

using synapsys::services::GifSearch;

namespace {
    constexpr int kTimeoutMs = 10000;
    constexpr int kPerPage = 24;
    constexpr qint64 kPageTtlSecs = 10 * 60;
    constexpr int kMaxPages = 500;
    constexpr int kMaxItems = 20000;
    constexpr qint64 kMaxPreviewBytes = 3ll * 1024 * 1024;
    constexpr qint64 kMaxJsonBytes = 2ll * 1024 * 1024;
    constexpr int kMaxFetchesPerOwner = 1;
    constexpr int kMaxFetchesInAll = 2;

    struct Fetched {
        QByteArray body;
        bool ok = false;
        bool tooLarge = false;
    };

    /**
     * @brief Fetches every address side by side and waits for all of them.
     *
     * Runs its own event loop, so it works on a worker thread that has none
     * running. Anything larger than @p maxBytes is abandoned as it arrives.
     */
    QVector<Fetched> fetchAll(const QVector<QUrl>& urls, qint64 maxBytes,
                              const std::function<bool(const QUrl&)>& allowed) {
        QVector<Fetched> out(urls.size());
        if (urls.isEmpty()) return out;

        QNetworkAccessManager nam;
        nam.setRedirectPolicy(QNetworkRequest::NoLessSafeRedirectPolicy);
        nam.setTransferTimeout(kTimeoutMs);
        QEventLoop loop;
        int pending = static_cast<int>(urls.size());

        for (int i = 0; i < urls.size(); ++i) {
            QNetworkRequest request(urls[i]);
            request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("SynapSYS-Server"));
            request.setMaximumRedirectsAllowed(3);
            QNetworkReply* reply = nam.get(request);

            // A redirect is followed only if it stays where the original was
            // allowed to go; the provider does not get to point the server
            // at anything else on the network.
            QObject::connect(reply, &QNetworkReply::redirected, reply, [&allowed, reply](const QUrl& to) {
                if (!allowed(to)) reply->abort();
            });

            QObject::connect(reply, &QNetworkReply::downloadProgress, reply, [&out, i, reply, maxBytes](qint64 got, qint64 total) {
                if (got > maxBytes || total > maxBytes) {
                    out[i].tooLarge = true;
                    reply->abort();
                }
            });

            QObject::connect(reply, &QNetworkReply::finished, &loop, [&out, &pending, &loop, i, reply]() {
                // The body is read even on an HTTP error: KLIPY explains a bad
                // key in a JSON body behind a 404.
                if (!out[i].tooLarge) {
                    out[i].body = reply->readAll();
                    out[i].ok = reply->error() == QNetworkReply::NoError;
                }
                reply->deleteLater();
                if (--pending == 0) loop.quit();
            });
        }

        // Past the transfer timeout already; only here so nothing can hang the worker.
        QTimer::singleShot(kTimeoutMs * 2, &loop, &QEventLoop::quit);
        loop.exec();
        return out;
    }

    const QJsonObject pickFile(const QJsonObject& files, const QStringList& order, qint64 maxBytes) {
        for (const QString& quality : order) {
            const QJsonObject gif = files[quality].toObject()["gif"].toObject();
            if (!gif["url"].toString().isEmpty() && gif["size"].toInteger(0) <= maxBytes) return gif;
        }
        return {};
    }
}

GifSearch::GifSearch() {
    dotenv::config.load();
    key_ = QString::fromStdString(dotenv::config.get<std::string>("KLIPY_API_KEY", "")).trimmed();
    base_ = QUrl(QString::fromStdString(dotenv::config.get<std::string>("KLIPY_API_BASE", "https://api.klipy.com/api/v1")));

    // The key travels in the URL path, so anywhere off this machine has to
    // be HTTPS. Plain HTTP is for a stand-in on the loopback, as the tests use.
    const bool loopback = base_.host() == QLatin1String("127.0.0.1") || base_.host() == QLatin1String("localhost")
                       || base_.host() == QLatin1String("::1");
    if (!base_.isValid() || base_.host().isEmpty()
        || (base_.scheme() != QLatin1String("https") && !(base_.scheme() == QLatin1String("http") && loopback))) {
        qWarning() << "KLIPY_API_BASE must be an https URL (http only on the loopback); ignoring" << base_.toString();
        base_ = QUrl(QStringLiteral("https://api.klipy.com/api/v1"));
    }

    contentFilter_ = QString::fromStdString(dotenv::config.get<std::string>("KLIPY_CONTENT_FILTER", "medium"));
    locale_ = QString::fromStdString(dotenv::config.get<std::string>("KLIPY_LOCALE", ""));
    files_.setMaxCost(128 * 1024);
}

bool GifSearch::beginFetch(const QString& owner) {
    std::lock_guard<std::mutex> lock(fetchMutex_);
    if (fetching_ >= kMaxFetchesInAll) return false;
    if (!owner.isEmpty() && fetchingBy_.value(owner) >= kMaxFetchesPerOwner) return false;

    ++fetching_;
    if (!owner.isEmpty()) ++fetchingBy_[owner];
    return true;
}

void GifSearch::endFetch(const QString& owner) {
    std::lock_guard<std::mutex> lock(fetchMutex_);
    --fetching_;
    if (owner.isEmpty()) return;

    auto it = fetchingBy_.find(owner);
    if (it != fetchingBy_.end() && --it.value() <= 0) fetchingBy_.erase(it);
}

bool GifSearch::isProviderUrl(const QUrl& url) const {
    if (!url.isValid() || url.host().isEmpty()) return false;

    // HTTPS, unless the API itself is configured on something else, as a test server is.
    const QString wanted = base_.scheme() == QLatin1String("https") ? QStringLiteral("https") : base_.scheme();
    if (url.scheme() != QLatin1String("https") && url.scheme() != wanted) return false;

    const QString host = url.host().toLower();
    return host == base_.host().toLower() || host == QLatin1String("klipy.com") || host.endsWith(QLatin1String(".klipy.com"));
}

GifSearch::Page GifSearch::parsePage(const QByteArray& json) {
    Page page;
    const QJsonObject envelope = QJsonDocument::fromJson(json).object();
    if (!envelope["result"].toBool()) {
        qWarning().noquote() << "KLIPY refused a request:" << QJsonDocument(envelope["errors"].toObject()).toJson(QJsonDocument::Compact);
        page.error = QStringLiteral("PROVIDER_ERROR");
        return page;
    }

    const QJsonObject data = envelope["data"].toObject();
    page.hasNext = data["has_next"].toBool();

    for (const QJsonValue& v : data["data"].toArray()) {
        const QJsonObject o = v.toObject();
        if (o["type"].toString() != QLatin1String("gif")) continue;   // sponsored

        Item item;
        item.id = o["slug"].toString();
        if (item.id.isEmpty()) item.id = QString::number(o["id"].toInteger());
        if (item.id.isEmpty() || item.id.size() > 128) continue;
        item.title = o["title"].toString().left(200);

        const QJsonObject files = o["file"].toObject();
        const QJsonObject preview = pickFile(files, { "sm", "xs", "md" }, kMaxPreviewBytes);
        const QJsonObject full = pickFile(files, { "md", "sm", "hd" }, kMaxFileBytes);
        item.previewUrl = QUrl(preview["url"].toString());
        item.fullUrl = QUrl(full["url"].toString());
        if (!isProviderUrl(item.previewUrl) || !isProviderUrl(item.fullUrl)) continue;

        item.previewSize = QSize(preview["width"].toInt(), preview["height"].toInt());
        item.fullSize = QSize(full["width"].toInt(), full["height"].toInt());
        item.fullBytes = full["size"].toInteger();
        if (item.fullSize.isEmpty() || item.previewSize.isEmpty()) continue;

        page.items.append(item);
    }
    return page;
}

GifSearch::Page GifSearch::search(const QString& query, int page, const QString& owner) {
    Page out;
    if (!enabled()) {
        out.error = QStringLiteral("GIFS_DISABLED");
        return out;
    }

    const QString q = query.simplified().left(100);
    page = std::clamp(page, 1, 50);
    const QString cacheKey = q.toLower() + QLatin1Char('#') + QString::number(page);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = pages_.constFind(cacheKey);
        if (it != pages_.constEnd() && it->expires > QDateTime::currentDateTimeUtc()) return it->page;
    }

    QUrl url = base_;
    url.setPath(base_.path() + QLatin1Char('/') + QString::fromLatin1(QUrl::toPercentEncoding(key_))
                + (q.isEmpty() ? QStringLiteral("/gifs/trending") : QStringLiteral("/gifs/search")));

    QUrlQuery params;
    if (!q.isEmpty()) params.addQueryItem(QStringLiteral("q"), q);
    params.addQueryItem(QStringLiteral("page"), QString::number(page));
    params.addQueryItem(QStringLiteral("per_page"), QString::number(kPerPage));
    params.addQueryItem(QStringLiteral("format_filter"), QStringLiteral("gif"));
    params.addQueryItem(QStringLiteral("content_filter"), contentFilter_);
    if (!locale_.isEmpty()) params.addQueryItem(QStringLiteral("locale"), locale_);
    url.setQuery(params);

    if (!beginFetch(owner)) {
        out.error = QStringLiteral("RATE_LIMITED");
        return out;
    }
    const Fetched fetched = fetchAll({ url }, kMaxJsonBytes, [this](const QUrl& u) { return isProviderUrl(u); }).first();
    endFetch(owner);
    if (fetched.body.isEmpty()) {
        out.error = QStringLiteral("PROVIDER_ERROR");
        return out;
    }

    out = parsePage(fetched.body);
    if (!out.error.isEmpty()) return out;

    std::lock_guard<std::mutex> lock(mutex_);
    if (pages_.size() >= kMaxPages) pages_.clear();
    pages_.insert(cacheKey, { out, QDateTime::currentDateTimeUtc().addSecs(kPageTtlSecs) });
    if (items_.size() + out.items.size() > kMaxItems) items_.clear();
    for (const Item& item : out.items) items_.insert(item.id, item);
    return out;
}

QVector<GifSearch::Media> GifSearch::media(const QStringList& ids, bool full, const QString& owner) {
    QVector<Media> out(ids.size());
    QVector<QUrl> urls;
    QVector<int> wanted;   // which entries of out the urls are for

    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (int i = 0; i < ids.size(); ++i) {
            out[i].id = ids[i];
            auto it = items_.constFind(ids[i]);
            if (it == items_.constEnd()) {
                out[i].error = QStringLiteral("NOT_FOUND");
                continue;
            }

            const QString cacheKey = ids[i] + (full ? QStringLiteral("#full") : QStringLiteral("#preview"));
            if (QByteArray* cached = files_.object(cacheKey)) {
                out[i].bytes = *cached;
                continue;
            }

            urls.append(full ? it->fullUrl : it->previewUrl);
            wanted.append(i);
        }
    }

    if (urls.isEmpty()) return out;

    if (!beginFetch(owner)) {
        for (int i : wanted) out[i].error = QStringLiteral("RATE_LIMITED");
        return out;
    }
    const QVector<Fetched> fetched = fetchAll(urls, full ? kMaxFileBytes : kMaxPreviewBytes,
                                              [this](const QUrl& u) { return isProviderUrl(u); });
    endFetch(owner);

    std::lock_guard<std::mutex> lock(mutex_);
    for (int k = 0; k < fetched.size(); ++k) {
        Media& m = out[wanted[k]];
        // Asked for GIFs, so anything else is not passed on.
        if (fetched[k].tooLarge) m.error = QStringLiteral("TOO_LARGE");
        else if (!fetched[k].ok || !fetched[k].body.startsWith("GIF8")) m.error = QStringLiteral("PROVIDER_ERROR");
        else {
            m.bytes = fetched[k].body;
            files_.insert(m.id + (full ? QStringLiteral("#full") : QStringLiteral("#preview")),
                          new QByteArray(m.bytes), static_cast<int>(std::max<qint64>(1, m.bytes.size() / 1024)));
        }
    }
    return out;
}
