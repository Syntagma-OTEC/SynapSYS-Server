#include "PlexusDialer.h"

#include "PlexusAddress.h"
#include "PlexusWire.h"
#include "../network/SecureProtocol.h"
#include "../network/ServerIdentity.h"

#include <QHostAddress>
#include <QJsonDocument>

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <resolv.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace synapsys::services::plexus {

namespace {
    using Clock = std::chrono::steady_clock;

    /** @brief The resolver's budget for one service record lookup: seconds per try, and tries. */
    constexpr int kLookupRetransSeconds = 3;
    constexpr int kLookupTries = 2;

    /** @brief The largest DNS answer read. */
    constexpr int kMaxDnsAnswer = 65536;

    /** @brief Longest one connect() attempt may take, and every attempt of one dial together. */
    constexpr int kConnectTimeoutMs = 5000;
    constexpr int kConnectBudgetMs = 20000;

    /** @brief Most addresses tried for one endpoint. */
    constexpr int kMaxAddressesPerEndpoint = 4;

    /** @brief The handshake answer is one small JSON object; anything larger is not one. */
    constexpr int kMaxHandshakeBytes = 16 * 1024;

    /** @brief The server info answer carries the server's picture, a third of a megabyte at most. */
    constexpr int kMaxServerInfoFrame = 1024 * 1024;

    /** @brief Every other frame of the exchange is small. */
    constexpr int kMaxHelloFrame = 32 * 1024;

    /** @brief How long one wait may run before the stop flag is looked at again. */
    constexpr int kSliceMs = 250;

    /** @brief The oldest protocol whose servers speak links. */
    constexpr int kFirstLinkProtocol = 59;

    /**
     * @class Socket
     * @brief One outgoing socket, closed unless released, with deadline-bound reads and writes.
     */
    class Socket {
    public:
        explicit Socket(const std::atomic<bool>& stopping) : stopping_(stopping) {}
        ~Socket() { if (fd_ >= 0) ::close(fd_); }

        Socket(const Socket&) = delete;
        Socket& operator=(const Socket&) = delete;

        /** @brief Hands the descriptor over; it is no longer closed here. */
        int release() {
            const int fd = fd_;
            fd_ = -1;
            return fd;
        }

        /**
         * @brief Connects to one of @p host's addresses on @p port, within @p deadline.
         * @param refuseInternal Leave out loopback and private addresses: @p host came from a service record.
         * @return Empty on success, otherwise why not.
         */
        QString connectTo(const QString& host, quint16 port, Clock::time_point deadline, bool refuseInternal) {
            if (stopping_.load() || Clock::now() >= deadline) return QStringLiteral("the connection timed out");

            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;
            if (!QHostAddress(host).isNull()) hints.ai_flags = AI_NUMERICHOST;

            addrinfo* found = nullptr;
            const QByteArray name = host.toLatin1();
            const QByteArray service = QByteArray::number(port);
            if (::getaddrinfo(name.constData(), service.constData(), &hints, &found) != 0 || !found)
                return QStringLiteral("the name did not resolve");

            QString why = QStringLiteral("no address to connect to");
            int tried = 0;
            for (addrinfo* a = found; a && tried < kMaxAddressesPerEndpoint; a = a->ai_next) {
                if (stopping_.load() || Clock::now() >= deadline) break;

                if (refuseInternal && isInternalAddress(textOf(a))) {
                    why = QStringLiteral("a service record points at a private address");
                    continue;
                }

                ++tried;
                why = connectOne(a, deadline);
                if (why.isEmpty()) break;
            }
            ::freeaddrinfo(found);
            return why;
        }

        /** @return The address of @p a as text. */
        static QString textOf(const addrinfo* a) {
            char text[INET6_ADDRSTRLEN] = {};
            const void* raw = a->ai_family == AF_INET6 ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(a->ai_addr)->sin6_addr)
                                                       : static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(a->ai_addr)->sin_addr);
            return ::inet_ntop(a->ai_family, raw, text, sizeof(text)) ? QString::fromLatin1(text) : QString();
        }

        /** @brief Writes all of @p bytes before @p deadline. */
        bool sendAll(const QByteArray& bytes, Clock::time_point deadline) {
            qsizetype sent = 0;
            while (sent < bytes.size()) {
                if (!wait(POLLOUT, deadline)) return false;
                const ssize_t n = ::send(fd_, bytes.constData() + sent, static_cast<size_t>(bytes.size() - sent),
                                         MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0) {
                    sent += n;
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
                return false;
            }
            return true;
        }

        /** @brief How a read ended. */
        enum class Read { Data, Closed, TimedOut };

        /** @brief Appends what arrives to @p buffer, waiting until @p deadline for something. */
        Read readSome(QByteArray& buffer, Clock::time_point deadline) {
            if (!wait(POLLIN, deadline)) return stopping_.load() || Clock::now() >= deadline ? Read::TimedOut : Read::Closed;

            char chunk[16384];
            const ssize_t n = ::recv(fd_, chunk, sizeof(chunk), MSG_DONTWAIT);
            if (n > 0) {
                buffer.append(chunk, static_cast<int>(n));
                return Read::Data;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return Read::Data;
            return Read::Closed;
        }

    private:
        QString connectOne(const addrinfo* a, Clock::time_point deadline) {
            const int fd = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
            if (fd < 0) return QStringLiteral("no socket: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));

            // Non-blocking for the connect only, so it can be given up on.
            const int flags = ::fcntl(fd, F_GETFL, 0);
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

            int rc = ::connect(fd, a->ai_addr, a->ai_addrlen);
            if (rc != 0 && errno != EINPROGRESS) {
                const QString why = QString::fromLocal8Bit(std::strerror(errno));
                ::close(fd);
                return why;
            }

            if (rc != 0) {
                const auto until = std::min(deadline, Clock::now() + std::chrono::milliseconds(kConnectTimeoutMs));
                fd_ = fd;
                const bool ready = wait(POLLOUT, until);
                fd_ = -1;

                int error = 0;
                socklen_t len = sizeof(error);
                if (!ready || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error != 0) {
                    const QString why = !ready ? QStringLiteral("the connection timed out")
                                               : QString::fromLocal8Bit(std::strerror(error ? error : errno));
                    ::close(fd);
                    return why;
                }
            }

            ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);

            // As an accepted socket is tuned: keepalive finds a dead peer the link's own timers miss.
            int on = 1;
            ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));

            fd_ = fd;
            return {};
        }

        /** @brief Waits for @p events in slices, giving up at the deadline or when the server stops. */
        bool wait(short events, Clock::time_point deadline) {
            for (;;) {
                if (stopping_.load()) return false;
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
                if (left <= 0) return false;

                pollfd p{ fd_, events, 0 };
                const int n = ::poll(&p, 1, static_cast<int>(std::min<long long>(left, kSliceMs)));
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return false;
                if (n == 0) continue;
                if (p.revents & (POLLERR | POLLNVAL)) return false;
                // A hang-up with data still to read is read first; recv() then reports the end.
                if ((p.revents & events) || (p.revents & POLLHUP)) return true;
            }
        }

        const std::atomic<bool>& stopping_;
        int fd_ = -1;
    };

    /**
     * @brief Looks up the service records of @p name, on this thread, the stop flag looked at before and after.
     * @return The records; empty when there are none, the lookup failed or the server is stopping.
     */
    QList<ServiceRecord> lookUpService(const QString& name, const std::atomic<bool>& stopping) {
        if (stopping.load()) return {};

        QByteArray answer(kMaxDnsAnswer, '\0');
        const QByteArray ascii = name.toLatin1();

#if defined(__GLIBC__)
        // glibc: a resolver state of this thread's own, with its own timeouts.
        struct __res_state state {};
        if (::res_ninit(&state) != 0) return {};
        state.retrans = kLookupRetransSeconds;
        state.retry = kLookupTries;
        const int n = ::res_nquery(&state, ascii.constData(), ns_c_in, ns_t_srv, reinterpret_cast<unsigned char*>(answer.data()),
                                   answer.size());
        ::res_nclose(&state);
#else
        // musl has no res_n* calls, and needs none: its res_query keeps no shared state. Its timeouts are
        // resolv.conf's (5 s × 2 by default), so a dial waits a little longer there before going on.
        const int n = ::res_query(ascii.constData(), ns_c_in, ns_t_srv, reinterpret_cast<unsigned char*>(answer.data()), answer.size());
#endif
        if (n <= 0 || stopping.load()) return {};

        answer.truncate(std::min(n, kMaxDnsAnswer));
        bool ok = false;
        return parseServiceAnswer(answer, &ok);
    }

    /** @brief Where an address leads, in the order to dial: as the client's connect-by-name; @p fromRecords when service records said. */
    QList<Endpoint> endpointsOf(const Address& address, const std::atomic<bool>& stopping, bool* fromRecords, QString* why) {
        *fromRecords = false;
        if (address.port != 0) return { Endpoint{ address.host, address.port } };
        if (address.isIpAddress()) return { Endpoint{ address.host, Address::kDefaultPort } };

        const ServiceAnswer answer = orderServiceRecords(lookUpService(serviceRecordName(address.host), stopping));
        if (answer.declined) {
            *why = QStringLiteral("its domain says it runs no SynapSYS server");
            return {};
        }
        if (!answer.endpoints.isEmpty()) {
            *fromRecords = true;
            return answer.endpoints;
        }

        return { Endpoint{ address.host, Address::kDefaultPort } };
    }

    /** @brief Whether the name the operator typed resolves to a loopback or private address itself. */
    bool resolvesInternal(const QString& host) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* found = nullptr;
        if (::getaddrinfo(host.toLatin1().constData(), nullptr, &hints, &found) != 0 || !found) return false;

        bool internal = false;
        for (addrinfo* a = found; a && !internal; a = a->ai_next) {
            char text[INET6_ADDRSTRLEN] = {};
            const void* raw = a->ai_family == AF_INET6 ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(a->ai_addr)->sin6_addr)
                                                       : static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(a->ai_addr)->sin_addr);
            if (::inet_ntop(a->ai_family, raw, text, sizeof(text))) internal = isInternalAddress(QString::fromLatin1(text));
        }
        ::freeaddrinfo(found);
        return internal;
    }

    /**
     * @brief Reads one frame of at most @p maxBody bytes and opens it.
     * @return false on a timeout, an end, or a frame that is too large or does not open.
     */
    bool readFrame(Socket& socket, network::SecureLayer& layer, QByteArray& buffer, int maxBody, Clock::time_point deadline,
                   quint32* magic, QByteArray* body, bool* closed) {
        *closed = false;
        for (;;) {
            if (buffer.size() >= SecureRequest::kHeaderSize) {
                const quint32 declared = qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(buffer.constData()));
                if (declared > static_cast<quint32>(maxBody)) return false;
            }

            SecureRequest req;
            int consumed = 0;
            if (SecureRequest::deserializeAt(buffer, 0, req, consumed)) {
                buffer.remove(0, consumed);
                try {
                    *body = layer.openFrame(req);
                } catch (const std::exception&) {
                    return false;
                }
                *magic = req.header.magic;
                return true;
            }
            if (consumed < 0) return false;

            const Socket::Read r = socket.readSome(buffer, deadline);
            if (r == Socket::Read::Closed) {
                *closed = true;
                return false;
            }
            if (r == Socket::Read::TimedOut) return false;
        }
    }

    DialOutcome unreachable(const QString& why) {
        DialOutcome out;
        out.kind = DialOutcome::Kind::Unreachable;
        out.error = why.left(200);
        return out;
    }
}

QList<ServiceRecord> parseServiceAnswer(const QByteArray& response, bool* ok) {
    *ok = false;
    const auto* msg = reinterpret_cast<const unsigned char*>(response.constData());
    const auto* end = msg + response.size();
    if (response.size() < 12) return {};

    const int questions = (msg[4] << 8) | msg[5];
    const int answers = (msg[6] << 8) | msg[7];
    const unsigned char* p = msg + 12;
    char name[NS_MAXDNAME];

    // The question, skipped: its name, then type and class.
    for (int i = 0; i < questions; ++i) {
        const int len = ::dn_expand(msg, end, p, name, sizeof(name));
        if (len < 0 || p + len + 4 > end) return {};
        p += len + 4;
    }

    QList<ServiceRecord> out;
    for (int i = 0; i < answers && out.size() < kMaxServiceRecords; ++i) {
        const int len = ::dn_expand(msg, end, p, name, sizeof(name));
        if (len < 0 || p + len + 10 > end) return {};
        p += len;

        const int type = (p[0] << 8) | p[1];
        const int rdlength = (p[8] << 8) | p[9];
        p += 10;
        if (p + rdlength > end) return {};

        // SRV: priority, weight, port, then the target's name.
        if (type == ns_t_srv && rdlength >= 7) {
            char target[NS_MAXDNAME];
            if (::dn_expand(msg, end, p + 6, target, sizeof(target)) < 0) return {};
            ServiceRecord r;
            r.priority = static_cast<quint16>((p[0] << 8) | p[1]);
            r.weight = static_cast<quint16>((p[2] << 8) | p[3]);
            r.port = static_cast<quint16>((p[4] << 8) | p[5]);
            r.target = target[0] == '\0' ? QStringLiteral(".") : QString::fromLatin1(target);
            out.append(r);
        }
        p += rdlength;
    }

    *ok = true;
    return out;
}

QByteArray DialShared::sign(const QByteArray& message) {
    std::lock_guard<std::mutex> lock(mutex);
    if (!alive || !identity) return {};
    return identity->sign(message);
}

void DialShared::complete(quint64 linkId, DialOutcome outcome) {
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (alive && finish) {
            finish(linkId, std::move(outcome));
        } else if (outcome.fd >= 0) {
            ::close(outcome.fd);
        }
        --running;
    }
    done.notify_all();
}

DialOutcome dial(const DialTarget& target, DialShared& shared) {
    const std::atomic<bool>& stopping = shared.stopping;
    DialOutcome stopped;
    stopped.kind = DialOutcome::Kind::Stopped;

    const auto address = Address::parse(target.address);
    if (!address) return unreachable(QStringLiteral("the address is not one"));

    // Where to dial, then the first that answers.
    QString why;
    bool fromRecords = false;
    const QList<Endpoint> endpoints = endpointsOf(*address, stopping, &fromRecords, &why);
    if (endpoints.isEmpty()) return unreachable(why.isEmpty() ? QStringLiteral("nothing to dial") : why);
    if (stopping.load()) return stopped;

    Socket socket(stopping);
    const auto connectDeadline = Clock::now() + std::chrono::milliseconds(kConnectBudgetMs);
    bool connected = false;
    // A record pointing a name at a private address is followed only when the typed name resolves to one itself.
    const bool refuseInternal = fromRecords && !resolvesInternal(address->host);
    for (int i = 0; i < endpoints.size() && i < kMaxEndpoints && !connected; ++i) {
        if (stopping.load() || Clock::now() >= connectDeadline) break;
        why = socket.connectTo(endpoints.at(i).host, endpoints.at(i).port, connectDeadline, refuseInternal);
        connected = why.isEmpty();
    }
    if (stopping.load()) return stopped;
    if (!connected) return unreachable(why);

    // The whole exchange within the hello budget, from here.
    const auto deadline = Clock::now() + std::chrono::milliseconds(kHelloTimeoutMs);
    auto layer = std::make_shared<network::SecureLayer>(network::SecureLayer::Role::Client);
    const QByteArray clientNonce = randomBytes(32);

    const QJsonObject handshake{
        {"type", "HANDSHAKE"},
        {"pubkey", QString::fromLatin1(layer->getPublicKey().toBase64())},
        {"nonce", QString::fromLatin1(clientNonce.toBase64())},
    };
    if (!socket.sendAll(QJsonDocument(handshake).toJson(QJsonDocument::Compact), deadline))
        return stopping.load() ? stopped : unreachable(QStringLiteral("the connection ended during the handshake"));

    // The answer is plain JSON: there is no session yet.
    QByteArray buffer;
    QJsonObject ack;
    while (ack.isEmpty()) {
        const Socket::Read r = socket.readSome(buffer, deadline);
        if (r != Socket::Read::Data) return stopping.load() ? stopped : unreachable(QStringLiteral("no answer to the handshake"));
        if (buffer.size() > kMaxHandshakeBytes) return unreachable(QStringLiteral("not a SynapSYS server"));

        const QJsonDocument doc = QJsonDocument::fromJson(buffer);
        if (doc.isObject()) ack = doc.object();
    }
    buffer.clear();

    if (ack.value(QStringLiteral("type")).toString() == QLatin1String("SERVER_FULL"))
        return unreachable(QStringLiteral("the server is full"));
    const auto proto = wholeNumber(ack.value(QStringLiteral("proto")), 0, 255);
    if (ack.value(QStringLiteral("type")).toString() != QLatin1String("HANDSHAKE_OK") || !proto)
        return unreachable(QStringLiteral("not a SynapSYS server"));
    if (*proto < kFirstLinkProtocol) return unreachable(QStringLiteral("the server is too old for Plexus links"));

    const auto serverPub = exactBase64(ack.value(QStringLiteral("pubkey")), crypto_box_PUBLICKEYBYTES);
    if (!serverPub) return unreachable(QStringLiteral("not a SynapSYS server"));
    try {
        layer->deriveSessionKey(*serverPub);
    } catch (const std::exception&) {
        return unreachable(QStringLiteral("the handshake failed"));
    }

    // Who is on the other end: its signature over this handshake, by the key it names.
    if (!socket.sendAll(layer->sealFrame(MAGIC_SERVER_INFO_REQUEST, 0, QByteArrayLiteral("{}")), deadline))
        return stopping.load() ? stopped : unreachable(QStringLiteral("the connection ended during the handshake"));

    quint32 magic = 0;
    QByteArray body;
    bool closed = false;
    if (!readFrame(socket, *layer, buffer, kMaxServerInfoFrame, deadline, &magic, &body, &closed) || magic != MAGIC_SERVER_INFO)
        return stopping.load() ? stopped : unreachable(QStringLiteral("the server did not say who it is"));

    const QJsonObject info = QJsonDocument::fromJson(body).object();
    const auto identityKey = exactBase64(info.value(QStringLiteral("identityKey")), crypto_sign_PUBLICKEYBYTES);
    const auto infoSignature = exactBase64(info.value(QStringLiteral("signature")), crypto_sign_BYTES);
    const QString iconB64 = info.value(QStringLiteral("icon")).toString();
    const QByteArray icon = iconB64.isEmpty() ? QByteArray() : QByteArray::fromBase64(iconB64.toLatin1());
    QByteArray iconHash;
    if (!icon.isEmpty()) iconHash = fingerprintOf(icon);

    const QByteArray transcript = network::handshakeTranscript(clientNonce, layer->getPublicKey(), *serverPub,
                                                               info.value(QStringLiteral("serverName")).toString().toUtf8(), iconHash,
                                                               static_cast<quint8>(*proto));
    if (!identityKey || !infoSignature || !verifySignature(*identityKey, *infoSignature, transcript))
        return unreachable(QStringLiteral("the server's identity signature did not verify"));

    const QByteArray ownKey = shared.ownKey;
    if (*identityKey == ownKey) return unreachable(QStringLiteral("the address leads to this server"));

    // The pin: another key is not dialed past, whatever DNS said.
    const QByteArray presented = fingerprintOf(*identityKey);
    if (!sameFingerprint(presented, target.pinnedFingerprint)) {
        DialOutcome changed;
        changed.kind = DialOutcome::Kind::KeyChanged;
        changed.presentedFingerprint = presented;
        return changed;
    }

    // The hello, signed, and the answer only a server that added this one gives.
    const QByteArray binding = layer->sessionBinding();
    Hello hello;
    hello.serverKey = ownKey;
    hello.nonce = randomBytes(kNonceBytes);
    hello.versionMin = kLinkVersionMin;
    hello.versionMax = kLinkVersionMax;
    hello.features = { kFeatureLink };
    hello.maxAttachmentMb = target.maxAttachmentMb;
    hello.epoch = target.txEpoch;
    hello.itemsPerSecond = target.itemsPerSecond;
    hello.mbPerMinute = target.mbPerMinute;

    // Signed first, by this side: the other answers nothing to a dialer that cannot prove a key it pinned.
    hello.signature = shared.sign(network::plexusLinkMessage(ownKey, *identityKey, hello.nonce, binding));
    if (hello.signature.isEmpty()) return stopped;
    if (!socket.sendAll(layer->sealFrame(MAGIC_PLEXUS_LINK_HELLO, 0, QJsonDocument(helloJson(hello)).toJson(QJsonDocument::Compact)),
                        deadline))
        return stopping.load() ? stopped : unreachable(QStringLiteral("the connection ended during the hello"));

    if (!readFrame(socket, *layer, buffer, kMaxHelloFrame, deadline, &magic, &body, &closed)) {
        if (stopping.load()) return stopped;
        if (closed) {
            DialOutcome waiting;
            waiting.kind = DialOutcome::Kind::Waiting;
            return waiting;
        }
        return unreachable(QStringLiteral("no answer to the hello"));
    }
    if (magic != MAGIC_PLEXUS_LINK_HELLO_RESPONSE) return unreachable(QStringLiteral("the hello was not answered as one"));

    const auto answer = parseHello(QJsonDocument::fromJson(body).object(), true);
    if (!answer || answer->serverKey != *identityKey) return unreachable(QStringLiteral("the hello answer was malformed"));
    if (!verifySignature(answer->serverKey, answer->signature,
                         network::plexusLinkMessage(answer->serverKey, ownKey, hello.nonce, binding)))
        return unreachable(QStringLiteral("the hello answer's signature did not verify"));

    const auto version = agreeVersion(kLinkVersionMin, kLinkVersionMax, answer->versionMin, answer->versionMax);
    if (!version) return unreachable(QStringLiteral("no link version in common"));

    // The confirm: this server's own signature over the other's nonce, in this session.
    const QByteArray confirm = shared.sign(network::plexusLinkMessage(ownKey, answer->serverKey, answer->nonce, binding));
    if (confirm.isEmpty()) return stopped;
    const QJsonObject confirmBody{ {"signature", QString::fromLatin1(confirm.toBase64())} };
    if (!socket.sendAll(layer->sealFrame(MAGIC_PLEXUS_LINK_CONFIRM, 0, QJsonDocument(confirmBody).toJson(QJsonDocument::Compact)), deadline))
        return stopping.load() ? stopped : unreachable(QStringLiteral("the connection ended during the hello"));

    DialOutcome up;
    up.kind = DialOutcome::Kind::Up;
    up.layer = layer;
    up.peerKey = answer->serverKey;
    up.version = *version;
    up.features = commonFeatures({ kFeatureLink }, answer->features);
    up.peerEpoch = answer->epoch;
    up.peerMaxAttachmentMb = answer->maxAttachmentMb;
    up.peerItemsPerSecond = answer->itemsPerSecond;
    up.peerMbPerMinute = answer->mbPerMinute;
    up.leftover = buffer;
    up.fd = socket.release();
    return up;
}

}
