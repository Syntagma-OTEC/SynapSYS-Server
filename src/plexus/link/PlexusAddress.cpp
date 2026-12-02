#include "src/plexus/link/PlexusAddress.h"

#include <QHostAddress>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QStringList>
#include <QUrl>

#include <algorithm>

namespace synapsys::services::plexus {

namespace {
    /** @brief Longest DNS name, without its trailing dot. */
    constexpr int kMaxNameBytes = 253;

    /** @brief Longest label of a DNS name. */
    constexpr int kMaxLabelBytes = 63;

    /**
     * @brief An IPv4 address written out in full.
     *
     * QHostAddress also takes short forms such as "127.1" and a bare number;
     * only the dotted quad is taken as an address.
     */
    std::optional<QString> ipv4Address(const QString& text) {
        static const QRegularExpression dottedQuad(QStringLiteral("^\\d{1,3}(\\.\\d{1,3}){3}$"));
        if (!dottedQuad.match(text).hasMatch()) return std::nullopt;

        QHostAddress address;
        if (!address.setAddress(text) || address.protocol() != QAbstractSocket::IPv4Protocol) return std::nullopt;

        return address.toString();
    }

    /** @brief An IPv6 address, written without brackets. */
    std::optional<QString> ipv6Address(const QString& text) {
        QHostAddress address;
        if (!address.setAddress(text) || address.protocol() != QAbstractSocket::IPv6Protocol) return std::nullopt;

        return address.toString();
    }

    /** @brief A port typed out: digits only, 1 to 65535. */
    std::optional<quint16> portNumber(const QString& text) {
        if (text.isEmpty() || text.size() > 5) return std::nullopt;
        for (const QChar c : text)
            if (c < QLatin1Char('0') || c > QLatin1Char('9')) return std::nullopt;

        const uint port = text.toUInt();
        if (port == 0 || port > 65535) return std::nullopt;

        return static_cast<quint16>(port);
    }

    /** @brief A host as typed: an IPv4 address or a name. */
    std::optional<QString> hostPart(const QString& text) {
        if (auto v4 = ipv4Address(text)) return v4;
        return normalizedHostName(text);
    }
}

std::optional<QString> normalizedHostName(const QString& name) {
    if (name.isEmpty() || name.size() > kMaxNameBytes + 1) return std::nullopt;

    // A name in another script is looked up by its ASCII form; one that has none is not a name.
    QString ascii = name;
    for (const QChar c : name) {
        if (c.unicode() > 0x7f) {
            ascii = QString::fromLatin1(QUrl::toAce(name));
            break;
        }
    }
    if (ascii.isEmpty()) return std::nullopt;

    ascii = ascii.toLower();
    if (ascii.endsWith(QLatin1Char('.'))) ascii.chop(1);
    if (ascii.isEmpty() || ascii.size() > kMaxNameBytes) return std::nullopt;

    const QStringList labels = ascii.split(QLatin1Char('.'));
    for (const QString& label : labels) {
        if (label.isEmpty() || label.size() > kMaxLabelBytes) return std::nullopt;
        if (label.startsWith(QLatin1Char('-')) || label.endsWith(QLatin1Char('-'))) return std::nullopt;

        for (const QChar c : label) {
            const bool allowed = (c >= QLatin1Char('a') && c <= QLatin1Char('z'))
                || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))
                || c == QLatin1Char('-') || c == QLatin1Char('_');
            if (!allowed) return std::nullopt;
        }
    }

    // All digits at the end is an IP address typed wrong, not a name.
    const QString& last = labels.last();
    if (std::all_of(last.begin(), last.end(), [](QChar c) { return c.isDigit(); })) return std::nullopt;

    return ascii;
}

std::optional<Address> Address::parse(const QString& text) {
    const QString t = text.trimmed();
    if (t.isEmpty() || t.size() > kMaxChars) return std::nullopt;

    Address out;

    // [v6] or [v6]:port.
    if (t.startsWith(QLatin1Char('['))) {
        const int close = t.indexOf(QLatin1Char(']'));
        if (close < 0) return std::nullopt;

        const auto host = ipv6Address(t.mid(1, close - 1));
        if (!host) return std::nullopt;
        out.host = *host;

        const QString rest = t.mid(close + 1);
        if (rest.isEmpty()) return out;
        if (!rest.startsWith(QLatin1Char(':'))) return std::nullopt;

        const auto port = portNumber(rest.mid(1));
        if (!port) return std::nullopt;
        out.port = *port;
        return out;
    }

    const int colons = t.count(QLatin1Char(':'));

    // More than one colon and no brackets: an IPv6 address on its own.
    if (colons > 1) {
        const auto host = ipv6Address(t);
        if (!host) return std::nullopt;

        out.host = *host;
        return out;
    }

    if (colons == 1) {
        const int colon = t.indexOf(QLatin1Char(':'));
        const auto host = hostPart(t.left(colon));
        const auto port = portNumber(t.mid(colon + 1));
        if (!host || !port) return std::nullopt;

        out.host = *host;
        out.port = *port;
        return out;
    }

    const auto host = hostPart(t);
    if (!host) return std::nullopt;

    out.host = *host;
    return out;
}

bool Address::isIpAddress() const {
    return !QHostAddress(host).isNull();
}

bool isInternalAddress(const QString& address) {
    QHostAddress a(address);
    if (a.isNull()) return false;

    bool mapped = false;
    const quint32 v4 = a.toIPv4Address(&mapped);
    if (mapped && a.protocol() == QAbstractSocket::IPv6Protocol) a = QHostAddress(v4);

    // An IPv4 address carried inside IPv6 (NAT64 64:ff9b::/96, 6to4 2002::/16) is judged as that IPv4 address; the
    // local-use NAT64 prefix 64:ff9b:1::/48 is internal whatever it carries.
    if (a.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR ip = a.toIPv6Address();
        const auto embedded = [&ip](int at) {
            return QHostAddress((quint32(ip[at]) << 24) | (quint32(ip[at + 1]) << 16) | (quint32(ip[at + 2]) << 8) | quint32(ip[at + 3]));
        };
        const bool nat64 = ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b;
        if (nat64 && ip[4] == 0x00 && ip[5] == 0x01) return true;
        if (nat64 && std::all_of(ip.c + 4, ip.c + 12, [](quint8 b) { return b == 0; })) a = embedded(12);
        else if (ip[0] == 0x20 && ip[1] == 0x02) a = embedded(2);
    }

    if (a.isLoopback() || a.isPrivateUse() || a.isLinkLocal() || a.isUniqueLocalUnicast() || a.isMulticast()
        || a == QHostAddress::AnyIPv4 || a == QHostAddress::AnyIPv6)
        return true;

    // What Qt does not name: this network (0/8), shared address space (100.64/10, carrier NAT and some cloud metadata
    // services), benchmarking (198.18/15), reserved (240/4) and broadcast.
    if (a.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 ip = a.toIPv4Address();
        const auto in = [ip](quint32 base, int bits) { return (ip >> (32 - bits)) == (base >> (32 - bits)); };
        return in(0x00000000, 8) || in(0x64400000, 10) || in(0xC6120000, 15) || in(0xF0000000, 4);
    }
    return false;
}

QString serviceRecordName(const QString& host) {
    return QStringLiteral("_synapsys._tcp.") + host;
}

ServiceAnswer orderServiceRecords(const QList<ServiceRecord>& records,
                                  const std::function<quint32(quint32)>& uniform) {
    const auto draw = [&uniform](quint32 bound) -> quint32 {
        if (bound == 0) return 0;
        return uniform ? uniform(bound) % bound : QRandomGenerator::global()->bounded(bound);
    };

    // Only what can be dialed, and only so many of them.
    QList<ServiceRecord> usable;
    bool sawNoService = false;
    for (int i = 0; i < records.size() && i < kMaxServiceRecords; ++i) {
        ServiceRecord r = records.at(i);

        if (r.target.isEmpty() || r.target == QLatin1String(".")) {
            sawNoService = true;
            continue;
        }
        if (r.port == 0) continue;

        const auto target = hostPart(r.target.endsWith(QLatin1Char('.')) ? r.target.chopped(1) : r.target);
        if (!target) continue;

        r.target = *target;
        usable.append(r);
    }

    ServiceAnswer answer;
    if (usable.isEmpty()) {
        answer.declined = sawNoService;
        return answer;
    }

    std::stable_sort(usable.begin(), usable.end(),
                     [](const ServiceRecord& a, const ServiceRecord& b) { return a.priority < b.priority; });

    // Each priority in turn; within one, drawn by weight, those weighing
    // nothing first so they are picked only when the draw lands on 0.
    int start = 0;
    while (start < usable.size() && answer.endpoints.size() < kMaxEndpoints) {
        int end = start;
        while (end < usable.size() && usable.at(end).priority == usable.at(start).priority) ++end;

        QList<ServiceRecord> group = usable.mid(start, end - start);
        std::stable_partition(group.begin(), group.end(), [](const ServiceRecord& r) { return r.weight == 0; });

        while (!group.isEmpty() && answer.endpoints.size() < kMaxEndpoints) {
            quint32 total = 0;
            for (const auto& r : group) total += r.weight;

            const quint32 pick = draw(total + 1);
            quint32 running = 0;
            int chosen = 0;
            for (int i = 0; i < group.size(); ++i) {
                running += group.at(i).weight;
                if (running >= pick) {
                    chosen = i;
                    break;
                }
            }

            const ServiceRecord r = group.takeAt(chosen);
            const Endpoint endpoint{ r.target, r.port };
            if (!answer.endpoints.contains(endpoint)) answer.endpoints.append(endpoint);
        }

        start = end;
    }

    return answer;
}

}
