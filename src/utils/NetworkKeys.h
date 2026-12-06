/**
 * @file NetworkKeys.h
 * @brief Which network an address belongs to, for limits that count networks, not addresses.
 *
 * One IPv6 host owns a whole /64, so IPv6 counts by /64 and, one tier up, /48; IPv4 by the address and its /24.
 * The server listens on IPv4 only; the IPv6 rules are ready for when it does not.
 */

#pragma once

#include <QHostAddress>
#include <QString>

namespace synapsys::net {

    /** @brief An address as the login limits count it. */
    struct NetworkKeys {
        QString host; ///< One host: the IPv4 address, or the IPv6 /64.
        QString net;  ///< Its neighbourhood: the IPv4 /24, or the IPv6 /48.
    };

    /** @brief The keys for @p peerAddress; text that does not parse counts as itself in both tiers, sharing a budget only with the same text. */
    inline NetworkKeys networkKeysFor(const QString& peerAddress) {
        QHostAddress address(peerAddress);
        if (address.isNull()) return { peerAddress, QStringLiteral("net:") + peerAddress };

        // An IPv4 address written as IPv6 is the IPv4 address.
        bool mapped = false;
        const quint32 v4 = address.toIPv4Address(&mapped);
        if (address.protocol() == QAbstractSocket::IPv4Protocol || mapped) {
            const QHostAddress host(v4);
            const QHostAddress net(v4 & 0xFFFFFF00u);
            return { host.toString(), net.toString() + QStringLiteral("/24") };
        }

        // The first 8 bytes are the /64, the first 6 the /48.
        Q_IPV6ADDR bytes = address.toIPv6Address();
        for (int i = 8; i < 16; ++i) bytes[i] = 0;
        const QString host = QHostAddress(bytes).toString() + QStringLiteral("/64");
        for (int i = 6; i < 8; ++i) bytes[i] = 0;
        return { host, QHostAddress(bytes).toString() + QStringLiteral("/48") };
    }

} // namespace synapsys::net
