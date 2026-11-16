/**
 * @file PlexusAddress.h
 * @brief A linked server's address as its operator typed it, and the order its DNS service records are tried in.
 *
 * The same rules as the client's connect-by-name (client src/network/ServerAddress.h):
 * one field, `name`, `name:port`, an IPv4 address or an IPv6 one with or
 * without brackets. Without a port, a name is looked up for a _synapsys._tcp
 * service record, which names the host and port to dial, and falls back to
 * the name itself on kDefaultPort; an IP address goes straight to it.
 *
 * DNS is never trusted for who the server is: the dialer checks the identity
 * key it reaches against the fingerprint pinned for the link, wherever DNS
 * pointed it. The address is kept as typed and resolved at every dial.
 */

#pragma once

#include <QList>
#include <QString>

#include <functional>
#include <optional>

namespace synapsys::services::plexus {

    /** @brief One host and port to try. */
    struct Endpoint {
        QString host;     ///< Hostname or IP address.
        quint16 port = 0; ///< Port, never 0.

        bool operator==(const Endpoint& other) const { return host == other.host && port == other.port; }
    };

    /** @brief One service record as DNS answered it, before anything was checked. */
    struct ServiceRecord {
        QString target;        ///< The host it names, "." for no service.
        quint16 port = 0;      ///< Its port.
        quint16 priority = 0;  ///< Lower is tried first.
        quint16 weight = 0;    ///< Share among records of the same priority.
    };

    /** @brief What the service records of a name came to. */
    struct ServiceAnswer {
        QList<Endpoint> endpoints; ///< In the order to try them.
        bool declined = false;     ///< The domain says it has no such service.
    };

    /**
     * @struct Address
     * @brief A host and a port, 0 meaning automatic.
     */
    struct Address {
        /** @brief The port used when nothing names another, as the client uses. */
        static constexpr quint16 kDefaultPort = 1644;

        /** @brief Longest text taken as an address: a full DNS name, a port and room for brackets. */
        static constexpr int kMaxChars = 262;

        QString host;     ///< A hostname in lower case ASCII, or an IP address without brackets.
        quint16 port = 0; ///< The port, or 0 for automatic.

        /**
         * @brief Reads what the operator typed.
         * @return The address, or nothing when the text is not one (a scheme, a path or a space included).
         */
        static std::optional<Address> parse(const QString& text);

        /** @return Whether the host is an IP address rather than a name. */
        bool isIpAddress() const;
    };

    /**
     * @brief A hostname checked and in the form it is looked up in.
     * @return The name in lower case ASCII, or nothing when it is not one.
     */
    std::optional<QString> normalizedHostName(const QString& name);

    /** @return `_synapsys._tcp.` followed by @p host. */
    QString serviceRecordName(const QString& host);

    /**
     * @brief Puts service records in the order they are tried (RFC 2782).
     *
     * Only the first kMaxServiceRecords records are read and kMaxEndpoints
     * kept, so a hostile answer cannot make the server dial without end.
     *
     * @param uniform A random number in [0, bound) for a bound given; QRandomGenerator when empty.
     */
    ServiceAnswer orderServiceRecords(const QList<ServiceRecord>& records,
                                      const std::function<quint32(quint32)>& uniform = {});

    /**
     * @brief Whether @p address is one of this machine or a private network: loopback, RFC 1918, link-local,
     *        unique-local, unspecified, multicast, this network (0/8), shared (100.64/10), benchmarking (198.18/15),
     *        reserved (240/4); IPv4-mapped, NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses judged as the IPv4
     *        address they carry, local-use NAT64 (64:ff9b:1::/48) always.
     *
     * A service record that points a name at one of these is refused: it
     * would make this server dial into its own network on the word of
     * whoever runs the domain (17g-7: the domain's owner too, since they set
     * both records), unless the operator allows it (PLEXUS_ALLOW_PRIVATE=1).
     * The operator may still type such an address, or a name that resolves to
     * one, themselves.
     */
    bool isInternalAddress(const QString& address);

    /** @brief Most service records read from one answer. */
    inline constexpr int kMaxServiceRecords = 32;

    /** @brief Most endpoints tried for one dial. */
    inline constexpr int kMaxEndpoints = 8;

}
