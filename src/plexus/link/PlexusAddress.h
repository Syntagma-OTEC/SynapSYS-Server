/**
 * @file PlexusAddress.h
 * @brief A linked server's address as its operator typed it, and the order its DNS service records are tried in.
 *
 * Same rules as the client's connect-by-name. DNS is never trusted for who the server is: the dialer checks the key
 * it reaches against the link's pinned fingerprint. The address is kept as typed and resolved at every dial.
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

    /** @brief A host and a port, 0 meaning automatic. */
    struct Address {
        /** @brief The port used when nothing names another, as the client uses. */
        static constexpr quint16 kDefaultPort = 1644;

        /** @brief Longest text taken as an address: a full DNS name, a port and room for brackets. */
        static constexpr int kMaxChars = 262;

        QString host;     ///< A hostname in lower case ASCII, or an IP address without brackets.
        quint16 port = 0; ///< The port, or 0 for automatic.

        /** @brief Reads what the operator typed; nothing when the text is not an address (a scheme, a path or a space included). */
        static std::optional<Address> parse(const QString& text);

        /** @brief Whether the host is an IP address rather than a name. */
        bool isIpAddress() const;
    };

    /** @brief A hostname checked, in lower case ASCII as it is looked up; nothing when it is not one. */
    std::optional<QString> normalizedHostName(const QString& name);

    /** @return `_synapsys._tcp.` followed by @p host. */
    QString serviceRecordName(const QString& host);

    /**
     * @brief Puts service records in the order they are tried (RFC 2782); @p uniform: a draw in [0, bound), empty for QRandomGenerator.
     * Only kMaxServiceRecords are read and kMaxEndpoints kept, so a hostile answer cannot make the server dial without end.
     */
    ServiceAnswer orderServiceRecords(const QList<ServiceRecord>& records,
                                      const std::function<quint32(quint32)>& uniform = {});

    /**
     * @brief Whether @p address is of this machine or a private, reserved or special network; mapped IPv4 judged as what it carries.
     * A service record pointing at one is refused unless PLEXUS_ALLOW_PRIVATE=1: the domain's owner would make this
     * server dial into its own network. The operator may still type such an address, or a name resolving to one.
     */
    bool isInternalAddress(const QString& address);

    /** @brief Most service records read from one answer. */
    inline constexpr int kMaxServiceRecords = 32;

    /** @brief Most endpoints tried for one dial. */
    inline constexpr int kMaxEndpoints = 8;

}
