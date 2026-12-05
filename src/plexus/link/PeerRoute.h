/** @file PeerRoute.h @brief One linked server as a service routes to it. */
#pragma once

#include "src/plexus/link/PlexusLinks.h"
#include "src/rules/plexus/PlexusRules.h"

#include <sodium.h>

namespace synapsys::services {

    /** @brief A link's peer with its key only while the fingerprint pins it, and up only with that key. */
    struct PeerRoute : PlexusLinks::Peer {
        QString fp;   ///< The fingerprint as the wire names it: 64 lower-case hex digits.

        PeerRoute() = default;
        explicit PeerRoute(const PlexusLinks::Peer& p) : Peer(p), fp(QString::fromLatin1(p.fingerprint.toHex())) {
            if (peerKey.size() != crypto_sign_PUBLICKEYBYTES || !plexus::sameFingerprint(plexus::fingerprintOf(peerKey), fingerprint))
                peerKey.clear();
            up = up && !peerKey.isEmpty();
        }
    };

}
