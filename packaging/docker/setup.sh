#!/bin/sh
# First run of the Docker setup: writes .env with fresh passwords and LiveKit
# keys, makes the certificate the TLS front before LiveKit shows, and the
# folders the server keeps its files in. Run it once, as the user who will own
# those files, from this folder:
#
#   ./setup.sh                          # asks for the address and the name
#   ./setup.sh chat.example.org "My server"

set -eu
cd "$(dirname "$0")"

if [ -e .env ]; then
    echo "setup.sh: .env is here already; this server is set up. Edit .env to change a setting." >&2
    exit 1
fi

for tool in openssl docker; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "setup.sh: $tool is needed and was not found." >&2
        exit 1
    fi
done

host=${1:-}
name=${2:-}
if [ -z "$host" ]; then
    printf 'Address clients reach this machine by (public IP or host name): '
    read -r host
fi
if [ -z "$host" ]; then
    echo "setup.sh: an address is needed; LiveKit's calls go to it." >&2
    exit 1
fi
if [ -z "$name" ] && [ $# -lt 2 ]; then
    printf 'Server name [Server]: '
    read -r name
fi
name=${name:-Server}

# The server will not run as root; under root, files go to a user of its own.
uid=$(id -u)
gid=$(id -g)
if [ "$uid" = 0 ]; then
    uid=10001
    gid=10001
fi

umask 077
mkdir -p data/server data/livekit-tls

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout data/livekit-tls/key.pem -out data/livekit-tls/cert.pem \
    -days 825 -subj "/CN=livekit" 2>/dev/null
pin=$(openssl x509 -in data/livekit-tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)

cat > .env <<EOF
# SynapSYS-Server under Docker: every setting, in one file.
#
# compose.yaml reads it, and the server's .env is written from it at every
# start (data/server/.env). It holds the database passwords and LiveKit's
# secret: keep it to yourself (mode 600). After a change:
#   docker compose up -d     then     docker attach synapsys
#
# Comments go on lines of their own: one after a value becomes part of it.

# --- This machine

# The address clients reach this machine by; LiveKit's calls go to it.
PUBLIC_HOST=$host

# Whose files data/server holds; the server runs as this user.
SYNAPSYS_UID=$uid
SYNAPSYS_GID=$gid

# --- Ports
#
# Open, and forward on a router: PORT (TCP), LIVEKIT_TLS_PORT (TCP),
# LIVEKIT_RTC_TCP_PORT (TCP), LIVEKIT_RTC_UDP_PORT (UDP) and
# LIVEKIT_TURN_UDP_PORT (UDP). The others answer only on 127.0.0.1.

PORT=1644
LIVEKIT_TLS_PORT=7443
LIVEKIT_RTC_TCP_PORT=7881
LIVEKIT_RTC_UDP_PORT=7882
LIVEKIT_TURN_UDP_PORT=3478
LIVEKIT_PORT=7880
MARIADB_PORT=13306
MONGO_PORT=27018

# LiveKit finds the public address it gives clients by itself. When that is
# wrong, e.g. for a test on the local network, set false and the address here.
LIVEKIT_USE_EXTERNAL_IP=true
LIVEKIT_NODE_IP=

# --- Secrets, made by setup.sh

DB_PASSWORD=$(openssl rand -hex 24)
DB_ROOT_PASSWORD=$(openssl rand -hex 24)
MONGO_PASSWORD=$(openssl rand -hex 24)
MONGO_ROOT_PASSWORD=$(openssl rand -hex 24)
LIVEKIT_API_KEY=API$(openssl rand -hex 6)
LIVEKIT_API_SECRET=$(openssl rand -hex 32)

# The certificate in data/livekit-tls, pinned by clients. A new one: add its
# fingerprint after a comma first, restart, then swap the files.
LIVEKIT_TLS_PIN=$pin

# --- The server
#
# Any other setting from the server's env.example or README.md can be added
# here; the database and LiveKit addresses are filled in by the container.

SERVER_NAME=$name
MOTD=Welcome!

# Connections at once; about 500 members on two devices each.
MAX_CLIENTS=1000

# Largest attachment one message may carry, and most one account may store, in MB.
MAX_ATTACHMENT_MB=25
MAX_ATTACHMENT_STORAGE_MB=2048

# Most one account's sealed history on the server may hold, kept files included, in MB.
MAX_SYNC_LOG_MB=1024

# Plexus links with other servers: how many, each queue's items, MB and hours,
# and what one linked server may send (frames a second, MB a minute).
MAX_PLEXUS_LINKS=64
PLEXUS_QUEUE_MAX_ITEMS=10000
PLEXUS_QUEUE_MAX_MB=256
PLEXUS_QUEUE_TTL_HOURS=168
PLEXUS_LINK_RATE=50
PLEXUS_LINK_MB_PER_MIN=64
PLEXUS_FILES_MAX_MB=2048

# on arms the Apoptosis Codes; on for the drop also deletes both databases
# once the key is destroyed by Second Apoptosis. Read once at start.
SYNAPSYS_APOPTOSIS=off
SECOND_APOPTOSIS_DROP=off

# GIF search through KLIPY (klipy.com/developers); empty turns it off.
KLIPY_API_KEY=

# The log, in data/server beside the server's other files.
LOG_FILE=server.log
EOF

if [ "$(id -u)" = 0 ]; then
    chown -R "$uid:$gid" data/server .env
fi

cat <<EOF
Set up. Next:

  docker compose up -d --build
  docker attach synapsys

The screen may stay empty: the server is asking for a passphrase. Choose one
and type it twice (first start), or type it (every start after), each time
with Enter; Ctrl-P Ctrl-Q then leaves the server running. Calls go to
wss://$host:7443, pinned to $pin.

Back up data/server (the server's key and identity) and .env. Open the ports
listed in .env, on the firewall and the router.
EOF
