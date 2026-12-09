#!/bin/sh
# First run of the Docker setup: writes .env with fresh passwords, LiveKit
# keys and the relay's secrets, makes the certificate the TLS front before
# LiveKit shows, and the folders the server keeps its files in. Run it once,
# as the user who will own those files, from this folder:
#
#   ./setup.sh                          # asks for the address and the name
#   ./setup.sh chat.example.org "My server" [relay address]
#
# The relay address is the public IP address the call relay (coturn, for
# calls with people on linked servers) is reached by; by default the address
# itself when it is one, else what the host name resolves to. coturn listens
# on all of this machine's addresses unless TURN_RELAY_IP names one.
#
# On a server set up already, it only makes sure of the relay's folder
# data/turn (an install from before the relay may lack it, or Docker may have
# made it for root): run it as root there, or as the user in SYNAPSYS_UID.

set -eu
cd "$(dirname "$0")"

# A Windows drive under WSL: slow, and it cannot keep server.key and the .env private (docs/WINDOWS.md).
case $(pwd -P) in /mnt/*)
    echo "setup.sh: $(pwd -P) is on a Windows drive; copy this folder into the distro's own disk (your home folder) first." >&2
    exit 1 ;;
esac

if [ -e .env ]; then
    uid=$(sed -n 's/^[[:space:]]*SYNAPSYS_UID[[:space:]]*=[[:space:]]*//p' .env | tail -n 1)
    gid=$(sed -n 's/^[[:space:]]*SYNAPSYS_GID[[:space:]]*=[[:space:]]*//p' .env | tail -n 1)
    mkdir -p data/turn
    if [ "$(id -u)" = 0 ] && [ -n "$uid" ] && [ -n "$gid" ]; then
        chown "$uid:$gid" data/turn
        chmod 700 data/turn
    elif [ ! -w data/turn ] || [ "$(stat -c %u data/turn)" != "$(id -u)" ]; then
        echo "setup.sh: data/turn must belong to the server's user (SYNAPSYS_UID); run this again as root, or: chown $uid:$gid data/turn" >&2
        exit 1
    fi
    echo "setup.sh: .env is here already; this server is set up (data/turn checked). Edit .env to change a setting."
    exit 0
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

# The public address of the relay; coturn binds and relays on all of this machine's addresses.
relay=${3:-}
if [ -z "$relay" ] && printf '%s' "$host" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    relay=$host
fi
if [ -z "$relay" ] && command -v getent >/dev/null 2>&1; then
    relay=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR == 1 { print $1 }')
fi
if [ -z "$relay" ] && [ $# -lt 3 ]; then
    printf 'Public IP address of the call relay (coturn): '
    read -r relay
fi
if [ -z "$relay" ]; then
    echo "setup.sh: the relay needs the public IP address it is reached by; give it as the third argument." >&2
    exit 1
fi

# The server will not run as root; under root, files go to a user of its own.
uid=$(id -u)
gid=$(id -g)
if [ "$uid" = 0 ]; then
    uid=10001
    gid=10001
fi

umask 077
mkdir -p data/server data/livekit-tls data/turn
chmod 700 data/turn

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
# LIVEKIT_RTC_TCP_PORT (TCP), LIVEKIT_RTC_UDP_PORT (UDP),
# LIVEKIT_TURN_UDP_PORT (UDP), TURN_PORT (UDP and TCP) and TURN_MIN_PORT to
# TURN_MAX_PORT (UDP). Linked servers' relays reach LIVEKIT_RTC_UDP_PORT too.
# The others answer only on 127.0.0.1.

PORT=1644
LIVEKIT_TLS_PORT=7443
LIVEKIT_RTC_TCP_PORT=7881
LIVEKIT_RTC_UDP_PORT=7882
LIVEKIT_TURN_UDP_PORT=3478
LIVEKIT_PORT=7880
MARIADB_PORT=13306
MONGO_PORT=27018
TURN_PORT=3479
TURN_MIN_PORT=49152
TURN_MAX_PORT=50175
TURN_CLI_PORT=5766

# LiveKit finds the public address it gives clients by itself. When that is
# wrong, e.g. for a test on the local network, set false and the address here.
LIVEKIT_USE_EXTERNAL_IP=true
LIVEKIT_NODE_IP=

# --- The relay for calls with people on linked servers (coturn)
#
# On with the profile below. TURN_EXTERNAL_IP is the public address the
# internet reaches the relay by. coturn listens and relays on all of this
# machine's addresses; TURN_RELAY_IP narrows that to one (then it is mapped to
# TURN_EXTERNAL_IP, which must be set too). TURN_URLS is what members'
# devices are told to reach it by. Linked servers' relays may send only to
# the addresses this server announces: PLEXUS_MEDIA_ADDRESSES (commas
# between), by default LIVEKIT_NODE_IP or what LiveKit's address resolves to.
# This server's own addresses are never relayed to.
COMPOSE_PROFILES=relay
TURN_RELAY_IP=
TURN_EXTERNAL_IP=$relay
TURN_URLS=turn:$host:3479?transport=udp,turn:$host:3479?transport=tcp
PLEXUS_MEDIA_ADDRESSES=
# 1: the relay may send to any public address a linked server announces (default: only its own connections' addresses).
PLEXUS_MEDIA_ANY_ADDRESS=0
# Calls hosted here for one linked server at once, and the longest one, in hours.
PLEXUS_CALLS_PER_LINK=4
PLEXUS_CALL_MAX_HOURS=8
# Calls in hub voice and streaming channels: people in one call of a hub hosted
# here, and hub call sessions over one link at once (each way).
MAX_HUB_CALL_MEMBERS=25
PLEXUS_HUB_CALL_SESSIONS_PER_LINK=32

# --- Secrets, made by setup.sh

DB_PASSWORD=$(openssl rand -hex 24)
DB_ROOT_PASSWORD=$(openssl rand -hex 24)
MONGO_PASSWORD=$(openssl rand -hex 24)
MONGO_ROOT_PASSWORD=$(openssl rand -hex 24)
LIVEKIT_API_KEY=API$(openssl rand -hex 6)
LIVEKIT_API_SECRET=$(openssl rand -hex 32)
TURN_SECRET=$(openssl rand -hex 32)
TURN_CLI_PASSWORD=$(openssl rand -hex 24)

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
# 1: a link's name may lead to a private address (only for servers on your own network).
PLEXUS_ALLOW_PRIVATE=0
# Plexus Hubs: hubs hosted here, members and servers per hosted hub, and MB of files per hosted hub.
MAX_HUBS_PER_SERVER=8
MAX_HUB_MEMBERS=5000
MAX_HUB_SERVERS=32
MAX_HUB_FILES_MB=10240

# Backups (synapsys-backup, synapsys-restore, synapsys-upgrade; read by them, not the server).
# BACKUP_PUBLIC_KEY seals every backup: synapsys-backup --new-key FILE makes the pair and adds it here; the
# secret key FILE and its passphrase open them and are kept away from this machine. BACKUP_DIR is where
# they go, BACKUP_KEEP how many are kept.
BACKUP_PUBLIC_KEY=
BACKUP_DIR=backups
BACKUP_KEEP=7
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
    chown -R "$uid:$gid" data/server data/turn .env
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
listed in .env, on the firewall and the router. The call relay is reached at
$relay (TURN_EXTERNAL_IP in .env).
EOF
