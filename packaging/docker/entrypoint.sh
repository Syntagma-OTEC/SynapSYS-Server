#!/bin/sh
# Starts SynapSYS-Server in its working directory, /data unless told otherwise.
#
# Under compose.yaml, the operator's settings are mounted at /config/synapsys.env.
# They become the server's .env at every start: the server's own settings as
# written, minus the ones only the containers need, plus how this server
# reaches the databases, LiveKit and coturn beside it. Without that file, the
# .env there is used as it is, as in a plain install.

set -eu
umask 077

conf=/config/synapsys.env

# The last value a line sets for $1, without surrounding double quotes.
setting() {
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$conf" | tail -n 1 | sed 's/^"\(.*\)"$/\1/'
}

need() {
    value=$(setting "$1")
    if [ -z "$value" ]; then
        echo "FATAL: $1 is not set in the settings file; run setup.sh first." >&2
        exit 1
    fi
    printf '%s' "$value"
}

if [ -r "$conf" ]; then
    db_pass=$(need DB_PASSWORD)
    mongo_pass=$(need MONGO_PASSWORD)
    mariadb_port=$(setting MARIADB_PORT)
    mongo_port=$(setting MONGO_PORT)
    livekit_port=$(setting LIVEKIT_PORT)
    livekit_url=$(setting LIVEKIT_URL)
    livekit_node_ip=$(setting LIVEKIT_NODE_IP)
    turn_cli_port=$(setting TURN_CLI_PORT)

    if [ -z "$livekit_url" ]; then
        livekit_url="wss://$(need PUBLIC_HOST):$(need LIVEKIT_TLS_PORT)"
    fi

    # Only the containers need these, and the root passwords nobody does.
    only_compose='SYNAPSYS_UID|SYNAPSYS_GID|PUBLIC_HOST|DB_PASSWORD|DB_ROOT_PASSWORD|MONGO_PASSWORD|MONGO_ROOT_PASSWORD|MARIADB_PORT|MONGO_PORT|LIVEKIT_PORT|LIVEKIT_TLS_PORT|LIVEKIT_RTC_TCP_PORT|LIVEKIT_RTC_UDP_PORT|LIVEKIT_TURN_UDP_PORT|LIVEKIT_USE_EXTERNAL_IP|LIVEKIT_NODE_IP|LIVEKIT_URL|TURN_PORT|TURN_RELAY_IP|TURN_EXTERNAL_IP|TURN_MIN_PORT|TURN_MAX_PORT|TURN_TOTAL_QUOTA|TURN_CLI_PORT|TURN_DB|TURN_CLI|BACKUP_PUBLIC_KEY|BACKUP_DIR|BACKUP_KEEP'

    {
        grep -Ev "^[[:space:]]*($only_compose)[[:space:]]*=" "$conf" || true
        echo
        echo "# Written by the container at every start, from /config/synapsys.env; edits here are lost."
        echo "USR_DB_HOST=127.0.0.1"
        echo "USR_DB_PORT=${mariadb_port:-13306}"
        echo "USR_DB_USER=synapsys"
        echo "USR_DB_PASS=$db_pass"
        echo "USR_DB_NAME=synapsys"
        echo "MSG_DB_HOST=mongodb://synapsys:$mongo_pass@127.0.0.1:${mongo_port:-27018}/?authSource=synapsys"
        echo "MSG_DB_NAME=synapsys"
        echo "LIVEKIT_URL=$livekit_url"
        echo "LIVEKIT_API_URL=http://127.0.0.1:${livekit_port:-7880}"
        if [ -n "$livekit_node_ip" ]; then echo "LIVEKIT_NODE_IP=$livekit_node_ip"; fi
        if [ -n "$(setting TURN_SECRET)" ]; then
            echo "TURN_DB=/turn/turndb"
            echo "TURN_CLI=127.0.0.1:${turn_cli_port:-5766}"
            # This machine's addresses, which the relay's allowlist never holds.
            echo "PUBLIC_HOST=$(setting PUBLIC_HOST)"
            if [ -n "$(setting TURN_RELAY_IP)" ]; then echo "TURN_RELAY_IP=$(setting TURN_RELAY_IP)"; fi
            if [ -n "$(setting TURN_EXTERNAL_IP)" ]; then echo "TURN_EXTERNAL_IP=$(setting TURN_EXTERNAL_IP)"; fi
        fi
    } > .env.new
    mv -f .env.new .env

    # The relay's allowlist is written to data/turn, which must be this user's (setup.sh fixes an older install).
    if [ -n "$(setting TURN_SECRET)" ] && [ ! -w /turn ]; then
        echo "WARNING: data/turn is not writable by user $(id -u); calls hosted on linked servers have no relay. Run ./setup.sh again as root." >&2
    fi
fi

# The server's icon and the default avatar, read from assets/ beside the .env;
# copied once, so they can be replaced here.
if [ ! -e assets ]; then
    cp -R /opt/synapsys/assets assets
fi

exec /opt/synapsys/SynapSYS-Server "$@"
