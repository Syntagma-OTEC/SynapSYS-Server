#!/usr/bin/env bash
# Backup, restore and upgrade of one SynapSYS server, run in its folder: a Docker setup (the folder with
# compose.yaml) or an unpacked release archive (the folder with SynapSYS-Server). synapsys-backup,
# synapsys-restore and synapsys-upgrade call it; the server binary seals and opens the backups.
set -euo pipefail
shopt -s inherit_errexit
umask 077
shopt -s nullglob dotglob

action=${1:-}
cmd=synapsys-$action
[ $# -gt 0 ] && shift

here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")

die() { echo "$cmd: $*" >&2; exit 1; }
say() { echo "$cmd: $*" >&2; }

# What a release archive carries besides the server's data: never backed up, swapped by an upgrade.
program_files=" SynapSYS-Server lib plugins licenses qt.conf BUNDLED.txt README.md SECURITY.md LICENSE ADDITIONAL_TERMS.md
    TRADEMARKS.md THIRD_PARTY_LICENSES.md env.example synapsys-ops.sh synapsys-backup synapsys-restore synapsys-upgrade "

envfile=.env

# The last value the settings file sets for $1, trimmed (a trailing \r too) and without surrounding double quotes.
setting() {
    [ -r "$envfile" ] || return 0
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$envfile" | tail -n 1 \
        | sed 's/[[:space:]]*$//; s/^"\(.*\)"$/\1/'
}

if [ -f compose.yaml ]; then
    kind=docker
    kp=data/server/
    project=$(sed -n 's/^name:[[:space:]]*//p' compose.yaml)
    image=$(sed -n 's/^[[:space:]]*image:[[:space:]]*\(synapsys-server:.*\)$/\1/p' compose.yaml | head -n 1)
    container=$(sed -n 's/^[[:space:]]*container_name:[[:space:]]*//p' compose.yaml | head -n 1)
elif [ -x SynapSYS-Server ]; then
    kind=tarball
    kp=
else
    die "run it in the server's folder: the one with compose.yaml (Docker) or SynapSYS-Server (a release archive)."
fi

# Read once the folder's settings are known (a restore reads them from the backup's .env).
read_settings() {
    keyfile=$(setting SERVER_KEY_FILE)
    keyfile=${keyfile:-server.key}
    identity=$(setting SERVER_IDENTITY_FILE)
    identity=${identity:-server.identity}
    case $keyfile$identity in
        */*) die "SERVER_KEY_FILE and SERVER_IDENTITY_FILE must name files in the server's folder for these scripts." ;;
    esac
    log=$(setting LOG_FILE)
    port=$(setting PORT)
    port=${port:-1644}
    address=$(setting BIND_ADDRESS)
    address=${address:-127.0.0.1}
    if [ "$kind" = docker ]; then
        users_db=synapsys
        messages_db=synapsys
    else
        users_db=$(setting USR_DB_NAME)
        users_db=${users_db:-synapsys}
        messages_db=$(setting MSG_DB_NAME)
        messages_db=${messages_db:-synapsys}
    fi
}

work=
swapped=no
migrated=no
cleanup() {
    # A failure after the swap puts the old program back, and the databases too once the new one may have migrated
    # them; the sealed backup stays either way. Run apart, so the plain work folder goes even if putting back fails.
    set +e
    if [ "$swapped" = yes ] && [ "$migrated" = yes ]; then (set -e; rollback)
    elif [ "$swapped" = yes ]; then (set -e; swap_back); fi
    if [ -n "$work" ]; then rm -rf "$work"; fi
}
trap cleanup EXIT

# One of these at a time in a folder, and a work folder beside the data it copies (plain dumps: removed on exit, and
# those of a killed run by the next one).
begin() {
    exec 9>.synapsys-ops.lock
    flock -n 9 || die "another backup, restore or upgrade is running in this folder."
    rm -rf .synapsys-work.*
    work=$(mktemp -d "$PWD/.synapsys-work.XXXXXX")
}

# Runs a server binary for sealing, opening and keys: the one beside these scripts (a new release's, unpacked anywhere,
# serves an install from before them), else this folder's; in Docker the image, with no network and only the work
# folder (and $mounts) mounted.
mounts=()
server_bin() {
    if [ "$kind" = tarball ]; then
        if [ -x "$here/SynapSYS-Server" ]; then "$here/SynapSYS-Server" "$@"; else ./SynapSYS-Server "$@"; fi
        return
    fi
    docker image inspect "$image" >/dev/null 2>&1 \
        || die "the image $image is not here: docker load it from the release archive, or build it (README.md)."
    local io=(-i) volumes=() dir
    case $1 in --open-backup|--backup-keys) if [ -t 0 ]; then io=(-it); fi ;; esac
    for dir in "$work" "${mounts[@]}"; do volumes+=(-v "$dir:$dir"); done
    docker run --rm "${io[@]}" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user "$(id -u):$(id -g)" "${volumes[@]}" --entrypoint /opt/synapsys/SynapSYS-Server "$image" "$@"
}

# Runs a database tool against this server's databases: mariadb, mariadb-dump, mongodump or mongorestore.
# Passwords travel in a private file, never on a command line or in the environment.
db_tool() {
    local tool=$1
    shift
    case $kind:$tool in
        docker:mariadb*)
            in_container mariadb '[client]\nuser=root\npassword="%s"\n' MARIADB_ROOT_PASSWORD --defaults-extra-file "$tool" "$@" ;;
        docker:mongo*)
            in_container mongodb 'password: %s\n' MONGO_INITDB_ROOT_PASSWORD --config "$tool" \
                --username root --authenticationDatabase admin --quiet "$@" ;;
        tarball:mariadb*)
            local host client=$tool
            host=$(setting USR_DB_HOST)
            command -v "$client" >/dev/null || client=${tool/mariadb-dump/mysqldump}
            command -v "$client" >/dev/null || client=${client/mariadb/mysql}
            command -v "$client" >/dev/null || die "$tool (or its MySQL name) is needed and was not found."
            printf '[client]\nhost=%s\nport=%s\nuser=%s\npassword="%s"\n' "${host:-127.0.0.1}" \
                "$(setting USR_DB_PORT | grep . || echo 3306)" "$(setting USR_DB_USER)" \
                "$(setting USR_DB_PASS | sed 's/[\\"]/\\&/g')" > "$work/my.cnf"
            "$client" --defaults-extra-file="$work/my.cnf" "$@" ;;
        tarball:mongo*)
            command -v "$tool" >/dev/null || die "$tool is needed (MongoDB Database Tools) and was not found."
            local uri
            uri=$(setting MSG_DB_HOST)
            printf "uri: '%s'\n" "$(printf '%s' "${uri:-mongodb://localhost:27017}" | sed "s/'/''/g")" > "$work/mongo.yaml"
            "$tool" --config "$work/mongo.yaml" --quiet "$@" ;;
    esac
}

# Runs TOOL in the compose SERVICE with the root password from the container's variable SECRET written by FORMAT into
# a private file there, handed over as OPTION=FILE: in_container SERVICE FORMAT SECRET OPTION TOOL ARGS...
in_container() {
    local service=$1
    shift
    docker compose exec -T "$service" sh -c 'f=/tmp/.tool.$$
        (umask 077; eval "p=\${$2}"; printf "$1" "$p" > "$f")
        o=$3 t=$4; shift 4
        "$t" "$o=$f" "$@"; s=$?; rm -f "$f"; exit $s' sh "$@"
}

# A binary from before these options would start a server instead: asked with nothing to read, it stops at once.
check_binary() {
    [ "$(server_bin --schema-check 0 '' </dev/null 2>/dev/null | tr -d '\r')" = fits ] \
        || die "the server program here is older than these scripts: run them from a newer release (synapsys-upgrade)."
}

# Dies unless the program that runs in this folder opens the backup's databases; that program holds the rule.
schema_fits() {
    local run=server_bin why
    if [ "$kind" = tarball ]; then run=./SynapSYS-Server; fi
    why=$("$run" --schema-check "$(manifest schema)" "$(manifest baseline)" </dev/null 2>&1 | tr -d '\r' || true)
    case $why in
        fits) ;;
        "this database"*) die "$why" ;;
        *) die "the server program in this folder is older than these scripts: install their release first." ;;
    esac
}

databases_up() {
    if [ "$kind" = docker ]; then docker compose up -d --wait mariadb mongodb >/dev/null; fi
}

# The values that arm the server's Apoptosis Codes (ApoptosisSwitch.h).
key_files_excluded() {
    case $(setting SYNAPSYS_APOPTOSIS) in on|1|true) return 0 ;; esac
    return 1
}

# True for a path the backup leaves out: what is made again, sent away or never kept, and the key files when $keys=no.
left_out() {
    local rel
    case $1 in
        "$kp"*) rel=${1#"$kp"} ;;
        *) return 1 ;;
    esac
    case $rel in
        exports/*|console-secrets.txt|integrity.anchor|integrity.journal*) return 0 ;;
    esac
    if [ -n "$log" ]; then
        case $rel in "$log"|"$log".*) return 0 ;; esac
    fi
    if [ "$kind" = docker ] && [ "$rel" = .env ]; then return 0; fi
    if [ "$keys" = no ] && { [ "$rel" = "$keyfile" ] || [ "$rel" = "$identity" ]; }; then return 0; fi
    return 1
}

# The physical path of $1, also when its last parts do not exist yet.
physical() {
    if [ -d "$1" ]; then (cd "$1" && pwd -P); return; fi
    echo "$(physical "$(dirname "$1")" | sed 's,/$,,')/$(basename "$1")"
}

# BACKUP_DIR as a path from this folder, however it is spelled; empty when it lies outside.
backups_here() {
    local dir top
    dir=$(setting BACKUP_DIR)
    dir=${dir:-backups}
    top=$(pwd -P)
    case $(basename "$dir") in
        .|..) dir=$(physical "$dir") ;;
        *) dir=$(physical "$(dirname "$dir")" | sed 's,/$,,')/$(basename "$dir") ;;
    esac
    [ "$dir" != "$top" ] || die "BACKUP_DIR must be a folder of its own, not the server's folder."
    case $dir in "$top"/*) echo "${dir#"$top"/}" ;; esac
}

# True for a top-level name in a release archive install that is never data: the program and these scripts' files.
not_data() {
    case $program_files in *" $1 "*) return 0 ;; esac
    case $1 in .synapsys-work.*|.synapsys-ops.lock|.env.before-restore) return 0 ;; esac
    return 1
}

# The server's data files as they are in the folder now, NUL-separated: what a backup holds and a restore replaces.
# Regular files only, never what lies in BACKUP_DIR (nor in $own_backups, the folder's own one during a restore).
own_backups=
data_files() {
    local roots=() entry path inside
    inside=$(backups_here)
    if [ "$kind" = docker ]; then
        for entry in .env data; do
            if [ -e "$entry" ]; then roots+=("$entry"); fi
        done
    else
        for entry in *; do
            not_data "$entry" || roots+=("$entry")
        done
    fi
    [ ${#roots[@]} -gt 0 ] || return 0
    find "${roots[@]}" -type f -print0 | while IFS= read -r -d '' path; do
        case $path in "$inside"/*|"$own_backups"/*) continue ;; esac
        left_out "$path" || printf '%s\0' "$path"
    done
}

# Dies unless files.tar holds only what a backup of this kind can hold; anything else marks a forged backup.
check_members() {
    local tar=$work/x/files.tar inside member
    inside=$(backups_here)
    tar -tvPf "$tar" > "$work/long"
    tar -tPf "$tar" > "$work/names"
    [ "$(wc -l < "$work/long")" = "$(wc -l < "$work/names")" ] && ! grep -q -v '^[-d]' "$work/long" \
        || die "the backup holds links or special files, which no real backup holds: refused."
    while IFS= read -r member; do
        member_fits "$member" "$inside" || die "the backup holds $member, which no real backup holds: refused."
    done < "$work/names"
}

# True for a member path a backup can hold: relative, no . or .., not in BACKUP_DIR (from this folder: $2), not the
# program's (Docker: .env and data/ only).
member_fits() {
    case $1 in /*|.|..|./*|../*|*/.|*/..|*/./*|*/../*) return 1 ;; esac
    case ${1%/} in "$2"|"$2"/*) return 1 ;; esac
    if [ "$kind" = docker ]; then
        case $1 in .env|data|data/*) return 0 ;; esac
        return 1
    fi
    ! not_data "${1%%/*}"
}

# The plain backup in $work/x: what it is, both databases and the data files.
make_archive() {
    local x=$work/x row schema baseline
    mkdir "$x"
    databases_up
    row=$(db_tool mariadb -N -B -e \
        "SELECT COALESCE(MAX(version), 0), COALESCE(MAX(IF(version = 1, name, NULL)), '') FROM schema_version" "$users_db")
    schema=${row%%$'\t'*} baseline=${row#*$'\t'}
    db_tool mariadb-dump --single-transaction --quick --hex-blob --no-tablespaces "$users_db" > "$x/users.sql"
    db_tool mongodump --archive --db "$messages_db" > "$x/messages.archive"
    data_files | tar --null -T - --numeric-owner -cf "$x/files.tar"
    printf 'format=1\nkind=%s\nschema=%s\nbaseline=%s\nmade=%s\nkeys=%s\nusers=%s\nmessages=%s\n' \
        "$kind" "$schema" "$baseline" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$keys" "$users_db" "$messages_db" > "$x/MANIFEST"
}

manifest() {
    sed -n "s/^$1=//p" "$work/x/MANIFEST"
}

# Seals $work/x into BACKUP_DIR and keeps the newest BACKUP_KEEP; prints the file it wrote.
seal_archive() {
    local key dir keep name old
    key=$(setting BACKUP_PUBLIC_KEY)
    dir=$(setting BACKUP_DIR)
    dir=${dir:-backups}
    keep=$(setting BACKUP_KEEP)
    keep=${keep:-7}
    [[ $keep =~ ^[1-9][0-9]*$ ]] || die "BACKUP_KEEP must be a number above 0."
    mkdir -p "$dir"
    name=$dir/synapsys-$(date -u +%Y%m%d-%H%M%S).backup
    tar -C "$work/x" -czf - . | server_bin --seal-backup "$key" > "$name.part"
    mv "$name.part" "$name"
    rm -f "$dir"/synapsys-*.backup.part
    ls -1 "$dir" | { grep -E '^synapsys-[0-9]{8}-[0-9]{6}\.backup$' || true; } | sort -r | tail -n +$((keep + 1)) | while read -r old; do
        rm -f "$dir/$old"
    done
    echo "$name"
}

need_public_key() {
    [[ $(setting BACKUP_PUBLIC_KEY) =~ ^[0-9a-fA-F]{64}$ ]] \
        || die "BACKUP_PUBLIC_KEY in .env is not set: make a key pair first with synapsys-backup --new-key FILE."
}

# --- Removing what is there and putting the archive in $work/x in its place.

empty_databases() {
    if [ "$kind" = docker ]; then
        if [ -f .env ]; then docker compose down -v --remove-orphans >/dev/null 2>&1 || true; fi
        local volume
        for volume in $(docker volume ls -q --filter "label=com.docker.compose.project=$project"); do
            docker volume rm "$volume" >/dev/null || die "the volume $volume is in use: stop what uses it first."
        done
        return
    fi
    local tables
    tables=$(db_tool mariadb -N -B -e "SELECT CONCAT('\`', table_name, '\`') FROM information_schema.tables
                                        WHERE table_schema = DATABASE()" "$users_db" | paste -sd, -)
    if [ -n "$tables" ]; then
        db_tool mariadb -e "SET FOREIGN_KEY_CHECKS = 0; DROP TABLE $tables;" "$users_db"
    fi
}

# Puts the archive in place: data files (the folder's own key files kept when the archive has none), then the databases.
load_archive() {
    local x=$work/x from_messages rename=() sandbox=()
    keys=$(manifest keys)
    if [ "$keys" = no ] && [ -n "${keys_dir:-}" ]; then
        cp -p "$keys_dir/$keyfile" "$keys_dir/$identity" "$work/" || die "--keys: $keys_dir must hold $keyfile and $identity."
    fi

    empty_databases
    if [ -f .env ] && ! tar -xOf "$x/files.tar" .env | cmp -s - .env; then cp -p .env .env.before-restore; fi
    data_files | xargs -0 -r rm -f
    tar --numeric-owner -xpf "$x/files.tar"
    if [ "$keys" = no ] && [ -n "${keys_dir:-}" ]; then
        cp -p "$work/$keyfile" "$work/$identity" "${kp:-./}"
    fi

    # Restored databases differ from what the anchor last pinned: the next start pins them as they stand.
    rm -f "${kp}integrity.anchor" "${kp}integrity.journal" "${kp}integrity.journal.settling"

    databases_up
    # Statements only: no client commands such as \! (a shell), and the sandbox too where the client has it.
    case $(db_tool mariadb --help 2>/dev/null || true) in *--sandbox*) sandbox=(--sandbox) ;; esac
    db_tool mariadb --binary-mode "${sandbox[@]}" "$users_db" < "$x/users.sql"
    from_messages=$(manifest messages)
    if [ "$from_messages" != "$messages_db" ]; then
        rename=(--nsFrom "$from_messages.*" --nsTo "$messages_db.*")
    fi
    db_tool mongorestore --archive --drop --nsInclude "$from_messages.*" "${rename[@]}" < "$x/messages.archive"
}

server_running() {
    if [ "$kind" = docker ]; then
        [ -n "$(docker compose ps -q --status running server 2>/dev/null)" ]
        return
    fi
    local exe
    for exe in /proc/[0-9]*/exe; do
        case $(readlink "$exe" 2>/dev/null) in "$PWD/SynapSYS-Server"*) return 0 ;; esac
    done
    (exec 3<>"/dev/tcp/$address/$port") 2>/dev/null
}

stop_server() {
    if ! server_running; then return; fi
    if [ "$kind" = docker ]; then
        docker compose stop server >/dev/null
    else
        die "the server is running from this folder: stop it first (the way you run it, e.g. systemctl stop)."
    fi
}

how_to_start() {
    if [ "$kind" = docker ]; then
        say "start it: docker compose up -d, then docker attach $container and type the passphrase (Ctrl-P Ctrl-Q leaves)."
    else
        say "start it the way you always do; it asks for the passphrase."
    fi
}

# --- synapsys-backup

backup_main() {
    keys=yes
    case ${1:-} in
        --with-keys) shift ;;
        --new-key) new_key "${2:-}"; return ;;
        -h|--help) usage_backup; return ;;
        "") key_files_excluded && keys=no ;;
        *) usage_backup >&2; exit 2 ;;
    esac
    read_settings
    need_public_key
    check_binary
    begin
    make_archive
    seal_archive
}

usage_backup() {
    cat <<EOF
Usage: $cmd [--with-keys]      seal a backup into BACKUP_DIR (default backups), keep BACKUP_KEEP (default 7)
       $cmd --new-key FILE     make the key pair: the secret into FILE, BACKUP_PUBLIC_KEY into .env
Run in the server's folder. With SYNAPSYS_APOPTOSIS=on the key files stay out unless --with-keys.
EOF
}

new_key() {
    local file=$1 pub
    [ -n "$file" ] || die "--new-key needs the file to write the secret key to."
    [ ! -e "$file" ] || die "$file exists; a new key pair never replaces one."
    mounts=("$(cd "$(dirname "$file")" && pwd)") || die "the folder of $file is not there."
    file=${mounts[0]}/${file##*/}
    check_binary
    begin
    server_bin --backup-keys "$file" | tee "$work/pub"
    pub=$(sed -n 's/^BACKUP_PUBLIC_KEY=//p' "$work/pub" | tr -d '\r')
    [ ${#pub} = 64 ] || { rm -f "$file"; die "no key was made."; }
    if [ -n "$(setting BACKUP_PUBLIC_KEY)" ]; then
        say "BACKUP_PUBLIC_KEY is set in .env already; replace it by hand with the line above to use the new pair."
    elif grep -q '^[[:space:]]*BACKUP_PUBLIC_KEY[[:space:]]*=' .env; then
        # Written back into the same file: Docker mounts it, and it keeps its owner and mode.
        sed "s/^[[:space:]]*BACKUP_PUBLIC_KEY[[:space:]]*=.*/BACKUP_PUBLIC_KEY=$pub/" .env > "$work/env"
        cat "$work/env" > .env
        say "BACKUP_PUBLIC_KEY set in .env."
    else
        printf 'BACKUP_PUBLIC_KEY=%s\n' "$pub" >> .env
        say "BACKUP_PUBLIC_KEY added to .env."
    fi
    say "keep $file and its passphrase away from this machine: they open every backup."
}

# --- synapsys-restore

restore_main() {
    local force=no backup secret
    keys_dir=
    while [ $# -gt 0 ]; do
        case $1 in
            --force) force=yes ;;
            --keys) keys_dir=$(cd "${2:?--keys needs a folder}" && pwd); shift ;;
            -h|--help) usage_restore; return ;;
            -*) usage_restore >&2; exit 2 ;;
            *) break ;;
        esac
        shift
    done
    [ $# = 2 ] || { usage_restore >&2; exit 2; }
    backup=$(realpath "$1")
    secret=$(realpath "$2")
    [ -r "$backup" ] && [ -r "$secret" ] || die "cannot read $1 or $2."

    check_binary
    begin
    cp "$secret" "$work/secret.key"
    mounts=("$(dirname "$backup")")
    server_bin --open-backup "$work/secret.key" "$backup" "$work/backup.tar.gz" || die "the backup did not open."
    mkdir "$work/x"
    tar -C "$work/x" -xzf "$work/backup.tar.gz"
    rm -f "$work/backup.tar.gz"
    [ "$(manifest format)" = 1 ] || die "this backup is of a format this script does not know."
    [ "$(manifest kind)" = "$kind" ] || die "this backup was made from a $(manifest kind) install; restore it into one."

    # Checked against this folder's settings before anything is taken from it. The backup's settings are the server's
    # from now on; the folder's own backups stay whatever the backup's name.
    own_backups=$(backups_here)
    check_members
    tar -C "$work" -xf "$work/x/files.tar" .env
    envfile=$work/.env
    read_settings
    schema_fits

    if [ "$(manifest keys)" = no ] && [ -z "$keys_dir" ] && [ ! -f "$kp$keyfile" ]; then
        die "the backup holds no key files: give the folder with $keyfile and $identity as --keys."
    fi
    if [ "$force" = no ] && holds_data; then
        die "this server holds data already; --force replaces it with the backup."
    fi

    stop_server
    load_archive
    envfile=.env
    say "restored the backup made $(manifest made)."
    how_to_start
}

holds_data() {
    if [ -f "$kp$keyfile" ]; then return 0; fi
    if [ "$kind" = docker ]; then
        [ -f .env ] || [ -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$project")" ]
        return
    fi
    [ -n "$(db_tool mariadb -N -B -e 'SHOW TABLES' "$users_db" 2>/dev/null)" ]
}

usage_restore() {
    cat <<EOF
Usage: $cmd [--force] [--keys FOLDER] BACKUP SECRET-KEY-FILE
Run in the server's folder, the server stopped. Asks for the backup key's passphrase.
--force replaces a server that holds data. --keys gives the key files when the backup was made without them.
EOF
}

# --- synapsys-upgrade

upgrade_main() {
    case ${1:-} in
        "") usage_upgrade >&2; exit 2 ;;
        -h|--help) usage_upgrade; return ;;
    esac
    local release=$1 answer name
    if [ "$release" != --build ]; then release=$(realpath "$1"); [ -r "$release" ] || die "cannot read $1."; fi
    [ -t 0 ] || die "run it in a terminal: the new server asks for its passphrase there."
    read_settings
    need_public_key
    keys=yes
    if key_files_excluded; then keys=no; fi

    begin
    stop_server
    make_archive
    swap_in "$release"
    check_binary
    schema_fits
    # Sealed by the new program, so an install from before these scripts gets its first backup too.
    name=$(seal_archive)
    say "sealed the backup $name."

    say "the new server starts here: type its passphrase. Once it takes connections it is stopped again."
    # Ctrl-C stops the new server, not this script, which then asks what to do.
    trap : INT
    migrated=yes
    until trial; do
        if [ ! -f "$kp$keyfile" ]; then
            swapped=no
            migrated=no
            rm -rf "$work"
            die "the server stopped."
        fi
        printf 'The new server stopped before it took connections. Start it again (s) or roll back (r)? [s/r] ' >&2
        read -r answer </dev/tty
        case $answer in
            r*|R*) rollback; exit 1 ;;
        esac
    done
    swapped=no
    migrated=no

    if [ "$kind" = docker ]; then docker image rm "${image%:*}:before-upgrade" >/dev/null; fi
    say "upgraded."
    how_to_start
}

usage_upgrade() {
    cat <<EOF
Usage: $cmd RELEASE          Docker: the release's docker archive (or its synapsys-server.image.tar);
                             a release archive install: the new release archive
       $cmd --build          Docker from the source: build the image from this tree (git pull first)
Run in the server's folder. Backs up, swaps the program, starts the new one here for its passphrase and its
migrations, and rolls the program and the databases back if it does not come up.
EOF
}

swap_in() {
    local top
    if [ "$kind" = docker ]; then
        local old
        old=$(docker inspect -f '{{.Image}}' "$container" 2>/dev/null | tr -d '\n' || true)
        [ -n "$old" ] || old=$(docker image inspect -f '{{.Id}}' "$image")
        docker tag "$old" "${image%:*}:before-upgrade"
        swapped=yes
        case $1 in
            --build) docker compose build server ;;
            *.image.tar) docker load -i "$1" ;;
            *) unpack "$1" synapsys-server.image.tar
               docker load -i "$top/synapsys-server.image.tar"
               rm "$top/synapsys-server.image.tar"
               swap_files ;;
        esac
        if [ "$(docker image inspect -f '{{.Id}}' "$image")" = "$old" ]; then
            die "that is the image this server runs already."
        fi
        return
    fi
    unpack "$1" SynapSYS-Server
    swapped=yes
    swap_files
}

# Unpacks a release archive into the work folder; $top becomes its one folder, which must hold $2.
unpack() {
    local all
    mkdir "$work/new"
    tar -C "$work/new" -xzf "$1"
    all=("$work"/new/*)
    [ ${#all[@]} = 1 ] && [ -e "${all[0]}/$2" ] || die "$1 is not a server release archive."
    top=${all[0]}
}

# Moves the release's files in and the ones they replace aside, noting each for swap_back; assets stay as they are.
swap_files() {
    local entry name
    mkdir "$work/old"
    : > "$work/swapped"
    for entry in "$top"/*; do
        name=${entry##*/}
        if [ "$name" = assets ] && [ -e assets ]; then continue; fi
        if [ -e "$name" ]; then mv "$name" "$work/old/"; fi
        mv "$entry" .
        echo "$name" >> "$work/swapped"
    done
}

swap_back() {
    if [ "$kind" = docker ]; then
        docker tag "${image%:*}:before-upgrade" "$image"
        docker image rm "${image%:*}:before-upgrade" >/dev/null
    fi
    [ -f "$work/swapped" ] || return 0
    local name
    while read -r name; do
        rm -rf "./$name"
        if [ -e "$work/old/$name" ]; then mv "$work/old/$name" .; fi
    done < "$work/swapped"
}

# Starts the new server in the foreground; true once it took connections (then it is stopped), false if it ended.
trial() {
    rm -f "$work/ready" "$work/pid"
    probe &
    local prober=$!
    if [ "$kind" = docker ]; then
        docker compose run --rm --name "$project-upgrade" server || true
    else
        bash -c 'echo $$ > "$1"; exec ./SynapSYS-Server' _ "$work/pid" || true
    fi
    kill "$prober" 2>/dev/null || true
    wait "$prober" 2>/dev/null || true
    stty sane 2>/dev/null || true
    tput rmcup 2>/dev/null || true
    [ -f "$work/ready" ]
}

trial_running() {
    if [ "$kind" = docker ]; then
        [ "$(docker inspect -f '{{.State.Running}}' "$project-upgrade" 2>/dev/null)" = true ]
    else
        [ -f "$work/pid" ] && kill -0 "$(cat "$work/pid")" 2>/dev/null
    fi
}

# A server that took a connection closes it once the handshake timeout passes and runs on; one still starting leaves
# it waiting; one that gave up closes it as it exits.
probe() {
    trap - EXIT
    local wait
    wait=$(setting HANDSHAKE_TIMEOUT_SECS)
    wait=$(( ${wait:-5} + 15 ))
    while sleep 3; do
        trial_running || continue
        if timeout "$wait" bash -c 'exec 3<>"/dev/tcp/$1/$2" && cat <&3 >/dev/null' _ "$address" "$port" 2>/dev/null \
            && sleep 5 && trial_running; then
            touch "$work/ready"
            if [ "$kind" = docker ]; then
                docker stop "$project-upgrade" >/dev/null
            else
                kill "$(cat "$work/pid")"
            fi
            return
        fi
    done
}

rollback() {
    say "rolling back: the program, the databases and the data files as they were before."
    swapped=no
    migrated=no
    swap_back
    if [ "$kind" = docker ]; then docker compose rm -fs server >/dev/null 2>&1 || true; fi
    load_archive
    say "rolled back."
    how_to_start
}

case $action in
    backup) backup_main "$@" ;;
    restore) restore_main "$@" ;;
    upgrade) upgrade_main "$@" ;;
    *) die "use synapsys-backup, synapsys-restore or synapsys-upgrade." ;;
esac
