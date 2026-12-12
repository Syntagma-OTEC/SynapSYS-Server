# The server on Windows

The server does not run on Windows itself. It runs in **WSL2**, Windows' own Linux virtual machine, as it runs on any
Debian machine: with Docker ([packaging/docker](../packaging/docker/README.md)) or from the glibc tarball. This guide
covers what is different there: reaching the server from other machines, starting it with Windows, and where its
files live. [packaging/windows](../packaging/windows) holds the Windows side.

## What works where

| | Windows 11 (22H2 or newer) | Windows 10 (21H2 or newer) |
|---|---|---|
| Networking | mirrored: the server has the PC's own addresses | NAT: the PC forwards the server's TCP ports |
| Chat, files, everything but calls | yes | yes |
| Voice and streaming calls | yes, as on Linux | yes: over UDP where the server's own packets open the way, else over TCP (a little more delay on a poor connection) |
| Calls with people on linked servers | yes | no: the relay needs UDP from outside |

Windows 11 can use NAT too; mirrored is simpler and needs no forwarding.

You need a 64-bit PC with virtualization switched on in its firmware (Task Manager › Performance › CPU shows
"Virtualization: Enabled"), an administrator account, and 8 GB of memory or more: the server, its two databases and
LiveKit take about 3 GB under load.

## 1. WSL and a distro

In an administrator PowerShell:

```powershell
wsl --install -d Debian
```

Restart when asked; Debian then asks for a user name and password (its own, not your Windows one). Ubuntu works the
same. Check that it is WSL 2: `wsl -l -v`.

Copy the two samples from `packaging/windows`:

- `wslconfig.sample` to `%UserProfile%\.wslconfig`: how much memory WSL may take, and mirrored networking. On
  Windows 10 leave out `networkingMode` and the `[experimental]` section. WSL names any key it does not know when it
  starts.
- `wsl.conf.sample` to `/etc/wsl.conf` in Debian (`sudo cp`): starts systemd, so Docker or the server's unit start
  with the distro.

Then `wsl --shutdown`, and open Debian again.

**Keep the server's files in Debian**, in your home folder there, never under `/mnt/c`: the Windows drives are slow
from WSL and cannot keep `server.key` and `.env` private. `setup.sh` refuses to run there. From Windows, Debian's files
are under `\\wsl$\Debian`.

## 2. The server

### With Docker

Install Docker Engine in Debian, not Docker Desktop on Windows: follow Docker's guide for Debian, then
`sudo usermod -aG docker $USER` and open Debian again. From there it is the [Docker setup](../packaging/docker/README.md)
unchanged. When `setup.sh` asks for the address, give the one clients reach the **PC** by: its LAN address for a
local test, or its public address or host name. LiveKit announces the public address it looks up itself; for a
server only on the local network set, in `.env`, `LIVEKIT_USE_EXTERNAL_IP=false` and `LIVEKIT_NODE_IP` to the PC's
LAN address (on Windows 10 the distro's own address is one nobody outside the PC can reach).

### From the tarball

As in the [README](../README.md#first-run), on Debian: MariaDB and MongoDB from Debian's and MongoDB's packages, the
glibc tarball in `/opt/synapsys`, LiveKit as in [Voice and streaming calls](../README.md#voice-and-streaming-calls).
WSL has no virtual terminals for the server's console, so its unit runs it in tmux (`sudo apt install tmux`), where
you type the passphrase:

```ini
[Unit]
Description=SynapSYS server
After=network-online.target mariadb.service mongod.service
Wants=network-online.target

[Service]
Type=forking
User=synapsys
Group=synapsys
WorkingDirectory=/opt/synapsys
Environment=SHELL=/bin/sh
ExecStart=/usr/bin/tmux new-session -d -s synapsys /opt/synapsys/SynapSYS-Server
ExecStop=/usr/bin/tmux kill-session -t synapsys
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

tmux starts the server through a shell, and the `synapsys` user's own is `nologin`: hence `SHELL`. Save it as
`/etc/systemd/system/synapsys.service`, then `sudo systemctl enable --now synapsys`. The console:
`sudo -u synapsys tmux attach -t synapsys`; `Ctrl-B D` leaves it with the server running.

## 3. The Windows side

`packaging/windows/synapsys-wsl.ps1` does the rest, in an administrator PowerShell, from the folder it is in (the
logon task runs a copy of its own, see `autostart`). Pass your distro and the server's `.env` (its path in Debian) so
it uses your ports:

```powershell
$s = '-Distro Debian -EnvFile /home/me/synapsys/.env'
powershell -ExecutionPolicy Bypass -File .\synapsys-wsl.ps1 firewall $s.Split()
powershell -ExecutionPolicy Bypass -File .\synapsys-wsl.ps1 autostart $s.Split()
powershell -ExecutionPolicy Bypass -File .\synapsys-wsl.ps1 run $s.Split()
```

- `firewall` opens the server's ports in Windows' firewall (and, on Windows 11, in the Hyper-V firewall WSL is
  behind). Open the same ports on the router for clients from outside.
- `autostart` copies the script to `Program Files\SynapSYS Server`, where only administrators can change it, and
  adds a task that runs that copy. When you log on and when the PC wakes from sleep, the task starts Debian and keeps
  it running, sets its clock again (it can be minutes off after sleep, which breaks TLS and sign-ins), and on Windows
  10 forwards the ports anew. After you replace the script, run `autostart` again to update the copy.
- `run` does now what the task does at logon. On Windows 10 it forwards the TCP ports to Debian, whose address
  changes at every start: `forward` alone does only that.
- `status` shows the mode, the rules, the task, the forwarding and which ports answer; `remove` takes it all out
  again.

WSL starts when you log on, not before: set Windows to log you on by itself if the PC should serve without anyone at
it.

## 4. After every start

The server waits for its passphrase. Open Debian (`wsl -d Debian`), then `docker attach synapsys` (Docker) or
`sudo -u synapsys tmux attach -t synapsys` (tarball), type it, and leave the console as said there. Closing the
Debian window leaves the server running.

## Backups, updates and removal

`synapsys-backup`, `synapsys-restore` and `synapsys-upgrade` work in Debian as on any Linux machine
([README](../README.md#operating-notes)). A backup may be copied to a Windows drive (`/mnt/c/...`): it is sealed.
`wsl --update` updates WSL itself; Debian updates with `sudo apt update && sudo apt upgrade`.

`synapsys-wsl.ps1 remove` takes out the firewall rules, the task, its copy of the script in `Program Files` and the
forwarding. `wsl --unregister Debian` deletes the distro **with the server's data and databases in it**: back up first.

## When something does not work

- `synapsys-wsl.ps1 status`: does each port answer on the PC itself?
- Clients on the LAN cannot connect, Windows 11: `wsl --version` must be 2.0 or newer for mirrored networking, and
  `.wslconfig` must be in your Windows user folder. Windows 10: run `forward` again.
- Calls do not connect on a local network only: see `LIVEKIT_USE_EXTERNAL_IP` and `LIVEKIT_NODE_IP` above.
- `wsl.exe` answers "Access is denied" from a script or task, Windows 10: install WSL from its package
  (`wsl --update`, or the `.msi` from WSL's release page); `synapsys-wsl.ps1` uses that package's own `wsl.exe`.
- Debian stops when no window is open: `instanceIdleTimeout=-1` is missing from `.wslconfig`, or the task did not
  run (Task Scheduler, "SynapSYS WSL").
