# Windows side of a SynapSYS server in WSL2 (docs/WINDOWS.md). Run in an administrator PowerShell:
#
#   .\synapsys-wsl.ps1 status    -Distro Debian -EnvFile /home/me/synapsys/.env
#   .\synapsys-wsl.ps1 firewall  -Distro Debian -EnvFile /home/me/synapsys/.env   inbound rules for the server's ports
#   .\synapsys-wsl.ps1 autostart -Distro Debian -EnvFile /home/me/synapsys/.env   start the distro at logon and on wake
#   .\synapsys-wsl.ps1 forward   -Distro Debian -EnvFile /home/me/synapsys/.env   NAT mode: send the TCP ports to the distro
#   .\synapsys-wsl.ps1 remove    -Distro Debian -EnvFile /home/me/synapsys/.env   takes out what the others set up
#
# The ports come from the server's .env in the distro (Docker setup or tarball); a key it lacks keeps the default
# below. In mirrored mode (Windows 11) the distro shares the host's addresses; in NAT mode (Windows 10) only TCP can
# be forwarded, so calls run over LiveKit's media port for TCP.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('status', 'firewall', 'autostart', 'forward', 'run', 'remove')]
    [string]$Action,
    [string]$Distro = 'Debian',
    [string]$EnvFile = ''
)
$ErrorActionPreference = 'Stop'
$Rule = 'SynapSYS'
$Task = 'SynapSYS WSL'
$WslCreator = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'
# The WSL package's own wsl.exe: Windows 10's built-in one is a stub that fails outside an interactive session.
$Wsl = Join-Path $env:ProgramFiles 'WSL\wsl.exe'
if (-not (Test-Path $Wsl)) { $Wsl = 'wsl.exe' }
# The copy the elevated task runs, where only administrators can change it.
$Installed = Join-Path $env:ProgramFiles 'SynapSYS Server\synapsys-wsl.ps1'

# Each port the server's side may listen on: .env key, default, protocol, whether NAT mode can forward it.
$Ports = @(
    @{ Key = 'PORT';                  Default = 1644; Protocol = 'TCP' },
    @{ Key = 'LIVEKIT_TLS_PORT';      Default = 7443; Protocol = 'TCP' },
    @{ Key = 'LIVEKIT_RTC_TCP_PORT';  Default = 7881; Protocol = 'TCP' },
    @{ Key = 'LIVEKIT_RTC_UDP_PORT';  Default = 7882; Protocol = 'UDP' },
    @{ Key = 'LIVEKIT_TURN_UDP_PORT'; Default = 3478; Protocol = 'UDP' },
    @{ Key = 'TURN_PORT';             Default = 3479; Protocol = 'TCP' },
    @{ Key = 'TURN_PORT';             Default = 3479; Protocol = 'UDP' }
)

function Invoke-Distro([string[]]$Command) {
    $out = & $Wsl -d $Distro -- @Command 2>$null
    if ($LASTEXITCODE -ne 0) { return '' }
    return ($out -join "`n").Trim()
}

function Get-Settings {
    $values = @{}
    if ($EnvFile) {
        foreach ($line in (Invoke-Distro @('cat', $EnvFile)) -split "`n") {
            if ($line -match '^\s*([A-Z_]+)\s*=\s*([^#\s]*)') { $values[$Matches[1]] = $Matches[2] }
        }
        if ($values.Count -eq 0) { throw "Could not read $EnvFile in $Distro." }
    }
    $list = foreach ($p in $Ports) {
        $value = if ($values[$p.Key] -match '^\d+$') { [int]$values[$p.Key] } else { $p.Default }
        [pscustomobject]@{ Port = $value; Protocol = $p.Protocol }
    }
    $relay = @()
    if ($values['TURN_MIN_PORT'] -match '^\d+$' -and $values['TURN_MAX_PORT'] -match '^\d+$') {
        $relay = @("$($values['TURN_MIN_PORT'])-$($values['TURN_MAX_PORT'])")
    }
    return @{ Ports = $list; Relay = $relay }
}

function Get-Mode {
    $mode = Invoke-Distro @('wslinfo', '--networking-mode')
    if ($mode) { return $mode }
    return 'nat'
}

function Set-Firewall {
    $s = Get-Settings
    Remove-NetFirewallRule -Group $Rule -ErrorAction SilentlyContinue
    foreach ($protocol in 'TCP', 'UDP') {
        $ports = @($s.Ports | Where-Object Protocol -eq $protocol | ForEach-Object { "$($_.Port)" } | Select-Object -Unique)
        if ($protocol -eq 'UDP') { $ports += $s.Relay }
        New-NetFirewallRule -Group $Rule -DisplayName "$Rule $protocol" -Direction Inbound -Action Allow `
            -Protocol $protocol -LocalPort $ports | Out-Null
        # Windows 11 filters mirrored-mode traffic once more, in the Hyper-V firewall.
        if (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
            Remove-NetFirewallHyperVRule -Name "$Rule-$protocol" -ErrorAction SilentlyContinue
            New-NetFirewallHyperVRule -Name "$Rule-$protocol" -DisplayName "$Rule $protocol" -Direction Inbound `
                -VMCreatorId $WslCreator -Protocol $protocol -LocalPorts $ports | Out-Null
        }
        Write-Output "$protocol open: $($ports -join ', ')"
    }
}

function Set-Forward {
    if ((Get-Mode) -eq 'mirrored') { Write-Output 'Mirrored mode: nothing to forward.'; return }
    $address = (Invoke-Distro @('hostname', '-I')) -split '\s+' | Select-Object -First 1
    if (-not $address) { throw "$Distro is not running or has no address." }
    foreach ($port in (Get-Settings).Ports | Where-Object Protocol -eq 'TCP' | ForEach-Object Port | Select-Object -Unique) {
        & netsh.exe interface portproxy delete v4tov4 listenport=$port listenaddress=0.0.0.0 2>$null | Out-Null
        & netsh.exe interface portproxy add v4tov4 listenport=$port listenaddress=0.0.0.0 connectport=$port connectaddress=$address | Out-Null
    }
    Write-Output "TCP ports forwarded to $address."
}

# What the logon and wake task runs: keeps the distro up, sets its clock again after sleep, refreshes the forwarding.
function Start-Server {
    if (-not (Invoke-Distro @('echo', 'up'))) { throw "$Distro does not start." }
    $held = Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
        Where-Object CommandLine -like "*-d $Distro*sleep infinity*"
    if (-not $held) {
        Start-Process $Wsl -ArgumentList "-d $Distro --exec sleep infinity" -WindowStyle Hidden
    }
    & $Wsl -d $Distro -u root -- date -s "@$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())" 2>$null | Out-Null
    Start-Sleep -Seconds 3
    Set-Forward
}

function Set-Autostart {
    New-Item -ItemType Directory -Force -Path (Split-Path $Installed) | Out-Null
    if ($PSCommandPath -ne $Installed) { Copy-Item -LiteralPath $PSCommandPath -Destination $Installed -Force }
    $arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Installed`" run -Distro `"$Distro`""
    if ($EnvFile) { $arguments += " -EnvFile `"$EnvFile`"" }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $me
    # Event 1 of Power-Troubleshooter: the machine woke from sleep.
    $class = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
    $wake = New-CimInstance -CimClass $class -ClientOnly
    $wake.Enabled = $true
    $wake.Subscription = '<QueryList><Query Id="0" Path="System"><Select Path="System">' +
        '*[System[Provider[@Name=''Microsoft-Windows-Power-Troubleshooter''] and EventID=1]]</Select></Query></QueryList>'
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
    $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger $logon, $wake -Settings $settings `
        -Principal $principal -Force | Out-Null
    Write-Output "Task '$Task' starts $Distro at logon and after sleep."
}

function Show-Status {
    $env:WSL_UTF8 = '1'
    $running = @(& $Wsl --list --running --quiet) -contains $Distro
    $mode = Get-Mode
    Write-Output "Distro:     $Distro ($(if ($running) { 'running' } else { 'not running' }))"
    Write-Output "Networking: $mode"
    Write-Output "Firewall:   $(@(Get-NetFirewallRule -Group $Rule -ErrorAction SilentlyContinue).Count) rules"
    Write-Output "Task:       $(if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) { 'set' } else { 'not set' })"
    # In NAT mode the forwarding answers on its own; ask the distro itself.
    $target = '127.0.0.1'
    if ($mode -ne 'mirrored') {
        & netsh.exe interface portproxy show v4tov4
        $target = (Invoke-Distro @('hostname', '-I')) -split '\s+' | Select-Object -First 1
    }
    foreach ($p in (Get-Settings).Ports | Where-Object Protocol -eq 'TCP' | Select-Object -Unique Port) {
        $client = [Net.Sockets.TcpClient]::new()
        try { $open = $client.ConnectAsync($target, $p.Port).Wait(1000) } catch { $open = $false }
        $client.Dispose()
        Write-Output ("TCP {0,-5} {1}" -f $p.Port, $(if ($open) { 'answers' } else { 'closed' }))
    }
}

function Remove-All {
    Remove-NetFirewallRule -Group $Rule -ErrorAction SilentlyContinue
    if (Get-Command Remove-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
        'TCP', 'UDP' | ForEach-Object { Remove-NetFirewallHyperVRule -Name "$Rule-$_" -ErrorAction SilentlyContinue }
    }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Split-Path $Installed) -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($port in (Get-Settings).Ports | Where-Object Protocol -eq 'TCP' | ForEach-Object Port | Select-Object -Unique) {
        & netsh.exe interface portproxy delete v4tov4 listenport=$port listenaddress=0.0.0.0 2>$null | Out-Null
    }
    Write-Output 'Firewall rules, task, its copy of this script and forwarding removed; the distro and the server are untouched.'
}

switch ($Action) {
    'status'    { Show-Status }
    'firewall'  { Set-Firewall }
    'autostart' { Set-Autostart }
    'forward'   { Set-Forward }
    'run'       { Start-Server }
    'remove'    { Remove-All }
}
