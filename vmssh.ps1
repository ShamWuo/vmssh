# =============================================================================
#  vmssh.ps1 — Windows PowerShell 5.1+ launcher & native fallback for vmssh
# -----------------------------------------------------------------------------
#  Uses vmssh.py when Python 3.8+ is installed (full v2 feature set: diagnose &
#  auto-fix, unified host manager, managed tunnels, copy-id, key audit, fleet
#  exec/push/pull, and multi-provider VM/container discovery).
#  If Python 3 is not installed on Windows, falls back to a built-in pure
#  PowerShell 5.1 engine for init, ls, sync, connect/ssh, exec, push, doctor,
#  and bootstrap (--mode oneliner / vmrun).
#
#  Usage:
#      vmssh
#      vmssh fix <host> --fix
#      vmssh add prod ubuntu@1.2.3.4
#      vmssh tunnel prod 15432:5432 -d
# =============================================================================

[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$VmsshArgs
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EnginePy  = Join-Path $ScriptDir 'vmssh.py'

function Find-Python3 {
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pyCmd) {
        try {
            & $pyCmd.Source -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return @{ Exe = $pyCmd.Source; Prefix = @('-3') } }
        } catch {}
    }
    foreach ($name in @('python3', 'python')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                & $cmd.Source -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) { return @{ Exe = $cmd.Source; Prefix = @() } }
            } catch {}
        }
    }
    return $null
}

# Prefer the full Python 3 cross-platform engine when available (unless VMSSH_NO_PYTHON=1)
if (-not $env:VMSSH_NO_PYTHON -and (Test-Path -LiteralPath $EnginePy)) {
    $pyInfo = Find-Python3
    if ($pyInfo) {
        $allArgs = @()
        $allArgs += $pyInfo.Prefix
        $allArgs += $EnginePy
        if ($VmsshArgs) { $allArgs += $VmsshArgs }
        & $pyInfo.Exe @allArgs
        exit $LASTEXITCODE
    }
}

# -----------------------------------------------------------------------------
# Pure PowerShell 5.1 Native Fallback Engine (zero dependencies)
# -----------------------------------------------------------------------------

function Write-VmsshOk   { param([string]$m) Write-Host "[ OK ] $m" -ForegroundColor Green }
function Write-VmsshInfo { param([string]$m) Write-Host "[ *  ] $m" -ForegroundColor Cyan }
function Write-VmsshWarn { param([string]$m) Write-Host "[WARN] $m" -ForegroundColor Yellow }
function Write-VmsshFail { param([string]$m) Write-Host "[FAIL] $m" -ForegroundColor Red }

function Get-VmsshHome {
    if ($env:VMSSH_HOME) { return $env:VMSSH_HOME }
    return $env:USERPROFILE
}

function Find-VmrunWin {
    if ($env:VMSSH_VMRUN -and (Test-Path -LiteralPath $env:VMSSH_VMRUN)) {
        return $env:VMSSH_VMRUN
    }
    $onPath = Get-Command vmrun -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }

    $pf86 = ${env:ProgramFiles(x86)}
    $pf   = $env:ProgramFiles
    $candidates = @()
    if ($pf86) {
        $candidates += @(
            (Join-Path $pf86 'VMware\VMware Workstation\vmrun.exe'),
            (Join-Path $pf86 'VMware\VMware VIX\vmrun.exe'),
            (Join-Path $pf86 'VMware\VMware Player\vmrun.exe')
        )
    }
    if ($pf) {
        $candidates += @(
            (Join-Path $pf 'VMware\VMware Workstation\vmrun.exe'),
            (Join-Path $pf 'VMware\VMware VIX\vmrun.exe'),
            (Join-Path $pf 'VMware\VMware Player\vmrun.exe')
        )
    }
    foreach ($regPath in @(
        'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation',
        'HKLM:\SOFTWARE\VMware, Inc.\VMware Workstation',
        'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Player'
    )) {
        try {
            $inst = (Get-ItemProperty -Path $regPath -ErrorAction Stop).InstallPath
            if ($inst) { $candidates += (Join-Path $inst 'vmrun.exe') }
        } catch {}
    }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    return $null
}

function ConvertTo-VmsshAlias {
    param([string]$Name)
    $slug = ($Name.Trim().ToLower() -replace '[^a-z0-9_-]+', '-') -replace '-{2,}', '-'
    $slug = $slug.Trim('-', '_')
    if (-not $slug -or $slug -notmatch '^[a-z0-9]') {
        if ($slug) { $slug = "vm-$slug" } else { $slug = 'vm' }
    }
    return $slug
}

function ConvertTo-NormMac {
    param([string]$Mac)
    if (-not $Mac) { return $null }
    $parts = ($Mac.Trim().ToLower() -replace '-', ':').Split(':')
    if ($parts.Count -ne 6) { return $null }
    $out = @()
    foreach ($p in $parts) {
        if ($p -notmatch '^[0-9a-f]{1,2}$') { return $null }
        $out += $p.PadLeft(2, '0')
    }
    return ($out -join ':')
}

function Test-UsableIp {
    param([string]$Ip)
    if (-not $Ip) { return $false }
    $s = $Ip.Trim()
    if ($s -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    $oct = $s.Split('.') | ForEach-Object { [int]$_ }
    if (($oct | Where-Object { $_ -gt 255 }).Count -gt 0) { return $false }
    if ($oct[0] -eq 0 -or $oct[0] -eq 127) { return $false }
    if ($oct[0] -eq 169 -and $oct[1] -eq 254) { return $false }
    return $true
}

function Get-DhcpLeaseMap {
    $map = @{}
    $dir = Join-Path $env:ProgramData 'VMware'
    if (-not (Test-Path -LiteralPath $dir)) { return $map }
    $files = Get-ChildItem -Path $dir -Filter '*dhcp*.leases' -File -ErrorAction SilentlyContinue
    foreach ($f in $files) {
        $text = Get-Content -Raw -LiteralPath $f.FullName -ErrorAction SilentlyContinue
        if (-not $text) { continue }
        $matches = [regex]::Matches($text, 'lease\s+(\d{1,3}(?:\.\d{1,3}){3})\s*\{([^}]*)\}')
        foreach ($m in $matches) {
            $ip = $m.Groups[1].Value
            if (-not (Test-UsableIp $ip)) { continue }
            $mm = [regex]::Match($m.Groups[2].Value, 'hardware\s+ethernet\s+([0-9a-fA-F:-]{11,17})\s*;')
            if ($mm.Success) {
                $mac = ConvertTo-NormMac $mm.Groups[1].Value
                if ($mac) { $map[$mac] = $ip }
            }
        }
    }
    return $map
}

function Get-ArpMap {
    $map = @{}
    try {
        $lines = & arp -a 2>$null
        foreach ($line in $lines) {
            $ipm = [regex]::Match($line, '\b(\d{1,3}(?:\.\d{1,3}){3})\b')
            $macm = [regex]::Match($line, '\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b')
            if ($ipm.Success -and $macm.Success) {
                $ip = $ipm.Groups[1].Value
                $mac = ConvertTo-NormMac $macm.Groups[1].Value
                if ($mac -and (Test-UsableIp $ip)) { $map[$mac] = $ip }
            }
        }
    } catch {}
    return $map
}

function Test-TcpPort {
    param([string]$HostIp, [int]$Port = 22, [int]$TimeoutMs = 900)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostIp, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-RunningVmsWin {
    $vmrun = Find-VmrunWin
    if (-not $vmrun) {
        Write-VmsshFail "vmrun.exe not found. Install VMware Workstation/Player or set VMSSH_VMRUN."
        return @()
    }
    $provider = 'ws'
    if ($vmrun -match 'player') { $provider = 'player' }

    $lines = & $vmrun -T $provider list 2>$null
    $vmxs = @()
    foreach ($l in $lines) {
        $t = $l.Trim()
        if ($t -and $t -notmatch '^Total running VMs' -and $t -match '\.vmx$') {
            $vmxs += $t
        }
    }

    $dhcp = Get-DhcpLeaseMap
    $arp  = Get-ArpMap
    $used = @{}
    $vms  = @()

    foreach ($vmx in $vmxs) {
        $display = [System.IO.Path]::GetFileNameWithoutExtension($vmx)
        $guestOs = 'unknown'
        $macs    = @()
        if (Test-Path -LiteralPath $vmx) {
            foreach ($row in (Get-Content -LiteralPath $vmx -ErrorAction SilentlyContinue)) {
                if ($row -match '^\s*([^=]+?)\s*=\s*"?([^"]*)"?\s*$') {
                    $k = $Matches[1].Trim().ToLower()
                    $v = $Matches[2].Trim()
                    if ($k -eq 'displayname' -and $v) { $display = $v }
                    elseif ($k -eq 'guestos' -and $v) { $guestOs = $v }
                    elseif ($k -match '^ethernet\d+\.(generatedaddress|address)$') {
                        $nm = ConvertTo-NormMac $v
                        if ($nm -and ($macs -notcontains $nm)) { $macs += $nm }
                    }
                }
            }
        }

        $alias = ConvertTo-VmsshAlias $display
        if ($used.ContainsKey($alias)) {
            $used[$alias]++
            $alias = "$alias-$($used[$alias])"
        } else {
            $used[$alias] = 1
        }

        $ip = $null
        $src = ''
        $rawIp = (& $vmrun -T $provider getGuestIPAddress $vmx 2>$null | Select-Object -Last 1)
        if ($rawIp -and (Test-UsableIp $rawIp)) {
            $ip = $rawIp.Trim()
            $src = 'vmrun'
        }
        if (-not $ip) {
            foreach ($m in $macs) {
                if ($dhcp.ContainsKey($m)) { $ip = $dhcp[$m]; $src = 'dhcp'; break }
            }
        }
        if (-not $ip) {
            foreach ($m in $macs) {
                if ($arp.ContainsKey($m)) { $ip = $arp[$m]; $src = 'arp'; break }
            }
        }

        $sshOpen = $false
        if ($ip) { $sshOpen = Test-TcpPort -HostIp $ip -Port 22 }
        $isWin = $guestOs -match 'win|longhorn|vista'

        $vms += [PSCustomObject]@{
            Alias       = $alias
            DisplayName = $display
            VmxPath     = $vmx
            GuestOS     = $guestOs
            IsWindows   = $isWin
            IP          = $ip
            IpSource    = $src
            SshOpen     = $sshOpen
        }
    }
    return $vms
}

function Ensure-SshSetupWin {
    $sshDir = Join-Path (Get-VmsshHome) '.ssh'
    $confD  = Join-Path $sshDir 'config.d'
    if (-not (Test-Path -LiteralPath $confD)) { New-Item -ItemType Directory -Force -Path $confD | Out-Null }

    $keyPath = Join-Path $sshDir 'vmssh_ed25519'
    if (-not (Test-Path -LiteralPath $keyPath)) {
        & ssh-keygen -t ed25519 -N '""' -C "vmssh@$env:COMPUTERNAME" -f $keyPath | Out-Null
        Write-VmsshOk "Generated dedicated SSH keypair: $keyPath"
    }

    $sshCfg = Join-Path $sshDir 'config'
    $includeLine = 'Include config.d/*.conf'
    $needsInclude = $true
    $existing = ''
    if (Test-Path -LiteralPath $sshCfg) {
        $existing = Get-Content -Raw -LiteralPath $sshCfg
        if ($existing -match '(?im)^\s*Include\s+.*(config\.d/\*\.conf|vmssh\.conf)') {
            $needsInclude = $false
        } else {
            $bak = Join-Path $sshDir ("config.vmssh.bak." + (Get-Date -Format 'yyyyMMdd-HHmmss'))
            Copy-Item -LiteralPath $sshCfg -Destination $bak -Force
        }
    }
    if ($needsInclude) {
        $newContent = "# Managed include added by vmssh`r`n$includeLine`r`n`r`n$existing"
        Set-Content -LiteralPath $sshCfg -Value $newContent -Encoding ascii
        Write-VmsshOk "Added '$includeLine' to $sshCfg"
    }
    return $keyPath
}

function Sync-SshConfigWin {
    param([object[]]$Vms, [switch]$Quiet)
    $keyPath = Ensure-SshSetupWin
    $sshDir  = Join-Path (Get-VmsshHome) '.ssh'
    $managed = Join-Path (Join-Path $sshDir 'config.d') 'vmssh.conf'
    $kh      = (Join-Path $sshDir 'known_hosts_vmssh') -replace '\\', '/'
    $idFwd   = $keyPath -replace '\\', '/'

    $lines = @(
        '# Auto-generated by vmssh.ps1 — DO NOT EDIT BY HAND',
        "# Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
        ''
    )
    $count = 0
    foreach ($v in $Vms) {
        if (-not $v.IP) { continue }
        $count++
        $lines += "# VM: $($v.DisplayName) ($($v.GuestOS)) [ip via $($v.IpSource)]"
        $lines += "Host $($v.Alias)"
        $lines += "    HostName $($v.IP)"
        $lines += "    IdentityFile `"$idFwd`""
        $lines += "    StrictHostKeyChecking accept-new"
        $lines += "    UserKnownHostsFile `"$kh`""
        $lines += "    ServerAliveInterval 30"
        $lines += "    ServerAliveCountMax 3"
        $lines += ''
    }
    Set-Content -LiteralPath $managed -Value ($lines -join "`r`n") -Encoding ascii
    if (-not $Quiet) { Write-VmsshOk "Synced $count VM alias(es) to $managed" }
}

function Show-VmTableWin {
    param([object[]]$Vms)
    if (-not $Vms -or $Vms.Count -eq 0) {
        Write-VmsshWarn "No running VMware VMs found."
        return
    }
    $i = 0
    $Vms | ForEach-Object {
        $i++
        $st = if (-not $_.IP) { 'NO IP' } elseif ($_.SshOpen) { 'SSH OK' } else { 'SSH CLOSED' }
        [PSCustomObject]@{
            '#'    = $i
            ALIAS  = $_.Alias
            IP     = if ($_.IP) { $_.IP } else { '-' }
            STATUS = $st
            OS     = if ($_.IsWindows) { 'Windows' } else { $_.GuestOS }
            NAME   = $_.DisplayName
        }
    } | Format-Table -AutoSize
}

function Resolve-VmWin {
    param([object[]]$Vms, [string]$Query)
    if (-not $Vms -or $Vms.Count -eq 0) { return $null }
    if (-not $Query) {
        Show-VmTableWin $Vms
        $pick = Read-Host "Select a VM [1-$($Vms.Count), alias, or q]"
        if (-not $pick -or $pick -eq 'q') { return $null }
        $Query = $pick
    }
    if ($Query -match '^\d+$') {
        $idx = [int]$Query - 1
        if ($idx -ge 0 -and $idx -lt $Vms.Count) { return $Vms[$idx] }
    }
    $q = $Query.ToLower()
    $exact = $Vms | Where-Object { $_.Alias.ToLower() -eq $q }
    if ($exact) { return ($exact | Select-Object -First 1) }
    $sub = $Vms | Where-Object { $_.Alias.ToLower().Contains($q) -or $_.DisplayName.ToLower().Contains($q) }
    if ($sub) { return ($sub | Select-Object -First 1) }
    Write-VmsshFail "No running VM matched '$Query'."
    return $null
}

# Only dispatch CLI when executed directly (allows dot-sourcing for tests)
if ($MyInvocation.InvocationName -ne '.') {
    $cmd = if ($VmsshArgs -and $VmsshArgs.Count -gt 0) { $VmsshArgs[0] } else { 'ssh' }
    $rest = if ($VmsshArgs -and $VmsshArgs.Count -gt 1) { $VmsshArgs[1..($VmsshArgs.Count - 1)] } else { @() }

    switch ($cmd) {
        { $_ -in @('-h', '--help', 'help') } {
            Write-Host "vmssh (PowerShell 5.1 fallback — install Python 3 for full feature set)"
            Write-Host "Commands: init | ls | sync | ssh [alias] | exec <alias|all> <cmd> | push <file> <alias|all> | doctor"
            exit 0
        }
        'init' {
            $null = Ensure-SshSetupWin
            $vms = Get-RunningVmsWin
            Sync-SshConfigWin -Vms $vms
            Show-VmTableWin $vms
            exit 0
        }
        { $_ -in @('ls', 'list') } {
            $vms = Get-RunningVmsWin
            Show-VmTableWin $vms
            exit 0
        }
        'sync' {
            $vms = Get-RunningVmsWin
            Sync-SshConfigWin -Vms $vms
            Show-VmTableWin $vms
            exit 0
        }
        'doctor' {
            $vmrun = Find-VmrunWin
            if ($vmrun) { Write-VmsshOk "vmrun found: $vmrun" } else { Write-VmsshFail "vmrun.exe not found" }
            $ssh = Get-Command ssh -ErrorAction SilentlyContinue
            if ($ssh) { Write-VmsshOk "ssh client: $($ssh.Source)" } else { Write-VmsshFail "ssh.exe not found" }
            Write-VmsshInfo "Running in PowerShell 5.1 fallback mode (install Python 3 for parallel exec/power/alias features)."
            $vms = Get-RunningVmsWin
            Show-VmTableWin $vms
            exit 0
        }
        { $_ -in @('exec', 'run') } {
            if ($rest.Count -lt 2) { Write-VmsshFail "Usage: vmssh exec <alias|all> <command>"; exit 2 }
            $targetSpec = $rest[0]
            $cmdTokens = $rest[1..($rest.Count - 1)] | Where-Object { $_ -ne '--' }
            $remoteCmd = ($cmdTokens -join ' ')
            $vms = Get-RunningVmsWin
            Sync-SshConfigWin -Vms $vms -Quiet
            $targets = if ($targetSpec -eq 'all') { $vms | Where-Object { $_.IP } } else { @(Resolve-VmWin -Vms $vms -Query $targetSpec) }
            foreach ($t in $targets) {
                if (-not $t) { continue }
                Write-Host "`n=== $($t.Alias) ($($t.IP)) ===" -ForegroundColor Cyan
                & ssh $t.Alias $remoteCmd
            }
            exit 0
        }
        { $_ -in @('push', 'cp') } {
            if ($rest.Count -lt 2) { Write-VmsshFail "Usage: vmssh push <local-file> <alias|all> [remote-dir]"; exit 2 }
            $src = $rest[0]
            $targetSpec = $rest[1]
            $dest = if ($rest.Count -ge 3) { $rest[2] } else { '~' }
            $vms = Get-RunningVmsWin
            Sync-SshConfigWin -Vms $vms -Quiet
            $targets = if ($targetSpec -eq 'all') { $vms | Where-Object { $_.IP } } else { @(Resolve-VmWin -Vms $vms -Query $targetSpec) }
            foreach ($t in $targets) {
                if (-not $t) { continue }
                & scp $src "$($t.Alias):$dest"
            }
            exit 0
        }
        default {
            $query = if ($cmd -in @('ssh', 'connect')) { if ($rest.Count -gt 0) { $rest[0] } else { $null } } else { $cmd }
            $vms = Get-RunningVmsWin
            Sync-SshConfigWin -Vms $vms -Quiet
            $vm = Resolve-VmWin -Vms $vms -Query $query
            if (-not $vm -or -not $vm.IP) { exit 1 }
            $user = Read-Host "SSH username for $($vm.Alias) [$env:USERNAME]"
            if (-not $user) { $user = $env:USERNAME }
            Write-VmsshInfo "Connecting to $($vm.Alias) ($user@$($vm.IP)) ..."
            & ssh "$user@$($vm.Alias)"
            exit $LASTEXITCODE
        }
    }
}
