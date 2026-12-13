# Microsoft Learn: ConvertFrom-Json, Get-NetAdapter, Get-NetIPInterface,
# Get-DnsClientServerAddress, Set-DnsClientServerAddress and netsh interface.
# The caller supplies UTF-8 JSON over stdin after assigning the process to its job.
$ErrorActionPreference = 'Stop'
$plan = ConvertFrom-Json -InputObject $payload
if ($null -eq $plan -or $null -eq $plan.entries) { exit 1 }
$ok = 0
$fail = 0
$recorded = @{}
$v6Loopback = @()
if ($plan.redirect -and !$plan.ipv6 -and ($plan.entries.AddressFamily -contains $plan.af6)) {
    try {
        $v6Loopback = @(Get-DnsClientServerAddress -ErrorAction Stop |
            Where-Object { [int]$_.AddressFamily -eq $plan.af6 -and @($_.ServerAddresses) -contains '::1' } |
            Select-Object -ExpandProperty InterfaceAlias)
    } catch { $fail++ }
}

function Reset-AutomaticDns($aliasName, $family) {
    & $plan.netsh interface $family set dnsservers "name=$aliasName" source=dhcp >$null
    if ($LASTEXITCODE -ne 0) { throw 'Automatic DNS reset failed' }
}

foreach ($entry in $plan.entries) {
    $af = $entry.AddressFamily
    $family = if ($af -eq $plan.af6) { 'IPv6' } else { 'IPv4' }
    $local = if ($af -eq $plan.af6) { '::1' } else { '127.0.0.1' }
    foreach ($id in @($entry.InterfaceGuid, $entry.InterfaceAlias)) {
        if ($id) { $recorded[$id + '|' + $af] = $true }
    }
    try {
        $n = $entry.InterfaceAlias
        if ($entry.InterfaceGuid) {
            $n = Get-NetAdapter -ErrorAction Stop |
                Where-Object { $_.InterfaceGuid -eq $entry.InterfaceGuid } |
                Select-Object -First 1 -ExpandProperty Name
        }
        if ($plan.redirect) {
            if ($plan.ipv6 -or $af -ne $plan.af6) {
                if ($n -and (Get-NetIPInterface -InterfaceAlias $n -AddressFamily $family -ErrorAction SilentlyContinue).ConnectionState -eq 'Connected') {
                    Set-DnsClientServerAddress -InterfaceAlias $n -ServerAddresses @($local) -ErrorAction Stop
                    $ok++
                }
                continue
            }
            if (!$n -or $v6Loopback -notcontains $n) { continue }
        } else {
            if (!$n) { $fail++; continue }
            $dns = Get-DnsClientServerAddress -InterfaceAlias $n -AddressFamily $family -ErrorAction Stop
            if (@($dns.ServerAddresses) -notcontains $local) { continue }
        }
        if ($entry.Dhcp) {
            Reset-AutomaticDns $n $family
        } else {
            Set-DnsClientServerAddress -InterfaceAlias $n -ServerAddresses @($entry.Servers) -ErrorAction Stop
        }
    } catch { $fail++ }
}

if (!$plan.redirect) {
    # Sweep orphaned redirects, preserving recorded families and user-owned loopback.
    foreach ($d in @(Get-DnsClientServerAddress -ErrorAction Stop)) {
        if (!$d -or !$d.InterfaceAlias -or $d.InterfaceAlias -eq $plan.loopback) { continue }
        $af = [int]$d.AddressFamily
        $local = if ($af -eq $plan.af6) { '::1' } else { '127.0.0.1' }
        if (@($d.ServerAddresses) -notcontains $local) { continue }
        $g = [string](Get-NetAdapter -InterfaceAlias $d.InterfaceAlias -ErrorAction SilentlyContinue).InterfaceGuid
        if (($g -and $recorded[$g + '|' + $af]) -or $recorded[$d.InterfaceAlias + '|' + $af]) { continue }
        $family = if ($af -eq $plan.af6) { 'IPv6' } else { 'IPv4' }
        try { Reset-AutomaticDns $d.InterfaceAlias $family } catch { $fail++ }
    }
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
if ($plan.redirect -and $ok -eq 0) { exit 1 }
if ($fail -gt 0) {
    if ($plan.redirect) { exit $plan.partial }
    exit 1
}
exit 0
