# Firewall block for ports bound to 0.0.0.0 and/or 127.0.0.1
# Windows PowerShell 5.1 compatible. Run elevated.
$ErrorActionPreference = 'Stop'
$RulePrefix = 'OpenPortManager-LocalBindBlock-'
$TargetAddresses = @('0.0.0.0', '127.0.0.1')

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    Write-Host 'Please run this tool as Administrator.' -ForegroundColor Red
    Read-Host 'Press Enter to exit' | Out-Null
    exit 1
}

$endpoints = @()

try {
    $endpoints += Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $TargetAddresses -contains $_.LocalAddress } |
        ForEach-Object {
            [pscustomobject]@{
                Protocol = 'TCP'
                Address  = [string]$_.LocalAddress
                Port     = [int]$_.LocalPort
                PID      = [int]$_.OwningProcess
            }
        }
} catch {
    Write-Warning "TCP enumeration issue: $_"
}

try {
    $endpoints += Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Where-Object { $TargetAddresses -contains $_.LocalAddress } |
        ForEach-Object {
            [pscustomobject]@{
                Protocol = 'UDP'
                Address  = [string]$_.LocalAddress
                Port     = [int]$_.LocalPort
                PID      = [int]$_.OwningProcess
            }
        }
} catch {
    Write-Warning "UDP enumeration issue: $_"
}

$endpoints = @($endpoints | Sort-Object Protocol, Port, Address, PID -Unique)

if (-not $endpoints.Count) {
    Write-Host 'No TCP listeners or UDP endpoints bound to 0.0.0.0 or 127.0.0.1 were found.' -ForegroundColor Yellow
    Read-Host 'Press Enter to exit' | Out-Null
    exit 0
}

Write-Host ''
Write-Host 'Found these local endpoints:' -ForegroundColor Cyan
$display = foreach ($ep in $endpoints) {
    $proc = Get-Process -Id $ep.PID -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Protocol = $ep.Protocol
        LocalAddress = $ep.Address
        LocalPort = $ep.Port
        PID = $ep.PID
        Process = if ($proc) { $proc.ProcessName } else { '<unknown/exited>' }
    }
}
$display | Sort-Object LocalPort, Protocol | Format-Table -AutoSize

$targets = @($endpoints | Group-Object Protocol, Port | ForEach-Object {
    $first = $_.Group[0]
    [pscustomobject]@{ Protocol = $first.Protocol; Port = $first.Port }
} | Sort-Object Protocol, Port)

Write-Host ''
Write-Host 'The following inbound firewall blocks will be created:' -ForegroundColor Yellow
$targets | Format-Table Protocol, Port -AutoSize
Write-Host 'RemoteAddress = Any; LocalPort = the listed port; all firewall profiles.'
Write-Warning 'A port rule applies to that local port regardless of which local IP it is bound to.'
Write-Warning '127.0.0.1 is loopback-only and normally is not reachable from other computers. Windows Firewall rules may not block loopback traffic.'

$confirm = Read-Host 'Create these inbound BLOCK rules? Type YES to continue'
if ($confirm -cne 'YES') {
    Write-Host 'No firewall rules were changed.'
    Read-Host 'Press Enter to exit' | Out-Null
    exit 0
}

$created = 0
$skipped = 0
foreach ($target in $targets) {
    $ruleName = '{0}{1}-{2}' -f $RulePrefix, $target.Protocol, $target.Port
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "Already exists: $($target.Protocol) port $($target.Port)" -ForegroundColor DarkYellow
        $skipped++
        continue
    }
    try {
        New-NetFirewallRule -DisplayName $ruleName `
            -Direction Inbound -Action Block -Enabled True `
            -Profile Any -Protocol $target.Protocol `
            -LocalPort $target.Port -RemoteAddress Any | Out-Null
        Write-Host "Blocked inbound $($target.Protocol) port $($target.Port)." -ForegroundColor Green
        $created++
    } catch {
        Write-Warning "Failed to create rule for $($target.Protocol) port $($target.Port): $_"
    }
}

Write-Host ''
Write-Host "Finished. Created: $created; already existed: $skipped." -ForegroundColor Cyan
Write-Host 'These rules block inbound traffic; they do not stop the listening applications.'
Write-Host "Rule names begin with: $RulePrefix"
Read-Host 'Press Enter to exit' | Out-Null
