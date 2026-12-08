<#
.SYNOPSIS
    InfraSentinel — Windows Server Infrastructure, DNS, DHCP & Active Directory Audit
.DESCRIPTION
    Collects CPU, Memory, Disk, Critical Services, DNS resolution, DHCP scope status
    (when DHCP Server role is present), and Active Directory account hygiene (when RSAT/AD
    module is present, with local CIM/account fallback for standalone Windows hosts).
#>
[CmdletBinding()]
param(
    [int]$DiskWarnPercent = 80,
    [int]$MemWarnPercent = 80,
    [string]$DnsTarget = "google.com",
    [string]$OutputJson = ""
)

$ErrorActionPreference = "SilentlyContinue"
$report = [ordered]@{
    timestamp = (Get-Date).ToString("o")
    hostname  = $env:COMPUTERNAME
    os        = (Get-CimInstance Win32_OperatingSystem).Caption
    cpu_load  = $null
    memory    = @{}
    disks     = @()
    services  = @()
    dns_check = @{}
    dhcp      = @{}
    ad_audit  = @{}
    alerts    = @()
}

# 1. CPU & Memory
$cpu = Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average
$report.cpu_load = [math]::Round($cpu.Average, 2)

$os = Get-CimInstance Win32_OperatingSystem
$totalMemGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$freeMemGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$usedMemPct = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 2)
$report.memory = @{
    total_gb     = $totalMemGB
    free_gb      = $freeMemGB
    used_percent = $usedMemPct
}
if ($usedMemPct -ge $MemWarnPercent) {
    $report.alerts += "WARN: Memory usage at $usedMemPct% (threshold: $MemWarnPercent%)"
}

# 2. Disks
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
foreach ($d in $disks) {
    if ($d.Size -gt 0) {
        $usedPct = [math]::Round((($d.Size - $d.FreeSpace) / $d.Size) * 100, 2)
        $report.disks += @{
            drive        = $d.DeviceID
            total_gb     = [math]::Round($d.Size / 1GB, 2)
            free_gb      = [math]::Round($d.FreeSpace / 1GB, 2)
            used_percent = $usedPct
        }
        if ($usedPct -ge $DiskWarnPercent) {
            $report.alerts += "WARN: Drive $($d.DeviceID) usage at $usedPct% (threshold: $DiskWarnPercent%)"
        }
    }
}

# 3. Core Infrastructure Services
$targetServices = @("Dnscache", "Dhcp", "EventLog", "W32Time", "DNS", "DHCPServer", "NTDS", "Netlogon")
foreach ($svcName in $targetServices) {
    $svc = Get-Service -Name $svcName
    if ($svc) {
        $report.services += @{
            name   = $svc.Name
            status = $svc.Status.ToString()
        }
        if ($svc.Status -ne "Running") {
            $report.alerts += "WARN: Service $($svc.Name) is $($svc.Status)"
        }
    }
}

# 4. DNS Resolution Check
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$dnsResult = Resolve-DnsName -Name $DnsTarget -Type A -ErrorAction SilentlyContinue
$sw.Stop()
if ($dnsResult) {
    $ips = ($dnsResult | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
    $report.dns_check = @{
        target     = $DnsTarget
        status     = "OK"
        latency_ms = $sw.ElapsedMilliseconds
        ips        = @($ips)
    }
} else {
    $report.dns_check = @{
        target = $DnsTarget
        status = "FAILED"
    }
    $report.alerts += "CRITICAL: DNS resolution failed for $DnsTarget"
}

# 5. DHCP Server Role Check (if installed)
if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
    $scopes = Get-DhcpServerv4Scope | ForEach-Object {
        $stats = Get-DhcpServerv4ScopeStatistics -ScopeId $_.ScopeId
        @{
            scope_id       = $_.ScopeId.ToString()
            name           = $_.Name
            state          = $_.State
            in_use_percent = [math]::Round($stats.PercentageInUse, 2)
        }
    }
    $report.dhcp = @{ role_installed = $true; scopes = @($scopes) }
} else {
    $report.dhcp = @{ role_installed = $false; note = "DHCP Server RSAT/Role not installed on this host" }
}

# 6. Active Directory Audit (if AD module available, else local user hygiene)
if (Get-Module -ListAvailable -Name ActiveDirectory) {
    Import-Module ActiveDirectory
    $staleDate = (Get-Date).AddDays(-90)
    $staleUsers = Get-ADUser -Filter { Enabled -eq $true -and LastLogonDate -lt $staleDate } -Properties LastLogonDate
    $lockedUsers = Search-ADAccount -LockedOut -UsersOnly
    $report.ad_audit = @{
        mode         = "ActiveDirectory"
        stale_users  = @($staleUsers | Select-Object -ExpandProperty SamAccountName)
        locked_users = @($lockedUsers | Select-Object -ExpandProperty SamAccountName)
    }
} else {
    $localUsers = Get-LocalUser | ForEach-Object {
        @{ name = $_.Name; enabled = $_.Enabled; last_logon = $_.LastLogon }
    }
    $report.ad_audit = @{
        mode        = "LocalAccountsFallback"
        total_users = @($localUsers).Count
        users       = @($localUsers)
    }
}

$json = $report | ConvertTo-Json -Depth 6
if ($OutputJson) {
    $json | Out-File -FilePath $OutputJson -Encoding utf8
}
Write-Output $json
