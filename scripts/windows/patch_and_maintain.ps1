<#
.SYNOPSIS
    InfraSentinel — Windows Server Patch Audit, Temp Cleanup & Service Verification
.DESCRIPTION
    Audits recent hotfixes, checks core Windows Server services, and optionally cleans
    stale temp/log files older than 14 days (dry-run by default).
#>
[CmdletBinding()]
param(
    [switch]$ApplyCleanup,
    [int]$RetentionDays = 14
)

$ErrorActionPreference = "SilentlyContinue"
$cutoff = (Get-Date).AddDays(-$RetentionDays)

# 1. Recent Hotfix / Patch Audit
$hotfixes = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, Description, InstalledOn

# 2. Stale Temp Files Audit
$staleFiles = Get-ChildItem -Path $env:TEMP -File -Recurse | Where-Object { $_.LastWriteTime -lt $cutoff }
$staleCount = @($staleFiles).Count
$staleSizeMB = [math]::Round((($staleFiles | Measure-Object -Property Length -Sum).Sum / 1MB), 2)

if ($ApplyCleanup -and $staleCount -gt 0) {
    $staleFiles | Remove-Item -Force -ErrorAction SilentlyContinue
}

# 3. Core Service Verification
$services = @("Dnscache", "Dhcp", "W32Time", "EventLog") | ForEach-Object {
    $s = Get-Service -Name $_
    if ($s) { @{ name = $s.Name; status = $s.Status.ToString() } }
}

[ordered]@{
    timestamp        = (Get-Date).ToString("o")
    hostname         = $env:COMPUTERNAME
    mode             = if ($ApplyCleanup) { "APPLY" } else { "DRY_RUN" }
    recent_hotfixes  = @($hotfixes)
    stale_temp_files = $staleCount
    stale_temp_mb    = $staleSizeMB
    core_services    = @($services)
} | ConvertTo-Json -Depth 4
