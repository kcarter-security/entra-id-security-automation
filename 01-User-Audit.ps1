<#
.SYNOPSIS
    Audits Microsoft Entra ID user accounts and exports an identity posture report to CSV.
.DESCRIPTION
    Connects to Microsoft Graph using least-privilege read scopes (User.Read.All) to retrieve
    user account status, department, job title, user type, and account creation date.
#>

[CmdletBinding()]
param(
    [string]$TenantId = "kcarter0717gmail.onmicrosoft.com",
    [string]$OutputDir = ".\reports"
)

# Ensure active Graph session with least-privilege scope
$Context = Get-MgContext
if (-not $Context) {
    Connect-MgGraph -TenantId $TenantId -Scopes "User.Read.All" -UseDeviceCode -NoWelcome
}

Write-Host "`n[+] Querying Entra ID user directory..." -ForegroundColor Cyan

# Retrieve key identity hygiene attributes
$Users = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, AccountEnabled, Department, JobTitle, UserType, CreatedDateTime

$AuditResults = foreach ($User in $Users) {
    [PSCustomObject]@{
        DisplayName       = $User.DisplayName
        UserPrincipalName = $User.UserPrincipalName
        AccountStatus     = if ($User.AccountEnabled) { "Enabled" } else { "Disabled" }
        UserType          = $User.UserType
        Department        = if ($User.Department) { $User.Department } else { "Unassigned" }
        JobTitle          = if ($User.JobTitle) { $User.JobTitle } else { "Unassigned" }
        CreatedDate       = $User.CreatedDateTime.ToString("yyyy-MM-dd")
    }
}

# Display summary metrics in console
$TotalUsers    = $AuditResults.Count
$EnabledCount  = ($AuditResults | Where-Object { $_.AccountStatus -eq "Enabled" }).Count
$DisabledCount = ($AuditResults | Where-Object { $_.AccountStatus -eq "Disabled" }).Count

Write-Host "[+] Audit Complete: $TotalUsers Total | $EnabledCount Enabled | $DisabledCount Disabled`n" -ForegroundColor Green
$AuditResults | Format-Table -AutoSize

# Export timestamped CSV report
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}
$Timestamp  = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportPath = Join-Path $OutputDir "Entra-User-Audit-$Timestamp.csv"
$AuditResults | Export-Csv -Path $ReportPath -NoTypeInformation

Write-Host "[+] CSV Report saved to: $ReportPath`n" -ForegroundColor Yellow
