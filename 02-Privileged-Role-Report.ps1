<#
.SYNOPSIS
    Audits all active Microsoft Entra ID directory roles and exports privileged role assignments to CSV.
.DESCRIPTION
    Enumerates activated directory roles, resolves each assigned member (users or service principals),
    flags high-privilege roles (Global Administrator), and exports a governance report.
#>

[CmdletBinding()]
param(
    [string]$TenantId = "kcarter0717gmail.onmicrosoft.com",
    [string]$OutputDir = ".\reports"
)

$Context = Get-MgContext
if (-not $Context) {
    Connect-MgGraph -TenantId $TenantId -Scopes "RoleManagement.Read.Directory", "Directory.Read.All" -UseDeviceCode -NoWelcome
}

Write-Host "[+] Scanning active Entra ID directory roles..." -ForegroundColor Cyan

$ActiveRoles = Get-MgDirectoryRole -All
$RoleReport  = foreach ($Role in $ActiveRoles) {
    $Members = Get-MgDirectoryRoleMember -DirectoryRoleId $Role.Id -All
    foreach ($Member in $Members) {
        $DisplayName = $Member.AdditionalProperties["displayName"]
        $UPN         = $Member.AdditionalProperties["userPrincipalName"]
        $ObjectType  = $Member.AdditionalProperties["@odata.type"] -replace "#microsoft.graph.", ""

        [PSCustomObject]@{
            RoleName      = $Role.DisplayName
            RiskTier      = if ($Role.DisplayName -eq "Global Administrator") { "CRITICAL" } else { "ELEVATED" }
            PrincipalName = if ($DisplayName) { $DisplayName } else { $Member.Id }
            Identifier    = if ($UPN) { $UPN } else { "ServicePrincipal / Object" }
            PrincipalType = $ObjectType
        }
    }
}

Write-Host "[+] Privileged Role Audit Complete: $($RoleReport.Count) active role assignments found.`n" -ForegroundColor Green
$RoleReport | Format-Table -AutoSize

$Timestamp  = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportPath = Join-Path $OutputDir "Entra-Privileged-Roles-$Timestamp.csv"
$RoleReport | Export-Csv -Path $ReportPath

Write-Host "[+] Privileged Role CSV saved to: $ReportPath`n" -ForegroundColor Yellow
