<#
.SYNOPSIS
    Contains a potentially compromised Microsoft Entra ID user account and logs containment actions.
.DESCRIPTION
    Disables the target account, revokes active sign-in sessions/refresh tokens via Microsoft Graph,
    and exports a timestamped JSON containment record for SOC/IR documentation.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
param(
    [Parameter(Mandatory = $true)]
    [string]$UserPrincipalName,

    [string]$IncidentId = "INC-LAB-001",
    [string]$TenantId = "<your-tenant-id-or-domain>",
    [string]$OutputDir = ".\reports"
)

$Context = Get-MgContext
if (-not $Context) {
    Connect-MgGraph -TenantId $TenantId -Scopes "User.ReadWrite.All", "Directory.Read.All" -UseDeviceCode -NoWelcome
    $Context = Get-MgContext
}

$User = Get-MgUser -Filter "userPrincipalName eq '$UserPrincipalName'" -Property Id, DisplayName, UserPrincipalName, AccountEnabled
if (-not $User) {
    throw "User not found in Entra ID: $UserPrincipalName"
}

Write-Host "`n[!] Initiating containment for $($User.DisplayName) ($($User.UserPrincipalName)) [$IncidentId]" -ForegroundColor Red

$AccountDisabled = $false
$SessionsRevoked = $false

if ($PSCmdlet.ShouldProcess($User.UserPrincipalName, "Disable account and revoke active sign-in sessions")) {
    try {
        Update-MgUser -UserId $User.Id -AccountEnabled:$false
        $AccountDisabled = $true
        Write-Host "    [+] Account sign-in disabled." -ForegroundColor Yellow
    }
    catch {
        Write-Warning "Failed to disable account: $($_.Exception.Message)"
    }

    try {
        $Uri = "https://graph.microsoft.com/v1.0/users/$($User.Id)/revokeSignInSessions"
        Invoke-MgGraphRequest -Method POST -Uri $Uri | Out-Null
        $SessionsRevoked = $true
        Write-Host "    [+] Active refresh tokens / sign-in sessions revoked." -ForegroundColor Yellow
    }
    catch {
        Write-Warning "Failed to revoke sign-in sessions: $($_.Exception.Message)"
    }
}

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogRecord = [PSCustomObject]@{
    TimestampUtc      = (Get-Date).ToUniversalTime().ToString("o")
    IncidentId        = $IncidentId
    UserId            = $User.Id
    DisplayName       = $User.DisplayName
    UserPrincipalName = $User.UserPrincipalName
    AccountDisabled   = $AccountDisabled
    SessionsRevoked   = $SessionsRevoked
    OperatorContext   = $Context.TenantId
}

$LogPath = Join-Path $OutputDir "Containment-$IncidentId-$Timestamp.json"
$LogRecord | ConvertTo-Json -Depth 3 | Set-Content -Path $LogPath -Encoding UTF8

Write-Host "[+] Containment log saved to: $LogPath`n" -ForegroundColor Green
$LogRecord | Format-List
