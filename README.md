# Microsoft Entra ID Security Automation (PowerShell + Microsoft Graph)

Modular PowerShell 7 automation toolkit for Microsoft Entra ID identity hygiene, privileged role governance, and incident containment using the Microsoft Graph SDK.

## Project Structure

- `01-User-Audit.ps1` - Queries user directory hygiene attributes (`AccountEnabled`, `Department`, `JobTitle`, `UserType`, `CreatedDateTime`) and exports a timestamped CSV report.
- `02-Privileged-Role-Report.ps1` - Enumerates activated directory roles, resolves assigned users/service principals, tags risk tiers (`CRITICAL` vs. `ELEVATED`), and exports a governance CSV.
- `03-Incident-Containment.ps1` - Contains potentially compromised accounts (disables sign-in, revokes active sessions/refresh tokens), supports `-WhatIf` dry runs via `SupportsShouldProcess`, and writes a JSON incident record.

## Prerequisites & Auth Notes

- PowerShell 7 (`pwsh`)
- Microsoft Graph SDK modules: `Microsoft.Graph.Authentication`, `Microsoft.Graph.Users`, `Microsoft.Graph.Identity.DirectoryManagement`
- On Windows environments where WAM causes sign-in errors, disable WAM (`Set-MgGraphOption -DisableLoginByWAM $true`) and authenticate with `-UseDeviceCode`.

## Usage Examples

```powershell
# 1. User posture audit
.\01-User-Audit.ps1 -TenantId "<your-tenant-id-or-domain>"

# 2. Privileged role governance report
.\02-Privileged-Role-Report.ps1 -TenantId "<your-tenant-id-or-domain>"

# 3. Incident containment (dry run first, then live)
.\03-Incident-Containment.ps1 -UserPrincipalName "user@domain.onmicrosoft.com" -IncidentId "INC-2026-104" -WhatIf
.\03-Incident-Containment.ps1 -UserPrincipalName "user@domain.onmicrosoft.com" -IncidentId "INC-2026-104"
```
