# Microsoft 365 tenant assessment

[![test](https://github.com/williams1787/m365-tenant-assessment/actions/workflows/test.yml/badge.svg)](https://github.com/williams1787/m365-tenant-assessment/actions/workflows/test.yml)

A read-only PowerShell module that answers two questions about a Microsoft 365 tenant and writes the
answer up as a report:

1. **Where does its security stand?** 18 checks: MFA, admin roles, legacy sign-in, guests, app
   consent, app secrets, sharing, Intune devices and Secure Score.
2. **Is it safe to switch on Microsoft 365 Copilot?** Copilot can read anything a user can open, so
   these 15 checks, plus an optional scan of sharing links, look for oversharing, missing
   sensitivity labels, gaps in data loss prevention (DLP) and old content. The report ends in a
   verdict (Ready, Ready with conditions or Not ready) and a list of quick fixes before a pilot.

Nothing in the tenant is changed. Every call is a read, every permission is the read-only one
Microsoft Learn names (with one exception, explained below), and tests check both.

**Tested against made-up fixture data.** The tests build fake tenants and every Microsoft 365 call
is mocked. The Copilot readiness checks have not been run against a real tenant;
[docs/run-against-a-test-tenant.md](docs/run-against-a-test-tenant.md) shows how to try them on a
test tenant of your own.

## Sample reports

| Report | Made-up tenant | Result |
| --- | --- | --- |
| [Security assessment](docs/sample-report.md) | Contoso: 52 staff, 2 guests, 50 devices | 2 fail, 12 warn |
| [Copilot readiness: locked down](samples/copilot-readiness-locked-down.md) | Copilot licensed, E5, sharing tight, labels and Copilot DLP enforced | Ready |
| [Copilot readiness: typical school](samples/copilot-readiness-typical-school.md) | A3, no Copilot, Anyone links that expire in 30 days, DLP in test mode | Not ready |
| [Copilot readiness: wide open](samples/copilot-readiness-wide-open.md) | Copilot licensed, Anyone links that never expire, no labels, no DLP, audit off | Not ready |

## Why I built it

The first question on any tenant is "where do we stand?", and before Copilot goes in, "what will it
be able to see?". Answering either by clicking through five admin centres takes a day and is never
done the same way twice. This takes minutes, gives the same answer each time, and can be run again
after the fixes to show what has changed.

What it shows: Entra ID, Conditional Access, Intune, SharePoint, Microsoft Purview and Copilot
governance; Microsoft Graph and the Exchange, Purview and SharePoint PowerShell modules;
least-privilege, read-only access; careful handling of personal data; PowerShell module design;
and testing against fake data with Pester. It pairs with
[entra-ca-baseline](https://github.com/williams1787/entra-ca-baseline): assess here, then fix MFA
and legacy sign-in with that baseline.

## Copilot readiness checks

In Microsoft's order: oversharing first, then labels and DLP, then lifecycle and audit.

| Id | Check | API or cmdlet | Permission or role (read-only) | Licence it needs |
| --- | --- | --- | --- | --- |
| CPR-01 | External sharing level, SharePoint and OneDrive | Graph `GET /admin/sharepoint/settings`; `Get-SPOTenant` for OneDrive | SharePointTenantSettings.Read.All; SharePoint Administrator (optional) | |
| CPR-02 | Default sharing link | `Get-SPOTenant` | SharePoint Administrator (optional) | |
| CPR-03 | Anyone links expire | `Get-SPOTenant` | SharePoint Administrator (optional) | |
| CPR-04 | Public Microsoft 365 groups and Teams | Graph `GET /groups` | GroupMember.Read.All | |
| CPR-05 | Guest access | Graph `GET /groupSettings`, `GET /policies/authorizationPolicy` | GroupSettings.Read.All, Policy.Read.All | |
| CPR-15 | Restricted Content Discovery | `Get-SPOSite`, `Get-SPOTenantRestrictedSearchMode` | SharePoint Administrator (optional) | Microsoft 365 Copilot |
| CPR-16 | Sharing links and Everyone grants (optional scan) | Graph `GET /sites/getAllSites`, `/drives`, `/root/delta`, `/permissions` | Sites.Read.All, Files.Read.All (application only) | |
| CPR-08 | Sensitivity labels exist | Graph `GET /security/dataSecurityAndGovernance/sensitivityLabels` | SensitivityLabel.Read | sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium) |
| CPR-09 | Labels are published | `Get-LabelPolicy` | Global Reader | sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium) |
| CPR-10 | Labels for groups and sites | Graph `GET /groupSettings`, labels as CPR-08 | GroupSettings.Read.All, SensitivityLabel.Read | sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium) and Entra ID P1 |
| CPR-11 | DLP policies are enforced | `Get-DlpCompliancePolicy` | Global Reader | |
| CPR-12 | DLP covers Microsoft 365 Copilot | `Get-DlpCompliancePolicy` | Global Reader | Microsoft 365 Copilot |
| CPR-06 | Ownerless groups and Teams | Graph `GET /groups` (owners expanded) | GroupMember.Read.All | |
| CPR-07 | Inactive sites (180 days) | Graph beta `GET /reports/getSharePointSiteUsageDetail`, `GET /admin/reportSettings` | Reports.Read.All, ReportSettings.Read.All | |
| CPR-13 | Retention, including Copilot interactions | `Get-RetentionCompliancePolicy`, `Get-AppRetentionCompliancePolicy` | Global Reader | |
| CPR-14 | Unified audit log is on | `Get-AdminAuditLogConfig` (Exchange Online) | Global Reader | |

The licence is read from Graph `GET /subscribedSkus` (LicenseAssignment.Read.All). A check whose
licence the tenant doesn't have reads **Not assessed – needs &lt;licence&gt;**, not Fail, and makes no
calls of its own. Where a PowerShell service isn't connected, its checks also read Not assessed,
with the reason. The rest still run.

**The one exception to read-only: SharePoint Online PowerShell.** Microsoft has no read-only role
for it. `Connect-SPOService` needs a SharePoint Administrator, or, app-only, the SharePoint
Sites.FullControl.All permission. The tool only ever runs `Get-SPO` cmdlets, but that account could
change settings, so the SharePoint connection is optional. Leave it out and CPR-02, CPR-03, CPR-15
and the OneDrive half of CPR-01 read Not assessed.

### The verdict

Every report prints the rule it used:

- **Not ready:** an oversharing check fails, or the unified audit log is off. Microsoft puts fixing
  oversharing and turning on auditing first.
- **Ready with conditions:** anything else fails or warns, or a check couldn't be assessed for a
  reason other than a missing licence.
- **Ready:** everything else.

Microsoft publishes no rule like this. It's my judgement, printed in full so a reader can disagree
with it. Each finding has a one-line fix and a link to Microsoft Learn. The "quick wins" are the
failing settings that take a single admin change.

### The sharing scan (`-ScanSharing`)

The settings checks show what users *could* share. The scan counts what they *have* shared, site by
site, and lists the 20 riskiest sites. It is off by default and needs an app-only sign-in.

- **What it counts:** Anyone links, organisation-wide links, specific-people links, and grants to
  Everyone or Everyone except external users. A site's score is 5 × Anyone links + 4 × Everyone
  grants + 2 × organisation-wide links.
- **No file names or content.** Each request asks Graph only for ids and sharing details, and a
  test fails if a planted file name reaches any output.
- **Options:** `-MaxSites 200` scans an even sample. `-RedactSiteNames` replaces site addresses
  with short hashes. `-ResumeFile` lets a stopped scan carry on where it left off; the file holds
  site ids and counts only.
- **Throttling:** when Graph asks it to slow down (429 or 503), it waits as long as Graph says. If
  Graph gives no time, it waits 2, 4, 8 seconds and so on, up to 60. After six tries it marks the
  site as not scanned and moves on.
- **Limits:** Microsoft Learn doesn't document how Everyone appears in Graph, so matching it is an
  inference. Graph may hide some permissions from a read-only app, so treat the counts as a
  minimum.

## Security assessment checks

| Id | Check | Pass when | Cyber Essentials |
| --- | --- | --- | :---: |
| IDN-01 | MFA is enforced for all users | Security Defaults, or an enabled CA policy for all users and apps | yes |
| IDN-02 | Users registered for MFA | 95% or more (warn from 80%) | yes |
| IDN-03 | Admins registered for MFA | every admin | yes |
| IDN-04 | Legacy authentication is blocked | Security Defaults, or an enabled CA block policy | yes |
| IDN-05 | Weak MFA methods are off | SMS and voice disabled | |
| IDN-06 | Inactive member accounts | none idle for 90 days | yes |
| IDN-07 | Password expiry | passwords don't expire (NCSC and Microsoft advice) | |
| PRV-01 | Number of Global Administrators | two to four | yes |
| PRV-02 | Separate admin accounts | no admin role on a licensed, everyday account | yes |
| EXT-01 | Who can invite guests | admins and Guest Inviters only | |
| EXT-02 | Inactive guest accounts | none idle for 90 days | |
| APP-01 | Users can consent to apps | no consent, or verified publishers and low-risk only | |
| APP-02 | Users can register apps | admins and app developers only | |
| APP-03 | App secrets and certificates | none expired or expiring within 30 days | |
| DAT-01 | SharePoint and OneDrive sharing | no "Anyone" links | |
| DEV-01 | Intune device compliance | 95% or more compliant | yes |
| DEV-02 | Supported Windows versions | no Windows 10; Windows 11 24H2 or later | yes |
| SCO-01 | Microsoft Secure Score | for information | |

All through Graph, delegated and read-only: `Policy.Read.All`, `AuditLog.Read.All`,
`User.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `Domain.Read.All`,
`SecurityEvents.Read.All`, `SharePointTenantSettings.Read.All`,
`DeviceManagementManagedDevices.Read.All`. The MFA registration report and sign-in activity need
**Entra ID P1**, and the device checks need Intune. Without them those checks read **Error** with
the reason, and the rest still run.

## Run it

Security assessment, signed in as a **Global Reader**:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./Invoke-Assessment.ps1 -TenantName Contoso        # writes reports/assessment-<date>.md
```

Copilot readiness. Graph alone covers 7 of the 15 checks; `-Organization` adds Purview and Exchange
Online, and `-SharePointAdminUrl` adds SharePoint:

```powershell
Install-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement -Scope CurrentUser
Import-Module ./TenantAssessment
Connect-CopilotReadiness -Organization contoso.onmicrosoft.com
Invoke-CopilotReadiness | ConvertTo-CopilotReadinessReport -TenantName Contoso | Set-Content copilot.md
```

Unattended, with a certificate, and with the sharing scan:

```powershell
Connect-CopilotReadiness -TenantId <tenant id> -ClientId <app id> -CertificateThumbprint <thumbprint> `
    -Organization contoso.onmicrosoft.com -SharePointAdminUrl https://contoso-admin.sharepoint.com
Invoke-CopilotReadiness -ScanSharing -MaxSites 200 -RedactSiteNames -ResumeFile ./scan.resume.json |
    ConvertTo-CopilotReadinessReport -TenantName Contoso | Set-Content copilot.md
```

[docs/run-against-a-test-tenant.md](docs/run-against-a-test-tenant.md) covers the app registration,
the certificate and the roles step by step.

**Personal data:** results hold counts only. `-IncludeNames` adds the accounts or groups behind each
finding so they can be fixed. Treat a report with names as personal data and keep it out of
anything shared.

## How it's built

- **Graph:** one function, `Invoke-TAGraph`, calls Graph, and it can only send GET. A test reads the
  module source and fails if anything else could write.
- **PowerShell cmdlets:** one wrapper runs them, and only from a list of eight `Get-` cmdlets.
- **Each check is a small block of data:** id, title, fix, Microsoft Learn link and the logic.
  Adding one takes a few lines.
- **Each Graph URL is fetched once per run:** checks that share data don't repeat calls, and paged
  results are followed to the end.
- **One gap never stops the rest:** a 403, a missing licence or a missing connection affects only
  that check.

## Tests

```powershell
Invoke-Pester ./tests
```

Four made-up tenants are used: Contoso for the security assessment, and locked down, typical school
and wide open for Copilot readiness. The tests cover:

- every check against every tenant
- Security Defaults against Conditional Access, report-only policies, paging and caching
- a 403 on one check, and Not assessed for each missing licence, connection, module or role
- the cmdlet wrapper refusing anything but its list
- the sharing scan: throttling, resume, sampling, redaction, and no file names in any output
- the verdict rule and the report layout
- the sample reports, which are rebuilt and must match the files in `samples/`
- this README: every check is in the table with the licence the code expects, and every link works

CI runs them and PSScriptAnalyzer on every push. Microsoft 365 is never called.

## Notes

- It checks settings, not behaviour. It won't spot a compromised account; use the sign-in and risk
  reports in Entra ID for that.
- The thresholds (95%, 90 and 180 days, two to four Global Administrators) follow Microsoft's
  guidance. Change them in the module to suit.
- Where Microsoft Learn differs from what you might expect (retiring features, beta-only APIs,
  roles with no read-only option), it's written down in
  [docs/copilot-readiness/plan.md](docs/copilot-readiness/plan.md).
- Written from scratch, based on the checks I run at work, with no organisation-specific details.
