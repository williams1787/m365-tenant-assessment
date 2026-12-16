# Microsoft 365 tenant assessment

[![test](https://github.com/williams1787/m365-tenant-assessment/actions/workflows/test.yml/badge.svg)](https://github.com/williams1787/m365-tenant-assessment/actions/workflows/test.yml)

**What it is:** a read-only PowerShell assessment of a Microsoft 365 tenant's security. It runs 18
checks through Microsoft Graph (MFA, admin roles, legacy authentication, guests, app consent, app
secrets, SharePoint sharing, Intune devices, Secure Score) and writes a Markdown report: what passed,
what didn't, and what to do about it, with a link to Microsoft's guidance for each.

**Why I built it:** the first question on any tenant is "where do we stand?". Answering it by clicking
through five admin centres takes a day and is never done the same way twice. This answers it in a
couple of minutes, the same way every time, without changing anything, so it can be run on a
customer's tenant on day one and again after the fixes to show progress.

**What it shows:** Entra ID, Conditional Access, Intune and Microsoft 365 security knowledge,
Microsoft Graph, least-privilege read-only access, PowerShell module design, and testing against a
fake tenant. It pairs with [entra-ca-baseline](https://github.com/williams1787/entra-ca-baseline):
assess here, then fix MFA and legacy authentication with that baseline.

See [docs/sample-report.md](docs/sample-report.md) for a full report from the test tenant.

---

## Run it

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./Invoke-Assessment.ps1 -TenantName Contoso
```

It signs in with delegated, **read-only** permissions (an admin consents once), prints the results,
and writes `reports/assessment-<date>.md`. Sign in as a **Global Reader**, which sees everything here
without being able to change anything.

Or use the module directly:

```powershell
Import-Module ./TenantAssessment
Connect-TenantAssessment
$r = Invoke-TenantAssessment                     # -Only IDN-01, IDN-02 or -Skip DEV-01 to choose
$r | Where-Object Status -in Fail, Warn | Format-Table Id, Title, Detail
$r | ConvertTo-TenantAssessmentReport -TenantName Contoso | Set-Content contoso.md
```

**Personal data:** results hold counts only. `-IncludeNames` adds the accounts behind each finding
(who has no MFA, which guests are stale) so they can be fixed; treat a report with names as personal
data and keep it out of anything shared.

## The checks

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

A report reads Fail, Warn, Pass or Info for each, and **Error** when a check couldn't run (a missing
permission, or a licence the tenant doesn't have), so one gap never stops the rest.

## Permissions and licences

All delegated and read-only: `Policy.Read.All`, `AuditLog.Read.All`, `User.Read.All`,
`RoleManagement.Read.Directory`, `Application.Read.All`, `Domain.Read.All`,
`SecurityEvents.Read.All`, `SharePointTenantSettings.Read.All`,
`DeviceManagementManagedDevices.Read.All`.

The MFA registration report and sign-in activity need **Entra ID P1** (in Microsoft 365 Business
Premium, E3/E5 and A3/A5). The device checks need Intune. Without them, those checks show as Error and
the rest still run.

## Copilot readiness (in progress)

A second set of read-only checks asks whether the tenant is safe to switch on Microsoft 365
Copilot and agents. Copilot answers from whatever a user can already open, so these look for
oversharing, missing sensitivity labels and stale content. The plan, with every check, is in
[docs/copilot-readiness/plan.md](docs/copilot-readiness/plan.md). All 15 checks, the optional
sharing scan and the readiness report are built. Tested against made-up fixture data only.

```powershell
Import-Module ./TenantAssessment
# Graph, plus Security & Compliance and Exchange Online (Global Reader is enough for all three)
Connect-CopilotReadiness -Organization contoso.onmicrosoft.com
Invoke-CopilotReadiness | Format-Table Id, Status, Title, Detail -Wrap
Invoke-CopilotReadiness | ConvertTo-CopilotReadinessReport -TenantName Contoso | Set-Content copilot.md
```

### The readiness report

`ConvertTo-CopilotReadinessReport` writes Markdown in this order:

1. **A verdict**, Ready, Ready with conditions or Not ready, with its reasons and the rule used:
   - **Not ready:** any oversharing check fails, or the unified audit log is off.
   - **Ready with conditions:** anything else warns or fails, or a check couldn't be assessed for a
     reason other than a missing licence.
   - **Ready:** everything else.
2. **Quick wins before a Copilot pilot:** the failing or warning settings that take one change in an
   admin centre, oversharing first.
3. **Findings** in Microsoft's order (oversharing, sensitivity labels, data loss prevention,
   lifecycle and audit). Each problem has a one-line fix and a Microsoft Learn link. With
   `-ScanSharing`, the riskiest sites are listed under oversharing.

Sample reports from the three made-up tenants the tests use:

| Sample | Made-up tenant | Verdict |
| --- | --- | --- |
| [samples/copilot-readiness-locked-down.md](samples/copilot-readiness-locked-down.md) | Copilot licensed, E5, sharing tight, labels and Copilot DLP enforced | Ready |
| [samples/copilot-readiness-typical-school.md](samples/copilot-readiness-typical-school.md) | A3, no Copilot, Anyone links with a 30-day expiry, DLP in test mode | Not ready |
| [samples/copilot-readiness-wide-open.md](samples/copilot-readiness-wide-open.md) | Copilot licensed, Anyone links with no expiry, no labels, no DLP, audit off | Not ready |

A test rebuilds each sample from the fixtures and fails if the file in `samples/` is out of date.

Add `-SharePointAdminUrl https://contoso-admin.sharepoint.com` for the four checks that need
SharePoint Online PowerShell (see the warning below). Unattended, with a certificate:

```powershell
Connect-CopilotReadiness -TenantId <tenant id> -ClientId <app id> -CertificateThumbprint <thumbprint> `
    -Organization contoso.onmicrosoft.com -SharePointAdminUrl https://contoso-admin.sharepoint.com
```

The thumbprint reads the Windows certificate store; elsewhere pass `-Certificate`. Each PowerShell
service is optional: one that isn't asked for, or won't connect, turns its checks into **Not
assessed** with the reason, and the rest still run.

### Graph checks

| Id | Check | Graph API | Permission | Licence |
| --- | --- | --- | --- | --- |
| CPR-01 | External sharing level (SharePoint) | `GET /admin/sharepoint/settings` | SharePointTenantSettings.Read.All | |
| CPR-04 | Public Microsoft 365 groups and Teams | `GET /groups` (Microsoft 365 groups, owners expanded) | GroupMember.Read.All | |
| CPR-05 | Guest access | `GET /groupSettings`, `GET /policies/authorizationPolicy` | GroupSettings.Read.All, Policy.Read.All | |
| CPR-06 | Ownerless groups and Teams | `GET /groups` (as CPR-04) | GroupMember.Read.All | |
| CPR-07 | Inactive sites (no activity for 180 days) | beta `GET /reports/getSharePointSiteUsageDetail`, `GET /admin/reportSettings` | Reports.Read.All, ReportSettings.Read.All | |
| CPR-08 | Sensitivity labels exist | `GET /security/dataSecurityAndGovernance/sensitivityLabels` | SensitivityLabel.Read | E3/E5, A3/A5 or Business Premium |
| CPR-10 | Labels for groups and sites | `GET /groupSettings`, labels as CPR-08 | GroupSettings.Read.All, SensitivityLabel.Read | as CPR-08, plus Entra ID P1 |
| | Licence lookup (all checks) | `GET /subscribedSkus` | LicenseAssignment.Read.All | |

### PowerShell checks

Every cmdlet goes through one wrapper that runs only the eight `Get-` cmdlets below; anything else
is refused, and a test reads the source to prove nothing can write.

| Id | Check | Cmdlet | Service | Licence |
| --- | --- | --- | --- | --- |
| CPR-01 | External sharing level (OneDrive part) | `Get-SPOTenant` | SharePoint Online | |
| CPR-02 | Default sharing link | `Get-SPOTenant` | SharePoint Online | |
| CPR-03 | Anyone links expire | `Get-SPOTenant` | SharePoint Online | |
| CPR-09 | Labels are published | `Get-LabelPolicy` | Security & Compliance | E3/E5, A3/A5 or Business Premium |
| CPR-11 | DLP policies are enforced | `Get-DlpCompliancePolicy` | Security & Compliance | |
| CPR-12 | DLP covers Microsoft 365 Copilot | `Get-DlpCompliancePolicy` | Security & Compliance | Microsoft 365 Copilot |
| CPR-13 | Retention, including Copilot interactions | `Get-RetentionCompliancePolicy -DistributionDetail`, `Get-AppRetentionCompliancePolicy` | Security & Compliance | |
| CPR-14 | Unified audit log is on | `Get-AdminAuditLogConfig` | Exchange Online | |
| CPR-15 | Restricted Content Discovery | `Get-SPOSite -Limit All`, `Get-SPOTenantRestrictedSearchMode` | SharePoint Online | Microsoft 365 Copilot |

Roles, from Microsoft Learn:

| Service | Delegated | App-only (certificate) |
| --- | --- | --- |
| Security & Compliance PowerShell | Global Reader | Application permission **Exchange.ManageAsApp** on *Microsoft Exchange Online Protection*, admin consent, and the **Global Reader** role on the app |
| Exchange Online PowerShell | Global Reader | **Exchange.ManageAsApp** on *Office 365 Exchange Online*, admin consent, and **Global Reader** on the app |
| SharePoint Online PowerShell | **SharePoint Administrator** | SharePoint application permission **Sites.FullControl.All**, admin consent |

**SharePoint Online PowerShell has no read-only role.** Learn says `Connect-SPOService` needs a
SharePoint Administrator, and app-only access to the SharePoint admin APIs needs Sites.FullControl.All,
"a broad permission, not a read-only scope". This tool only ever runs `Get-SPO` cmdlets, but the
account or app could change settings, so it is optional: leave out `-SharePointAdminUrl` and CPR-02,
CPR-03, CPR-15 and the OneDrive half of CPR-01 read Not assessed.

Two details from Learn the code follows. `Get-AdminAuditLogConfig` is run in Exchange Online, loaded
with the prefix `Exo`, because in Security & Compliance PowerShell `UnifiedAuditLogIngestionEnabled`
is always False. And Exchange and Security & Compliance app-only certificates must use a CSP key,
not CNG.

Every permission is the read-only one Microsoft Learn names as least privileged, delegated or
application. When the tenant lacks a check's licence, the check reads **Not assessed – needs
&lt;licence&gt;** instead of failing, and makes none of its own calls. A missing PowerShell connection,
module or role also reads **Not assessed**, with the reason. Any other failure reads **Error** with
the reason, and the rest carry on. Throttling is handled the same way as the main assessment: the
Graph PowerShell SDK waits for `Retry-After`.

### Optional sharing scan (`-ScanSharing`)

Off by default. The settings checks say what users *could* share; the scan counts what they
*have* shared, site by site, and adds a sixteenth result, CPR-16, with the 20 riskiest sites.

```powershell
Connect-CopilotReadiness -TenantId <tenant id> -ClientId <app id> -CertificateThumbprint <thumbprint>
Invoke-CopilotReadiness -ScanSharing -MaxSites 200 -RedactSiteNames -ResumeFile ./scan.resume.json
(Invoke-CopilotReadiness -Only CPR-16 -ScanSharing).Scan.TopSites | Format-Table
```

| Step | Graph API (v1.0) | Application permission |
| --- | --- | --- |
| List sites (OneDrive accounts left out) | `GET /sites/getAllSites` | Sites.Read.All |
| Each site's libraries | `GET /sites/{id}/drives` | Sites.Read.All |
| Where sharing starts in each library | `GET /drives/{id}/root/delta` with `Prefer: hierarchicalsharing` | Files.Read.All |
| The links and grants on those items | `GET /drives/{id}/items/{id}/permissions` | Files.Read.All |

- **App-only only.** Listing every site has no delegated permission, so the scan needs a
  certificate sign-in. Without one, CPR-16 reads Not assessed.
- **What it counts:** Anyone links, organisation-wide links and specific-people links, and grants
  to *Everyone* or *Everyone except external users*. A permission inherited from a parent folder is
  counted once, where it starts.
- **How sites are ranked:** score = 5 × Anyone links + 4 × Everyone grants + 2 × organisation-wide
  links. The rule is printed with the results.
- **No file names or content, ever.** Every request uses `$select` to ask only for ids and sharing
  details, so names are never sent to the tool. Nothing about an item is kept beyond the counts.
  A test plants file names in the fixtures and fails if any reaches the output or the resume file.
- **`-MaxSites`** scans an even sample across the site list and says it is a sample.
  **`-RedactSiteNames`** shows each site as `Site` and the first eight characters of a SHA-256 of its
  id, instead of its address.
- **Throttling:** on a 429 or 503 the scan waits for `Retry-After`, or 2, 4, 8 … seconds (at most 60)
  when there is none, and stops after six attempts. A site that still fails is listed as not
  scanned and the rest carry on. Progress shows site by site.
- **`-ResumeFile`** saves progress after each site: site ids and counts, no addresses. Run the same
  command again and finished sites are skipped. A file from a different set of sites is ignored
  with a warning. It is git-ignored (`*.resume.json`); delete it when you're done.

Two things Microsoft Learn doesn't settle, so treat them as limits:

- **Everyone and Everyone except external users.** Learn doesn't document how they appear in
  Graph. The scan matches SharePoint's claim names (`spo-grid-all-users`, `c:0(.s|true`) and display
  names, which is an inference.
- **Permissions.** The delta page says an app that processes permission *changes* needs
  Sites.FullControl.All. This scan reads the current state with read-only permissions, the
  least-privileged ones Learn lists for each call. If Graph hides some permissions from a read-only
  app, the counts will be low, not high.

## How it's built

- One function, `Invoke-TAGraph`, talks to Graph, and it can only send GET. A test reads the module's
  source and fails if anything else could write.
- Each Graph URL is fetched once per run and cached, so checks that share data (users, the
  authorisation policy) don't repeat calls. Paged results are followed to the end.
- Each check is a small block of data (id, title, recommendation, Microsoft link, and the logic), so
  adding one is a few lines.

## Tests

```powershell
Invoke-Pester ./tests
```

39 tests against a made-up Contoso tenant with a realistic mix of good and bad settings: every check's
result and wording, Security Defaults versus Conditional Access, report-only policies, risk-based
policies that don't count as MFA for everyone, authentication strengths, paging, a 403 on one check,
names only when asked for, and the report's layout.

The Copilot readiness checks have their own tests against three made-up tenants (locked down, a
typical school, wide open): every check against every tenant, the Not assessed path when a licence,
connection, module or role is missing, paging, caching, a 403 on one check, the cmdlet wrapper
refusing anything but its `Get-` list, and names only when asked for. The sharing scan is tested on
made-up sites:
- counts by scope, and Everyone grants
- the top 20 and its order
- paging
- `-MaxSites` and `-RedactSiteNames`
- 429 and 503 handling, with and without `Retry-After`
- giving up on one site
- progress
- resume, including a file for different sites
- no file names in any output

Graph and every cmdlet are mocked: no test calls Microsoft 365. CI runs all the tests, plus PSScriptAnalyzer, on each push.

## Notes

- This assesses settings, not behaviour: it won't spot a compromised account. Pair it with the sign-in
  and risk reports in Entra ID.
- Thresholds (95%, 90 days, two to four Global Admins) follow Microsoft's guidance; change them in the
  module to suit.
- Written from scratch, based on the checks I run at work, with no organisation-specific details.
