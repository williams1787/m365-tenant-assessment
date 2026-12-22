# Copilot readiness: plan

A set of read-only checks that show whether a Microsoft 365 tenant is ready to switch on Microsoft
365 Copilot and agents. Copilot answers from whatever a user can already open, so the questions are
the ones Microsoft asks in its
[secure and governed foundation blueprint](https://learn.microsoft.com/copilot/plan/secure-govern-copilot-foundational-deployment-guidance):
is content overshared, is sensitive content labelled, does DLP stop Copilot using it, and is old
content cleared away.

Status: **built** (phases 1-6): all 15 checks, the sharing scan, the readiness report, the README
and [a guide to running it on a test tenant](../run-against-a-test-tenant.md). Tested against the
made-up tenants below. Every API, cmdlet, permission and licence below was checked against Microsoft Learn in
December 2026.

## How it fits the existing tool

- New commands in the same module: `Invoke-CopilotReadiness` and `ConvertTo-CopilotReadinessReport`.
  The 18 security checks, their report and their tests don't change.
- Same building blocks: Graph calls go through `Invoke-TAGraph` (GET only) and `Get-TAData`
  (cached per run, follows `@odata.nextLink`); each check is a small data block with an id, title,
  recommendation, Microsoft Learn link and a `Run` script block.
- Two new pieces: a `Licence` key on each check, and a new status, **Not assessed**, used when the
  tenant lacks the licence a check depends on ("Not assessed – needs Microsoft 365 Copilot") or
  when an optional connection wasn't made. A missing licence is not a failure.
- PowerShell cmdlets (Purview, Exchange Online, SharePoint) go through one wrapper that will only
  run `Get-*` cmdlets from a fixed list, so tests can feed it fixture output and a test can prove
  nothing writes.
- Ids use the prefix `CPR-`. None of these checks maps to a Cyber Essentials control, so the
  readiness report has no Cyber Essentials line.

## The checks

| Id | Check | Why it matters for Copilot | Source | Read-only permission or role | Licence | Pass / Warn / Fail |
|---|---|---|---|---|---|---|
| CPR-01 | External sharing level, SharePoint and OneDrive | "Anyone" links put content outside sign-in; Copilot surfaces whatever has been shared to a user | Graph v1.0 `GET /admin/sharepoint/settings` (`sharingCapability`); `Get-SPOTenant` `OneDriveSharingCapability` | SharePointTenantSettings.Read.All; SharePoint Administrator (optional) | none | Pass: no Anyone links. Warn: Anyone allowed, or OneDrive looser than SharePoint. OneDrive part "not assessed" without the SharePoint connection |
| CPR-02 | Default sharing link type and permission | A default of "People in your organization" makes every share an org-wide grant Copilot can use | `Get-SPOTenant` `DefaultSharingLinkType`, `DefaultLinkPermission` | SharePoint Administrator (optional) | none | Pass: Direct (specific people) and View. Warn: Internal or Edit. Fail: AnonymousAccess, or None (Learn: falls back to the most permissive link) |
| CPR-03 | "Anyone" links expire | Old Anyone links stay live for ever unless an expiry is set | `Get-SPOTenant` `RequireAnonymousLinksExpireInDays` | SharePoint Administrator (optional) | none | Pass: Anyone off, or 1–30 days. Warn: 31–730 days. Fail: 0 (no expiry) with Anyone on |
| CPR-04 | Public Microsoft 365 groups and Teams | Everyone in the organisation can read a public group's files, so Copilot can draw on them for anyone | Graph v1.0 `GET /groups?$filter=groupTypes/any(c:c eq 'Unified')&$select=id,displayName,visibility,resourceProvisioningOptions&$expand=owners($select=id)` | GroupMember.Read.All | none | Pass: none public. Warn: up to 10%. Fail: over 10% |
| CPR-05 | Guest access | Guests with member-level directory access, or in every group, widen who can see what | Graph v1.0 `GET /groupSettings` (`Group.Unified`: `AllowGuestsToAccessGroups`, `AllowToAddGuests`) and `GET /policies/authorizationPolicy` (`guestUserRoleId`) | GroupSettings.Read.All, Policy.Read.All | none | Pass: guests limited (`10dae51f-…`) or restricted (`2af84b1e-…`), and only admins can add guests to groups (or guests can't use groups). Warn: group owners can add guests. Fail: guests have the same directory access as members (`a0b1b346-…`) |
| CPR-06 | Ownerless groups and Teams | Nobody reviews access to a group without an owner | Same call as CPR-04 (`owners` expanded) | GroupMember.Read.All | none | Pass: none. Warn: up to 5%. Fail: over 5% |
| CPR-07 | Inactive sites | Stale content gives Copilot stale answers and keeps old permissions alive | Graph **beta** `GET /reports/getSharePointSiteUsageDetail(period='D180')?$format=application/json` (`lastActivityDate`); v1.0 `GET /admin/reportSettings` | Reports.Read.All, ReportSettings.Read.All | none | Pass: under 10% of sites with no activity in 180 days. Warn: 10–25%. Fail: over 25%. Deleted sites and redirects from renamed sites are left out |
| CPR-08 | Sensitivity labels exist | Labels are how Purview and DLP tell Copilot what is sensitive | Graph v1.0 `GET /security/dataSecurityAndGovernance/sensitivityLabels` (`isEnabled`, `applicableTo`) | SensitivityLabel.Read | Microsoft 365 E3/A3/Business Premium (manual labels) | Pass: 3 or more enabled labels. Warn: 1–2. Fail: none |
| CPR-09 | Labels are published | A label nobody can see is never applied | `Get-LabelPolicy` (`Mode`, `DistributionStatus`, `Labels`) | Global Reader (Security & Compliance app-only) | E3/A3/Business Premium | Pass: an enforced, distributed policy publishes labels to everyone. Warn: scoped to some users or not distributed. Fail: no policy |
| CPR-10 | Labels for groups and sites | Container labels set privacy and sharing for whole Teams and sites | Graph v1.0 `GET /groupSettings` (`EnableMIPLabels`) and the labels from CPR-08 (`applicableTo` includes `site` or `unifiedGroup`) | GroupSettings.Read.All, SensitivityLabel.Read | E3/A3/Business Premium; Entra ID P1 | Pass: enabled and a site/group label exists. Warn: enabled, no such label. Fail: not enabled |
| CPR-11 | DLP policies exist and are enforced | Policies in test mode don't stop anything | `Get-DlpCompliancePolicy` (`Mode`: Enable, TestWithNotifications, TestWithoutNotifications, Disable) | Global Reader | E3/A3 for Exchange, SharePoint and OneDrive DLP | Pass: at least one in `Enable`. Warn: only test modes. Fail: none |
| CPR-12 | DLP covers Microsoft 365 Copilot | The "Microsoft Copilot, Copilot Chat, and Copilot Cowork" location stops Copilot processing labelled content and sensitive prompts | `Get-DlpCompliancePolicy` (Copilot location `470f2276-e011-4e9d-a6ec-20768be3a4b0`, enforcement plane `CopilotExperiences`) | Global Reader | Microsoft 365 Copilot; E5/A5 for label conditions | Pass: an enforced Copilot policy. Warn: test mode only. Fail: none |
| CPR-13 | Retention, including Copilot interactions | Keeps what must be kept, deletes what shouldn't linger, and covers Copilot prompts and responses | `Get-RetentionCompliancePolicy -DistributionDetail`; `Get-AppRetentionCompliancePolicy` (`Applications` includes `User:M365Copilot`) | Global Reader | E3/A3; Copilot interactions need a Copilot licence | Pass: enabled policies for SharePoint, OneDrive and Exchange, and one for Microsoft Copilot experiences. Warn: Copilot covered only by a legacy "Teams chats and Copilot interactions" policy (stops covering Copilot on 15 January 2027). Fail: none |
| CPR-14 | Unified audit log is on | Without it there is no record of Copilot prompts or what they touched | `Get-AdminAuditLogConfig` in **Exchange Online** PowerShell (`UnifiedAuditLogIngestionEnabled`) | Global Reader (Exchange Online app-only) | none | Pass: True. Fail: False |
| CPR-15 | Restricted Content Discovery | Keeps chosen sites out of Copilot and org-wide search while their permissions are fixed | `Get-SPOSite` (`RestrictContentOrgWideSearch`); `Get-SPOTenantRestrictedSearchMode` | SharePoint Administrator (optional) | Microsoft 365 Copilot or SharePoint Advanced Management | Info: number of sites restricted. Warn: Restricted SharePoint Search still on (retiring) |

Licences are read once per run from Graph v1.0 `GET /subscribedSkus` (LicenseAssignment.Read.All),
as the service plans of enabled subscriptions (Learn's "Product names and service plan identifiers
for licensing"):

| Licence | Service plans that count |
|---|---|
| Microsoft 365 Copilot | `M365_COPILOT_BUSINESS_CHAT` (in `Microsoft_365_Copilot` and `Microsoft_365_Copilot_EDU`) |
| Sensitivity labels | `MIP_S_CLP1`, `MIP_S_CLP2`, `RMS_S_PREMIUM`, `RMS_S_PREMIUM2` (E3/E5, A3/A5, Business Premium) |
| Entra ID P1 | `AAD_PREMIUM`, `AAD_PREMIUM_P2` |

If the subscriptions can't be read, every check runs and its own result stands.

## Where Microsoft Learn differs from the brief

1. **No read-only role for SharePoint Online PowerShell.** `Get-SPOTenant` and `Get-SPOSite` need a
   SharePoint Administrator, and Learn doesn't name a read-only app-only permission. The SharePoint
   connection is therefore optional, off unless asked for, and limited to `Get-SPO*` cmdlets by a
   test. The README will say plainly that the role itself can make changes. Without it, CPR-02,
   CPR-03, CPR-15 and the OneDrive half of CPR-01 report "Not assessed".
2. **The audit setting can't be read in Security & Compliance PowerShell.** There
   `UnifiedAuditLogIngestionEnabled` "is always False, even when auditing is turned on". CPR-14
   uses Exchange Online PowerShell instead.
3. **Restricted SharePoint Search is retiring.** It can't be newly turned on after 31 July 2026;
   Microsoft points to Restricted Content Discovery. CPR-15 reports RCD, and flags RSS if still on.
4. **Sensitivity labels in Graph.** The v1.0 endpoint is
   `/security/dataSecurityAndGovernance/sensitivityLabels` with SensitivityLabel.Read; the older
   `/security/informationProtection/sensitivityLabels` is beta only. **No Graph API lists label
   policies**, so "published" (CPR-09) needs `Get-LabelPolicy`.
5. **Graph's SharePoint settings are thin.** `sharepointSettings` has the tenant sharing level but
   no default link type, link permission, Anyone-link expiry or OneDrive sharing level.
6. **DLP for Copilot is only partly in E3.** Blocking sensitive information in prompts comes with
   Copilot; stopping Copilot processing labelled files and emails needs E5/A5. Learn documents the
   Copilot location only as input to `New-DlpCompliancePolicy`, not how `Get-DlpCompliancePolicy`
   returns it, so that part of the fixtures is marked as an assumed shape.
7. **Retention changes on 15 January 2027.** Policies for "Teams chats and Copilot interactions"
   will cover Teams only; Copilot needs a policy for the "Microsoft Copilot experiences" location.
   Retention policy locations are only accurate with `-DistributionDetail`.
8. **SharePoint Advanced Management** comes with a Copilot licence (one licensed user is enough),
   SAM Plan 1 or E7. Learn's list of base licences for it doesn't include A1 or A3.
9. **"Everyone" and "Everyone except external users".** Learn doesn't document how these appear in
   Graph permissions. The optional scan will match the `spo-grid-all-users` login name and say it
   is an inference. Microsoft's own report for it needs a role that can change permissions.
10. **Ownerless groups have no cheap filter** (`owners/$count` isn't filterable), so owners are
    expanded on the same paged group query CPR-04 uses.
11. **Throttling.** The existing checks have no throttling code of their own: they rely on the
    Microsoft Graph PowerShell SDK, which honours `Retry-After`. The settings checks keep that. The
    optional scan makes many more calls, so it gets its own `Retry-After` handling. SharePoint
    returns `Retry-After` but not RateLimit headers.
12. **Inactive sites report is CSV in v1.0.** v1.0 returns a redirect to a CSV file; beta supports
    `$format=application/json`, which also returns per-site counts of Anyone, organisation and
    guest/member links. CPR-07 uses beta, and the scan will use those counts before reading any
    drive.
13. **Sign-in.** The existing tool signs in delegated as a Global Reader. The new Graph checks work
    that way too; certificate app-only becomes an option. For Exchange Online and Security &
    Compliance app-only, the app needs Exchange.ManageAsApp on both resources and the Global Reader
    role; certificates must use a CSP key, not CNG.
14. **Parameters, not flags.** It's PowerShell, so the scan options are `-ScanSharing`,
    `-MaxSites` and `-RedactSiteNames`.
15. **Label scopes are in Graph after all** (found in Phase 2). The v1.0 label's `applicableTo`
    includes `site` and `unifiedGroup`, so CPR-10 needs no `Get-Label`; Phase 3 only adds
    `Get-LabelPolicy` for CPR-09.
16. **Business Premium has no `MIP_S_CLP1`.** It brings labels through `RMS_S_PREMIUM` (Azure
    Information Protection P1), so the labels licence counts that plan too. `O365_BUSINESS_PREMIUM`
    is the string id of Business *Standard*; the wide-open fixture now uses `SPB`.
17. **Group.Unified defaults.** With no settings object, Microsoft's defaults apply:
    `AllowGuestsToAccessGroups` and `AllowToAddGuests` are true, `EnableMIPLabels` false. Only
    `AllowGuestsToAccessGroups` works without Entra ID P1.
18. **SharePoint app-only is not read-only either** (found in Phase 3). Learn's Zero Trust
    Assessment permissions page says app-only access to the SharePoint admin APIs needs the
    SharePoint application permission `Sites.FullControl.All`, "a broad permission, not a read-only
    scope". So SharePoint PowerShell stays optional in both sign-in modes, and the README says so.
19. **Exchange and Security & Compliance app-only roles.** Global Reader and Security Reader are
    both supported for app-only in both services; the app also needs `Exchange.ManageAsApp` on
    *Office 365 Exchange Online* (EXO) and on *Microsoft Exchange Online Protection* (S&C).
    `-CertificateThumbprint` is Windows-only and reads the CurrentUser store.
20. **Same-named cmdlet in two services.** `Get-AdminAuditLogConfig` exists in Exchange Online and
    in Security & Compliance PowerShell, and only the Exchange Online one is right (difference 2).
    The tool loads Exchange Online with `-Prefix TAExo` and runs `Get-TAExoAdminAuditLogConfig`, so it
    can't pick up the wrong one.
21. **Restricted Content Discovery has a report cmdlet, but it starts a job.**
    `Start-SPORestrictedContentDiscoverabilityReport` would create a report, which a read-only tool
    shouldn't do, so CPR-15 reads `RestrictContentOrgWideSearch` from `Get-SPOSite -Limit All`.
    `-Limit` leaves some site properties unpopulated; `RestrictContentOrgWideSearch` isn't on
    Learn's list of them.
22. **DLP and retention licences.** Learn ties DLP for SharePoint, OneDrive, Exchange and Teams to
    E3/A3 and above; the tool doesn't gate CPR-11 or CPR-13 on a licence, because an empty result
    already says what matters (no policies). Only the Copilot-location checks (CPR-12, CPR-15) are
    gated, on the Copilot licence. CPR-15 is gated on Copilot only, not on SharePoint Advanced
    Management bought on its own: the tool doesn't look up SAM's service plan, so a tenant with SAM
    but no Copilot reads Not assessed for it.
23. **Scanning permissions needs more than read, says Learn** (found in Phase 4). The delta page
    says an app must request `Sites.FullControl.All` "to process permissions correctly", in the
    section on `Prefer: deltashowsharingchanges`. The scan uses neither that header nor that
    permission: it reads the current state with Sites.Read.All and Files.Read.All, the least
    privileged Learn lists for getAllSites, drives, delta and list permissions. The README says the
    counts may be low if Graph hides permissions from a read-only app.
24. **List permissions returns only what the caller may see.** Learn: "for a non-owner caller, only
    the sharing permissions that apply to the caller are returned". With an application permission
    the app is not a user, and Learn doesn't say which rule applies; another reason the counts are
    a floor.
25. **`getAllSites` is app-only.** It has no delegated permission, so the scan can't run under the
    delegated Global Reader sign-in. It reads Not assessed with that reason.
26. **Everyone and Everyone except external users** (difference 9) are matched on SharePoint's claim
    login names and the display names Graph returns in `grantedToV2`, as seen in Microsoft Q&A
    answers. Not documented on Learn, so an inference.
27. **OneDrive accounts are left out of the scan.** `getAllSites` returns them as personal sites;
    their addresses carry people's names, and CPR-01 already covers OneDrive's sharing level.
28. **Microsoft's order has three steps, not four** (found in Phase 5). The Copilot blueprint's pillars
    are remediate oversharing, set up guardrails, and meet regulations. The report keeps the brief's
    four areas inside that order: oversharing; labels and DLP (both guardrails); then lifecycle and
    audit. Purview's agent deployment model also starts with "turn on auditing", which is why the
    audit log decides the verdict alongside oversharing.
29. **Microsoft gives no Ready / Not ready rule.** The verdict is this tool's own. It is printed in
    full on every report so a reader can disagree with it.
30. **Ownerless groups sit under lifecycle.** Learn files ownership under site lifecycle management, so
    CPR-06 is a lifecycle finding and doesn't make a tenant Not ready on its own.
31. **A free test tenant isn't a given** (found in Phase 6). The Microsoft 365 Developer Program's E5
    sandbox is limited to Visual Studio Professional or Enterprise subscribers, some partners and
    Premier or Unified Support customers. The guide says so and offers a small tenant of your own instead.
32. **SharePoint Online PowerShell is Windows-only under PowerShell 7.** Learn says to import it with
    `-UseWindowsPowerShell`. The guide says to connect with a certificate thumbprint rather than a
    certificate object when it is loaded that way.
33. **Redirects look like sites.** SharePoint leaves a redirect at the old address when a site is renamed
    or moved (Learn: "Manage site redirects"). The usage report lists them without saying so, as rows with
    no template, files or activity; that reading is an inference. CPR-07 and CPR-15 leave them out.

## What app-only Graph can't read

| Needed for | Use instead |
|---|---|
| Label policies (CPR-09) | Security & Compliance PowerShell `Get-LabelPolicy` |
| DLP (CPR-11, CPR-12), retention (CPR-13) | Security & Compliance PowerShell |
| Unified audit log setting (CPR-14) | Exchange Online PowerShell |
| Default links, Anyone expiry, OneDrive sharing, Restricted Content Discovery (CPR-01–03, CPR-15) | SharePoint Online PowerShell (SharePoint Administrator) |

## Test fixtures

`tests/CopilotFixtures.ps1` builds three made-up tenants, each a set of Graph responses (keyed by
URL, version included) and cmdlet outputs (keyed by cmdlet name):

| | Locked down | Typical school | Wide open |
|---|---|---|---|
| Copilot licence | yes | no (A3 only) | yes |
| External sharing | existing guests only | Anyone, 30-day expiry | Anyone, no expiry |
| Default link | specific people, view | people in the organisation, view | Anyone, edit |
| Public groups | none | 12% | 75% |
| Ownerless groups | none | 2 of 25 | 6 of 20 |
| Inactive sites | 1 of 30 | 9 of 40 | 14 of 20 |
| Labels | 5, published to everyone, site labels on | 3, published to staff only, no site labels | none |
| DLP | enforced, including Copilot | test mode only | none |
| Retention | SharePoint, OneDrive, Exchange and Copilot experiences | legacy Teams and Copilot policy | none |
| Audit log | on | on | off |
| Restricted Content Discovery | 3 sites | not licensed | none |

All names and domains are made up (`.example`).

## Phases

1. Plan and fixtures (done).
2. Graph checks: CPR-01 (SharePoint part), 04–08, 10, the licence lookup, **Not assessed**,
   optional certificate sign-in, permissions in the README (done).
3. Purview, Exchange Online and SharePoint PowerShell: CPR-01 (OneDrive part), 02, 03, 09,
   11–15; the `Get-*`-only cmdlet wrapper; roles in the README (done).
4. Optional oversharing scan (`-ScanSharing`): per-site link counts and Everyone grants, top 20
   riskiest sites, `-MaxSites`, `-RedactSiteNames`, progress and resume. No file names in output. (done; CPR-16)
5. Readiness report: Ready / Ready with conditions / Not ready, with the rule shown; findings in
   Microsoft's order (oversharing, labels, DLP, lifecycle); quick wins; samples in `/samples/`. (done)
6. README for readers and `docs/run-against-a-test-tenant.md`. (done)
