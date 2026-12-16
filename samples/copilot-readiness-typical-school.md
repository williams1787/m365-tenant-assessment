# Copilot readiness: Tailspin School (made-up)

*Sample output of `Invoke-CopilotReadiness -ScanSharing | ConvertTo-CopilotReadinessReport`, run against a made-up tenant from the tests: Tailspin School: A3 for staff and pupils, no Copilot. Anyone links with a 30-day expiry, labels for staff only, DLP in test mode. No real tenant data.*

Run 16 December 2026. Read-only: nothing in the tenant was changed.

## Verdict: Not ready

- 2 oversharing check(s) fail: CPR-04 Public Microsoft 365 groups and Teams, CPR-16 Sharing links and Everyone grants (scan).

**4 fail, 7 warn, 3 pass, 0 for information, 2 not assessed, 0 could not run.**

How the verdict is worked out:

- **Not ready** if any oversharing check fails, or the unified audit log is off. Microsoft puts fixing oversharing and turning on auditing first.
- **Ready with conditions** if neither is true, but a check warns or fails, or a check could not be assessed for a reason other than a licence the tenant does not have (a missing connection, role or permission).
- **Ready** if every check passes or is for information, apart from checks that need a licence the tenant does not have.

## Quick wins before a Copilot pilot

Settings changes that cut the most risk for the least work, in the order to make them:

1. **CPR-01 External sharing level**: Turn Anyone links off for SharePoint and OneDrive, or allow them only on the sites that need them. [Microsoft Learn](https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off)
2. **CPR-02 Default sharing link**: Set the default sharing link to Specific people, with view access. [Microsoft Learn](https://learn.microsoft.com/sharepoint/change-default-sharing-link)
3. **CPR-05 Guest access**: Restrict guest access to the directory, and let only admins add guests to groups. [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-settings-cmdlets)
4. **CPR-10 Labels for groups and sites**: Turn on labels for groups and sites (EnableMIPLabels) and scope at least one label to them. [Microsoft Learn](https://learn.microsoft.com/purview/sensitivity-labels-teams-groups-sites)
5. **CPR-09 Labels are published**: Publish the labels to all users with a label policy. [Microsoft Learn](https://learn.microsoft.com/purview/create-sensitivity-labels)

## Findings

In Microsoft's order: fix oversharing first, then set up guardrails (sensitivity labels and data loss prevention), then lifecycle and audit.

### 1. Oversharing

| Check | Result | Finding |
| --- | --- | --- |
| CPR-01 External sharing level | **WARN** | SharePoint: Anyone (links that need no sign-in). OneDrive: Anyone (links that need no sign-in). |
| CPR-02 Default sharing link | **WARN** | Default link: people in the organisation, view access. |
| CPR-03 Anyone links expire | **PASS** | Anyone links are on and expire after 30 days. |
| CPR-04 Public Microsoft 365 groups and Teams | **FAIL** | 3 of 25 Microsoft 365 groups (12%) are public, 1 of them with a team. |
| CPR-05 Guest access | **WARN** | Guest directory access: limited (the default); group owners can add guests. |
| CPR-15 Restricted Content Discovery | **NOT ASSESSED** | Not assessed – needs Microsoft 365 Copilot. |
| CPR-16 Sharing links and Everyone grants (scan) | **FAIL** | Scanned 8 of 8 sites: 7 Anyone link(s), 2 grant(s) to Everyone, 13 organisation-wide link(s), 6 specific-people link(s). |

What to do:

- **CPR-04 Public Microsoft 365 groups and Teams** (fail): Make Microsoft 365 groups and Teams private unless they are meant for everyone. [Microsoft Learn](https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing)
- **CPR-16 Sharing links and Everyone grants (scan)** (fail): Remove Anyone links and grants to Everyone on the riskiest sites first. [Microsoft Learn](https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing)
- **CPR-01 External sharing level** (warn): Turn Anyone links off for SharePoint and OneDrive, or allow them only on the sites that need them. [Microsoft Learn](https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off)
- **CPR-02 Default sharing link** (warn): Set the default sharing link to Specific people, with view access. [Microsoft Learn](https://learn.microsoft.com/sharepoint/change-default-sharing-link)
- **CPR-05 Guest access** (warn): Restrict guest access to the directory, and let only admins add guests to groups. [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-settings-cmdlets)

Riskiest sites from the sharing scan (top 6). Score = 5 x Anyone links + 4 x grants to Everyone or Everyone except external users + 2 x organisation-wide links. Specific-people links are counted but not scored.

| Site | Score | Anyone links | Everyone grants | Organisation-wide links | Why |
| --- | ---: | ---: | ---: | ---: | --- |
| https://tailspin-school.sharepoint.example/sites/Sport | 25 | 5 | 0 | 0 | 5 Anyone link(s) |
| https://tailspin-school.sharepoint.example/sites/Exams | 16 | 2 | 0 | 3 | 2 Anyone link(s); 3 organisation-wide link(s) |
| https://tailspin-school.sharepoint.example/sites/Staffroom | 16 | 0 | 1 | 6 | 1 grant(s) to Everyone or Everyone except external users; 6 organisation-wide link(s) |
| https://tailspin-school.sharepoint.example/sites/Governors | 6 | 0 | 1 | 1 | 1 grant(s) to Everyone or Everyone except external users; 1 organisation-wide link(s) |
| https://tailspin-school.sharepoint.example/sites/Trips | 4 | 0 | 0 | 2 | 2 organisation-wide link(s) |
| https://tailspin-school.sharepoint.example/sites/SEN | 2 | 0 | 0 | 1 | 1 organisation-wide link(s) |

### 2. Sensitivity labels

| Check | Result | Finding |
| --- | --- | --- |
| CPR-08 Sensitivity labels exist | **PASS** | 3 sensitivity labels are turned on. |
| CPR-09 Labels are published | **WARN** | 1 label policy(ies), but none is published to everyone and fully distributed. |
| CPR-10 Labels for groups and sites | **FAIL** | Labels for groups and sites are turned off (EnableMIPLabels); 0 label(s) scoped to groups and sites. |

What to do:

- **CPR-10 Labels for groups and sites** (fail): Turn on labels for groups and sites (EnableMIPLabels) and scope at least one label to them. [Microsoft Learn](https://learn.microsoft.com/purview/sensitivity-labels-teams-groups-sites)
- **CPR-09 Labels are published** (warn): Publish the labels to all users with a label policy. [Microsoft Learn](https://learn.microsoft.com/purview/create-sensitivity-labels)

### 3. Data loss prevention

| Check | Result | Finding |
| --- | --- | --- |
| CPR-11 DLP policies are enforced | **WARN** | 1 DLP policy(ies), all in test mode. |
| CPR-12 DLP covers Microsoft 365 Copilot | **NOT ASSESSED** | Not assessed – needs Microsoft 365 Copilot. |

What to do:

- **CPR-11 DLP policies are enforced** (warn): Turn on the DLP policies whose test results look right. [Microsoft Learn](https://learn.microsoft.com/purview/dlp-learn-about-dlp)

### 4. Lifecycle and audit

| Check | Result | Finding |
| --- | --- | --- |
| CPR-06 Ownerless groups and Teams | **FAIL** | 2 of 25 Microsoft 365 groups (8%) have no owner. |
| CPR-07 Inactive sites | **WARN** | 9 of 40 sites (22.5%) have had no activity for 180 days. |
| CPR-13 Retention, including Copilot interactions | **WARN** | No retention for Exchange, SharePoint, OneDrive. |
| CPR-14 Unified audit log is on | **PASS** | The unified audit log is on. |

What to do:

- **CPR-06 Ownerless groups and Teams** (fail): Give every group and team at least one owner, ideally two. [Microsoft Learn](https://learn.microsoft.com/sharepoint/site-lifecycle-management)
- **CPR-07 Inactive sites** (warn): Archive or delete sites nobody has used for 180 days. [Microsoft Learn](https://learn.microsoft.com/sharepoint/site-lifecycle-management)
- **CPR-13 Retention, including Copilot interactions** (warn): Add retention for the Microsoft Copilot experiences location, and for Exchange, SharePoint and OneDrive. [Microsoft Learn](https://learn.microsoft.com/purview/retention-policies-copilot)

## Not assessed

- **CPR-12 DLP covers Microsoft 365 Copilot**: Not assessed – needs Microsoft 365 Copilot.
- **CPR-15 Restricted Content Discovery**: Not assessed – needs Microsoft 365 Copilot.
