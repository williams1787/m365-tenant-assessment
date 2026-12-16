# Copilot readiness: Adatum (made-up)

*Sample output of `Invoke-CopilotReadiness -ScanSharing | ConvertTo-CopilotReadinessReport`, run against a made-up tenant from the tests: Adatum: Business Premium plus Copilot for everyone, Anyone links that never expire, most groups public, no labels, DLP, retention or audit. No real tenant data.*

Run 16 December 2026. Read-only: nothing in the tenant was changed.

## Verdict: Not ready

- 5 oversharing check(s) fail: CPR-02 Default sharing link, CPR-03 Anyone links expire, CPR-04 Public Microsoft 365 groups and Teams, CPR-05 Guest access, CPR-16 Sharing links and Everyone grants (scan).
- The unified audit log is off (CPR-14), so there would be no record of what Copilot was asked or which files it used.

**14 fail, 2 warn, 0 pass, 0 for information, 0 not assessed, 0 could not run.**

How the verdict is worked out:

- **Not ready** if any oversharing check fails, or the unified audit log is off. Microsoft puts fixing oversharing and turning on auditing first.
- **Ready with conditions** if neither is true, but a check warns or fails, or a check could not be assessed for a reason other than a licence the tenant does not have (a missing connection, role or permission).
- **Ready** if every check passes or is for information, apart from checks that need a licence the tenant does not have.

## Quick wins before a Copilot pilot

Settings changes that cut the most risk for the least work, in the order to make them:

1. **CPR-02 Default sharing link**: Set the default sharing link to Specific people, with view access. [Microsoft Learn](https://learn.microsoft.com/sharepoint/change-default-sharing-link)
2. **CPR-03 Anyone links expire**: Make Anyone links expire within 30 days. [Microsoft Learn](https://learn.microsoft.com/sharepoint/collaboration-options)
3. **CPR-05 Guest access**: Restrict guest access to the directory, and let only admins add guests to groups. [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-settings-cmdlets)
4. **CPR-01 External sharing level**: Turn Anyone links off for SharePoint and OneDrive, or allow them only on the sites that need them. [Microsoft Learn](https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off)
5. **CPR-15 Restricted Content Discovery**: Turn on Restricted Content Discovery for the riskiest sites while their permissions are fixed. [Microsoft Learn](https://learn.microsoft.com/sharepoint/restricted-content-discovery)
6. **CPR-09 Labels are published**: Publish the labels to all users with a label policy. [Microsoft Learn](https://learn.microsoft.com/purview/create-sensitivity-labels)
7. **CPR-10 Labels for groups and sites**: Turn on labels for groups and sites (EnableMIPLabels) and scope at least one label to them. [Microsoft Learn](https://learn.microsoft.com/purview/sensitivity-labels-teams-groups-sites)
8. **CPR-14 Unified audit log is on**: Turn on auditing in the Microsoft Purview portal. [Microsoft Learn](https://learn.microsoft.com/purview/audit-log-enable-disable)

## Findings

In Microsoft's order: fix oversharing first, then set up guardrails (sensitivity labels and data loss prevention), then lifecycle and audit.

### 1. Oversharing

| Check | Result | Finding |
| --- | --- | --- |
| CPR-01 External sharing level | **WARN** | SharePoint: Anyone (links that need no sign-in). OneDrive: Anyone (links that need no sign-in). |
| CPR-02 Default sharing link | **FAIL** | Default link: Anyone, edit access. |
| CPR-03 Anyone links expire | **FAIL** | Anyone links are on and never expire. |
| CPR-04 Public Microsoft 365 groups and Teams | **FAIL** | 15 of 20 Microsoft 365 groups (75%) are public, 5 of them with a team. |
| CPR-05 Guest access | **FAIL** | Guest directory access: the same as members; group owners can add guests. |
| CPR-15 Restricted Content Discovery | **WARN** | Restricted Content Discovery is on for 0 of 20 sites. Restricted SharePoint Search is still on; it is retiring. |
| CPR-16 Sharing links and Everyone grants (scan) | **FAIL** | Scanned 25 of 25 sites: 37 Anyone link(s), 6 grant(s) to Everyone, 25 organisation-wide link(s), 25 specific-people link(s). |

What to do:

- **CPR-02 Default sharing link** (fail): Set the default sharing link to Specific people, with view access. [Microsoft Learn](https://learn.microsoft.com/sharepoint/change-default-sharing-link)
- **CPR-03 Anyone links expire** (fail): Make Anyone links expire within 30 days. [Microsoft Learn](https://learn.microsoft.com/sharepoint/collaboration-options)
- **CPR-04 Public Microsoft 365 groups and Teams** (fail): Make Microsoft 365 groups and Teams private unless they are meant for everyone. [Microsoft Learn](https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing)
- **CPR-05 Guest access** (fail): Restrict guest access to the directory, and let only admins add guests to groups. [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-settings-cmdlets)
- **CPR-16 Sharing links and Everyone grants (scan)** (fail): Remove Anyone links and grants to Everyone on the riskiest sites first. [Microsoft Learn](https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing)
- **CPR-01 External sharing level** (warn): Turn Anyone links off for SharePoint and OneDrive, or allow them only on the sites that need them. [Microsoft Learn](https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off)
- **CPR-15 Restricted Content Discovery** (warn): Turn on Restricted Content Discovery for the riskiest sites while their permissions are fixed. [Microsoft Learn](https://learn.microsoft.com/sharepoint/restricted-content-discovery)

Riskiest sites from the sharing scan (top 20). Score = 5 x Anyone links + 4 x grants to Everyone or Everyone except external users + 2 x organisation-wide links. Specific-people links are counted but not scored.

| Site | Score | Anyone links | Everyone grants | Organisation-wide links | Why |
| --- | ---: | ---: | ---: | ---: | --- |
| https://adatum.sharepoint.example/sites/Team07 | 21 | 3 | 1 | 1 | 3 Anyone link(s); 1 grant(s) to Everyone or Everyone except external users; 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team11 | 19 | 3 | 0 | 2 | 3 Anyone link(s); 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team15 | 19 | 3 | 1 | 0 | 3 Anyone link(s); 1 grant(s) to Everyone or Everyone except external users |
| https://adatum.sharepoint.example/sites/Team23 | 19 | 3 | 0 | 2 | 3 Anyone link(s); 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team19 | 17 | 3 | 0 | 1 | 3 Anyone link(s); 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team10 | 16 | 2 | 1 | 1 | 2 Anyone link(s); 1 grant(s) to Everyone or Everyone except external users; 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team03 | 15 | 3 | 0 | 0 | 3 Anyone link(s) |
| https://adatum.sharepoint.example/sites/Team02 | 14 | 2 | 0 | 2 | 2 Anyone link(s); 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team14 | 14 | 2 | 0 | 2 | 2 Anyone link(s); 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team05 | 13 | 1 | 1 | 2 | 1 Anyone link(s); 1 grant(s) to Everyone or Everyone except external users; 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team22 | 12 | 2 | 0 | 1 | 2 Anyone link(s); 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team25 | 11 | 1 | 1 | 1 | 1 Anyone link(s); 1 grant(s) to Everyone or Everyone except external users; 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team06 | 10 | 2 | 0 | 0 | 2 Anyone link(s) |
| https://adatum.sharepoint.example/sites/Team18 | 10 | 2 | 0 | 0 | 2 Anyone link(s) |
| https://adatum.sharepoint.example/sites/Team17 | 9 | 1 | 0 | 2 | 1 Anyone link(s); 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team20 | 8 | 0 | 1 | 2 | 1 grant(s) to Everyone or Everyone except external users; 2 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team01 | 7 | 1 | 0 | 1 | 1 Anyone link(s); 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team13 | 7 | 1 | 0 | 1 | 1 Anyone link(s); 1 organisation-wide link(s) |
| https://adatum.sharepoint.example/sites/Team09 | 5 | 1 | 0 | 0 | 1 Anyone link(s) |
| https://adatum.sharepoint.example/sites/Team21 | 5 | 1 | 0 | 0 | 1 Anyone link(s) |

### 2. Sensitivity labels

| Check | Result | Finding |
| --- | --- | --- |
| CPR-08 Sensitivity labels exist | **FAIL** | No sensitivity labels are turned on. |
| CPR-09 Labels are published | **FAIL** | No label policy publishes labels. |
| CPR-10 Labels for groups and sites | **FAIL** | Labels for groups and sites are turned off (EnableMIPLabels); 0 label(s) scoped to groups and sites. |

What to do:

- **CPR-08 Sensitivity labels exist** (fail): Create a small set of sensitivity labels, such as Public, General, Confidential and Highly Confidential. [Microsoft Learn](https://learn.microsoft.com/purview/get-started-with-sensitivity-labels)
- **CPR-09 Labels are published** (fail): Publish the labels to all users with a label policy. [Microsoft Learn](https://learn.microsoft.com/purview/create-sensitivity-labels)
- **CPR-10 Labels for groups and sites** (fail): Turn on labels for groups and sites (EnableMIPLabels) and scope at least one label to them. [Microsoft Learn](https://learn.microsoft.com/purview/sensitivity-labels-teams-groups-sites)

### 3. Data loss prevention

| Check | Result | Finding |
| --- | --- | --- |
| CPR-11 DLP policies are enforced | **FAIL** | No DLP policies are turned on. |
| CPR-12 DLP covers Microsoft 365 Copilot | **FAIL** | No DLP policy covers Microsoft 365 Copilot. |

What to do:

- **CPR-11 DLP policies are enforced** (fail): Turn on the DLP policies whose test results look right. [Microsoft Learn](https://learn.microsoft.com/purview/dlp-learn-about-dlp)
- **CPR-12 DLP covers Microsoft 365 Copilot** (fail): Add a DLP policy for the Microsoft 365 Copilot location. [Microsoft Learn](https://learn.microsoft.com/purview/dlp-microsoft365-copilot-location-learn-about)

### 4. Lifecycle and audit

| Check | Result | Finding |
| --- | --- | --- |
| CPR-06 Ownerless groups and Teams | **FAIL** | 6 of 20 Microsoft 365 groups (30%) have no owner. |
| CPR-07 Inactive sites | **FAIL** | 14 of 20 sites (70%) have had no activity for 180 days. Site names are concealed in Microsoft 365 reports, so they are not listed. |
| CPR-13 Retention, including Copilot interactions | **FAIL** | No retention policies are turned on. |
| CPR-14 Unified audit log is on | **FAIL** | The unified audit log is off. |

What to do:

- **CPR-06 Ownerless groups and Teams** (fail): Give every group and team at least one owner, ideally two. [Microsoft Learn](https://learn.microsoft.com/sharepoint/site-lifecycle-management)
- **CPR-07 Inactive sites** (fail): Archive or delete sites nobody has used for 180 days. [Microsoft Learn](https://learn.microsoft.com/sharepoint/site-lifecycle-management)
- **CPR-13 Retention, including Copilot interactions** (fail): Add retention for the Microsoft Copilot experiences location, and for Exchange, SharePoint and OneDrive. [Microsoft Learn](https://learn.microsoft.com/purview/retention-policies-copilot)
- **CPR-14 Unified audit log is on** (fail): Turn on auditing in the Microsoft Purview portal. [Microsoft Learn](https://learn.microsoft.com/purview/audit-log-enable-disable)
