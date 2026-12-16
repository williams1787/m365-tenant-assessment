# Copilot readiness: Fabrikam (made-up)

*Sample output of `Invoke-CopilotReadiness -ScanSharing | ConvertTo-CopilotReadinessReport`, run against a made-up tenant from the tests: Fabrikam: Copilot for 50 staff, E5, sharing tight, labels and Copilot DLP enforced, 3 sites restricted from Copilot. No real tenant data.*

Run 16 December 2026. Read-only: nothing in the tenant was changed.

## Verdict: Ready

- Every check passes or is for information.

**0 fail, 0 warn, 15 pass, 1 for information, 0 not assessed, 0 could not run.**

How the verdict is worked out:

- **Not ready** if any oversharing check fails, or the unified audit log is off. Microsoft puts fixing oversharing and turning on auditing first.
- **Ready with conditions** if neither is true, but a check warns or fails, or a check could not be assessed for a reason other than a licence the tenant does not have (a missing connection, role or permission).
- **Ready** if every check passes or is for information, apart from checks that need a licence the tenant does not have.

## Quick wins before a Copilot pilot

None: no quick-win setting needs changing.

## Findings

In Microsoft's order: fix oversharing first, then set up guardrails (sensitivity labels and data loss prevention), then lifecycle and audit.

### 1. Oversharing

| Check | Result | Finding |
| --- | --- | --- |
| CPR-01 External sharing level | **PASS** | SharePoint: Existing guests only. OneDrive: Only people in the organisation. |
| CPR-02 Default sharing link | **PASS** | Default link: specific people, view access. |
| CPR-03 Anyone links expire | **PASS** | Anyone links are turned off. |
| CPR-04 Public Microsoft 365 groups and Teams | **PASS** | 0 of 40 Microsoft 365 groups (0%) are public, 0 of them with a team. |
| CPR-05 Guest access | **PASS** | Guest directory access: restricted; only admins can add guests to groups. |
| CPR-15 Restricted Content Discovery | **INFO** | Restricted Content Discovery is on for 3 of 30 sites. |
| CPR-16 Sharing links and Everyone grants (scan) | **PASS** | Scanned 4 of 4 sites: 0 Anyone link(s), 0 grant(s) to Everyone, 0 organisation-wide link(s), 6 specific-people link(s). |

### 2. Sensitivity labels

| Check | Result | Finding |
| --- | --- | --- |
| CPR-08 Sensitivity labels exist | **PASS** | 5 sensitivity labels are turned on. |
| CPR-09 Labels are published | **PASS** | 1 label policy(ies); 'All staff labels' publishes 5 labels to everyone. |
| CPR-10 Labels for groups and sites | **PASS** | Labels for groups and sites are turned on; 1 label(s) scoped to groups and sites. |

### 3. Data loss prevention

| Check | Result | Finding |
| --- | --- | --- |
| CPR-11 DLP policies are enforced | **PASS** | 2 DLP policy(ies) enforced, 0 in test mode. |
| CPR-12 DLP covers Microsoft 365 Copilot | **PASS** | 1 enforced DLP policy(ies) cover Microsoft 365 Copilot. |

### 4. Lifecycle and audit

| Check | Result | Finding |
| --- | --- | --- |
| CPR-06 Ownerless groups and Teams | **PASS** | 0 of 40 Microsoft 365 groups (0%) have no owner. |
| CPR-07 Inactive sites | **PASS** | 1 of 30 sites (3.3%) have had no activity for 180 days. Site names are concealed in Microsoft 365 reports, so they are not listed. |
| CPR-13 Retention, including Copilot interactions | **PASS** | Exchange, SharePoint and OneDrive are covered. Copilot interactions are covered. |
| CPR-14 Unified audit log is on | **PASS** | The unified audit log is on. |
