# Microsoft 365 security assessment: Contoso (sample data)

*Sample output of `Invoke-Assessment.ps1`, run against the made-up Contoso tenant the tests use (52 staff, 2 guests, 50 devices). No real tenant data.*

Run 9 December 2026. Read-only: nothing in the tenant was changed.

**2 fail, 12 warn, 3 pass, 1 for information, 0 could not run.**

Cyber Essentials: 8 related check(s) need attention (IDN-02, IDN-03, IDN-04, PRV-01, PRV-02, IDN-06, DEV-01, DEV-02).

## Identity

| Check | Result | Finding |
| --- | --- | --- |
| IDN-01 MFA is enforced for all users | **PASS** | Conditional Access policy 'Require MFA for all users' requires MFA for all users (user or group exclusions: 1). |
| IDN-02 Users registered for MFA | **WARN** | 46 of 50 member accounts (92%) have an MFA method registered. |
| IDN-03 Admins registered for MFA | **FAIL** | 2 of 3 admin accounts have MFA registered; 1 can sign in without a password. |
| IDN-04 Legacy authentication is blocked | **WARN** | 'Block legacy authentication' would block it but is in report-only mode. |
| IDN-05 Weak MFA methods (SMS, voice) are off | **WARN** | Enabled: Sms. |
| IDN-06 Inactive member accounts | **WARN** | 6 of 52 enabled member accounts (older than 90 days) have not signed in for 90 days. |
| IDN-07 Password expiry | **PASS** | Cloud passwords don't expire on any of the 2 verified domains. |

## Privileged access

| Check | Result | Finding |
| --- | --- | --- |
| PRV-01 Number of Global Administrators | **WARN** | 5 active Global Administrator assignments. Each one is a target. |
| PRV-02 Admin roles are held by separate admin accounts | **WARN** | 4 of 6 user accounts with an admin role also have licences, so are likely used day to day. |

## External access

| Check | Result | Finding |
| --- | --- | --- |
| EXT-01 Who can invite guests | **WARN** | Any member can invite guests. |
| EXT-02 Inactive guest accounts | **WARN** | 1 of 2 guests have not signed in for 90 days (or ever). |

## Apps

| Check | Result | Finding |
| --- | --- | --- |
| APP-01 Users can consent to apps | **PASS** | User consent is limited (managePermissionGrantsForSelf.microsoft-user-default-low). |
| APP-02 Users can register apps | **WARN** | Any user can register applications. |
| APP-03 App secrets and certificates | **WARN** | Credentials expiring within 30 days: 1. Already expired: 1. |

## Data

| Check | Result | Finding |
| --- | --- | --- |
| DAT-01 SharePoint and OneDrive sharing | **WARN** | Anyone links (no sign-in) are allowed. |

## Devices

| Check | Result | Finding |
| --- | --- | --- |
| DEV-01 Intune device compliance | **WARN** | 46 of 50 managed devices (92%) are compliant (Windows 40, iOS 10). |
| DEV-02 Supported Windows versions | **FAIL** | 3 of 40 Windows devices run Windows 10; 4 run Windows 11 older than build 26100. |

## Overall

| Check | Result | Finding |
| --- | --- | --- |
| SCO-01 Microsoft Secure Score | **INFO** | 412.5 of 690 points (59.8%). |

## What to do

**DEV-02 Supported Windows versions** (fail). Upgrade or replace Windows 10 devices (support ended October 2025 unless enrolled in Extended Security Updates) and keep Windows 11 on a supported feature update. [Microsoft guidance](https://learn.microsoft.com/windows/release-health/windows11-release-information)

**IDN-03 Admins registered for MFA** (fail). Every admin account needs MFA, ideally a phishing-resistant method (passkey, FIDO2 key, Windows Hello for Business). [Microsoft guidance](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)

**APP-02 Users can register apps** (warn). Turn off app registration for normal users and give the Application Developer role to those who need it. [Microsoft guidance](https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles)

**APP-03 App secrets and certificates** (warn). Renew credentials before they expire (an expired one breaks the integration) and remove expired ones. Prefer certificates or managed identities to secrets. [Microsoft guidance](https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration)

**DAT-01 SharePoint and OneDrive sharing** (warn). Prefer "New and existing guests" over "Anyone", so every external user signs in. If Anyone links are needed, set an expiry and view-only by default. [Microsoft guidance](https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off)

**DEV-01 Intune device compliance** (warn). Find out why devices are non-compliant (usually updates, encryption or an old OS), fix or retire them, and require compliant devices in Conditional Access. [Microsoft guidance](https://learn.microsoft.com/intune/intune-service/protect/device-compliance-get-started)

**EXT-01 Who can invite guests** (warn). Limit guest invitations to admins and the Guest Inviter role, or at least to members. Never to guests themselves. [Microsoft guidance](https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure)

**EXT-02 Inactive guest accounts** (warn). Review guests regularly (an access review, or a scheduled script) and remove those who no longer need access. [Microsoft guidance](https://learn.microsoft.com/entra/id-governance/manage-guest-access-with-access-reviews)

**IDN-02 Users registered for MFA** (warn). Chase the users with no MFA method before MFA is enforced. A registration campaign in Entra ID can prompt them at sign-in. [Microsoft guidance](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign)

**IDN-04 Legacy authentication is blocked** (warn). Block legacy authentication (POP, IMAP, SMTP basic auth, Exchange ActiveSync basic) with Conditional Access or Security Defaults. It cannot do MFA. [Microsoft guidance](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)

**IDN-05 Weak MFA methods (SMS, voice) are off** (warn). Move users to the Authenticator app or passkeys, then turn off SMS and voice. Both can be intercepted or SIM-swapped. [Microsoft guidance](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods-manage)

**IDN-06 Inactive member accounts** (warn). Disable or remove enabled accounts with no sign-in for 90 days, after checking they are not service accounts. Leavers should be disabled on their last day. [Microsoft guidance](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts)

**PRV-01 Number of Global Administrators** (warn). Keep between two and four permanent Global Administrators (including break-glass accounts) and give everyone else a narrower role. [Microsoft guidance](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)

**PRV-02 Admin roles are held by separate admin accounts** (warn). Give admins a separate, unlicensed cloud-only account for admin work, and keep their everyday (licensed, mail-enabled) account free of admin roles. [Microsoft guidance](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)