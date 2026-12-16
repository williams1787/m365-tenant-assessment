# Run it against a test tenant

The Copilot readiness checks have only been tested against made-up fixture data. This guide is for
trying them on a real Microsoft 365 tenant that you own and can experiment with. Every step comes
from Microsoft Learn (links below), as of December 2026.

Use a test tenant, not a production one, until you have read what each permission allows. Only run
this against a tenant you are allowed to assess.

## 1. Get a test tenant

- **Microsoft 365 Developer Program.** It gives an E5 sandbox with 25 user licences. It is limited to
  Visual Studio Professional or Enterprise subscribers, some Microsoft partners and
  Premier or Unified Support customers. A sandbox lasts up to 90 days, or renews while linked to a
  Visual Studio subscription. Sandboxes issued to enterprise accounts since July 2026 can buy add-ons
  such as Microsoft 365 Copilot.
  ([Developer Program](https://learn.microsoft.com/office/developer-program/microsoft-365-developer-program),
  [set up a sandbox](https://learn.microsoft.com/office/developer-program/microsoft-365-developer-program-get-started))
- **Otherwise,** use a small tenant of your own with a few licences.

Without a Copilot licence, CPR-12 and CPR-15 read **Not assessed – needs Microsoft 365 Copilot**.
That is the expected result, not a fault.

## 2. Install the modules

PowerShell 7 on Windows:

```powershell
Install-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement -Scope CurrentUser
Install-Module Microsoft.Online.SharePoint.PowerShell -Scope CurrentUser   # optional, see step 5
```

The SharePoint module is a Windows PowerShell module. In PowerShell 7 it has to be imported with
`-UseWindowsPowerShell`, so it only works on Windows. Import it before connecting:

```powershell
Import-Module Microsoft.Online.SharePoint.PowerShell -UseWindowsPowerShell
```

([SharePoint Online Management Shell](https://learn.microsoft.com/powershell/sharepoint/sharepoint-online/connect-sharepoint-online))

## 3. Quick try: sign in as a Global Reader

Create a test user and give it the **Global Reader** role in the Entra admin centre. Then sign in as
that user:

```powershell
Import-Module ./TenantAssessment
Connect-CopilotReadiness -Organization <tenant>.onmicrosoft.com
Invoke-CopilotReadiness | ConvertTo-CopilotReadinessReport -TenantName Test | Set-Content test.md
```

The first sign-in asks an admin to consent to the Graph scopes (all `.Read`). `-Organization` also
connects Security & Compliance and Exchange Online PowerShell; Global Reader can read both. That
covers every check except the four that need SharePoint Online PowerShell (step 4) and the sharing
scan, which can only run app-only.

## 4. App-only, with a certificate (needed for the sharing scan)

### Make a certificate

Exchange Online and Security & Compliance PowerShell don't accept CNG certificates, and Windows
makes CNG by default. `-KeySpec KeyExchange` makes a CSP one. This is the command from Learn, run
in Windows PowerShell as administrator:

```powershell
$cert = New-SelfSignedCertificate -DnsName "tenant-assessment" -CertStoreLocation "cert:\CurrentUser\My" `
    -NotAfter (Get-Date).AddYears(1) -KeySpec KeyExchange
$cert | Export-Certificate -FilePath tenant-assessment.cer
$cert.Thumbprint
```

The private key stays in your certificate store. Only the `.cer` file (the public key) is uploaded.
([app-only authentication for Exchange](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2))

### Register the app

In the Entra admin centre, **App registrations** > **New registration**: single tenant, no redirect
URI. Then:

1. **Certificates & secrets** > **Upload certificate**: the `.cer` file.
2. **API permissions** > **Add a permission**, choosing **Application permissions** each time:

   | API | Permissions | For |
   | --- | --- | --- |
   | Microsoft Graph | LicenseAssignment.Read.All, SharePointTenantSettings.Read.All, GroupMember.Read.All, GroupSettings.Read.All, Policy.Read.All, Reports.Read.All, ReportSettings.Read.All, SensitivityLabel.Read | the Graph checks |
   | Microsoft Graph | Sites.Read.All, Files.Read.All | the sharing scan |
   | Office 365 Exchange Online | Exchange.ManageAsApp | CPR-14 (Exchange Online PowerShell) |
   | Microsoft Exchange Online Protection | Exchange.ManageAsApp | CPR-09, 11, 12, 13 (Security & Compliance PowerShell) |
   | SharePoint | Sites.FullControl.All | optional: CPR-02, 03, 15 and the OneDrive half of CPR-01 |

   The two Exchange APIs are under **APIs my organization uses**.
3. **Grant admin consent**. Learn also suggests revoking consent for the default delegated
   **User.Read**, which the app doesn't use.
4. In **Roles and administrators**, give the app the **Global Reader** role. Exchange Online and
   Security & Compliance PowerShell take their permissions from the app's Entra role, and Global
   Reader is the read-only one Learn lists for both.

**About Sites.FullControl.All:** it is the only way to use SharePoint Online PowerShell app-only, and
it can change every site. The tool only runs `Get-SPO` cmdlets, but anyone with the certificate
could do more. Leave it out unless you need those four results, and remove it afterwards.

### Run it

```powershell
Import-Module ./TenantAssessment
Connect-CopilotReadiness -TenantId <tenant id> -ClientId <application id> -CertificateThumbprint <thumbprint> `
    -Organization <tenant>.onmicrosoft.com -SharePointAdminUrl https://<tenant>-admin.sharepoint.com
Invoke-CopilotReadiness -ScanSharing -ResumeFile ./test.resume.json |
    ConvertTo-CopilotReadinessReport -TenantName Test | Set-Content test.md
```

Leave out `-SharePointAdminUrl` if you skipped the SharePoint permission. Use the thumbprint, not
`-Certificate`, when the SharePoint module is loaded with `-UseWindowsPowerShell`: the thumbprint
crosses into the Windows PowerShell session as text.

## 5. Give the checks something to find (optional)

A new sandbox passes most checks. To see Fail and Warn results, change a few settings in the test
tenant. Each one maps to a check:

| Change in the test tenant | Check that should move |
| --- | --- |
| SharePoint admin centre > Sharing: set to **Anyone** | CPR-01, then CPR-03 if no expiry is set |
| Make two Microsoft 365 groups **Public** | CPR-04 |
| Remove the only owner of a group | CPR-06 |
| Share a file with an **Anyone** link, and a folder with **People in your organization** | CPR-16 (scan) |
| Put a DLP policy in **test** mode | CPR-11 |

Then run it again and compare the two reports.

## 6. What to check in the results

- Every **Not assessed** should give a reason: a licence the tenant doesn't have, or a connection
  that wasn't made. Any other reason, or an **Error**, is worth looking into.
- The scan's counts are a minimum. Learn doesn't say whether Graph hides some permissions from a
  read-only app.
- CPR-07 uses a beta report API, so its format may change.

If something differs from the made-up fixtures, the fixture is probably wrong and the test should
be changed to match the real response. Please open an issue with the shape of the response, without
any names or ids from the tenant.

## 7. Clean up

- Delete the app registration, or at least remove Sites.FullControl.All.
- Remove the certificate from `Cert:\CurrentUser\My`.
- Delete the resume file (`*.resume.json`) and any reports. Reports made with `-IncludeNames`
  contain personal data.
