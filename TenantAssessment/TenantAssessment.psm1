#Requires -Version 7.2
<#
    TenantAssessment: a read-only security assessment of a Microsoft 365 tenant.

    Every check reads through Get-TAData, which caches each Graph URL for the run and goes through
    Invoke-TAGraph, the one function that calls Graph (mocked in the tests). Nothing here writes.
#>
Set-StrictMode -Version Latest

$script:GraphBase = 'https://graph.microsoft.com/v1.0'
$script:Cache = @{}
$script:Now = [datetime]::UtcNow
$script:MinWindowsBuild = 26100   # Windows 11 24H2; 23H2 Enterprise and Education support ended November 2026

# Microsoft's built-in role template IDs (the same in every tenant).
$script:GlobalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$script:AdminRoles = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    '3a2c62db-5318-420d-8d74-23affee5d9d5' = 'Intune Administrator'
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
    'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
    '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
    'b0f54661-2d74-4c50-afa3-1ec803f12efe' = 'Billing Administrator'
}

# Read-only scopes the full assessment needs. Each check names its own in the README.
$script:Scopes = @(
    'Policy.Read.All', 'AuditLog.Read.All', 'User.Read.All',
    'RoleManagement.Read.Directory', 'Application.Read.All', 'Domain.Read.All', 'SecurityEvents.Read.All',
    'SharePointTenantSettings.Read.All', 'DeviceManagementManagedDevices.Read.All'
)

#region Graph plumbing

function Invoke-TAGraph {
    # The only function that talks to Graph. Read-only by design: it can only GET.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri)
    Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable
}

function Get-TAData {
    # GET a URL (following @odata.nextLink for collections), cached for the rest of the run.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Single)
    $uri = if ($Path -like 'https://*') { $Path } else { "$script:GraphBase/$Path" }
    if ($script:Cache.ContainsKey($uri)) { return $script:Cache[$uri] }
    if ($Single) {
        $result = Invoke-TAGraph -Uri $uri
    }
    else {
        $items = [System.Collections.Generic.List[object]]::new()
        $next = $uri
        while ($next) {
            $page = Invoke-TAGraph -Uri $next
            foreach ($i in @($page['value'])) { if ($null -ne $i) { $items.Add($i) } }
            $next = if ($page.ContainsKey('@odata.nextLink')) { $page['@odata.nextLink'] } else { $null }
        }
        $result = $items.ToArray()
    }
    $script:Cache[$uri] = $result
    $result
}

function Get-TAValue($Map, [string]$Key) {
    # A hashtable value, or $null when the key is missing (StrictMode-safe).
    if ($Map -is [System.Collections.IDictionary] -and $Map.Contains($Key)) { $Map[$Key] } else { $null }
}

function Get-TAPercent([double]$Part, [double]$Whole) { if ($Whole) { [math]::Round(100 * $Part / $Whole, 1) } else { 0 } }

function Get-TALastSignIn($User) {
    $a = Get-TAValue $User 'signInActivity'
    if (-not $a) { return $null }
    $d = (Get-TAValue $a 'lastSuccessfulSignInDateTime') ?? (Get-TAValue $a 'lastSignInDateTime')
    if ($d) { [datetime]$d } else { $null }
}

function Get-TAEnabledMfaPolicy([string]$State = 'enabled') {
    # Conditional Access policies that require MFA (or an authentication strength) for all users and all apps.
    foreach ($p in Get-TAData 'identity/conditionalAccess/policies') {
        if ($p['state'] -ne $State) { continue }
        $c = $p['conditions']; $g = Get-TAValue $p 'grantControls'
        if (@(Get-TAValue $c['users'] 'includeUsers') -notcontains 'All') { continue }
        if (@(Get-TAValue $c['applications'] 'includeApplications') -notcontains 'All') { continue }
        if (@(Get-TAValue $c 'signInRiskLevels').Count -or @(Get-TAValue $c 'userRiskLevels').Count) { continue }
        if (-not $g) { continue }
        if (@(Get-TAValue $g 'builtInControls') -contains 'mfa' -or (Get-TAValue $g 'authenticationStrength')) { $p }
    }
}

function Get-TALegacyBlockPolicy([string]$State = 'enabled') {
    foreach ($p in Get-TAData 'identity/conditionalAccess/policies') {
        if ($p['state'] -ne $State) { continue }
        $c = $p['conditions']; $g = Get-TAValue $p 'grantControls'
        $types = @(Get-TAValue $c 'clientAppTypes')
        if (@(Get-TAValue $c['users'] 'includeUsers') -notcontains 'All') { continue }
        if (-not ($types -contains 'exchangeActiveSync' -and $types -contains 'other')) { continue }
        if ($g -and @(Get-TAValue $g 'builtInControls') -contains 'block') { $p }
    }
}

function Get-TASecurityDefaultsOn { [bool](Get-TAValue (Get-TAData 'policies/identitySecurityDefaultsEnforcementPolicy' -Single) 'isEnabled') }

function Get-TAMember {
    # Member (not guest) accounts from the MFA registration report.
    @(Get-TAData 'reports/authenticationMethods/userRegistrationDetails' | Where-Object { (Get-TAValue $_ 'userType') -ne 'guest' })
}

#endregion

#region The checks
# Each returns @{ Status = Pass|Warn|Fail|Info; Detail = '...'; Names = @() }. Names are only shown with -IncludeNames.

$script:Checks = @(
    @{
        Id = 'IDN-01'; Area = 'Identity'; Title = 'MFA is enforced for all users'; CE = $true
        Recommendation = 'Turn on Security Defaults, or (with Entra ID P1) a Conditional Access policy requiring MFA for all users and all apps, excluding only break-glass accounts.'
        Reference = 'https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength'
        Run = {
            if (Get-TASecurityDefaultsOn) { return @{ Status = 'Pass'; Detail = 'Security Defaults are on.' } }
            $on = @(Get-TAEnabledMfaPolicy)
            if ($on) {
                $p = $on[0]; $u = $p['conditions']['users']
                $ex = @(Get-TAValue $u 'excludeUsers').Count + @(Get-TAValue $u 'excludeGroups').Count
                return @{ Status = 'Pass'; Detail = "Conditional Access policy '$($p['displayName'])' requires MFA for all users (user or group exclusions: $ex)." }
            }
            $ro = @(Get-TAEnabledMfaPolicy -State 'enabledForReportingButNotEnforced')
            if ($ro) { return @{ Status = 'Warn'; Detail = "'$($ro[0]['displayName'])' would require MFA for all users but is in report-only mode." } }
            @{ Status = 'Fail'; Detail = 'Security Defaults are off and no enabled Conditional Access policy requires MFA for all users.' }
        }
    }
    @{
        Id = 'IDN-02'; Area = 'Identity'; Title = 'Users registered for MFA'; CE = $true
        Recommendation = 'Chase the users with no MFA method before MFA is enforced. A registration campaign in Entra ID can prompt them at sign-in.'
        Reference = 'https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign'
        Run = {
            $m = Get-TAMember
            $missing = @($m | Where-Object { -not (Get-TAValue $_ 'isMfaRegistered') })
            $ok = $m.Count - $missing.Count; $pct = Get-TAPercent $ok $m.Count
            $status = if ($pct -ge 95) { 'Pass' } elseif ($pct -ge 80) { 'Warn' } else { 'Fail' }
            @{ Status = $status; Detail = "$ok of $($m.Count) member accounts ($pct%) have an MFA method registered."; Names = @($missing | ForEach-Object { $_['userPrincipalName'] }) }
        }
    }
    @{
        Id = 'IDN-03'; Area = 'Identity'; Title = 'Admins registered for MFA'; CE = $true
        Recommendation = 'Every admin account needs MFA, ideally a phishing-resistant method (passkey, FIDO2 key, Windows Hello for Business).'
        Reference = 'https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths'
        Run = {
            $admins = @(Get-TAMember | Where-Object { Get-TAValue $_ 'isAdmin' })
            $missing = @($admins | Where-Object { -not (Get-TAValue $_ 'isMfaRegistered') })
            $strong = @($admins | Where-Object { Get-TAValue $_ 'isPasswordlessCapable' }).Count
            $status = if ($missing) { 'Fail' } else { 'Pass' }
            @{ Status = $status; Detail = "$($admins.Count - $missing.Count) of $($admins.Count) admin accounts have MFA registered; $strong can sign in without a password."; Names = @($missing | ForEach-Object { $_['userPrincipalName'] }) }
        }
    }
    @{
        Id = 'IDN-04'; Area = 'Identity'; Title = 'Legacy authentication is blocked'; CE = $true
        Recommendation = 'Block legacy authentication (POP, IMAP, SMTP basic auth, Exchange ActiveSync basic) with Conditional Access or Security Defaults. It cannot do MFA.'
        Reference = 'https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication'
        Run = {
            if (Get-TASecurityDefaultsOn) { return @{ Status = 'Pass'; Detail = 'Security Defaults block legacy authentication.' } }
            $on = @(Get-TALegacyBlockPolicy)
            if ($on) { return @{ Status = 'Pass'; Detail = "Blocked by '$($on[0]['displayName'])'." } }
            $ro = @(Get-TALegacyBlockPolicy -State 'enabledForReportingButNotEnforced')
            if ($ro) { return @{ Status = 'Warn'; Detail = "'$($ro[0]['displayName'])' would block it but is in report-only mode." } }
            @{ Status = 'Fail'; Detail = 'No enabled policy blocks legacy authentication for all users.' }
        }
    }
    @{
        Id = 'IDN-05'; Area = 'Identity'; Title = 'Weak MFA methods (SMS, voice) are off'
        Recommendation = 'Move users to the Authenticator app or passkeys, then turn off SMS and voice. Both can be intercepted or SIM-swapped.'
        Reference = 'https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods-manage'
        Run = {
            $policy = Get-TAData 'policies/authenticationMethodsPolicy' -Single
            $weak = @(@(Get-TAValue $policy 'authenticationMethodConfigurations') | Where-Object { $_['id'] -in 'Sms', 'Voice' -and $_['state'] -eq 'enabled' } | ForEach-Object { $_['id'] })
            if ($weak) { @{ Status = 'Warn'; Detail = "Enabled: $($weak -join ', ')." } } else { @{ Status = 'Pass'; Detail = 'SMS and voice are off.' } }
        }
    }
    @{
        Id = 'PRV-01'; Area = 'Privileged access'; Title = 'Number of Global Administrators'; CE = $true
        Recommendation = 'Keep between two and four permanent Global Administrators (including break-glass accounts) and give everyone else a narrower role.'
        Reference = 'https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices'
        Run = {
            $ids = @(Get-TAData "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$script:GlobalAdmin'" | ForEach-Object { $_['principalId'] } | Sort-Object -Unique)
            $status = if ($ids.Count -ge 2 -and $ids.Count -le 4) { 'Pass' } else { 'Warn' }
            $why = if ($ids.Count -lt 2) { ' With fewer than two, losing one account can lock the tenant.' } elseif ($ids.Count -gt 4) { ' Each one is a target.' } else { '' }
            @{ Status = $status; Detail = "$($ids.Count) active Global Administrator assignments.$why" }
        }
    }
    @{
        Id = 'PRV-02'; Area = 'Privileged access'; Title = 'Admin roles are held by separate admin accounts'; CE = $true
        Recommendation = 'Give admins a separate, unlicensed cloud-only account for admin work, and keep their everyday (licensed, mail-enabled) account free of admin roles.'
        Reference = 'https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices'
        Run = {
            $assigned = @(Get-TAData 'roleManagement/directory/roleAssignments' | Where-Object { $script:AdminRoles.ContainsKey($_['roleDefinitionId']) } | ForEach-Object { $_['principalId'] } | Sort-Object -Unique)
            $users = @(Get-TAData "users?`$select=id,userPrincipalName,userType,accountEnabled,assignedLicenses,createdDateTime,signInActivity")
            $admins = @($users | Where-Object { $assigned -contains $_['id'] })
            $licensed = @($admins | Where-Object { @(Get-TAValue $_ 'assignedLicenses').Count })
            $status = if ($licensed) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "$($licensed.Count) of $($admins.Count) user accounts with an admin role also have licences, so are likely used day to day."; Names = @($licensed | ForEach-Object { $_['userPrincipalName'] }) }
        }
    }
    @{
        Id = 'IDN-06'; Area = 'Identity'; Title = 'Inactive member accounts'; CE = $true
        Recommendation = 'Disable or remove enabled accounts with no sign-in for 90 days, after checking they are not service accounts. Leavers should be disabled on their last day.'
        Reference = 'https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts'
        Run = {
            $cut = $script:Now.AddDays(-90)
            $users = @(Get-TAData "users?`$select=id,userPrincipalName,userType,accountEnabled,assignedLicenses,createdDateTime,signInActivity" |
                    Where-Object { $_['accountEnabled'] -and (Get-TAValue $_ 'userType') -ne 'Guest' -and [datetime]$_['createdDateTime'] -lt $cut })
            $stale = @($users | Where-Object { $l = Get-TALastSignIn $_; -not $l -or $l -lt $cut })
            $status = if ($stale) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "$($stale.Count) of $($users.Count) enabled member accounts (older than 90 days) have not signed in for 90 days."; Names = @($stale | ForEach-Object { $_['userPrincipalName'] }) }
        }
    }
    @{
        Id = 'IDN-07'; Area = 'Identity'; Title = 'Password expiry'
        Recommendation = 'NCSC and Microsoft advise against forced regular password changes when MFA is in place: they lead to weaker, predictable passwords.'
        Reference = 'https://learn.microsoft.com/microsoft-365/admin/misc/password-policy-recommendations'
        Run = {
            $domains = @(Get-TAData 'domains' | Where-Object { $_['isVerified'] })
            $expiring = @($domains | Where-Object { $d = Get-TAValue $_ 'passwordValidityPeriodInDays'; $d -and $d -lt 2147483647 })
            if ($expiring) { @{ Status = 'Info'; Detail = "Passwords expire on $($expiring.Count) of $($domains.Count) verified domains (every $($expiring[0]['passwordValidityPeriodInDays']) days)." } }
            else { @{ Status = 'Pass'; Detail = "Cloud passwords don't expire on any of the $($domains.Count) verified domains." } }
        }
    }
    @{
        Id = 'EXT-01'; Area = 'External access'; Title = 'Who can invite guests'
        Recommendation = 'Limit guest invitations to admins and the Guest Inviter role, or at least to members. Never to guests themselves.'
        Reference = 'https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure'
        Run = {
            $from = Get-TAValue (Get-TAData 'policies/authorizationPolicy' -Single) 'allowInvitesFrom'
            switch ($from) {
                'everyone' { @{ Status = 'Fail'; Detail = 'Anyone, including existing guests, can invite guests.' } }
                'adminsGuestInvitersAndAllMembers' { @{ Status = 'Warn'; Detail = 'Any member can invite guests.' } }
                default { @{ Status = 'Pass'; Detail = "Guest invitations: $from." } }
            }
        }
    }
    @{
        Id = 'EXT-02'; Area = 'External access'; Title = 'Inactive guest accounts'
        Recommendation = 'Review guests regularly (an access review, or a scheduled script) and remove those who no longer need access.'
        Reference = 'https://learn.microsoft.com/entra/id-governance/manage-guest-access-with-access-reviews'
        Run = {
            $cut = $script:Now.AddDays(-90)
            $guests = @(Get-TAData "users?`$select=id,userPrincipalName,userType,accountEnabled,assignedLicenses,createdDateTime,signInActivity" | Where-Object { (Get-TAValue $_ 'userType') -eq 'Guest' })
            $stale = @($guests | Where-Object { $l = Get-TALastSignIn $_; [datetime]$_['createdDateTime'] -lt $cut -and (-not $l -or $l -lt $cut) })
            $status = if ($stale) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "$($stale.Count) of $($guests.Count) guests have not signed in for 90 days (or ever)."; Names = @($stale | ForEach-Object { $_['userPrincipalName'] }) }
        }
    }
    @{
        Id = 'APP-01'; Area = 'Apps'; Title = 'Users can consent to apps'
        Recommendation = 'Allow user consent only for verified publishers and low-risk permissions (or not at all), and turn on the admin consent workflow. Consent phishing is a common way in.'
        Reference = 'https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent'
        Run = {
            $grants = @(Get-TAValue (Get-TAValue (Get-TAData 'policies/authorizationPolicy' -Single) 'defaultUserRolePermissions') 'permissionGrantPoliciesAssigned')
            $self = @($grants | Where-Object { $_ -like 'ManagePermissionGrantsForSelf.*' })
            if (-not $self) { @{ Status = 'Pass'; Detail = 'Users cannot consent to apps.' } }
            elseif ($self -match 'legacy$') { @{ Status = 'Fail'; Detail = 'Users can consent to any app asking for any user-level permission.' } }
            else { @{ Status = 'Pass'; Detail = "User consent is limited ($($self -join ', '))." } }
        }
    }
    @{
        Id = 'APP-02'; Area = 'Apps'; Title = 'Users can register apps'
        Recommendation = 'Turn off app registration for normal users and give the Application Developer role to those who need it.'
        Reference = 'https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles'
        Run = {
            $can = Get-TAValue (Get-TAValue (Get-TAData 'policies/authorizationPolicy' -Single) 'defaultUserRolePermissions') 'allowedToCreateApps'
            if ($can) { @{ Status = 'Warn'; Detail = 'Any user can register applications.' } } else { @{ Status = 'Pass'; Detail = 'Only admins and app developers can register applications.' } }
        }
    }
    @{
        Id = 'APP-03'; Area = 'Apps'; Title = 'App secrets and certificates'
        Recommendation = 'Renew credentials before they expire (an expired one breaks the integration) and remove expired ones. Prefer certificates or managed identities to secrets.'
        Reference = 'https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration'
        Run = {
            $soon = $script:Now.AddDays(30)
            $expired = [System.Collections.Generic.List[string]]::new(); $expiring = [System.Collections.Generic.List[string]]::new()
            foreach ($a in Get-TAData "applications?`$select=displayName,passwordCredentials,keyCredentials") {
                foreach ($c in @(Get-TAValue $a 'passwordCredentials') + @(Get-TAValue $a 'keyCredentials')) {
                    if (-not $c) { continue }
                    $end = [datetime]$c['endDateTime']
                    if ($end -lt $script:Now) { $expired.Add($a['displayName']) } elseif ($end -lt $soon) { $expiring.Add($a['displayName']) }
                }
            }
            $status = if ($expiring.Count -or $expired.Count) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "Credentials expiring within 30 days: $($expiring.Count). Already expired: $($expired.Count)."; Names = @(($expiring + $expired) | Sort-Object -Unique) }
        }
    }
    @{
        Id = 'DAT-01'; Area = 'Data'; Title = 'SharePoint and OneDrive sharing'
        Recommendation = 'Prefer "New and existing guests" over "Anyone", so every external user signs in. If Anyone links are needed, set an expiry and view-only by default.'
        Reference = 'https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off'
        Run = {
            $cap = Get-TAValue (Get-TAData 'admin/sharepoint/settings' -Single) 'sharingCapability'
            if ($cap -eq 'externalUserAndGuestSharing') { @{ Status = 'Warn'; Detail = 'Anyone links (no sign-in) are allowed.' } }
            else { @{ Status = 'Pass'; Detail = "Sharing level: $cap." } }
        }
    }
    @{
        Id = 'DEV-01'; Area = 'Devices'; Title = 'Intune device compliance'; CE = $true
        Recommendation = 'Find out why devices are non-compliant (usually updates, encryption or an old OS), fix or retire them, and require compliant devices in Conditional Access.'
        Reference = 'https://learn.microsoft.com/intune/intune-service/protect/device-compliance-get-started'
        Run = {
            $d = @(Get-TAData "deviceManagement/managedDevices?`$select=operatingSystem,osVersion,complianceState")
            if (-not $d) { return @{ Status = 'Info'; Detail = 'No devices are managed by Intune.' } }
            $ok = @($d | Where-Object { $_['complianceState'] -eq 'compliant' }).Count
            $pct = Get-TAPercent $ok $d.Count
            $byOs = ($d | Group-Object { $_['operatingSystem'] } | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
            $status = if ($pct -ge 95) { 'Pass' } elseif ($pct -ge 80) { 'Warn' } else { 'Fail' }
            @{ Status = $status; Detail = "$ok of $($d.Count) managed devices ($pct%) are compliant ($byOs)." }
        }
    }
    @{
        Id = 'DEV-02'; Area = 'Devices'; Title = 'Supported Windows versions'; CE = $true
        Recommendation = 'Upgrade or replace Windows 10 devices (support ended October 2025 unless enrolled in Extended Security Updates) and keep Windows 11 on a supported feature update.'
        Reference = 'https://learn.microsoft.com/windows/release-health/windows11-release-information'
        Run = {
            $win = @(Get-TAData "deviceManagement/managedDevices?`$select=operatingSystem,osVersion,complianceState" | Where-Object { $_['operatingSystem'] -eq 'Windows' })
            if (-not $win) { return @{ Status = 'Info'; Detail = 'No Windows devices are managed by Intune.' } }
            $build = { param($v) $p = "$v".Split('.'); if ($p.Count -ge 3) { [int]$p[2] } else { 0 } }
            $w10 = @($win | Where-Object { (& $build $_['osVersion']) -lt 22000 }).Count
            $old11 = @($win | Where-Object { $b = & $build $_['osVersion']; $b -ge 22000 -and $b -lt $script:MinWindowsBuild }).Count
            $status = if ($w10) { 'Fail' } elseif ($old11) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "$w10 of $($win.Count) Windows devices run Windows 10; $old11 run Windows 11 older than build $script:MinWindowsBuild." }
        }
    }
    @{
        Id = 'SCO-01'; Area = 'Overall'; Title = 'Microsoft Secure Score'
        Recommendation = "Work through Secure Score's recommended actions, starting with those that cost nothing."
        Reference = 'https://learn.microsoft.com/defender-xdr/microsoft-secure-score'
        Run = {
            $s = @((Get-TAValue (Get-TAData "security/secureScores?`$top=1" -Single) 'value')) | Select-Object -First 1
            if (-not $s) { return @{ Status = 'Info'; Detail = 'No Secure Score available yet.' } }
            @{ Status = 'Info'; Detail = "$([math]::Round($s['currentScore'], 1)) of $($s['maxScore']) points ($(Get-TAPercent $s['currentScore'] $s['maxScore'])%)." }
        }
    }
)

#endregion

#region Running and reporting

function Get-TACheck {
    <#
    .SYNOPSIS
        Lists the checks the assessment runs.
    #>
    [CmdletBinding()]
    param()
    $script:Checks | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Area = $_.Area; Title = $_.Title; CyberEssentials = [bool]$_['CE'] } }
}

function Connect-TenantAssessment {
    <#
    .SYNOPSIS
        Signs in to Microsoft Graph with the read-only scopes the assessment needs.
    #>
    [CmdletBinding()]
    param([string]$TenantId, [switch]$UseDeviceCode)
    $p = @{ Scopes = $script:Scopes; NoWelcome = $true }
    if ($TenantId) { $p.TenantId = $TenantId }
    if ($UseDeviceCode) { $p.UseDeviceCode = $true }
    Connect-MgGraph @p
}

function Invoke-TenantAssessment {
    <#
    .SYNOPSIS
        Runs the read-only checks against the signed-in tenant and returns one result per check.
    .DESCRIPTION
        A check that can't run (a missing permission, or a licence the tenant doesn't have) is reported
        as Error with the reason, and the rest carry on. Results hold counts only unless -IncludeNames
        is given: names are personal data, so keep any report that has them private.
    .EXAMPLE
        Connect-TenantAssessment
        $r = Invoke-TenantAssessment
        $r | Format-Table Id, Status, Title
        ConvertTo-TenantAssessmentReport $r -TenantName Contoso | Set-Content assessment.md
    #>
    [CmdletBinding()]
    param(
        [string[]]$Only,
        [string[]]$Skip,
        [switch]$IncludeNames,
        [int]$MinWindowsBuild = 26100
    )
    $script:Cache = @{}
    $script:Now = [datetime]::UtcNow
    $script:MinWindowsBuild = $MinWindowsBuild

    foreach ($c in $script:Checks) {
        if ($Only -and $Only -notcontains $c.Id) { continue }
        if ($Skip -and $Skip -contains $c.Id) { continue }
        try {
            $r = & $c.Run
        }
        catch {
            $msg = $_.Exception.Message
            $why = if ($msg -match '403|Forbidden|Authorization_RequestDenied') { 'Not readable: a Graph permission is missing, or the tenant lacks the licence this needs.' }
            elseif ($msg -match '404|NotFound|Resource not found') { 'Not available in this tenant.' }
            else { $msg }
            $r = @{ Status = 'Error'; Detail = $why }
        }
        $result = [pscustomobject]@{
            Id              = $c.Id
            Area            = $c.Area
            Title           = $c.Title
            Status          = $r.Status
            Detail          = $r.Detail
            CyberEssentials = [bool]$c['CE']
            Recommendation  = $c.Recommendation
            Reference       = $c.Reference
        }
        if ($IncludeNames) { $result | Add-Member -NotePropertyName Names -NotePropertyValue @(Get-TAValue $r 'Names') }
        $result
    }
}

function ConvertTo-TenantAssessmentReport {
    <#
    .SYNOPSIS
        Turns Invoke-TenantAssessment results into a Markdown report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object[]]$Result,
        [string]$TenantName = 'the tenant',
        [datetime]$Date = (Get-Date)
    )
    begin { $all = [System.Collections.Generic.List[object]]::new() }
    process { $all.AddRange([object[]]$Result) }
    end {
        $order = @{ Fail = 0; Warn = 1; Error = 2; Info = 3; Pass = 4 }
        $count = { param($s) @($all | Where-Object Status -eq $s).Count }
        $L = [System.Collections.Generic.List[string]]::new()
        $L.Add("# Microsoft 365 security assessment: $TenantName")
        $L.Add('')
        $L.Add("Run $($Date.ToString('d MMMM yyyy')). Read-only: nothing in the tenant was changed.")
        $L.Add('')
        $L.Add("**$(& $count 'Fail') fail, $(& $count 'Warn') warn, $(& $count 'Pass') pass, $(& $count 'Info') for information, $(& $count 'Error') could not run.**")
        $ce = @($all | Where-Object { $_.CyberEssentials -and $_.Status -in 'Fail', 'Warn' })
        if ($ce) {
            $L.Add('')
            $L.Add("Cyber Essentials: $($ce.Count) related check(s) need attention ($(($ce.Id) -join ', ')).")
        }
        foreach ($area in ($all.Area | Select-Object -Unique)) {
            $L.Add('')
            $L.Add("## $area")
            $L.Add('')
            $L.Add('| Check | Result | Finding |')
            $L.Add('| --- | --- | --- |')
            foreach ($r in $all | Where-Object Area -eq $area) {
                $L.Add("| $($r.Id) $($r.Title) | **$($r.Status.ToUpper())** | $($r.Detail) |")
            }
        }
        $todo = @($all | Where-Object Status -in 'Fail', 'Warn' | Sort-Object { $order[$_.Status] }, Id)
        if ($todo) {
            $L.Add('')
            $L.Add('## What to do')
            foreach ($r in $todo) {
                $L.Add('')
                $L.Add("**$($r.Id) $($r.Title)** ($($r.Status.ToLower())). $($r.Recommendation) [Microsoft guidance]($($r.Reference))")
                if (($r.PSObject.Properties.Name -contains 'Names') -and @($r.Names).Count) {
                    $L.Add('')
                    $L.Add('<details><summary>' + @($r.Names).Count + ' named</summary>')
                    $L.Add('')
                    foreach ($n in $r.Names) { $L.Add("- $n") }
                    $L.Add('')
                    $L.Add('</details>')
                }
            }
        }
        $L -join "`n"
    }
}

#endregion

Export-ModuleMember -Function Get-TACheck, Connect-TenantAssessment, Invoke-TenantAssessment, ConvertTo-TenantAssessmentReport
