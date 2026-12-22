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

# --- Copilot readiness (Invoke-CopilotReadiness). Its URLs carry their Graph version, because one needs beta.
$script:GraphRoot = 'https://graph.microsoft.com'
$script:CopilotScopes = @(
    'LicenseAssignment.Read.All', 'SharePointTenantSettings.Read.All', 'GroupMember.Read.All', 'GroupSettings.Read.All',
    'Policy.Read.All', 'Reports.Read.All', 'ReportSettings.Read.All', 'SensitivityLabel.Read'
)
$script:CopilotPaths = [ordered]@{
    Skus           = 'v1.0/subscribedSkus'
    SharePoint     = 'v1.0/admin/sharepoint/settings'
    Groups         = "v1.0/groups?`$filter=groupTypes/any(c:c eq 'Unified')&`$select=id,displayName,visibility,resourceProvisioningOptions&`$expand=owners(`$select=id)"
    GroupSettings  = 'v1.0/groupSettings'
    Authorization  = 'v1.0/policies/authorizationPolicy'
    SiteUsage      = "beta/reports/getSharePointSiteUsageDetail(period='D180')?`$format=application/json"
    ReportSettings = 'v1.0/admin/reportSettings'
    Labels         = 'v1.0/security/dataSecurityAndGovernance/sensitivityLabels'
    # The optional sharing scan. $select keeps file names out of every response.
    ScanSites       = 'v1.0/sites/getAllSites?$select=id,webUrl,isPersonalSite'
    ScanDrives      = 'v1.0/sites/{0}/drives?$select=id'
    ScanDelta       = 'v1.0/drives/{0}/root/delta?$select=id,root,shared,deleted'
    ScanPermissions = 'v1.0/drives/{0}/items/{1}/permissions?$select=id,link,grantedToV2,inheritedFrom'
}
# Built-in IDs from Microsoft Learn (the same in every tenant).
$script:CopilotIds = @{
    CopilotServicePlan   = 'M365_COPILOT_BUSINESS_CHAT'
    GroupUnifiedTemplate = '62375ab9-6b52-47ed-826b-58e47e0e304b'
    GuestSameAsMember    = 'a0b1b346-4d3e-4e8b-98f8-753987be4970'
    GuestLimited         = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
    GuestRestricted      = '2af84b1e-32c8-42b7-82bc-daa82404023b'
    CopilotDlpLocation   = '470f2276-e011-4e9d-a6ec-20768be3a4b0'
}
# Licences a check can depend on, as the service plans in GET /subscribedSkus that bring them
# (Microsoft Learn: "Product names and service plan identifiers for licensing").
$script:Licences = @{
    Labels  = @{ Name = 'sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium)'; Plans = @('MIP_S_CLP1', 'MIP_S_CLP2', 'RMS_S_PREMIUM', 'RMS_S_PREMIUM2') }
    EntraP1 = @{ Name = 'Entra ID P1'; Plans = @('AAD_PREMIUM', 'AAD_PREMIUM_P2') }
    Copilot = @{ Name = 'Microsoft 365 Copilot'; Plans = @('M365_COPILOT_BUSINESS_CHAT') }
}
# The only PowerShell cmdlets the Copilot checks may run, each with the connection it needs. All are
# Get- cmdlets; Invoke-TACmdlet refuses anything else and a test checks the source.
$script:CopilotCmdlets = [ordered]@{
    'Get-SPOTenant'                     = 'SharePoint'
    'Get-SPOSite'                       = 'SharePoint'
    'Get-SPOTenantRestrictedSearchMode' = 'SharePoint'
    'Get-LabelPolicy'                   = 'Purview'
    'Get-DlpCompliancePolicy'           = 'Purview'
    'Get-RetentionCompliancePolicy'     = 'Purview'
    'Get-AppRetentionCompliancePolicy'  = 'Purview'
    'Get-AdminAuditLogConfig'           = 'ExchangeOnline'
}
# Exchange Online's cmdlets are loaded with a prefix: Get-AdminAuditLogConfig also exists in
# Security & Compliance PowerShell, where UnifiedAuditLogIngestionEnabled always reads False.
# Not 'EXO': ExchangeOnlineManagement reserves that prefix for its own REST cmdlets and refuses it.
$script:CmdletPrefix = @{ ExchangeOnline = 'TAExo' }
$script:Sources = @{
    SharePoint     = 'SharePoint Online PowerShell (Connect-CopilotReadiness -SharePointAdminUrl)'
    Purview        = 'Security & Compliance PowerShell (Connect-CopilotReadiness -Organization)'
    ExchangeOnline = 'Exchange Online PowerShell (Connect-CopilotReadiness -Organization)'
}
$script:Connected = @{ SharePoint = $false; Purview = $false; ExchangeOnline = $false }
$script:ConnectionNote = @{}   # why a connection failed, shown in the Not assessed reason
$script:ServicePlans = $null

#region Graph plumbing

function Invoke-TAGraph {
    # The only function that talks to Graph. Read-only by design: it can only GET.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{})
    Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType Hashtable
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

function Get-TAErrorReason([string]$Message) {
    if ($Message -match '403|Forbidden|Authorization_RequestDenied') { 'Not readable: a Graph permission is missing, or the tenant lacks the licence this needs.' }
    elseif ($Message -match '404|NotFound|Resource not found') { 'Not available in this tenant.' }
    else { $Message }
}

function Invoke-TACheckRun($Check) {
    # Runs one check. A check that throws becomes an Error result with the likely reason, or
    # NotAssessed when what it needs (a connection, a module, a role) isn't there.
    try { $r = & $Check.Run }
    catch {
        $r = if ($_.FullyQualifiedErrorId -like 'TANotAssessed*') { @{ Status = 'NotAssessed'; Detail = "Not assessed $([char]0x2013) $($_.Exception.Message)." } }
        else { @{ Status = 'Error'; Detail = (Get-TAErrorReason $_.Exception.Message) } }
    }
    $r
}

function Get-TANotAssessedRecord([string]$Reason) {
    [System.Management.Automation.ErrorRecord]::new([System.Exception]::new($Reason), 'TANotAssessed', 'NotEnabled', $null)
}

function Invoke-TACmdletCore {
    # The only place a PowerShell cmdlet runs (mocked in the tests). Invoke-TACmdlet decides what may.
    param([string]$Name, [string]$Command, [hashtable]$Parameters)
    Write-Verbose "Running $Name as $Command"
    & $Command @Parameters
}

function Invoke-TACmdlet {
    # Runs one cmdlet from $script:CopilotCmdlets, cached for the run. Read-only by design.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [hashtable]$Parameters = @{})
    if (-not $script:CopilotCmdlets.Contains($Name) -or $Name -notlike 'Get-*') { throw "Not an allowed read-only cmdlet: $Name" }
    $source = $script:CopilotCmdlets[$Name]
    if (-not $script:Connected[$source]) {
        $why = if ($script:ConnectionNote[$source]) { "needs $($script:Sources[$source]); it didn't connect: $($script:ConnectionNote[$source])" } else { "needs $($script:Sources[$source])" }
        throw (Get-TANotAssessedRecord $why)
    }
    $key = "cmdlet:$Name " + (($Parameters.Keys | Sort-Object | ForEach-Object { "$_=$($Parameters[$_])" }) -join ' ')
    if ($script:Cache.ContainsKey($key)) { return $script:Cache[$key] }
    $command = if ($script:CmdletPrefix[$source]) { $Name -replace '^Get-', "Get-$($script:CmdletPrefix[$source])" } else { $Name }
    try { $out = @(Invoke-TACmdletCore -Name $Name -Command $command -Parameters $Parameters) }
    catch [System.Management.Automation.CommandNotFoundException] {
        throw (Get-TANotAssessedRecord "$Name isn't available: its module isn't loaded, or the role doesn't include it")
    }
    catch {
        if ($_.Exception.Message -match '(?i)access.{0,10}denied|not authori[sz]ed|forbidden|\b40[13]\b') { throw (Get-TANotAssessedRecord "the account's role can't run $Name") }
        throw
    }
    $script:Cache[$key] = $out
    $out
}

function Get-CPROptional([string]$Name) {
    # A cmdlet's output, or $null when its connection isn't there (for checks with an optional part).
    try { , @(Invoke-TACmdlet $Name) } catch { if ($_.FullyQualifiedErrorId -like 'TANotAssessed*') { $null } else { throw } }
}

function Test-CPRLicensed([string]$Licence) {
    # True when the tenant has the licence, or when licences couldn't be read.
    if ($null -eq $script:ServicePlans) { return $true }
    [bool]@($script:Licences[$Licence].Plans | Where-Object { $script:ServicePlans.Contains($_) }).Count
}

function Get-TAProp($Object, [string]$Name) {
    # A property of a cmdlet's output object, or $null when it has none (StrictMode-safe).
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name } else { $null }
}

function Get-CPRData([string]$Path, [switch]$Single) { Get-TAData "$script:GraphRoot/$Path" -Single:$Single }

function Test-CPRRedirectRow($Site) {
    # True for a row of the site usage report that is only a redirect. SharePoint leaves one at the old
    # address when a site is renamed or moved. The report doesn't name them: they are the rows with no
    # template, no files and no activity. Counted as sites, they inflate the inactive total.
    -not (Get-TAValue $Site 'rootWebTemplate') -and -not (Get-TAValue $Site 'fileCount') -and -not (Get-TAValue $Site 'lastActivityDate')
}

function Get-CPRServicePlan {
    # The service plans the tenant's active subscriptions bring, or $null if they can't be read.
    try { $skus = @(Get-CPRData $script:CopilotPaths.Skus) } catch { return $null }
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $skus) {
        if ((Get-TAValue $s 'capabilityStatus') -notin 'Enabled', 'Warning') { continue }
        foreach ($p in @(Get-TAValue $s 'servicePlans')) {
            if ($p -and (Get-TAValue $p 'provisioningStatus') -ne 'Disabled') { [void]$set.Add($p['servicePlanName']) }
        }
    }
    , $set
}

function Get-CPRGroup { @(Get-CPRData $script:CopilotPaths.Groups) }

function Get-CPRGroupSetting([string]$Name, [string]$Default) {
    # A tenant-wide Group.Unified setting. With no settings object, Microsoft's default applies.
    $s = @(Get-CPRData $script:CopilotPaths.GroupSettings) | Where-Object { (Get-TAValue $_ 'templateId') -eq $script:CopilotIds.GroupUnifiedTemplate } | Select-Object -First 1
    $v = if ($s) { @(Get-TAValue $s 'values') | Where-Object { $_ -and $_['name'] -eq $Name } | Select-Object -First 1 }
    if ($v) { "$($v['value'])" } else { $Default }
}

function Test-CPRNoOwner($Group) { -not @(Get-TAValue $Group 'owners' | Where-Object { $null -ne $_ }).Count }

function Get-CPRLabel { @(Get-CPRData $script:CopilotPaths.Labels | Where-Object { Get-TAValue $_ 'isEnabled' }) }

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

# Copilot readiness checks (Invoke-CopilotReadiness). Same shape as above, plus Licence: the keys of
# $script:Licences a check needs. Without one, the check is NotAssessed rather than failed.
# Ids follow docs/copilot-readiness/plan.md. Checks that need PowerShell go through Invoke-TACmdlet.
$script:CopilotChecks = @(
    @{
        Id = 'CPR-01'; Area = 'Oversharing'; Title = 'External sharing level'
        Fix = 'Turn Anyone links off for SharePoint and OneDrive, or allow them only on the sites that need them.'; QuickWin = $true
        Recommendation = 'Set SharePoint to "New and existing guests" or tighter, so everyone outside the organisation signs in. Anyone links open files to whoever holds the link.'
        Reference = 'https://learn.microsoft.com/sharepoint/turn-external-sharing-on-or-off'
        Run = {
            # Graph and Get-SPOTenant spell the same four levels differently; compare them case-insensitively.
            $names = @{
                externalUserAndGuestSharing = 'Anyone (links that need no sign-in)'; externalUserSharingOnly = 'New and existing guests'
                existingExternalUserSharingOnly = 'Existing guests only'; disabled = 'Only people in the organisation'
            }
            $cap = "$(Get-TAValue (Get-CPRData $script:CopilotPaths.SharePoint -Single) 'sharingCapability')"
            $detail = "SharePoint: $($names[$cap] ?? $cap)."
            $anyone = $cap -eq 'externalUserAndGuestSharing'
            $spo = Get-CPROptional 'Get-SPOTenant'
            if ($spo) {
                $od = "$(Get-TAProp $spo[0] 'OneDriveSharingCapability')"
                $detail += " OneDrive: $($names[$od] ?? $od)."
                $anyone = $anyone -or $od -eq 'ExternalUserAndGuestSharing'
            }
            else { $detail += " OneDrive not assessed: it needs $($script:Sources.SharePoint)." }
            @{ Status = $(if ($anyone) { 'Warn' } else { 'Pass' }); Detail = $detail }
        }
    }
    @{
        Id = 'CPR-02'; Area = 'Oversharing'; Title = 'Default sharing link'
        Fix = 'Set the default sharing link to Specific people, with view access.'; QuickWin = $true
        Recommendation = 'Make "Specific people" with view access the default link. With "People in your organization" as the default, every quick share opens a file to everyone, and Copilot to them.'
        Reference = 'https://learn.microsoft.com/sharepoint/change-default-sharing-link'
        Run = {
            $t = @(Invoke-TACmdlet 'Get-SPOTenant')[0]
            $type = "$(Get-TAProp $t 'DefaultSharingLinkType')"; $perm = "$(Get-TAProp $t 'DefaultLinkPermission')"
            $typeName = switch ($type) {
                'Direct' { 'specific people' }; 'Internal' { 'people in the organisation' }; 'AnonymousAccess' { 'Anyone' }
                'None' { 'none set (the most permissive link allowed)' }; default { $type }
            }
            $status = if ($type -in 'AnonymousAccess', 'None') { 'Fail' } elseif ($type -eq 'Internal' -or $perm -eq 'Edit') { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "Default link: $typeName, $($perm.ToLower()) access." }
        }
    }
    @{
        Id = 'CPR-03'; Area = 'Oversharing'; Title = 'Anyone links expire'
        Fix = 'Make Anyone links expire within 30 days.'; QuickWin = $true
        Recommendation = 'If Anyone links stay on, make them expire (30 days or less) and view-only. Without an expiry, every Anyone link ever made still works.'
        Reference = 'https://learn.microsoft.com/sharepoint/collaboration-options'
        Run = {
            $t = @(Invoke-TACmdlet 'Get-SPOTenant')[0]
            $anyone = 'ExternalUserAndGuestSharing' -in "$(Get-TAProp $t 'SharingCapability')", "$(Get-TAProp $t 'OneDriveSharingCapability')"
            if (-not $anyone) { return @{ Status = 'Pass'; Detail = 'Anyone links are turned off.' } }
            $days = [int](Get-TAProp $t 'RequireAnonymousLinksExpireInDays')
            if ($days -eq 0) { return @{ Status = 'Fail'; Detail = 'Anyone links are on and never expire.' } }
            @{ Status = $(if ($days -le 30) { 'Pass' } else { 'Warn' }); Detail = "Anyone links are on and expire after $days days." }
        }
    }
    @{
        Id = 'CPR-04'; Area = 'Oversharing'; Title = 'Public Microsoft 365 groups and Teams'
        Fix = 'Make Microsoft 365 groups and Teams private unless they are meant for everyone.'
        Recommendation = 'Make groups and teams private unless everyone in the organisation should read all their files. A public group''s site is open to every member, so Copilot can use it in anyone''s answers.'
        Reference = 'https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing'
        Run = {
            $g = @(Get-CPRGroup)
            if (-not $g) { return @{ Status = 'Info'; Detail = 'No Microsoft 365 groups.' } }
            $pub = @($g | Where-Object { (Get-TAValue $_ 'visibility') -eq 'Public' })
            $teams = @($pub | Where-Object { @(Get-TAValue $_ 'resourceProvisioningOptions') -contains 'Team' }).Count
            $pct = Get-TAPercent $pub.Count $g.Count
            $status = if (-not $pub) { 'Pass' } elseif ($pct -le 10) { 'Warn' } else { 'Fail' }
            @{ Status = $status; Detail = "$($pub.Count) of $($g.Count) Microsoft 365 groups ($pct%) are public, $teams of them with a team."; Names = @($pub | ForEach-Object { $_['displayName'] }) }
        }
    }
    @{
        Id = 'CPR-05'; Area = 'Oversharing'; Title = 'Guest access'
        Fix = 'Restrict guest access to the directory, and let only admins add guests to groups.'; QuickWin = $true
        Recommendation = 'Keep guests on limited or restricted directory access, and let only admins add guests to groups (AllowToAddGuests off, or guest rules in sensitivity labels). Guests in a group read everything its members can.'
        Reference = 'https://learn.microsoft.com/entra/identity/users/groups-settings-cmdlets'
        Run = {
            $role = Get-TAValue (Get-CPRData $script:CopilotPaths.Authorization -Single) 'guestUserRoleId'
            $access = (Get-CPRGroupSetting 'AllowGuestsToAccessGroups' 'True') -eq 'True'
            $add = (Get-CPRGroupSetting 'AllowToAddGuests' 'True') -eq 'True'
            $roleName = switch ($role) {
                $script:CopilotIds.GuestSameAsMember { 'the same as members' }
                $script:CopilotIds.GuestLimited { 'limited (the default)' }
                $script:CopilotIds.GuestRestricted { 'restricted' }
                default { "unknown role $role" }
            }
            $groups = if (-not $access) { 'guests cannot use groups' } elseif ($add) { 'group owners can add guests' } else { 'only admins can add guests to groups' }
            $status = if ($role -eq $script:CopilotIds.GuestSameAsMember) { 'Fail' } elseif ($access -and $add) { 'Warn' } else { 'Pass' }
            @{ Status = $status; Detail = "Guest directory access: $roleName; $groups." }
        }
    }
    @{
        Id = 'CPR-06'; Area = 'Lifecycle and audit'; Title = 'Ownerless groups and Teams'
        Fix = 'Give every group and team at least one owner, ideally two.'
        Recommendation = 'Give every group at least two owners, and turn on the ownerless group policy so members are asked to take over. Nobody reviews access to a group without an owner.'
        Reference = 'https://learn.microsoft.com/sharepoint/site-lifecycle-management'
        Run = {
            $g = @(Get-CPRGroup)
            if (-not $g) { return @{ Status = 'Info'; Detail = 'No Microsoft 365 groups.' } }
            $none = @($g | Where-Object { Test-CPRNoOwner $_ })
            $pct = Get-TAPercent $none.Count $g.Count
            $status = if (-not $none) { 'Pass' } elseif ($pct -le 5) { 'Warn' } else { 'Fail' }
            @{ Status = $status; Detail = "$($none.Count) of $($g.Count) Microsoft 365 groups ($pct%) have no owner."; Names = @($none | ForEach-Object { $_['displayName'] }) }
        }
    }
    @{
        Id = 'CPR-07'; Area = 'Lifecycle and audit'; Title = 'Inactive sites'
        Fix = 'Archive or delete sites nobody has used for 180 days.'
        Recommendation = 'Archive or delete sites nobody has used for six months, after checking with their owners. Old content gives Copilot out-of-date answers and keeps old permissions alive.'
        Reference = 'https://learn.microsoft.com/sharepoint/site-lifecycle-management'
        Run = {
            $sites = @(Get-CPRData $script:CopilotPaths.SiteUsage | Where-Object { -not (Get-TAValue $_ 'isDeleted') -and -not (Test-CPRRedirectRow $_) })
            if (-not $sites) { return @{ Status = 'Info'; Detail = 'No SharePoint sites in the usage report.' } }
            $cut = $script:Now.AddDays(-180)
            $stale = @($sites | Where-Object { $d = Get-TAValue $_ 'lastActivityDate'; -not $d -or [datetime]$d -lt $cut })
            $pct = Get-TAPercent $stale.Count $sites.Count
            $status = if ($pct -lt 10) { 'Pass' } elseif ($pct -le 25) { 'Warn' } else { 'Fail' }
            $concealed = try { [bool](Get-TAValue (Get-CPRData $script:CopilotPaths.ReportSettings -Single) 'displayConcealedNames') } catch { $false }
            $detail = "$($stale.Count) of $($sites.Count) sites ($pct%) have had no activity for 180 days."
            if ($concealed) { $detail += ' Site names are concealed in Microsoft 365 reports, so they are not listed.' }
            $names = if ($concealed) { @() } else { @($stale | ForEach-Object { $_['siteUrl'] }) }
            @{ Status = $status; Detail = $detail; Names = $names }
        }
    }
    @{
        Id = 'CPR-08'; Area = 'Sensitivity labels'; Title = 'Sensitivity labels exist'; Licence = @('Labels')
        Fix = 'Create a small set of sensitivity labels, such as Public, General, Confidential and Highly Confidential.'
        Recommendation = 'Create a small set of labels (for example Public, General, Confidential, Highly Confidential). Copilot shows the label of the files it used and gives its answer the highest one.'
        Reference = 'https://learn.microsoft.com/purview/get-started-with-sensitivity-labels'
        Run = {
            $labels = @(Get-CPRLabel)
            $status = if ($labels.Count -ge 3) { 'Pass' } elseif ($labels.Count) { 'Warn' } else { 'Fail' }
            $detail = if ($labels.Count) { "$($labels.Count) sensitivity labels are turned on." } else { 'No sensitivity labels are turned on.' }
            @{ Status = $status; Detail = $detail; Names = @($labels | ForEach-Object { $_['displayName'] }) }
        }
    }
    @{
        Id = 'CPR-09'; Area = 'Sensitivity labels'; Title = 'Labels are published'; Licence = @('Labels')
        Fix = 'Publish the labels to all users with a label policy.'; QuickWin = $true
        Recommendation = 'Publish the labels to everyone with a label policy, and check it has finished distributing. A label nobody can see is never applied.'
        Reference = 'https://learn.microsoft.com/purview/create-sensitivity-labels'
        Run = {
            $live = @(Invoke-TACmdlet 'Get-LabelPolicy' | Where-Object { (Get-TAProp $_ 'Enabled') -ne $false -and "$(Get-TAProp $_ 'Mode')" -ne 'Disable' -and @(Get-TAProp $_ 'Labels').Count })
            if (-not $live) { return @{ Status = 'Fail'; Detail = 'No label policy publishes labels.' } }
            $toAll = @($live | Where-Object { @(Get-TAProp $_ 'ExchangeLocation' | ForEach-Object { "$_" }) -contains 'All' -and "$(Get-TAProp $_ 'DistributionStatus')" -eq 'Success' })
            $names = @($live | ForEach-Object { $_.Name })
            if ($toAll) { return @{ Status = 'Pass'; Detail = "$($live.Count) label policy(ies); '$($toAll[0].Name)' publishes $(@($toAll[0].Labels).Count) labels to everyone."; Names = $names } }
            @{ Status = 'Warn'; Detail = "$($live.Count) label policy(ies), but none is published to everyone and fully distributed."; Names = $names }
        }
    }
    @{
        Id = 'CPR-10'; Area = 'Sensitivity labels'; Title = 'Labels for groups and sites'; Licence = @('Labels', 'EntraP1')
        Fix = 'Turn on labels for groups and sites (EnableMIPLabels) and scope at least one label to them.'; QuickWin = $true
        Recommendation = 'Turn on labels for groups and sites (EnableMIPLabels), then publish a label scoped to groups and sites, so a team''s privacy and guest access follow its label.'
        Reference = 'https://learn.microsoft.com/purview/sensitivity-labels-teams-groups-sites'
        Run = {
            $on = (Get-CPRGroupSetting 'EnableMIPLabels' 'False') -eq 'True'
            $scoped = @(Get-CPRLabel | Where-Object { @("$(Get-TAValue $_ 'applicableTo')".Split(',').Trim()) -match '^(site|unifiedGroup)$' })
            $labels = "$($scoped.Count) label(s) scoped to groups and sites"
            if (-not $on) { return @{ Status = 'Fail'; Detail = "Labels for groups and sites are turned off (EnableMIPLabels); $labels." } }
            if (-not $scoped) { return @{ Status = 'Warn'; Detail = 'Labels for groups and sites are turned on, but no label is scoped to groups and sites.' } }
            @{ Status = 'Pass'; Detail = "Labels for groups and sites are turned on; $labels."; Names = @($scoped | ForEach-Object { $_['displayName'] }) }
        }
    }
    @{
        Id = 'CPR-11'; Area = 'Data loss prevention'; Title = 'DLP policies are enforced'
        Fix = 'Turn on the DLP policies whose test results look right.'
        Recommendation = 'Turn on at least one DLP policy for SharePoint, OneDrive, Exchange and Teams once its test results look right. A policy in test mode stops nothing.'
        Reference = 'https://learn.microsoft.com/purview/dlp-learn-about-dlp'
        Run = {
            $p = @(Invoke-TACmdlet 'Get-DlpCompliancePolicy' | Where-Object { (Get-TAProp $_ 'Enabled') -ne $false })
            $on = @($p | Where-Object { "$(Get-TAProp $_ 'Mode')" -eq 'Enable' })
            $test = @($p | Where-Object { "$(Get-TAProp $_ 'Mode')" -like 'TestWith*' })
            $names = @($p | ForEach-Object { $_.Name })
            if ($on) { return @{ Status = 'Pass'; Detail = "$($on.Count) DLP policy(ies) enforced, $($test.Count) in test mode."; Names = $names } }
            if ($test) { return @{ Status = 'Warn'; Detail = "$($test.Count) DLP policy(ies), all in test mode."; Names = $names } }
            @{ Status = 'Fail'; Detail = 'No DLP policies are turned on.' }
        }
    }
    @{
        Id = 'CPR-12'; Area = 'Data loss prevention'; Title = 'DLP covers Microsoft 365 Copilot'; Licence = @('Copilot')
        Fix = 'Add a DLP policy for the Microsoft 365 Copilot location.'
        Recommendation = 'Add a DLP policy for the Microsoft 365 Copilot location: block sensitive information in prompts and, with E5/A5, stop Copilot using files and emails with your most sensitive labels.'
        Reference = 'https://learn.microsoft.com/purview/dlp-microsoft365-copilot-location-learn-about'
        Run = {
            # How Get-DlpCompliancePolicy shows the Copilot location isn't documented: accept either the
            # CopilotExperiences enforcement plane or the location id in Locations.
            $copilot = @(Invoke-TACmdlet 'Get-DlpCompliancePolicy' | Where-Object {
                    (Get-TAProp $_ 'Enabled') -ne $false -and
                    (@(Get-TAProp $_ 'EnforcementPlanes' | ForEach-Object { "$_" }) -contains 'CopilotExperiences' -or "$(Get-TAProp $_ 'Locations')" -match $script:CopilotIds.CopilotDlpLocation)
                })
            $on = @($copilot | Where-Object { "$(Get-TAProp $_ 'Mode')" -eq 'Enable' })
            $names = @($copilot | ForEach-Object { $_.Name })
            if ($on) { return @{ Status = 'Pass'; Detail = "$($on.Count) enforced DLP policy(ies) cover Microsoft 365 Copilot."; Names = $names } }
            if ($copilot) { return @{ Status = 'Warn'; Detail = "$($copilot.Count) DLP policy(ies) cover Microsoft 365 Copilot, all in test mode."; Names = $names } }
            @{ Status = 'Fail'; Detail = 'No DLP policy covers Microsoft 365 Copilot.' }
        }
    }
    @{
        Id = 'CPR-13'; Area = 'Lifecycle and audit'; Title = 'Retention, including Copilot interactions'
        Fix = 'Add retention for the Microsoft Copilot experiences location, and for Exchange, SharePoint and OneDrive.'
        Recommendation = 'Retain (or delete) content in SharePoint, OneDrive and Exchange on purpose, and add a policy for the "Microsoft Copilot experiences" location. "Teams chats and Copilot interactions" policies stop covering Copilot on 15 January 2027.'
        Reference = 'https://learn.microsoft.com/purview/retention-policies-copilot'
        Run = {
            $live = { param($p) (Get-TAProp $p 'Enabled') -ne $false -and "$(Get-TAProp $p 'Mode')" -eq 'Enforce' }
            $ret = @(Invoke-TACmdlet 'Get-RetentionCompliancePolicy' -Parameters @{ DistributionDetail = $true } | Where-Object { & $live $_ })
            $app = @(Invoke-TACmdlet 'Get-AppRetentionCompliancePolicy' | Where-Object { & $live $_ })
            $where = [ordered]@{ Exchange = 'ExchangeLocation'; SharePoint = 'SharePointLocation'; OneDrive = 'OneDriveLocation' }
            $missing = @($where.Keys | Where-Object { $prop = $where[$_]; -not @($ret | Where-Object { @(Get-TAProp $_ $prop).Count }) })
            $copilot = [bool]@($app | Where-Object { @(Get-TAProp $_ 'Applications' | ForEach-Object { "$_" }) -contains 'User:M365Copilot' })
            $legacy = [bool]@($ret | Where-Object { @(Get-TAProp $_ 'TeamsChatLocation').Count })
            $needCopilot = Test-CPRLicensed 'Copilot'
            if (-not $ret -and -not $app) { return @{ Status = 'Fail'; Detail = 'No retention policies are turned on.' } }
            $parts = [System.Collections.Generic.List[string]]::new()
            $parts.Add($(if ($missing) { "No retention for $($missing -join ', ')." } else { 'Exchange, SharePoint and OneDrive are covered.' }))
            if ($needCopilot) {
                if ($copilot) { $parts.Add('Copilot interactions are covered.') }
                elseif ($legacy) { $parts.Add('Copilot interactions are covered only by a Teams chats and Copilot interactions policy, which stops covering Copilot on 15 January 2027.') }
                else { $parts.Add('Copilot interactions are not covered.') }
            }
            $ok = -not $missing -and (-not $needCopilot -or $copilot)
            @{ Status = $(if ($ok) { 'Pass' } else { 'Warn' }); Detail = ($parts -join ' ') }
        }
    }
    @{
        Id = 'CPR-14'; Area = 'Lifecycle and audit'; Title = 'Unified audit log is on'
        Fix = 'Turn on auditing in the Microsoft Purview portal.'; QuickWin = $true
        Recommendation = 'Turn on auditing. Without it there is no record of who asked Copilot what, or which files it used to answer.'
        Reference = 'https://learn.microsoft.com/purview/audit-log-enable-disable'
        Run = {
            $on = [bool](Get-TAProp @(Invoke-TACmdlet 'Get-AdminAuditLogConfig')[0] 'UnifiedAuditLogIngestionEnabled')
            if ($on) { @{ Status = 'Pass'; Detail = 'The unified audit log is on.' } } else { @{ Status = 'Fail'; Detail = 'The unified audit log is off.' } }
        }
    }
    @{
        Id = 'CPR-15'; Area = 'Oversharing'; Title = 'Restricted Content Discovery'; Licence = @('Copilot')
        Fix = 'Turn on Restricted Content Discovery for the riskiest sites while their permissions are fixed.'; QuickWin = $true
        Recommendation = 'While site permissions are being fixed, turn on Restricted Content Discovery for overshared sites so Copilot and org-wide search leave them out. Restricted SharePoint Search is retiring: move to RCD.'
        Reference = 'https://learn.microsoft.com/sharepoint/restricted-content-discovery'
        Run = {
            # Get-SPOSite also returns the redirects left at old addresses; they aren't sites to restrict.
            $sites = @(Invoke-TACmdlet 'Get-SPOSite' -Parameters @{ Limit = 'All' } | Where-Object { "$(Get-TAProp $_ 'Template')" -notlike 'REDIRECTSITE*' })
            $rcd = @($sites | Where-Object { Get-TAProp $_ 'RestrictContentOrgWideSearch' })
            $mode = "$(Get-TAProp @(Invoke-TACmdlet 'Get-SPOTenantRestrictedSearchMode')[0] 'Mode')"
            $detail = "Restricted Content Discovery is on for $($rcd.Count) of $($sites.Count) sites."
            $names = @($rcd | ForEach-Object { $_.Url })
            if ($mode -eq 'Enabled') { return @{ Status = 'Warn'; Detail = "$detail Restricted SharePoint Search is still on; it is retiring."; Names = $names } }
            @{ Status = 'Info'; Detail = $detail; Names = $names }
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
        $r = Invoke-TACheckRun $c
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

function Get-CopilotReadinessCheck {
    <#
    .SYNOPSIS
        Lists the Copilot readiness checks and the licence each one depends on.
    #>
    [CmdletBinding()]
    param()
    $script:CopilotChecks | ForEach-Object {
        [pscustomobject]@{ Id = $_.Id; Area = $_.Area; Title = $_.Title; Licence = (@($_['Licence'] | Where-Object { $_ } | ForEach-Object { $script:Licences[$_].Name }) -join ' and ') }
    }
}

#region Copilot readiness: sharing scan (optional, -ScanSharing)

# How a site's score is worked out; shown in the result so the ranking can be checked.
$script:ScanWeights = [ordered]@{ AnyoneLinks = 5; EveryoneGrants = 4; OrganisationLinks = 2; SpecificPeopleLinks = 0 }
$script:ScanMaxAttempts = 6
# "Everyone except external users" and "Everyone". Learn doesn't document how Graph shows them; these
# are the SharePoint claim login names and display names, so a match is an inference.
$script:EveryonePattern = 'spo-grid-all-users|^c:0\(\.s\|true$'
$script:EveryoneNames = @('Everyone except external users', 'Everyone')

function Wait-TAThrottle([int]$Seconds) { Start-Sleep -Seconds $Seconds }

function Get-TARetryAfter($ErrorRecord) {
    # Seconds from a throttled response's Retry-After header, or $null.
    $ex = $ErrorRecord.Exception
    $resp = $ex.PSObject.Properties['Response']
    if ($resp -and $resp.Value -and $resp.Value.PSObject.Properties['Headers']) {
        $ra = $resp.Value.Headers.RetryAfter
        if ($ra -and $ra.Delta) { return [int][math]::Ceiling($ra.Delta.TotalSeconds) }
    }
    if ($ex.Message -match 'Retry-After:\s*(\d+)') { return [int]$Matches[1] }
    $null
}

function Invoke-TAScanGet {
    # One GET for the scan, waiting and retrying on 429 and 503 as Learn asks: for Retry-After when
    # Graph sends it, otherwise 2, 4, 8 ... seconds (at most 60). Gives up after six attempts.
    param([string]$Uri, [hashtable]$Headers = @{})
    for ($attempt = 1; ; $attempt++) {
        try { return Invoke-TAGraph -Uri $Uri -Headers $Headers }
        catch {
            if ($_.Exception.Message -notmatch '\b(429|503)\b|TooManyRequests|ServiceUnavailable' -or $attempt -ge $script:ScanMaxAttempts) { throw }
            $wait = Get-TARetryAfter $_
            if (-not $wait) { $wait = [int][math]::Min(60, [math]::Pow(2, $attempt)) }
            $script:ScanThrottled++
            Write-Verbose "Throttled; waiting $wait seconds (attempt $attempt)."
            Wait-TAThrottle $wait
        }
    }
}

function Get-TAScanPage {
    # Every item from a collection or delta query, following @odata.nextLink. Not cached: a scan
    # can be large, and nothing is read twice.
    param([string]$Path, [hashtable]$Headers = @{})
    $next = if ($Path -like 'https://*') { $Path } else { "$script:GraphRoot/$Path" }
    $items = [System.Collections.Generic.List[object]]::new()
    while ($next) {
        $page = Invoke-TAScanGet -Uri $next -Headers $Headers
        foreach ($i in @(Get-TAValue $page 'value')) { if ($null -ne $i) { $items.Add($i) } }
        $next = Get-TAValue $page '@odata.nextLink'
    }
    $items.ToArray()
}

function Test-TAEveryone($Permission) {
    $g = Get-TAValue $Permission 'grantedToV2'
    if (-not $g) { return $false }
    foreach ($k in 'siteUser', 'siteGroup', 'group', 'user') {
        $who = Get-TAValue $g $k
        if (-not $who) { continue }
        if ("$(Get-TAValue $who 'loginName')" -match $script:EveryonePattern -or "$(Get-TAValue $who 'displayName')" -in $script:EveryoneNames) { return $true }
    }
    $false
}

function Measure-TASiteSharing([string]$SiteId) {
    # Counts one site's sharing. Reads ids and sharing facets only: file names are never requested
    # ($select), and nothing about an item is kept beyond the counts.
    $p = $script:CopilotPaths
    $c = [ordered]@{ AnyoneLinks = 0; OrganisationLinks = 0; SpecificPeopleLinks = 0; EveryoneGrants = 0; SharedItems = 0; Error = $null }
    try {
        foreach ($drive in (Get-TAScanPage ($p.ScanDrives -f $SiteId))) {
            $driveId = Get-TAValue $drive 'id'
            # hierarchicalsharing: sharing is returned only where it starts, not on every child.
            foreach ($item in (Get-TAScanPage ($p.ScanDelta -f $driveId) -Headers @{ Prefer = 'hierarchicalsharing' })) {
                $shared = Get-TAValue $item 'shared'
                if (-not $shared -or -not @($shared.Keys).Count -or (Get-TAValue $item 'deleted')) { continue }
                $c.SharedItems++
                foreach ($perm in (Get-TAScanPage ($p.ScanPermissions -f $driveId, (Get-TAValue $item 'id')))) {
                    if (Get-TAValue $perm 'inheritedFrom') { continue }   # counted where it starts
                    switch ("$(Get-TAValue (Get-TAValue $perm 'link') 'scope')") {
                        'anonymous' { $c.AnyoneLinks++ }
                        'organization' { $c.OrganisationLinks++ }
                        'users' { $c.SpecificPeopleLinks++ }
                    }
                    if (Test-TAEveryone $perm) { $c.EveryoneGrants++ }
                }
            }
        }
    }
    catch { $c.Error = Get-TAErrorReason $_.Exception.Message }
    $c
}

function Get-TASiteLabel([string]$Url, [string]$Id, [switch]$Redact) {
    if (-not $Redact) { return $Url }
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Id))
    'Site ' + [System.Convert]::ToHexString($hash).Substring(0, 8).ToLower()
}

function Invoke-CopilotSharingScan {
    <#
    .SYNOPSIS
        Counts sharing links and Everyone grants per SharePoint site, and ranks the riskiest sites.
    .DESCRIPTION
        Read-only and off by default (Invoke-CopilotReadiness -ScanSharing runs it). Needs an app-only
        sign-in with the Graph application permissions Sites.Read.All and Files.Read.All: listing every
        site (sites/getAllSites) has no delegated permission.

        For each site (OneDrive accounts are left out) it reads each library's delta with
        "Prefer: hierarchicalsharing", then the permissions of the items where sharing starts. It counts
        Anyone, organisation and specific-people links, and grants to "Everyone" or "Everyone except
        external users". It never outputs or keeps file names or content: they are not even requested.

        -MaxSites takes an even sample across the site list. -ResumeFile saves progress after each site
        (site ids and counts only), so a stopped scan picks up where it left off. -RedactSiteNames
        shows each site as "Site" and a short hash of its id instead of its address.
    .EXAMPLE
        Invoke-CopilotSharingScan -MaxSites 200 -ResumeFile ./scan.resume.json -RedactSiteNames
    #>
    [CmdletBinding()]
    param([ValidateRange(0, [int]::MaxValue)][int]$MaxSites = 0, [switch]$RedactSiteNames, [string]$ResumeFile, [ValidateRange(1, 1000)][int]$Top = 20)
    $script:ScanThrottled = 0
    $all = @(@(Get-TAScanPage $script:CopilotPaths.ScanSites) | Where-Object { -not (Get-TAValue $_ 'isPersonalSite') } | Sort-Object { "$(Get-TAValue $_ 'id')" })
    $sites = if ($MaxSites -gt 0 -and $all.Count -gt $MaxSites) {
        $step = $all.Count / $MaxSites
        @(0..($MaxSites - 1) | ForEach-Object { $all[[int][math]::Floor($_ * $step)] })
    }
    else { $all }

    $ids = @($sites | ForEach-Object { "$(Get-TAValue $_ 'id')" })
    $fingerprint = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($ids -join "`n")))
    $state = $null
    if ($ResumeFile -and (Test-Path -LiteralPath $ResumeFile)) {
        $saved = Get-Content -LiteralPath $ResumeFile -Raw | ConvertFrom-Json -AsHashtable
        if ($saved['fingerprint'] -eq $fingerprint) { $state = $saved; Write-Verbose "Resuming: $(@($state.sites.Keys).Count) of $($ids.Count) sites already scanned." }
        else { Write-Warning 'The resume file is for a different set of sites; starting again.' }
    }
    if (-not $state) { $state = @{ version = 1; fingerprint = $fingerprint; sites = @{} } }

    $rows = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $sites.Count; $i++) {
        $id = $ids[$i]; $url = "$(Get-TAValue $sites[$i] 'webUrl')"
        $label = Get-TASiteLabel -Url $url -Id $id -Redact:$RedactSiteNames
        Write-Progress -Activity 'Scanning sharing' -Status "Site $($i + 1) of $($sites.Count): $label" -PercentComplete ([int](100 * $i / [math]::Max(1, $sites.Count)))
        if (-not $state.sites.ContainsKey($id)) {
            $state.sites[$id] = Measure-TASiteSharing $id
            if ($ResumeFile) { $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ResumeFile -Encoding utf8 }
        }
        $c = $state.sites[$id]
        $score = 0; foreach ($k in $script:ScanWeights.Keys) { $score += $script:ScanWeights[$k] * [int]$c[$k] }
        $why = @(
            if ($c['AnyoneLinks']) { "$($c['AnyoneLinks']) Anyone link(s)" }
            if ($c['EveryoneGrants']) { "$($c['EveryoneGrants']) grant(s) to Everyone or Everyone except external users" }
            if ($c['OrganisationLinks']) { "$($c['OrganisationLinks']) organisation-wide link(s)" }
        )
        $rows.Add([pscustomobject]@{
                Site = $label; Score = $score; AnyoneLinks = [int]$c['AnyoneLinks']; EveryoneGrants = [int]$c['EveryoneGrants']
                OrganisationLinks = [int]$c['OrganisationLinks']; SpecificPeopleLinks = [int]$c['SpecificPeopleLinks']
                Reason = $(if ($c['Error']) { "Not scanned: $($c['Error'])" } else { $why -join '; ' }); Error = $c['Error']
            })
    }
    Write-Progress -Activity 'Scanning sharing' -Completed

    $ok = @($rows | Where-Object { -not $_.Error })
    $sum = { param($k) [int](($ok | Measure-Object -Property $k -Sum).Sum) }
    [pscustomobject]@{
        SitesInTenant  = $all.Count
        SitesScanned   = $ok.Count
        SitesFailed    = $rows.Count - $ok.Count
        Sampled        = $sites.Count -lt $all.Count
        Totals         = [ordered]@{
            AnyoneLinks = & $sum 'AnyoneLinks'; EveryoneGrants = & $sum 'EveryoneGrants'
            OrganisationLinks = & $sum 'OrganisationLinks'; SpecificPeopleLinks = & $sum 'SpecificPeopleLinks'
            SitesWithAnyoneOrEveryone = @($ok | Where-Object { $_.AnyoneLinks -or $_.EveryoneGrants }).Count
        }
        Rule           = 'Score = 5 x Anyone links + 4 x grants to Everyone or Everyone except external users + 2 x organisation-wide links. Specific-people links are counted but not scored.'
        TopSites       = @($ok | Where-Object Score -gt 0 | Sort-Object @{ Expression = 'Score'; Descending = $true }, Site | Select-Object -First $Top Site, Score, AnyoneLinks, EveryoneGrants, OrganisationLinks, SpecificPeopleLinks, Reason)
        FailedSites    = @($rows | Where-Object Error | Select-Object Site, Reason)
        Throttled      = $script:ScanThrottled
    }
}

function Get-CPRScanResult($Scan) {
    $t = $Scan.Totals
    $scope = if ($Scan.Sampled) { "a sample of $($Scan.SitesScanned + $Scan.SitesFailed) of $($Scan.SitesInTenant) sites" } else { "$($Scan.SitesScanned) of $($Scan.SitesInTenant) sites" }
    $detail = "Scanned $scope`: $($t.AnyoneLinks) Anyone link(s), $($t.EveryoneGrants) grant(s) to Everyone, $($t.OrganisationLinks) organisation-wide link(s), $($t.SpecificPeopleLinks) specific-people link(s)."
    if ($Scan.SitesFailed) { $detail += " $($Scan.SitesFailed) site(s) could not be scanned." }
    $status = if ($t.AnyoneLinks -or $t.EveryoneGrants) { 'Fail' } elseif ($t.OrganisationLinks) { 'Warn' } else { 'Pass' }
    @{ Status = $status; Detail = $detail; Names = @($Scan.TopSites | ForEach-Object { $_.Site }) }
}

#endregion

function Connect-CopilotReadiness {
    <#
    .SYNOPSIS
        Signs in for the Copilot readiness checks: Graph always, the PowerShell services if asked.
    .DESCRIPTION
        Graph, delegated (the default): sign in as a Global Reader and consent to the read-only
        scopes. App-only: give -ClientId with -CertificateThumbprint (Windows certificate store) or
        -Certificate; the app needs the same names as application permissions, all .Read.

        -Organization (the tenant's primary .onmicrosoft.com domain) also connects Security &
        Compliance PowerShell and Exchange Online PowerShell, loading only the Get- cmdlets the checks
        use. Global Reader can read both. App-only needs Exchange.ManageAsApp on both resources.

        -SharePointAdminUrl also connects SharePoint Online PowerShell. Optional: Microsoft has no
        read-only role for it, so it needs a SharePoint Administrator (or, app-only, the SharePoint
        Sites.FullControl.All application permission). Only Get-SPO cmdlets are run.

        A service that won't connect (module missing, sign-in refused) is noted and its checks show as
        Not assessed with the reason; the others still run.
    .EXAMPLE
        Connect-CopilotReadiness -TenantId contoso.onmicrosoft.com -Organization contoso.onmicrosoft.com
    .EXAMPLE
        Connect-CopilotReadiness -TenantId $tenant -ClientId $app -CertificateThumbprint $thumb -Organization contoso.onmicrosoft.com -SharePointAdminUrl https://contoso-admin.sharepoint.com
    #>
    [CmdletBinding(DefaultParameterSetName = 'Delegated')]
    param(
        [Parameter(ParameterSetName = 'Delegated')]
        [Parameter(ParameterSetName = 'Thumbprint', Mandatory)]
        [Parameter(ParameterSetName = 'Certificate', Mandatory)]
        [string]$TenantId,
        [Parameter(ParameterSetName = 'Delegated')][switch]$UseDeviceCode,
        [Parameter(ParameterSetName = 'Thumbprint', Mandatory)]
        [Parameter(ParameterSetName = 'Certificate', Mandatory)]
        [string]$ClientId,
        [Parameter(ParameterSetName = 'Thumbprint', Mandatory)][string]$CertificateThumbprint,
        [Parameter(ParameterSetName = 'Certificate', Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$Organization,
        [string]$SharePointAdminUrl
    )
    $appOnly = $PSCmdlet.ParameterSetName -ne 'Delegated'
    $cert = if ($PSCmdlet.ParameterSetName -eq 'Thumbprint') { @{ CertificateThumbprint = $CertificateThumbprint } } elseif ($appOnly) { @{ Certificate = $Certificate } } else { @{} }

    $p = @{ NoWelcome = $true }
    if ($TenantId) { $p.TenantId = $TenantId }
    if ($appOnly) { $p.ClientId = $ClientId; $p += $cert }
    else { $p.Scopes = $script:CopilotScopes; if ($UseDeviceCode) { $p.UseDeviceCode = $true } }
    Connect-MgGraph @p

    $try = {
        param($Source, [scriptblock]$Connect)
        try { & $Connect; $script:Connected[$Source] = $true; $script:ConnectionNote.Remove($Source) }
        catch { $script:Connected[$Source] = $false; $script:ConnectionNote[$Source] = $_.Exception.Message; Write-Warning "$($script:Sources[$Source]) not connected: $($_.Exception.Message)" }
    }
    if ($Organization) {
        $exo = @{ Organization = $Organization; ShowBanner = $false }
        if ($appOnly) { $exo.AppId = $ClientId; $exo += $cert }
        $purview = @($script:CopilotCmdlets.Keys | Where-Object { $script:CopilotCmdlets[$_] -eq 'Purview' })
        & $try 'Purview' { Connect-IPPSSession @exo -CommandName $purview }
        & $try 'ExchangeOnline' { Connect-ExchangeOnline @exo -CommandName 'Get-AdminAuditLogConfig' -Prefix $script:CmdletPrefix.ExchangeOnline }
    }
    if ($SharePointAdminUrl) {
        $spo = @{ Url = $SharePointAdminUrl }
        if ($appOnly) { $spo.ClientId = $ClientId; $spo.TenantId = $TenantId; $spo += $cert }
        & $try 'SharePoint' { Connect-SPOService @spo }
    }
}

function Invoke-CopilotReadiness {
    <#
    .SYNOPSIS
        Runs the read-only Copilot readiness checks and returns one result per check.
    .DESCRIPTION
        Status is Pass, Warn, Fail or Info; NotAssessed when the tenant lacks a licence the check
        depends on ("Not assessed - needs ...", with an en dash); Error when it couldn't run, with the reason. One
        check failing to run never stops the rest. Names only with -IncludeNames.

        -ScanSharing adds CPR-16, a scan of sharing links and Everyone grants on every site (or a
        -MaxSites sample), with the 20 riskiest sites in its Scan property. Off by default; it needs an
        app-only sign-in. See Invoke-CopilotSharingScan for -RedactSiteNames and -ResumeFile.
    .EXAMPLE
        Connect-CopilotReadiness
        Invoke-CopilotReadiness | Format-Table Id, Status, Title, Detail -Wrap
    #>
    [CmdletBinding()]
    param(
        [string[]]$Only,
        [string[]]$Skip,
        [switch]$IncludeNames,
        [switch]$ScanSharing,
        [ValidateRange(0, [int]::MaxValue)][int]$MaxSites = 0,
        [switch]$RedactSiteNames,
        [string]$ResumeFile
    )
    $script:Cache = @{}
    $script:Now = [datetime]::UtcNow
    $plans = Get-CPRServicePlan   # $null if unreadable: then every check runs and stands on its own
    $script:ServicePlans = $plans

    foreach ($c in $script:CopilotChecks) {
        if ($Only -and $Only -notcontains $c.Id) { continue }
        if ($Skip -and $Skip -contains $c.Id) { continue }
        $licences = @($c['Licence'] | Where-Object { $_ } | ForEach-Object { $script:Licences[$_] })
        $missing = if ($null -ne $plans) { @($licences | Where-Object { -not @($_.Plans | Where-Object { $plans.Contains($_) }).Count }) } else { @() }
        $r = if ($missing) { @{ Status = 'NotAssessed'; Detail = "Not assessed $([char]0x2013) needs $(@($missing | ForEach-Object { $_.Name }) -join ' and ')." } } else { Invoke-TACheckRun $c }
        $result = [pscustomobject]@{
            Id             = $c.Id
            Area           = $c.Area
            Title          = $c.Title
            Status         = $r.Status
            Detail         = $r.Detail
            Licence        = (@($licences | ForEach-Object { $_.Name }) -join ' and ')
            LicenceMissing = [bool]$missing
            Recommendation = $c.Recommendation
            Fix            = $c.Fix
            QuickWin       = [bool]$c['QuickWin']
            Reference      = $c.Reference
        }
        if ($IncludeNames) { $result | Add-Member -NotePropertyName Names -NotePropertyValue @(Get-TAValue $r 'Names') }
        $result
    }

    if ($ScanSharing -and -not ($Only -and $Only -notcontains 'CPR-16') -and -not ($Skip -contains 'CPR-16')) {
        $scan = $null
        try {
            $scan = Invoke-CopilotSharingScan -MaxSites $MaxSites -RedactSiteNames:$RedactSiteNames -ResumeFile $ResumeFile
            $r = Get-CPRScanResult $scan
        }
        catch {
            $m = $_.Exception.Message
            $r = if ($m -match '403|Forbidden|Authorization_RequestDenied|not supported') {
                @{ Status = 'NotAssessed'; Detail = "Not assessed $([char]0x2013) the scan needs an app-only sign-in with Sites.Read.All and Files.Read.All." }
            }
            else { @{ Status = 'Error'; Detail = (Get-TAErrorReason $m) } }
        }
        $result = [pscustomobject]@{
            Id             = 'CPR-16'
            Area           = 'Oversharing'
            Title          = 'Sharing links and Everyone grants (scan)'
            Status         = $r.Status
            Detail         = $r.Detail
            Licence        = ''
            LicenceMissing = $false
            Fix            = 'Remove Anyone links and grants to Everyone on the riskiest sites first.'
            QuickWin       = $false
            Recommendation = 'Start with the riskiest sites: remove Anyone links and grants to Everyone or Everyone except external users, and narrow organisation-wide links. Turn on Restricted Content Discovery for a site while you work on it.'
            Reference      = 'https://learn.microsoft.com/copilot/microsoft-365/microsoft-365-copilot-blueprint-oversharing'
            Scan           = $scan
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

#region Copilot readiness: report

# Microsoft's order: remediate oversharing, then set up guardrails (labels, DLP), then meet
# regulations (lifecycle and audit). Learn: "Secure and govern Microsoft Copilot" blueprint.
$script:CopilotAreaOrder = @('Oversharing', 'Sensitivity labels', 'Data loss prevention', 'Lifecycle and audit')
$script:CopilotVerdictRule = @(
    '**Not ready** if any oversharing check fails, or the unified audit log is off. Microsoft puts fixing oversharing and turning on auditing first.'
    '**Ready with conditions** if neither is true, but a check warns or fails, or a check could not be assessed for a reason other than a licence the tenant does not have (a missing connection, role or permission).'
    '**Ready** if every check passes or is for information, apart from checks that need a licence the tenant does not have.'
)

function Get-CopilotReadinessVerdict {
    <#
    .SYNOPSIS
        Works out Ready, Ready with conditions or Not ready from Invoke-CopilotReadiness results.
    .DESCRIPTION
        Returns the verdict, the reasons for it and the rule it applied ($script:CopilotVerdictRule).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object[]]$Result)
    begin { $all = [System.Collections.Generic.List[object]]::new() }
    process { $all.AddRange([object[]]$Result) }
    end {
        $name = { param($r) "$($r.Id) $($r.Title)" }
        $overshare = @($all | Where-Object { $_.Area -eq 'Oversharing' -and $_.Status -eq 'Fail' })
        $audit = @($all | Where-Object { $_.Id -eq 'CPR-14' -and $_.Status -eq 'Fail' })
        $flagged = @($all | Where-Object Status -in 'Fail', 'Warn')
        $unchecked = @($all | Where-Object { $_.Status -eq 'Error' -or ($_.Status -eq 'NotAssessed' -and -not $_.LicenceMissing) })
        $reasons = [System.Collections.Generic.List[string]]::new()
        if ($overshare -or $audit) {
            $verdict = 'Not ready'
            if ($overshare) { $reasons.Add("$($overshare.Count) oversharing check(s) fail: $(@($overshare | ForEach-Object { & $name $_ }) -join ', ').") }
            if ($audit) { $reasons.Add('The unified audit log is off (CPR-14), so there would be no record of what Copilot was asked or which files it used.') }
        }
        elseif ($flagged -or $unchecked) {
            $verdict = 'Ready with conditions'
            if ($flagged) { $reasons.Add("$($flagged.Count) check(s) to fix or accept before a wide roll-out: $(@($flagged | ForEach-Object { & $name $_ }) -join ', ').") }
            if ($unchecked) { $reasons.Add("$($unchecked.Count) check(s) could not be assessed: $(@($unchecked | ForEach-Object { & $name $_ }) -join ', ').") }
        }
        else {
            $verdict = 'Ready'
            $reasons.Add('Every check passes or is for information.')
        }
        [pscustomobject]@{ Verdict = $verdict; Reasons = $reasons.ToArray(); Rule = $script:CopilotVerdictRule }
    }
}

function ConvertTo-CopilotReadinessReport {
    <#
    .SYNOPSIS
        Turns Invoke-CopilotReadiness results into a Markdown readiness report.
    .DESCRIPTION
        The verdict and the rule behind it, quick wins before a pilot, then the findings in Microsoft's
        order (oversharing, labels, DLP, lifecycle and audit), each with a one-line fix and a Microsoft
        Learn link. With -ScanSharing results, the riskiest sites are listed under oversharing.
    .EXAMPLE
        Invoke-CopilotReadiness -ScanSharing | ConvertTo-CopilotReadinessReport -TenantName Contoso | Set-Content report.md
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
        $statusText = @{ Pass = 'PASS'; Warn = 'WARN'; Fail = 'FAIL'; Info = 'INFO'; NotAssessed = 'NOT ASSESSED'; Error = 'ERROR' }
        $order = @{ Fail = 0; Warn = 1 }
        $count = { param($st) @($all | Where-Object Status -eq $st).Count }
        $v = $all | Get-CopilotReadinessVerdict
        $L = [System.Collections.Generic.List[string]]::new()
        $L.Add("# Copilot readiness: $TenantName")
        $L.Add('')
        $L.Add("Run $($Date.ToString('d MMMM yyyy')). Read-only: nothing in the tenant was changed.")
        $L.Add('')
        $L.Add("## Verdict: $($v.Verdict)")
        $L.Add('')
        foreach ($r in $v.Reasons) { $L.Add("- $r") }
        $L.Add('')
        $L.Add("**$(& $count 'Fail') fail, $(& $count 'Warn') warn, $(& $count 'Pass') pass, $(& $count 'Info') for information, $(& $count 'NotAssessed') not assessed, $(& $count 'Error') could not run.**")
        $L.Add('')
        $L.Add('How the verdict is worked out:')
        $L.Add('')
        foreach ($r in $v.Rule) { $L.Add("- $r") }

        $wins = @($all | Where-Object { $_.QuickWin -and $_.Status -in 'Fail', 'Warn' } |
                Sort-Object { $script:CopilotAreaOrder.IndexOf($_.Area) }, { $order[$_.Status] }, Id)
        $L.Add('')
        $L.Add('## Quick wins before a Copilot pilot')
        $L.Add('')
        if ($wins) {
            $L.Add('Settings changes that cut the most risk for the least work, in the order to make them:')
            $L.Add('')
            $n = 0
            foreach ($r in $wins) { $n++; $L.Add("$n. **$($r.Id) $($r.Title)**: $($r.Fix) [Microsoft Learn]($($r.Reference))") }
        }
        else { $L.Add('None: no quick-win setting needs changing.') }

        $L.Add('')
        $L.Add('## Findings')
        $L.Add('')
        $L.Add("In Microsoft's order: fix oversharing first, then set up guardrails (sensitivity labels and data loss prevention), then lifecycle and audit.")
        $areas = @($script:CopilotAreaOrder | Where-Object { $_ -in $all.Area }) + @($all.Area | Select-Object -Unique | Where-Object { $_ -notin $script:CopilotAreaOrder })
        $i = 0
        foreach ($area in $areas) {
            $i++
            $rows = @($all | Where-Object Area -eq $area)
            $L.Add('')
            $L.Add("### $i. $area")
            $L.Add('')
            $L.Add('| Check | Result | Finding |')
            $L.Add('| --- | --- | --- |')
            foreach ($r in $rows) { $L.Add("| $($r.Id) $($r.Title) | **$($statusText[$r.Status] ?? $r.Status)** | $($r.Detail) |") }
            $todo = @($rows | Where-Object Status -in 'Fail', 'Warn' | Sort-Object { $order[$_.Status] }, Id)
            if ($todo) {
                $L.Add('')
                $L.Add('What to do:')
                $L.Add('')
                foreach ($r in $todo) {
                    $L.Add("- **$($r.Id) $($r.Title)** ($($r.Status.ToLower())): $($r.Fix) [Microsoft Learn]($($r.Reference))")
                    if (($r.PSObject.Properties.Name -contains 'Names') -and @($r.Names).Count) {
                        $L.Add("  <details><summary>$(@($r.Names).Count) named</summary>$((@($r.Names) | ForEach-Object { "<br>$_" }) -join '')</details>")
                    }
                }
            }
            $scan = @($rows | Where-Object { $_.PSObject.Properties.Name -contains 'Scan' -and $_.Scan } | Select-Object -First 1)
            if ($scan -and @($scan[0].Scan.TopSites).Count) {
                $L.Add('')
                $L.Add("Riskiest sites from the sharing scan (top $(@($scan[0].Scan.TopSites).Count)). $($scan[0].Scan.Rule)")
                $L.Add('')
                $L.Add('| Site | Score | Anyone links | Everyone grants | Organisation-wide links | Why |')
                $L.Add('| --- | ---: | ---: | ---: | ---: | --- |')
                foreach ($t in $scan[0].Scan.TopSites) { $L.Add("| $($t.Site) | $($t.Score) | $($t.AnyoneLinks) | $($t.EveryoneGrants) | $($t.OrganisationLinks) | $($t.Reason) |") }
            }
        }

        $na = @($all | Where-Object Status -in 'NotAssessed', 'Error')
        if ($na) {
            $L.Add('')
            $L.Add('## Not assessed')
            $L.Add('')
            foreach ($r in $na) { $L.Add("- **$($r.Id) $($r.Title)**: $($r.Detail)") }
        }
        if (-not @($all | Where-Object Id -eq 'CPR-16').Count) {
            $L.Add('')
            $L.Add('The sharing scan (`-ScanSharing`) was not run, so this report shows sharing settings, not the links people have made.')
        }
        $L -join "`n"
    }
}

#endregion

Export-ModuleMember -Function Get-TACheck, Connect-TenantAssessment, Invoke-TenantAssessment, ConvertTo-TenantAssessmentReport,
    Get-CopilotReadinessCheck, Connect-CopilotReadiness, Invoke-CopilotReadiness, Invoke-CopilotSharingScan,
    Get-CopilotReadinessVerdict, ConvertTo-CopilotReadinessReport
