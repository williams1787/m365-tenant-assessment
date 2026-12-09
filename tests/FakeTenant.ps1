# A made-up tenant (Contoso) with a realistic mix of good and bad settings, served to the module by
# mocking Invoke-TAGraph. Every Graph URL the checks use maps to a response here.

$script:RepoRoot = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $RepoRoot 'TenantAssessment/TenantAssessment.psd1') -Force

function New-FakeTenant {
    $now = [datetime]::UtcNow
    $iso = { param($d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $ga = '62e90394-69f5-4237-9190-012177145e10'
    $exchange = '29232cdf-9323-42fd-ade2-1d097af3e4de'

    # 50 staff, 3 of them admins; 4 without MFA (one an admin); 6 not seen for 4 months.
    $users = [System.Collections.Generic.List[object]]::new()
    $reg = [System.Collections.Generic.List[object]]::new()
    for ($i = 1; $i -le 50; $i++) {
        $upn = 'user{0:d2}@contoso.example' -f $i
        $last = if ($i -ge 45) { $now.AddDays(-120) } else { $now.AddDays(-2) }
        $users.Add(@{
                id = "u$i"; userPrincipalName = $upn; userType = 'Member'; accountEnabled = $true
                assignedLicenses = @(@{ skuId = 'sku' }); createdDateTime = & $iso $now.AddYears(-2)
                signInActivity = @{ lastSignInDateTime = & $iso $last; lastSuccessfulSignInDateTime = & $iso $last }
            })
        $reg.Add(@{
                userPrincipalName = $upn; userType = 'member'; isAdmin = ($i -le 3)
                isMfaRegistered = -not ($i -in 3, 20, 30, 40); isMfaCapable = -not ($i -in 3, 20, 30, 40)
                isPasswordlessCapable = ($i -eq 1); methodsRegistered = @('microsoftAuthenticatorPush')
            })
    }
    # Two separate cloud-only admin accounts (no licence), and two guests, one long gone.
    foreach ($a in 'admin-amy', 'admin-ben') {
        $users.Add(@{ id = $a; userPrincipalName = "$a@contoso.example"; userType = 'Member'; accountEnabled = $true; assignedLicenses = @()
                createdDateTime = & $iso $now.AddYears(-1); signInActivity = @{ lastSignInDateTime = & $iso $now.AddDays(-1) } })
    }
    $users.Add(@{ id = 'g1'; userPrincipalName = 'partner_fabrikam.example#EXT#@contoso.example'; userType = 'Guest'; accountEnabled = $true; assignedLicenses = @()
            createdDateTime = & $iso $now.AddYears(-1); signInActivity = @{ lastSignInDateTime = & $iso $now.AddDays(-10) } })
    $users.Add(@{ id = 'g2'; userPrincipalName = 'old-supplier_example.org#EXT#@contoso.example'; userType = 'Guest'; accountEnabled = $true; assignedLicenses = @()
            createdDateTime = & $iso $now.AddYears(-3); signInActivity = $null })
    $reg.Add(@{ userPrincipalName = 'partner_fabrikam.example#EXT#@contoso.example'; userType = 'guest'; isAdmin = $false; isMfaRegistered = $false; isPasswordlessCapable = $false; methodsRegistered = @() })

    # Five Global Administrators: two everyday accounts (user01, user02), two separate admin accounts, one service account.
    $gaHolders = 'u1', 'u2', 'admin-amy', 'admin-ben', 'u3'
    $assignments = @($gaHolders | ForEach-Object { @{ id = "ra-$_"; principalId = $_; roleDefinitionId = $ga; directoryScopeId = '/' } })
    $allAssignments = $assignments + @(@{ id = 'ra-ex'; principalId = 'u10'; roleDefinitionId = $exchange; directoryScopeId = '/' })

    $devices = @(
        1..33 | ForEach-Object { @{ operatingSystem = 'Windows'; osVersion = '10.0.26100.4652'; complianceState = 'compliant' } }
        1..4 | ForEach-Object { @{ operatingSystem = 'Windows'; osVersion = '10.0.22631.5624'; complianceState = 'compliant' } }
        1..3 | ForEach-Object { @{ operatingSystem = 'Windows'; osVersion = '10.0.19045.6332'; complianceState = 'noncompliant' } }
        1..9 | ForEach-Object { @{ operatingSystem = 'iOS'; osVersion = '18.6'; complianceState = 'compliant' } }
        @{ operatingSystem = 'iOS'; osVersion = '16.7'; complianceState = 'inGracePeriod' }
    )

    @{
        'policies/identitySecurityDefaultsEnforcementPolicy' = @{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $false }
        'identity/conditionalAccess/policies'                = @{ value = @(
                @{ displayName = 'Require MFA for all users'; state = 'enabled'
                    conditions = @{ users = @{ includeUsers = @('All'); excludeUsers = @(); excludeGroups = @('bg') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all'); signInRiskLevels = @(); userRiskLevels = @() }
                    grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
                @{ displayName = 'Block legacy authentication'; state = 'enabledForReportingButNotEnforced'
                    conditions = @{ users = @{ includeUsers = @('All'); excludeGroups = @('bg') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('exchangeActiveSync', 'other') }
                    grantControls = @{ operator = 'OR'; builtInControls = @('block') } }
            ) }
        'reports/authenticationMethods/userRegistrationDetails' = @{ value = $reg.ToArray() }
        "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$ga'" = @{ value = $assignments }
        'roleManagement/directory/roleAssignments'           = @{ value = $allAssignments }
        "users?`$select=id,userPrincipalName,userType,accountEnabled,assignedLicenses,createdDateTime,signInActivity" = @{ value = $users.ToArray() }
        'domains'                                            = @{ value = @(
                @{ id = 'contoso.example'; isVerified = $true; passwordValidityPeriodInDays = 2147483647 }
                @{ id = 'contoso.onmicrosoft.example'; isVerified = $true; passwordValidityPeriodInDays = 2147483647 }
            ) }
        'policies/authorizationPolicy'                       = @{
            allowInvitesFrom = 'adminsGuestInvitersAndAllMembers'
            defaultUserRolePermissions = @{ allowedToCreateApps = $true; permissionGrantPoliciesAssigned = @('managePermissionGrantsForSelf.microsoft-user-default-low') }
        }
        'policies/authenticationMethodsPolicy'               = @{ authenticationMethodConfigurations = @(
                @{ id = 'MicrosoftAuthenticator'; state = 'enabled' }, @{ id = 'Fido2'; state = 'enabled' }
                @{ id = 'Sms'; state = 'enabled' }, @{ id = 'Voice'; state = 'disabled' }
            ) }
        "applications?`$select=displayName,passwordCredentials,keyCredentials" = @{ value = @(
                @{ displayName = 'HR system sync'; passwordCredentials = @(@{ endDateTime = & $iso $now.AddDays(12) }); keyCredentials = @() }
                @{ displayName = 'Old intranet'; passwordCredentials = @(@{ endDateTime = & $iso $now.AddDays(-200) }); keyCredentials = @() }
                @{ displayName = 'Payroll export'; passwordCredentials = @(); keyCredentials = @(@{ endDateTime = & $iso $now.AddYears(1) }) }
            ) }
        'admin/sharepoint/settings'                          = @{ sharingCapability = 'externalUserAndGuestSharing' }
        "deviceManagement/managedDevices?`$select=operatingSystem,osVersion,complianceState" = @{ value = $devices }
        "security/secureScores?`$top=1"                      = @{ value = @(@{ currentScore = 412.5; maxScore = 690 }) }
    }
}

function Use-FakeTenant {
    # Mocks Graph with $Tenant (from New-FakeTenant, perhaps changed). Call inside It/BeforeEach.
    param([Parameter(Mandatory)][hashtable]$Tenant)
    $script:FakeTenant = $Tenant
    Mock -ModuleName TenantAssessment Invoke-TAGraph {
        $path = $Uri -replace '^https://graph\.microsoft\.com/v1\.0/', ''
        if ($script:FakeTenant.ContainsKey($path)) { return $script:FakeTenant[$path] }
        throw "Response status code does not indicate success: 404 (NotFound). $path"
    }
}
