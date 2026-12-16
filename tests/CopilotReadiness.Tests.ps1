BeforeAll {
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1')        # imports the module
    . (Join-Path $PSScriptRoot 'CopilotFixtures.ps1')
}

# The Graph-based Copilot readiness checks, run against the three made-up tenants in
# CopilotFixtures.ps1. No test calls Graph: Invoke-TAGraph is mocked and an unknown URL is a 404.

Describe 'The Copilot readiness checks' {
    It 'have unique CPR ids, a recommendation, a Microsoft Learn link and a known area' {
        $checks = @(InModuleScope TenantAssessment { $script:CopilotChecks })
        $checks.Count | Should -Be 7
        ($checks.Id | Sort-Object -Unique).Count | Should -Be $checks.Count
        foreach ($c in $checks) {
            $c.Id | Should -Match '^CPR-\d\d$'
            $c.Recommendation | Should -Not -BeNullOrEmpty
            $c.Reference | Should -BeLike 'https://learn.microsoft.com/*'
            $c.Area | Should -BeIn 'Oversharing', 'Sensitivity labels', 'Data loss prevention', 'Lifecycle'
        }
    }

    It 'are listed with the licence each depends on' {
        $list = @(Get-CopilotReadinessCheck)
        $list.Id | Should -Be @('CPR-01', 'CPR-04', 'CPR-05', 'CPR-06', 'CPR-07', 'CPR-08', 'CPR-10')
        ($list | Where-Object Id -eq 'CPR-10').Licence | Should -Be 'sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium) and Entra ID P1'
        ($list | Where-Object Id -eq 'CPR-04').Licence | Should -BeNullOrEmpty
    }

    It 'call the same URLs and IDs the fixtures provide' {
        $paths = InModuleScope TenantAssessment { $script:CopilotPaths }
        foreach ($k in $script:CopilotGraphPaths.Keys) { $paths[$k] | Should -Be $script:CopilotGraphPaths[$k] -Because $k }
        $ids = InModuleScope TenantAssessment { $script:CopilotIds }
        foreach ($k in $script:CopilotIds.Keys) { $ids[$k] | Should -Be $script:CopilotIds[$k] -Because $k }
    }

    It 'ask only for read-only Graph permissions' {
        $scopes = InModuleScope TenantAssessment { $script:CopilotScopes }
        foreach ($s in $scopes) { $s | Should -Match '\.Read(\.All)?$' }
    }
}

Describe 'Invoke-CopilotReadiness against <_>' -ForEach 'LockedDown', 'TypicalSchool', 'WideOpen' {
    BeforeAll {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant $_)
        $results = @(Invoke-CopilotReadiness)
    }

    It 'runs every check without an error' {
        $results.Count | Should -Be @(Get-CopilotReadinessCheck).Count
        $results | Where-Object Status -eq 'Error' | Should -BeNullOrEmpty
    }

    It 'gives counts only, with no names, by default' {
        $results[0].PSObject.Properties.Name | Should -Not -Contain 'Names'
    }

    It 'reads each Graph URL once, however many checks use it' {
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -match '/v1\.0/groups\?' -and $Uri -notmatch 'skiptoken' } -Times 1 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/v1.0/groupSettings' } -Times 1 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/sensitivityLabels' } -Times 1 -Exactly -Scope Describe
    }
}

Describe 'Each check against each tenant' {
    BeforeAll {
        $byTenant = @{}
        foreach ($name in 'LockedDown', 'TypicalSchool', 'WideOpen') {
            Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant $name)
            $byId = @{}; foreach ($r in Invoke-CopilotReadiness) { $byId[$r.Id] = $r }
            $byTenant[$name] = $byId
        }
    }

    It '<Tenant> <Id> is <Status>' -ForEach @(
        @{ Tenant = 'LockedDown'; Id = 'CPR-01'; Status = 'Pass'; Like = 'SharePoint: Existing guests only. OneDrive not assessed*' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-04'; Status = 'Pass'; Like = '0 of 40 Microsoft 365 groups (0%) are public, 0 of them with a team.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-05'; Status = 'Pass'; Like = 'Guest directory access: restricted; only admins can add guests to groups.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-06'; Status = 'Pass'; Like = '0 of 40 Microsoft 365 groups (0%) have no owner.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-07'; Status = 'Pass'; Like = '1 of 30 sites (3.3%) have had no activity for 180 days. Site names are concealed*' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-08'; Status = 'Pass'; Like = '5 sensitivity labels are turned on.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-10'; Status = 'Pass'; Like = 'Labels for groups and sites are turned on; 1 label(s) scoped to groups and sites.' }

        @{ Tenant = 'TypicalSchool'; Id = 'CPR-01'; Status = 'Warn'; Like = 'SharePoint: Anyone (links that need no sign-in).*' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-04'; Status = 'Fail'; Like = '3 of 25 Microsoft 365 groups (12%) are public, 1 of them with a team.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-05'; Status = 'Warn'; Like = 'Guest directory access: limited (the default); group owners can add guests.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-06'; Status = 'Fail'; Like = '2 of 25 Microsoft 365 groups (8%) have no owner.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-07'; Status = 'Warn'; Like = '9 of 40 sites (22.5%) have had no activity for 180 days.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-08'; Status = 'Pass'; Like = '3 sensitivity labels are turned on.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-10'; Status = 'Fail'; Like = 'Labels for groups and sites are turned off (EnableMIPLabels); 0 label(s)*' }

        @{ Tenant = 'WideOpen'; Id = 'CPR-01'; Status = 'Warn'; Like = 'SharePoint: Anyone*' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-04'; Status = 'Fail'; Like = '15 of 20 Microsoft 365 groups (75%) are public, 5 of them with a team.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-05'; Status = 'Fail'; Like = 'Guest directory access: the same as members; group owners can add guests.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-06'; Status = 'Fail'; Like = '6 of 20 Microsoft 365 groups (30%) have no owner.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-07'; Status = 'Fail'; Like = '14 of 20 sites (70%) have had no activity for 180 days.*' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-08'; Status = 'Fail'; Like = 'No sensitivity labels are turned on.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-10'; Status = 'Fail'; Like = 'Labels for groups and sites are turned off*' }
    ) {
        $r = $byTenant[$Tenant][$Id]
        $r.Status | Should -Be $Status
        $r.Detail | Should -BeLike $Like
    }
}

Describe 'Licences' {
    It 'marks a check Not assessed when the tenant lacks its licence, and does not call Graph for it' {
        $t = New-CopilotFakeTenant -Tenant TypicalSchool
        foreach ($sku in $t.Graph[$script:CopilotGraphPaths.Skus]['value']) {
            $sku['servicePlans'] = @($sku['servicePlans'] | Where-Object { $_['servicePlanName'] -notin 'MIP_S_CLP1', 'RMS_S_PREMIUM' })
        }
        Use-CopilotFakeTenant $t
        $r = @(Invoke-CopilotReadiness -Only CPR-08, CPR-10)
        $r.Status | Should -Be @('NotAssessed', 'NotAssessed')
        $r[0].Detail | Should -Be "Not assessed $([char]0x2013) needs sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium)."
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/sensitivityLabels' } -Times 0 -Exactly
    }

    It 'names only the licence that is missing' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        foreach ($sku in $t.Graph[$script:CopilotGraphPaths.Skus]['value']) {
            $sku['servicePlans'] = @($sku['servicePlans'] | Where-Object { $_['servicePlanName'] -ne 'AAD_PREMIUM' })
        }
        Use-CopilotFakeTenant $t
        $r = @(Invoke-CopilotReadiness -Only CPR-08, CPR-10)
        $r[0].Status | Should -Be 'Fail'
        $r[1].Detail | Should -Be "Not assessed $([char]0x2013) needs Entra ID P1."
    }

    It 'ignores a suspended subscription and a disabled service plan' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $e5 = $t.Graph[$script:CopilotGraphPaths.Skus]['value'][0]
        $e5['capabilityStatus'] = 'Suspended'
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-08).Status | Should -Be 'NotAssessed'
    }

    It 'runs every check when the licences cannot be read' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant WideOpen)
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/subscribedSkus' } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        $r = @(Invoke-CopilotReadiness)
        $r | Where-Object Status -in 'NotAssessed', 'Error' | Should -BeNullOrEmpty
        ($r | Where-Object Id -eq 'CPR-08').Status | Should -Be 'Fail'
    }
}

Describe 'Edge cases' {
    It 'warns, not fails, when up to 10% of groups are public' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Graph[$script:CopilotGraphPaths.Groups]['value'][0]['visibility'] = 'Public'
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-04).Detail | Should -Be '1 of 40 Microsoft 365 groups (2.5%) are public, 0 of them with a team.'
        (Invoke-CopilotReadiness -Only CPR-04).Status | Should -Be 'Warn'
    }

    It 'warns when up to 5% of groups have no owner' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Graph[$script:CopilotGraphPaths.Groups]['value'][5]['owners'] = @()
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-06).Status | Should -Be 'Warn'
    }

    It 'warns when there are only one or two labels' {
        $t = New-CopilotFakeTenant -Tenant TypicalSchool
        $t.Graph[$script:CopilotGraphPaths.Labels]['value'][2]['isEnabled'] = $false
        Use-CopilotFakeTenant $t
        $r = Invoke-CopilotReadiness -Only CPR-08
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Be '2 sensitivity labels are turned on.'
    }

    It 'warns when labels for groups are on but no label is scoped to groups and sites' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Graph[$script:CopilotGraphPaths.Labels]['value'] = @($t.Graph[$script:CopilotGraphPaths.Labels]['value'] | Where-Object { $_['applicableTo'] -eq 'email,file' })
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-10).Status | Should -Be 'Warn'
    }

    It 'passes guest access when guests cannot use groups at all' {
        $t = New-CopilotFakeTenant -Tenant TypicalSchool
        ($t.Graph[$script:CopilotGraphPaths.GroupSettings]['value'][0]['values'] | Where-Object { $_['name'] -eq 'AllowGuestsToAccessGroups' })['value'] = 'False'
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-05).Detail | Should -Be 'Guest directory access: limited (the default); guests cannot use groups.'
    }

    It 'passes sharing when only people in the organisation can be shared with' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        $t.Graph[$script:CopilotGraphPaths.SharePoint]['sharingCapability'] = 'disabled'
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-01).Status | Should -Be 'Pass'
    }

    It 'leaves deleted sites out of the inactive count' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        foreach ($s in $t.Graph[$script:CopilotGraphPaths.SiteUsage]['value'] | Select-Object -Last 10) { $s['isDeleted'] = $true }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-07).Detail | Should -BeLike '4 of 10 sites (40%)*'
    }

    It 'reports a tenant with no groups or sites for information only' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Graph[$script:CopilotGraphPaths.Groups] = @{ value = @() }
        $t.Graph[$script:CopilotGraphPaths.SiteUsage] = @{ value = @() }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-04, CPR-06, CPR-07).Status | Should -Be @('Info', 'Info', 'Info')
    }

    It 'follows paged results' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        (Invoke-CopilotReadiness -Only CPR-06).Detail | Should -BeLike '2 of 25 *'
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*skiptoken=page2' } -Times 1 -Exactly
    }
}

Describe 'Names' {
    It 'with -IncludeNames, lists the groups and sites behind a finding' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        $r = @(Invoke-CopilotReadiness -Only CPR-04, CPR-06, CPR-07 -IncludeNames)
        $r[0].Names | Should -Be @('Whole school staff', 'Sixth form', 'Governors')
        $r[1].Names | Should -Be @('Tsp group 24', 'Tsp group 25')
        $r[2].Names.Count | Should -Be 9
        $r[2].Names[0] | Should -BeLike 'https://tailspin-school.sharepoint.example/sites/*'
    }

    It 'lists no site names when reports conceal them' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant WideOpen)
        (Invoke-CopilotReadiness -Only CPR-07 -IncludeNames).Names | Should -BeNullOrEmpty
    }
}

Describe 'When a Copilot check cannot run' {
    It 'reports it as an error with the likely reason, and carries on' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/beta/reports/*' } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        $r = @(Invoke-CopilotReadiness)
        ($r | Where-Object Id -eq 'CPR-07').Detail | Should -BeLike '*permission is missing*'
        @($r | Where-Object Status -eq 'Error').Count | Should -Be 1
    }

    It 'still counts inactive sites when report settings cannot be read' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/admin/reportSettings' } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        (Invoke-CopilotReadiness -Only CPR-07).Status | Should -Be 'Warn'
    }

    It 'can skip checks' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        $r = @(Invoke-CopilotReadiness -Skip CPR-07, CPR-08)
        $r.Id | Should -Not -Contain 'CPR-07'
        $r.Count | Should -Be 5
    }
}

Describe 'Connect-CopilotReadiness' {
    BeforeAll {
        # A stand-in, so the tests run where the Graph SDK isn't installed; it is mocked below.
        function global:Connect-MgGraph { param($Scopes, $TenantId, $ClientId, $CertificateThumbprint, $Certificate, [switch]$NoWelcome, [switch]$UseDeviceCode) }
    }
    AfterAll { Remove-Item function:global:Connect-MgGraph -ErrorAction SilentlyContinue }

    It 'signs in delegated with the read-only scopes' {
        Mock -ModuleName TenantAssessment Connect-MgGraph {}
        Connect-CopilotReadiness -TenantId 'fabrikam.example'
        Should -Invoke -ModuleName TenantAssessment Connect-MgGraph -ParameterFilter { $Scopes -contains 'SensitivityLabel.Read' -and $TenantId -eq 'fabrikam.example' -and -not $ClientId } -Times 1 -Exactly
    }

    It 'signs in app-only with a certificate, without asking for scopes' {
        Mock -ModuleName TenantAssessment Connect-MgGraph {}
        Connect-CopilotReadiness -TenantId 'fabrikam.example' -ClientId '00000000-0000-4000-8000-000000000001' -CertificateThumbprint 'ABCDEF'
        Should -Invoke -ModuleName TenantAssessment Connect-MgGraph -ParameterFilter { $ClientId -and $CertificateThumbprint -eq 'ABCDEF' -and -not $Scopes } -Times 1 -Exactly
    }
}
