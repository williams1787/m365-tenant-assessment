BeforeAll {
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1')        # imports the module
    . (Join-Path $PSScriptRoot 'CopilotFixtures.ps1')
}

# The Copilot readiness checks, run against the three made-up tenants in CopilotFixtures.ps1.
# Nothing here calls Microsoft 365: Invoke-TAGraph and Invoke-TACmdletCore are mocked, an unknown
# URL is a 404 and an unknown cmdlet is "not recognized".

Describe 'The Copilot readiness checks' {
    It 'have unique CPR ids, a recommendation, a Microsoft Learn link and a known area' {
        $checks = @(InModuleScope TenantAssessment { $script:CopilotChecks })
        $checks.Count | Should -Be 15
        ($checks.Id | Sort-Object -Unique).Count | Should -Be $checks.Count
        foreach ($c in $checks) {
            $c.Id | Should -Match '^CPR-\d\d$'
            $c.Recommendation | Should -Not -BeNullOrEmpty
            $c.Reference | Should -BeLike 'https://learn.microsoft.com/*'
            $c.Area | Should -BeIn 'Oversharing', 'Sensitivity labels', 'Data loss prevention', 'Lifecycle and audit'
        }
    }

    It 'are listed with the licence each depends on' {
        $list = @(Get-CopilotReadinessCheck)
        $list.Id | Should -Be @(1..15 | ForEach-Object { 'CPR-{0:d2}' -f $_ })
        ($list | Where-Object Id -eq 'CPR-10').Licence | Should -Be 'sensitivity labels (Microsoft 365 E3/E5, A3/A5 or Business Premium) and Entra ID P1'
        ($list | Where-Object Id -eq 'CPR-04').Licence | Should -BeNullOrEmpty
        ($list | Where-Object Id -eq 'CPR-12').Licence | Should -Be 'Microsoft 365 Copilot'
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

    It 'may run only Get- cmdlets, each one the fixtures provide' {
        $cmdlets = InModuleScope TenantAssessment { $script:CopilotCmdlets }
        foreach ($c in $cmdlets.Keys) {
            $c | Should -Match '^Get-'
            $script:CopilotCmdlets | Should -Contain $c
        }
    }
}

Describe 'The cmdlet wrapper' {
    BeforeAll { $source = Get-Content (Join-Path $PSScriptRoot '..' 'TenantAssessment' 'TenantAssessment.psm1') -Raw }

    It 'is the only place a cmdlet is run by name' {
        # Invoke-TACmdletCore runs "& $Command @Parameters"; nothing else in the module does.
        ([regex]::Matches($source, '&\s*\$Command\b')).Count | Should -Be 1
    }

    It 'never names a cmdlet that changes anything' {
        $source | Should -Not -Match '\b(Set|New|Remove|Start|Stop|Enable|Disable|Add|Update|Clear|Grant|Revoke)-(SPO|Label|Dlp|Retention|AppRetention|AdminAuditLog|Compliance)'
    }

    It 'refuses a cmdlet that is not on its list' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        { InModuleScope TenantAssessment { Invoke-TACmdlet 'Set-SPOTenant' } } | Should -Throw '*Not an allowed read-only cmdlet*'
        { InModuleScope TenantAssessment { Invoke-TACmdlet 'Get-Mailbox' } } | Should -Throw '*Not an allowed read-only cmdlet*'
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -Times 0 -Exactly
    }

    It 'runs Exchange Online cmdlets by their prefixed name, so the Security & Compliance one is never used' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        $null = Invoke-CopilotReadiness -Only CPR-14
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-AdminAuditLogConfig' -and $Command -eq 'Get-TAExoAdminAuditLogConfig' } -Times 1 -Exactly
    }

    It 'asks for retention policies with -DistributionDetail, which Learn says makes locations accurate' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        $null = Invoke-CopilotReadiness -Only CPR-13
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-RetentionCompliancePolicy' -and $Parameters.DistributionDetail } -Times 1 -Exactly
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

    It 'runs each cmdlet once, however many checks use it' {
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-SPOTenant' } -Times 1 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-DlpCompliancePolicy' } -Times 1 -Exactly -Scope Describe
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
        @{ Tenant = 'LockedDown'; Id = 'CPR-01'; Status = 'Pass'; Like = 'SharePoint: Existing guests only. OneDrive: Only people in the organisation.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-02'; Status = 'Pass'; Like = 'Default link: specific people, view access.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-03'; Status = 'Pass'; Like = 'Anyone links are turned off.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-09'; Status = 'Pass'; Like = '1 label policy(ies); ''All staff labels'' publishes 5 labels to everyone.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-11'; Status = 'Pass'; Like = '2 DLP policy(ies) enforced, 0 in test mode.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-12'; Status = 'Pass'; Like = '1 enforced DLP policy(ies) cover Microsoft 365 Copilot.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-13'; Status = 'Pass'; Like = 'Exchange, SharePoint and OneDrive are covered. Copilot interactions are covered.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-14'; Status = 'Pass'; Like = 'The unified audit log is on.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-15'; Status = 'Info'; Like = 'Restricted Content Discovery is on for 3 of 30 sites.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-04'; Status = 'Pass'; Like = '0 of 40 Microsoft 365 groups (0%) are public, 0 of them with a team.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-05'; Status = 'Pass'; Like = 'Guest directory access: restricted; only admins can add guests to groups.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-06'; Status = 'Pass'; Like = '0 of 40 Microsoft 365 groups (0%) have no owner.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-07'; Status = 'Pass'; Like = '1 of 30 sites (3.3%) have had no activity for 180 days. Site names are concealed*' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-08'; Status = 'Pass'; Like = '5 sensitivity labels are turned on.' }
        @{ Tenant = 'LockedDown'; Id = 'CPR-10'; Status = 'Pass'; Like = 'Labels for groups and sites are turned on; 1 label(s) scoped to groups and sites.' }

        @{ Tenant = 'TypicalSchool'; Id = 'CPR-01'; Status = 'Warn'; Like = 'SharePoint: Anyone (links that need no sign-in). OneDrive: Anyone (links that need no sign-in).' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-02'; Status = 'Warn'; Like = 'Default link: people in the organisation, view access.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-03'; Status = 'Pass'; Like = 'Anyone links are on and expire after 30 days.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-09'; Status = 'Warn'; Like = '1 label policy(ies), but none is published to everyone and fully distributed.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-11'; Status = 'Warn'; Like = '1 DLP policy(ies), all in test mode.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-12'; Status = 'NotAssessed'; Like = 'Not assessed * needs Microsoft 365 Copilot.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-13'; Status = 'Warn'; Like = 'No retention for Exchange, SharePoint, OneDrive.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-14'; Status = 'Pass'; Like = 'The unified audit log is on.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-15'; Status = 'NotAssessed'; Like = 'Not assessed * needs Microsoft 365 Copilot.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-04'; Status = 'Fail'; Like = '3 of 25 Microsoft 365 groups (12%) are public, 1 of them with a team.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-05'; Status = 'Warn'; Like = 'Guest directory access: limited (the default); group owners can add guests.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-06'; Status = 'Fail'; Like = '2 of 25 Microsoft 365 groups (8%) have no owner.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-07'; Status = 'Warn'; Like = '9 of 40 sites (22.5%) have had no activity for 180 days.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-08'; Status = 'Pass'; Like = '3 sensitivity labels are turned on.' }
        @{ Tenant = 'TypicalSchool'; Id = 'CPR-10'; Status = 'Fail'; Like = 'Labels for groups and sites are turned off (EnableMIPLabels); 0 label(s)*' }

        @{ Tenant = 'WideOpen'; Id = 'CPR-01'; Status = 'Warn'; Like = 'SharePoint: Anyone*OneDrive: Anyone*' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-02'; Status = 'Fail'; Like = 'Default link: Anyone, edit access.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-03'; Status = 'Fail'; Like = 'Anyone links are on and never expire.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-09'; Status = 'Fail'; Like = 'No label policy publishes labels.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-11'; Status = 'Fail'; Like = 'No DLP policies are turned on.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-12'; Status = 'Fail'; Like = 'No DLP policy covers Microsoft 365 Copilot.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-13'; Status = 'Fail'; Like = 'No retention policies are turned on.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-14'; Status = 'Fail'; Like = 'The unified audit log is off.' }
        @{ Tenant = 'WideOpen'; Id = 'CPR-15'; Status = 'Warn'; Like = 'Restricted Content Discovery is on for 0 of 20 sites. Restricted SharePoint Search is still on; it is retiring.' }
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
        $t.Cmdlets['Get-SPOTenant'].OneDriveSharingCapability = 'Disabled'
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-01).Status | Should -Be 'Pass'
    }

    It 'leaves deleted sites out of the inactive count' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        foreach ($s in $t.Graph[$script:CopilotGraphPaths.SiteUsage]['value'] | Select-Object -Last 10) { $s['isDeleted'] = $true }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-07).Detail | Should -BeLike '4 of 10 sites (40%)*'
    }

    It 'leaves redirects from renamed sites out of the inactive count' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        $redirects = @(1..30 | ForEach-Object { @{ siteId = "redirect-$_"; siteUrl = ''; isDeleted = $false; lastActivityDate = $null; rootWebTemplate = ''; fileCount = 0 } })
        $t.Graph[$script:CopilotGraphPaths.SiteUsage]['value'] += $redirects
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-07).Detail | Should -BeLike '14 of 20 sites (70%)*'
    }

    It 'still counts a site with no template when it holds files' {
        $t = New-CopilotFakeTenant -Tenant WideOpen
        $t.Graph[$script:CopilotGraphPaths.SiteUsage]['value'] += @{ siteId = 'odd'; siteUrl = ''; isDeleted = $false; lastActivityDate = $null; rootWebTemplate = ''; fileCount = 10 }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-07).Detail | Should -BeLike '15 of 21 sites *'
    }

    It 'leaves redirects out of the Restricted Content Discovery total' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Cmdlets['Get-SPOSite'] += [pscustomobject]@{ Url = 'https://fabrikam.sharepoint.example/sites/OldName'; Template = 'RedirectSite#0'; RestrictContentOrgWideSearch = $false }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-15).Detail | Should -Be 'Restricted Content Discovery is on for 3 of 30 sites.'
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
        $r.Count | Should -Be 13
    }
}

Describe 'When a PowerShell service is not connected' {
    It 'marks its checks Not assessed with the reason, and the other checks still run' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant WideOpen) -NotConnected SharePoint
        $r = @(Invoke-CopilotReadiness)
        foreach ($id in 'CPR-02', 'CPR-03', 'CPR-15') {
            ($r | Where-Object Id -eq $id).Status | Should -Be 'NotAssessed'
            ($r | Where-Object Id -eq $id).Detail | Should -BeLike '*needs SharePoint Online PowerShell (Connect-CopilotReadiness -SharePointAdminUrl).'
        }
        ($r | Where-Object Id -eq 'CPR-11').Status | Should -Be 'Fail'
        $r | Where-Object Status -eq 'Error' | Should -BeNullOrEmpty
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -like 'Get-SPO*' } -Times 0 -Exactly
    }

    It 'still assesses SharePoint sharing from Graph, and says OneDrive was not assessed' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant WideOpen) -NotConnected SharePoint
        $r = Invoke-CopilotReadiness -Only CPR-01
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -BeLike 'SharePoint: Anyone*OneDrive not assessed: it needs SharePoint Online PowerShell*'
    }

    It 'names Exchange Online for the audit check and Security & Compliance for the rest' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown) -NotConnected Purview, ExchangeOnline
        $r = @(Invoke-CopilotReadiness -Only CPR-09, CPR-11, CPR-14)
        $r[0].Detail | Should -BeLike '*needs Security & Compliance PowerShell*'
        $r[1].Detail | Should -BeLike '*needs Security & Compliance PowerShell*'
        $r[2].Detail | Should -BeLike '*needs Exchange Online PowerShell*'
    }

    It 'gives the reason a connection failed' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown) -NotConnected Purview
        InModuleScope TenantAssessment { $script:ConnectionNote['Purview'] = 'AADSTS700027: certificate not found' }
        (Invoke-CopilotReadiness -Only CPR-11).Detail | Should -BeLike "*it didn't connect: AADSTS700027: certificate not found."
    }

    It 'marks a check Not assessed when its cmdlet is not available' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Cmdlets.Remove('Get-AppRetentionCompliancePolicy')
        Use-CopilotFakeTenant $t
        $r = Invoke-CopilotReadiness -Only CPR-13
        $r.Status | Should -Be 'NotAssessed'
        $r.Detail | Should -BeLike "*Get-AppRetentionCompliancePolicy isn't available*"
    }

    It 'marks a check Not assessed when the role cannot run the cmdlet' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        Mock -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-DlpCompliancePolicy' } { throw 'Access denied. The user is not assigned a role that can run this cmdlet.' }
        $r = @(Invoke-CopilotReadiness -Only CPR-11, CPR-12, CPR-14)
        $r[0].Status | Should -Be 'NotAssessed'
        $r[0].Detail | Should -BeLike "*the account's role can't run Get-DlpCompliancePolicy."
        $r[2].Status | Should -Be 'Pass'
    }

    It 'reports any other cmdlet failure as an error' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        Mock -ModuleName TenantAssessment Invoke-TACmdletCore -ParameterFilter { $Name -eq 'Get-SPOTenant' } { throw 'The remote server returned an error: (503) Server Unavailable.' }
        (Invoke-CopilotReadiness -Only CPR-02).Status | Should -Be 'Error'
    }

    It 'does not run Copilot-only checks, or their cmdlets, without a Copilot licence' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        $null = Invoke-CopilotReadiness -Only CPR-12, CPR-15
        Should -Invoke -ModuleName TenantAssessment Invoke-TACmdletCore -Times 0 -Exactly
    }
}

Describe 'PowerShell check edge cases' {
    It '<Name>' -ForEach @(
        @{ Name = 'default link of none is a fail: SharePoint falls back to the most permissive'; Id = 'CPR-02'; Cmdlet = 'Get-SPOTenant'; Set = @{ DefaultSharingLinkType = 'None' }; Status = 'Fail' }
        @{ Name = 'specific people with edit is a warning'; Id = 'CPR-02'; Cmdlet = 'Get-SPOTenant'; Set = @{ DefaultLinkPermission = 'Edit' }; Status = 'Warn' }
        @{ Name = 'Anyone links in OneDrive only still count'; Id = 'CPR-03'; Cmdlet = 'Get-SPOTenant'; Set = @{ OneDriveSharingCapability = 'ExternalUserAndGuestSharing'; RequireAnonymousLinksExpireInDays = 90 }; Status = 'Warn' }
        @{ Name = 'OneDrive Anyone links make sharing a warning'; Id = 'CPR-01'; Cmdlet = 'Get-SPOTenant'; Set = @{ OneDriveSharingCapability = 'ExternalUserAndGuestSharing' }; Status = 'Warn' }
        @{ Name = 'a label policy still distributing is a warning'; Id = 'CPR-09'; Cmdlet = 'Get-LabelPolicy'; Set = @{ DistributionStatus = 'Pending' }; Status = 'Warn' }
        @{ Name = 'a disabled DLP policy does not count'; Id = 'CPR-11'; Cmdlet = 'Get-DlpCompliancePolicy'; Set = @{ Enabled = $false }; Status = 'Fail' }
        @{ Name = 'Copilot DLP in test mode is a warning'; Id = 'CPR-12'; Cmdlet = 'Get-DlpCompliancePolicy'; Set = @{ Mode = 'TestWithoutNotifications' }; Status = 'Warn' }
        @{ Name = 'retention in test mode does not count'; Id = 'CPR-13'; Cmdlet = 'Get-AppRetentionCompliancePolicy'; Set = @{ Mode = 'Test' }; Status = 'Warn' }
    ) {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        foreach ($o in @($t.Cmdlets[$Cmdlet])) { foreach ($k in $Set.Keys) { $o.$k = $Set[$k] } }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only $Id).Status | Should -Be $Status
    }

    It 'finds the Copilot DLP location by its id when the enforcement plane is not shown' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        foreach ($o in $t.Cmdlets['Get-DlpCompliancePolicy']) { $o.EnforcementPlanes = @() }
        Use-CopilotFakeTenant $t
        (Invoke-CopilotReadiness -Only CPR-12).Status | Should -Be 'Pass'
    }

    It 'warns about the legacy Teams and Copilot retention policy when Copilot is licensed' {
        $t = New-CopilotFakeTenant -Tenant LockedDown
        $t.Cmdlets['Get-AppRetentionCompliancePolicy'] = @()
        $t.Cmdlets['Get-RetentionCompliancePolicy'][0].TeamsChatLocation = @('All')
        Use-CopilotFakeTenant $t
        $r = Invoke-CopilotReadiness -Only CPR-13
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -BeLike '*stops covering Copilot on 15 January 2027.'
    }

    It 'with -IncludeNames, lists policies and Restricted Content Discovery sites' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        $r = @(Invoke-CopilotReadiness -Only CPR-11, CPR-15 -IncludeNames)
        $r[0].Names | Should -Be @('UK financial data', 'Copilot: labelled content')
        $r[1].Names.Count | Should -Be 3
    }
}

Describe 'Connect-CopilotReadiness' {
    BeforeAll {
        # A stand-in, so the tests run where the Graph SDK isn't installed; it is mocked below.
        function global:Connect-MgGraph { param($Scopes, $TenantId, $ClientId, $CertificateThumbprint, $Certificate, [switch]$NoWelcome, [switch]$UseDeviceCode) }
        function global:Connect-IPPSSession { param($Organization, $AppId, $CertificateThumbprint, $Certificate, [string[]]$CommandName, $Prefix, [switch]$ShowBanner) }
        function global:Connect-ExchangeOnline { param($Organization, $AppId, $CertificateThumbprint, $Certificate, [string[]]$CommandName, $Prefix, [switch]$ShowBanner) }
        function global:Connect-SPOService { param($Url, $ClientId, $TenantId, $CertificateThumbprint, $Certificate) }
    }
    BeforeEach {
        Mock -ModuleName TenantAssessment Connect-MgGraph {}
        Mock -ModuleName TenantAssessment Connect-IPPSSession {}
        Mock -ModuleName TenantAssessment Connect-ExchangeOnline {}
        Mock -ModuleName TenantAssessment Connect-SPOService {}
        InModuleScope TenantAssessment { foreach ($k in @($script:Connected.Keys)) { $script:Connected[$k] = $false }; $script:ConnectionNote = @{} }
    }
    AfterAll {
        foreach ($f in 'Connect-MgGraph', 'Connect-IPPSSession', 'Connect-ExchangeOnline', 'Connect-SPOService') { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue }
    }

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

    It 'connects only Graph unless asked for more' {
        Connect-CopilotReadiness -TenantId 'fabrikam.example'
        Should -Invoke -ModuleName TenantAssessment Connect-IPPSSession -Times 0 -Exactly
        Should -Invoke -ModuleName TenantAssessment Connect-SPOService -Times 0 -Exactly
    }

    It 'with -Organization, loads only the Get- cmdlets the checks use, and Exchange Online with a prefix' {
        Connect-CopilotReadiness -TenantId 'fabrikam.example' -ClientId '00000000-0000-4000-8000-000000000001' -CertificateThumbprint 'ABCDEF' -Organization 'fabrikam.onmicrosoft.example'
        Should -Invoke -ModuleName TenantAssessment Connect-IPPSSession -ParameterFilter {
            $AppId -and $CertificateThumbprint -eq 'ABCDEF' -and $Organization -eq 'fabrikam.onmicrosoft.example' -and
            -not @($CommandName | Where-Object { $_ -notlike 'Get-*' }).Count -and $CommandName -contains 'Get-DlpCompliancePolicy'
        } -Times 1 -Exactly
        Should -Invoke -ModuleName TenantAssessment Connect-ExchangeOnline -ParameterFilter { $Prefix -eq 'TAExo' -and "$CommandName" -eq 'Get-AdminAuditLogConfig' } -Times 1 -Exactly
        InModuleScope TenantAssessment { $script:Connected.Purview -and $script:Connected.ExchangeOnline -and -not $script:Connected.SharePoint } | Should -BeTrue
    }

    It 'never uses EXO as the prefix, which ExchangeOnlineManagement refuses' {
        # Connect-ExchangeOnline throws "Prefix 'EXO' is a reserved Prefix" for EXO in any case.
        $prefix = InModuleScope TenantAssessment { $script:CmdletPrefix.ExchangeOnline }
        $prefix | Should -Not -Be 'EXO'   # -Be ignores case, as the module does
        $prefix | Should -Match '^[A-Za-z0-9]+$'
    }

    It 'with -SharePointAdminUrl, connects SharePoint with the same certificate' {
        Connect-CopilotReadiness -TenantId 'fabrikam.example' -ClientId '00000000-0000-4000-8000-000000000001' -CertificateThumbprint 'ABCDEF' -SharePointAdminUrl 'https://fabrikam-admin.sharepoint.example'
        Should -Invoke -ModuleName TenantAssessment Connect-SPOService -ParameterFilter { $Url -like 'https://fabrikam-admin.*' -and $ClientId -and $TenantId -eq 'fabrikam.example' -and $CertificateThumbprint -eq 'ABCDEF' } -Times 1 -Exactly
    }

    It 'carries on, with a warning and the reason, when a service will not connect' {
        Mock -ModuleName TenantAssessment Connect-IPPSSession { throw 'AADSTS700027: certificate not found' }
        Connect-CopilotReadiness -TenantId 'fabrikam.example' -Organization 'fabrikam.onmicrosoft.example' -WarningVariable w -WarningAction SilentlyContinue
        "$w" | Should -BeLike '*Security & Compliance PowerShell*not connected*AADSTS700027*'
        InModuleScope TenantAssessment { $script:Connected.ExchangeOnline -and -not $script:Connected.Purview -and $script:ConnectionNote.Purview -like 'AADSTS700027*' } | Should -BeTrue
    }
}
