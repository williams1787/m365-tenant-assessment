BeforeAll { . (Join-Path $PSScriptRoot 'FakeTenant.ps1') }

Describe 'The checks' {
    It 'have unique ids, and each has a recommendation and a Microsoft Learn link' {
        $checks = @(Get-TACheck)
        $checks.Count | Should -BeGreaterOrEqual 15
        ($checks.Id | Sort-Object -Unique).Count | Should -Be $checks.Count
        $r = @(InModuleScope TenantAssessment { $script:Checks })
        foreach ($c in $r) {
            $c.Recommendation | Should -Not -BeNullOrEmpty
            $c.Reference | Should -BeLike 'https://learn.microsoft.com/*'
        }
    }

    It 'are read-only: the module only ever sends GET requests' {
        $src = Get-Content -Raw (Join-Path $RepoRoot 'TenantAssessment/TenantAssessment.psm1')
        $calls = [regex]::Matches($src, 'Invoke-MgGraphRequest[^\r\n]*')
        $calls.Count | Should -Be 1
        $calls[0].Value | Should -Match '-Method GET'
        $src | Should -Not -Match '(?i)-Method\s+(POST|PATCH|PUT|DELETE)'
    }
}

Describe 'Invoke-TenantAssessment against the fake tenant' {
    BeforeAll {
        Use-FakeTenant (New-FakeTenant)
        $results = @(Invoke-TenantAssessment)
        $byId = @{}; foreach ($r in $results) { $byId[$r.Id] = $r }
    }

    It 'runs every check without an error' {
        $results.Count | Should -Be @(Get-TACheck).Count
        $results | Where-Object Status -eq 'Error' | Should -BeNullOrEmpty
    }

    It '<Id> is <Status>' -ForEach @(
        @{ Id = 'IDN-01'; Status = 'Pass'; Like = "*'Require MFA for all users'*user or group exclusions: 1*" }
        @{ Id = 'IDN-02'; Status = 'Warn'; Like = '46 of 50 member accounts (92%)*' }
        @{ Id = 'IDN-03'; Status = 'Fail'; Like = '2 of 3 admin accounts*1 can sign in without a password*' }
        @{ Id = 'IDN-04'; Status = 'Warn'; Like = '*report-only*' }
        @{ Id = 'IDN-05'; Status = 'Warn'; Like = 'Enabled: Sms.' }
        @{ Id = 'IDN-06'; Status = 'Warn'; Like = '6 of 52 *' }
        @{ Id = 'IDN-07'; Status = 'Pass'; Like = "*don't expire*2 verified*" }
        @{ Id = 'PRV-01'; Status = 'Warn'; Like = '5 active*' }
        @{ Id = 'PRV-02'; Status = 'Warn'; Like = '4 of 6 *' }
        @{ Id = 'EXT-01'; Status = 'Warn'; Like = 'Any member*' }
        @{ Id = 'EXT-02'; Status = 'Warn'; Like = '1 of 2 guests*' }
        @{ Id = 'APP-01'; Status = 'Pass'; Like = '*limited*' }
        @{ Id = 'APP-02'; Status = 'Warn'; Like = 'Any user*' }
        @{ Id = 'APP-03'; Status = 'Warn'; Like = 'Credentials expiring within 30 days: 1. Already expired: 1.' }
        @{ Id = 'DAT-01'; Status = 'Warn'; Like = 'Anyone links*' }
        @{ Id = 'DEV-01'; Status = 'Warn'; Like = '46 of 50 managed devices (92%)*Windows 40, iOS 10*' }
        @{ Id = 'DEV-02'; Status = 'Fail'; Like = '3 of 40 Windows devices run Windows 10; 4 run Windows 11 older than build 26100.' }
        @{ Id = 'SCO-01'; Status = 'Info'; Like = '412.5 of 690 points (59.8%).' }
    ) {
        $byId[$Id].Status | Should -Be $Status
        $byId[$Id].Detail | Should -BeLike $Like
    }

    It 'gives counts only, with no names, by default' {
        $results[0].PSObject.Properties.Name | Should -Not -Contain 'Names'
        ($results | ConvertTo-Json -Depth 5) | Should -Not -Match 'user\d\d@contoso'
    }

    It 'reads each Graph URL once, however many checks use it' {
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/policies/authorizationPolicy' } -Times 1 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/users?*' } -Times 1 -Exactly -Scope Describe
    }
}

Describe 'Names' {
    It 'with -IncludeNames, lists the accounts behind a finding' {
        Use-FakeTenant (New-FakeTenant)
        $r = @(Invoke-TenantAssessment -Only IDN-03, IDN-02, EXT-02 -IncludeNames)
        ($r | Where-Object Id -eq 'IDN-03').Names | Should -Be @('user03@contoso.example')
        ($r | Where-Object Id -eq 'IDN-02').Names.Count | Should -Be 4
        ($r | Where-Object Id -eq 'EXT-02').Names | Should -Be @('old-supplier_example.org#EXT#@contoso.example')
    }
}

Describe 'Other tenants' {
    It 'passes MFA and legacy authentication when Security Defaults are on' {
        $t = New-FakeTenant
        $t['policies/identitySecurityDefaultsEnforcementPolicy']['isEnabled'] = $true
        $t['identity/conditionalAccess/policies'] = @{ value = @() }
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only IDN-01, IDN-04).Status | Should -Be @('Pass', 'Pass')
    }

    It 'fails MFA when nothing enforces it' {
        $t = New-FakeTenant
        $t['identity/conditionalAccess/policies'] = @{ value = @() }
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only IDN-01, IDN-04).Status | Should -Be @('Fail', 'Fail')
    }

    It 'does not count a risk-based MFA policy as MFA for everyone' {
        $t = New-FakeTenant
        $p = $t['identity/conditionalAccess/policies']['value'][0]
        $p['conditions']['signInRiskLevels'] = @('high')
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only IDN-01).Status | Should -Be 'Fail'
    }

    It 'counts an authentication strength as MFA' {
        $t = New-FakeTenant
        $p = $t['identity/conditionalAccess/policies']['value'][0]
        $p['grantControls'] = @{ operator = 'OR'; builtInControls = @(); authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000002' } }
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only IDN-01).Status | Should -Be 'Pass'
    }

    It 'fails app consent when users can consent to anything' {
        $t = New-FakeTenant
        $t['policies/authorizationPolicy']['defaultUserRolePermissions']['permissionGrantPoliciesAssigned'] = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy')
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only APP-01).Status | Should -Be 'Fail'
    }

    It 'passes app consent when users cannot consent' {
        $t = New-FakeTenant
        $t['policies/authorizationPolicy']['defaultUserRolePermissions']['permissionGrantPoliciesAssigned'] = @()
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only APP-01).Detail | Should -Be 'Users cannot consent to apps.'
    }

    It 'reports a tenant without Intune for information only' {
        $t = New-FakeTenant
        $t["deviceManagement/managedDevices?`$select=operatingSystem,osVersion,complianceState"] = @{ value = @() }
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only DEV-01, DEV-02).Status | Should -Be @('Info', 'Info')
    }

    It 'lets the Windows 11 baseline be raised' {
        Use-FakeTenant (New-FakeTenant)
        (Invoke-TenantAssessment -Only DEV-02 -MinWindowsBuild 26200).Detail | Should -BeLike '*37 run Windows 11 older than build 26200.'
    }

    It 'follows paged results' {
        $t = New-FakeTenant
        $t['domains'] = @{ value = @(@{ id = 'a.example'; isVerified = $true; passwordValidityPeriodInDays = 2147483647 }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/domains?$skiptoken=2' }
        $t["domains?`$skiptoken=2"] = @{ value = @(@{ id = 'b.example'; isVerified = $true; passwordValidityPeriodInDays = 90 }) }
        Use-FakeTenant $t
        (Invoke-TenantAssessment -Only IDN-07).Detail | Should -Be 'Passwords expire on 1 of 2 verified domains (every 90 days).'
    }
}

Describe 'When a check cannot run' {
    It 'reports it as an error with the likely reason, and carries on' {
        $t = New-FakeTenant
        Use-FakeTenant $t
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/admin/sharepoint/settings' } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        $r = @(Invoke-TenantAssessment)
        ($r | Where-Object Id -eq 'DAT-01').Status | Should -Be 'Error'
        ($r | Where-Object Id -eq 'DAT-01').Detail | Should -BeLike '*permission is missing*'
        @($r | Where-Object Status -eq 'Error').Count | Should -Be 1
    }

    It 'can skip checks' {
        Use-FakeTenant (New-FakeTenant)
        $r = @(Invoke-TenantAssessment -Skip DAT-01, SCO-01)
        $r.Id | Should -Not -Contain 'DAT-01'
        $r.Count | Should -Be (@(Get-TACheck).Count - 2)
    }
}

Describe 'ConvertTo-TenantAssessmentReport' {
    BeforeAll {
        Use-FakeTenant (New-FakeTenant)
        $md = Invoke-TenantAssessment | ConvertTo-TenantAssessmentReport -TenantName Contoso -Date ([datetime]'2026-12-09')
    }

    It 'has a heading, the date and the totals' {
        $md | Should -Match '# Microsoft 365 security assessment: Contoso'
        $md | Should -Match 'Run 9 December 2026\. Read-only'
        $md | Should -Match '\*\*2 fail, 12 warn, 3 pass, 1 for information, 0 could not run\.\*\*'
    }

    It 'flags the Cyber Essentials checks that need attention' {
        $md | Should -Match 'Cyber Essentials: \d+ related check\(s\) need attention \(.*IDN-03.*\)'
    }

    It 'lists what to do, failures first' {
        $todo = $md.Substring($md.IndexOf('## What to do'))
        $todo.IndexOf('**DEV-02') | Should -BeLessThan $todo.IndexOf('**APP-02')
        $todo.IndexOf('**IDN-03') | Should -BeLessThan $todo.IndexOf('**IDN-02')
        $todo | Should -Match '\[Microsoft guidance\]\(https://learn\.microsoft\.com/'
    }

    It 'adds names in a collapsed section only when they were collected' {
        $md | Should -Not -Match '<details>'
        $named = Invoke-TenantAssessment -Only IDN-03 -IncludeNames | ConvertTo-TenantAssessmentReport
        $named | Should -Match '<details><summary>1 named</summary>'
        $named | Should -Match '- user03@contoso\.example'
    }
}
