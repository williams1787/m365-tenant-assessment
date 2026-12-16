BeforeAll {
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1')        # imports the module
    . (Join-Path $PSScriptRoot 'CopilotFixtures.ps1')

    function Invoke-TestScan([string]$Tenant, [hashtable]$Extra = @{}) {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant $Tenant)
        Invoke-CopilotReadiness -Only CPR-16 -ScanSharing @Extra
    }
    function Get-SitePath([string]$Domain, [int]$N) { $script:CopilotGraphPaths.ScanDrives -f "$Domain,site-$N" }
}

# The optional sharing scan (-ScanSharing), run against the made-up sites in CopilotFixtures.ps1.
# Every Graph call is mocked; each fixture item has a made-up file name ("Secret-...") that must
# never appear in anything the scan returns or writes.

Describe 'The sharing scan is off by default' {
    It 'makes no scan calls and adds no CPR-16 without -ScanSharing' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant WideOpen)
        $r = @(Invoke-CopilotReadiness)
        $r.Id | Should -Not -Contain 'CPR-16'
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*getAllSites*' } -Times 0 -Exactly
    }

    It 'adds CPR-16 after the other checks with -ScanSharing, unless -Skip leaves it out' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        (@(Invoke-CopilotReadiness -ScanSharing))[-1].Id | Should -Be 'CPR-16'
        @(Invoke-CopilotReadiness -ScanSharing -Skip CPR-16).Id | Should -Not -Contain 'CPR-16'
        @(Invoke-CopilotReadiness -ScanSharing -Only CPR-02).Id | Should -Be @('CPR-02')
    }
}

Describe 'Scan results for <Tenant>' -ForEach @(
    @{ Tenant = 'LockedDown'; Status = 'Pass'; Detail = 'Scanned 4 of 4 sites: 0 Anyone link(s), 0 grant(s) to Everyone, 0 organisation-wide link(s), 6 specific-people link(s).'; Top = 0; First = $null }
    @{ Tenant = 'TypicalSchool'; Status = 'Fail'; Detail = 'Scanned 8 of 8 sites: 7 Anyone link(s), 2 grant(s) to Everyone, 13 organisation-wide link(s), 6 specific-people link(s).'; Top = 6; First = '*/sites/Sport' }
    @{ Tenant = 'WideOpen'; Status = 'Fail'; Detail = 'Scanned 25 of 25 sites: 37 Anyone link(s), 6 grant(s) to Everyone, 25 organisation-wide link(s), 25 specific-people link(s).'; Top = 20; First = '*/sites/Team07' }
) {
    BeforeAll { $r = Invoke-TestScan $Tenant }

    It 'gives the status and counts' {
        $r.Status | Should -Be $Status
        $r.Detail | Should -Be $Detail
    }

    It 'lists at most 20 sites, riskiest first, each with its reasons' {
        $list = @($r.Scan.TopSites)
        $list.Count | Should -Be $Top
        if ($Top) { $list[0].Site | Should -BeLike $First }
        for ($i = 1; $i -lt $list.Count; $i++) { $list[$i].Score | Should -BeLessOrEqual $list[$i - 1].Score }
        foreach ($s in $list) { $s.Reason | Should -Not -BeNullOrEmpty }
    }

    It 'shows the scoring rule' {
        $r.Scan.Rule | Should -BeLike 'Score = 5 x Anyone links + 4 x grants to Everyone*+ 2 x organisation-wide links*'
    }

    It 'never outputs a file name' {
        ($r | ConvertTo-Json -Depth 10) | Should -Not -Match 'Secret-'
    }
}

Describe 'What the scan counts' {
    BeforeAll {
        $r = Invoke-TestScan TypicalSchool
        $rows = @{}; foreach ($s in $r.Scan.TopSites) { $rows[($s.Site -replace '^.*/sites/')] = $s }
    }

    It 'counts links by scope and grants to Everyone and Everyone except external users' {
        $rows.Staffroom.OrganisationLinks | Should -Be 6
        $rows.Staffroom.EveryoneGrants | Should -Be 1     # matched by the EEEU login name
        $rows.Governors.EveryoneGrants | Should -Be 1     # matched by the Everyone claim
        $rows.Sport.AnyoneLinks | Should -Be 5
        $rows.Sport.Score | Should -Be 25
        $rows.Sport.Reason | Should -Be '5 Anyone link(s)'
    }

    It 'leaves out sites with nothing to score, and does not count inherited permissions twice' {
        $rows.Keys | Should -Not -Contain 'Archive'
        $rows.Keys | Should -Not -Contain 'Pupils'       # specific-people links only: counted, not scored
        $r.Scan.Totals.AnyoneLinks | Should -Be 7         # each item also carries an inherited Anyone link
    }

    It 'leaves out OneDrive accounts' {
        $r.Scan.SitesInTenant | Should -Be 8
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*,personal/*' } -Times 0 -Exactly -Scope Describe
    }

    It 'reads each library with Prefer: hierarchicalsharing, following every page' {
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/root/delta*' -and $Headers.Prefer -ne 'hierarchicalsharing' } -Times 0 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/root/delta*token=page2' } -Times 1 -Scope Describe
    }

    It 'asks only for permissions of items where sharing starts' {
        # 28 shared items across the 8 sites; the root and the folder that inherits are never asked about.
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/permissions*' } -Times 28 -Exactly -Scope Describe
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*/items/root/*' -or $Uri -like '*/items/folder-plain/*' } -Times 0 -Exactly -Scope Describe
    }

    It 'never asks Graph for a file name' {
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -match '/sites/|/drives/' -and ($Uri -notmatch '\$select=' -or $Uri -match '\$select=[^&]*\bname\b') } -Times 0 -Exactly -Scope Describe
    }

    It 'recognises Everyone by display name alone' {
        InModuleScope TenantAssessment {
            Test-TAEveryone @{ grantedToV2 = @{ siteGroup = @{ displayName = 'Everyone except external users' } } } | Should -BeTrue
            Test-TAEveryone @{ grantedToV2 = @{ siteUser = @{ displayName = 'Finance Owners'; loginName = 'c:0o.c|federateddirectoryclaimprovider|x' } } } | Should -BeFalse
        }
    }
}

Describe '-MaxSites' {
    It 'scans an even sample and says so' {
        $r = Invoke-TestScan WideOpen @{ MaxSites = 5 }
        $r.Scan.SitesScanned | Should -Be 5
        $r.Scan.Sampled | Should -BeTrue
        $r.Detail | Should -BeLike 'Scanned a sample of 5 of 25 sites:*'
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -match '/drives\?' } -Times 5 -Exactly
    }

    It 'scans everything when the tenant has fewer sites than the sample' {
        (Invoke-TestScan LockedDown @{ MaxSites = 50 }).Scan.Sampled | Should -BeFalse
    }
}

Describe '-RedactSiteNames' {
    It 'shows a short hash for each site, the same each run, and no address anywhere' {
        $a = Invoke-TestScan WideOpen @{ RedactSiteNames = $true; IncludeNames = $true }
        $b = Invoke-TestScan WideOpen @{ RedactSiteNames = $true }
        foreach ($s in $a.Scan.TopSites) { $s.Site | Should -Match '^Site [0-9a-f]{8}$' }
        $a.Scan.TopSites.Site | Should -Be $b.Scan.TopSites.Site
        ($a | ConvertTo-Json -Depth 10) | Should -Not -Match 'sharepoint\.example|Team\d\d|Secret-'
    }
}

Describe 'Throttling' {
    BeforeEach {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        Mock -ModuleName TenantAssessment Wait-TAThrottle {}
        $script:hits = 0
    }

    It 'waits for Retry-After on a 429, then carries on' {
        $path = Get-SitePath 'tailspin-school.example' 3
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like "*$path" } {
            $script:hits++
            if ($script:hits -le 2) { throw 'Response status code does not indicate success: 429 (TooManyRequests). Retry-After: 7' }
            $script:CopilotFake.Graph[$path]
        }
        $r = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing
        Should -Invoke -ModuleName TenantAssessment Wait-TAThrottle -ParameterFilter { $Seconds -eq 7 } -Times 2 -Exactly
        $r.Scan.Throttled | Should -Be 2
        $r.Scan.SitesFailed | Should -Be 0
        $r.Scan.Totals.SpecificPeopleLinks | Should -Be 6
    }

    It 'backs off 2, 4, 8 seconds on a 503 without Retry-After' {
        $path = Get-SitePath 'tailspin-school.example' 1
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like "*$path" } {
            $script:hits++
            if ($script:hits -le 3) { throw 'Response status code does not indicate success: 503 (ServiceUnavailable).' }
            $script:CopilotFake.Graph[$path]
        }
        $null = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing
        foreach ($s in 2, 4, 8) { Should -Invoke -ModuleName TenantAssessment Wait-TAThrottle -ParameterFilter { $Seconds -eq $s } -Times 1 -Exactly }
    }

    It 'gives up on a site after six attempts, reports it, and scans the rest' {
        $path = Get-SitePath 'tailspin-school.example' 5
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like "*$path" } { throw 'Response status code does not indicate success: 429 (TooManyRequests).' }
        $r = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing
        Should -Invoke -ModuleName TenantAssessment Wait-TAThrottle -Times 5 -Exactly
        $r.Scan.SitesFailed | Should -Be 1
        $r.Scan.SitesScanned | Should -Be 7
        $r.Detail | Should -BeLike '*1 site(s) could not be scanned.'
        $r.Scan.FailedSites[0].Site | Should -BeLike '*/sites/Sport'
        $r.Scan.TopSites.Site | Should -Not -Contain 'https://tailspin-school.sharepoint.example/sites/Sport'
    }

    It 'does not retry other errors' {
        $path = Get-SitePath 'tailspin-school.example' 2
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like "*$path" } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        $r = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing
        Should -Invoke -ModuleName TenantAssessment Wait-TAThrottle -Times 0 -Exactly
        $r.Scan.FailedSites[0].Reason | Should -BeLike 'Not scanned: Not readable*'
    }
}

Describe 'Progress' {
    It 'shows progress for each site and clears it at the end' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        Mock -ModuleName TenantAssessment Write-Progress {}
        $null = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing -RedactSiteNames
        Should -Invoke -ModuleName TenantAssessment Write-Progress -ParameterFilter { -not $Completed -and $Status -match '^Site \d of 8: Site [0-9a-f]{8}$' } -Times 8 -Exactly
        Should -Invoke -ModuleName TenantAssessment Write-Progress -ParameterFilter { $Completed } -Times 1 -Exactly
    }
}

Describe 'Resume' {
    BeforeEach { $file = Join-Path $TestDrive 'scan.resume.json'; Remove-Item $file -ErrorAction SilentlyContinue }

    It 'saves site ids and counts only: no addresses, no file names' {
        $null = Invoke-TestScan TypicalSchool @{ ResumeFile = $file }
        $text = Get-Content $file -Raw
        $text | Should -Not -Match 'sharepoint\.example|Secret-|/sites/'
        @((ConvertFrom-Json $text -AsHashtable).sites.Keys).Count | Should -Be 8
    }

    It 'skips the sites already scanned and gives the same answer' {
        $first = Invoke-TestScan TypicalSchool @{ ResumeFile = $file }
        $state = Get-Content $file -Raw | ConvertFrom-Json -AsHashtable
        foreach ($k in @($state.sites.Keys | Sort-Object | Select-Object -First 3)) { $state.sites.Remove($k) }   # as if stopped early
        $state | ConvertTo-Json -Depth 5 | Set-Content $file

        $second = Invoke-TestScan TypicalSchool @{ ResumeFile = $file }
        # 8 sites on the first run, then only the 3 missing from the file.
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -match '/drives\?' } -Times 11 -Exactly
        $second.Detail | Should -Be $first.Detail
        ($second.Scan.TopSites | ConvertTo-Json) | Should -Be ($first.Scan.TopSites | ConvertTo-Json)
    }

    It 'starts again, with a warning, when the file is for different sites' {
        $null = Invoke-TestScan LockedDown @{ ResumeFile = $file }
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        $r = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing -ResumeFile $file -WarningVariable w -WarningAction SilentlyContinue
        "$w" | Should -BeLike '*different set of sites*'
        $r.Scan.SitesScanned | Should -Be 8
        # 4 LockedDown sites, then all 8 TypicalSchool ones: nothing reused.
        Should -Invoke -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -match '/drives\?' } -Times 12 -Exactly
    }
}

Describe 'When the scan cannot run' {
    It 'is Not assessed when the site list is refused, as with a delegated sign-in' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant LockedDown)
        Mock -ModuleName TenantAssessment Invoke-TAGraph -ParameterFilter { $Uri -like '*getAllSites*' } { throw 'Response status code does not indicate success: 403 (Forbidden).' }
        $r = Invoke-CopilotReadiness -Only CPR-16 -ScanSharing
        $r.Status | Should -Be 'NotAssessed'
        $r.Detail | Should -BeLike '*needs an app-only sign-in with Sites.Read.All and Files.Read.All.'
        $r.Scan | Should -BeNullOrEmpty
    }

    It 'lists the top sites as names only with -IncludeNames' {
        $r = Invoke-TestScan TypicalSchool @{ IncludeNames = $true }
        $r.Names.Count | Should -Be 6
        (Invoke-TestScan TypicalSchool).PSObject.Properties.Name | Should -Not -Contain 'Names'
    }
}
