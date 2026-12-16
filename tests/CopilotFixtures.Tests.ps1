BeforeAll { . (Join-Path $PSScriptRoot 'CopilotFixtures.ps1') }

# Shape tests for the three made-up tenants. The checks that use them arrive in later changes;
# these make sure every fixture has what those checks will read, in the values Microsoft Learn
# documents, and that the numbers match the table in docs/copilot-readiness/plan.md.

Describe 'Copilot fixture <_>' -ForEach 'LockedDown', 'TypicalSchool', 'WideOpen' {
    BeforeAll {
        $t = New-CopilotFakeTenant -Tenant $_
        function Get-FixturePage([hashtable]$Graph, [string]$Path) {
            # Follows @odata.nextLink the way Get-TAData does.
            $items = @(); $next = $Path
            while ($next) {
                $page = $Graph[$next]
                $items += @($page['value'])
                $next = if ($page.ContainsKey('@odata.nextLink')) { $page['@odata.nextLink'] -replace '^https://graph\.microsoft\.com/', '' } else { $null }
            }
            , $items
        }
    }

    It 'has a response for every Graph URL the checks will call' {
        foreach ($path in $script:CopilotGraphPaths.Values) {
            if ($path -match '\{\d\}') {
                # A scan template: at least one response must fill it in.
                $like = [regex]::Escape($path) -replace '\\\{\d\}', '[^/]+'
                @($t.Graph.Keys | Where-Object { $_ -match "^$like$" }).Count | Should -BeGreaterThan 0 -Because $path
            }
            else { $t.Graph.ContainsKey($path) | Should -BeTrue -Because $path }
        }
    }

    It 'has output for every cmdlet the checks will run' {
        foreach ($c in $script:CopilotCmdlets) { $t.Cmdlets.ContainsKey($c) | Should -BeTrue -Because $c }
    }

    It 'uses only made-up .example domains' {
        $json = @($t.Graph, $t.Cmdlets) | ConvertTo-Json -Depth 12
        $hosts = [regex]::Matches($json, 'https?://([^/"\\]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        foreach ($h in $hosts) { $h | Should -Match '(\.example|^graph\.microsoft\.com)$' }
        $mailDomains = [regex]::Matches($json, '[A-Za-z0-9._-]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)') | ForEach-Object { $_.Groups[1].Value }
        foreach ($d in $mailDomains) { $d | Should -Match '\.example$' }
    }

    It 'uses only values Microsoft Learn documents' {
        $t.Graph[$script:CopilotGraphPaths.SharePoint]['sharingCapability'] | Should -BeIn 'disabled', 'externalUserSharingOnly', 'externalUserAndGuestSharing', 'existingExternalUserSharingOnly'
        $t.Graph[$script:CopilotGraphPaths.Authorization]['guestUserRoleId'] | Should -BeIn $script:CopilotIds.GuestSameAsMember, $script:CopilotIds.GuestLimited, $script:CopilotIds.GuestRestricted
        $spo = $t.Cmdlets['Get-SPOTenant']
        $spo.SharingCapability, $spo.OneDriveSharingCapability | Should -BeIn 'ExternalUserAndGuestSharing', 'ExternalUserSharingOnly', 'ExistingExternalUserSharingOnly', 'Disabled'
        $spo.DefaultSharingLinkType | Should -BeIn 'None', 'Direct', 'Internal', 'AnonymousAccess'
        $spo.DefaultLinkPermission | Should -BeIn 'View', 'Edit'
        $spo.RequireAnonymousLinksExpireInDays | Should -BeIn (0..730)
        foreach ($d in $t.Cmdlets['Get-DlpCompliancePolicy']) { $d.Mode | Should -BeIn 'Enable', 'TestWithNotifications', 'TestWithoutNotifications', 'Disable', 'PendingDeletion' }
        foreach ($r in @($t.Cmdlets['Get-RetentionCompliancePolicy']) + @($t.Cmdlets['Get-AppRetentionCompliancePolicy'])) { $r.Mode | Should -BeIn 'Test', 'AuditAndNotify', 'Enforce' }
        foreach ($l in @($t.Graph[$script:CopilotGraphPaths.Labels]['value'])) {
            foreach ($target in $l['applicableTo'].Split(',')) { $target | Should -BeIn 'email', 'site', 'unifiedGroup', 'teamwork', 'file', 'schematizedData' }
        }
    }

    It 'pages groups the way Graph does' {
        $groups = Get-FixturePage $t.Graph $script:CopilotGraphPaths.Groups
        ($groups.id | Sort-Object -Unique).Count | Should -Be $groups.Count
        foreach ($g in $groups) { $g['visibility'] | Should -BeIn 'Public', 'Private', 'HiddenMembership' }
    }
}

Describe 'The fixtures match the plan' {
    BeforeAll {
        $cut = [datetime]::UtcNow.AddDays(-180)
        $summary = @{}
        foreach ($name in 'LockedDown', 'TypicalSchool', 'WideOpen') {
            $t = New-CopilotFakeTenant -Tenant $name
            $g = $t.Graph; $p = $script:CopilotGraphPaths
            $groups = @($g[$p.Groups]['value'])
            if ($g[$p.Groups].ContainsKey('@odata.nextLink')) { $groups += @($g[($g[$p.Groups]['@odata.nextLink'] -replace '^https://graph\.microsoft\.com/', '')]['value']) }
            $sites = @($g[$p.SiteUsage]['value'])
            $summary[$name] = @{
                Copilot   = [bool](@($g[$p.Skus]['value']) | Where-Object { @($_['servicePlans'].servicePlanName) -contains $script:CopilotIds.CopilotServicePlan })
                Groups    = $groups.Count
                Public    = @($groups | Where-Object { $_['visibility'] -eq 'Public' }).Count
                Ownerless = @($groups | Where-Object { -not @($_['owners']).Count }).Count
                Sites     = $sites.Count
                Inactive  = @($sites | Where-Object { -not $_['lastActivityDate'] -or [datetime]$_['lastActivityDate'] -lt $cut }).Count
                Labels    = @($g[$p.Labels]['value']).Count
                Rcd       = @($t.Cmdlets['Get-SPOSite'] | Where-Object RestrictContentOrgWideSearch).Count
                Audit     = $t.Cmdlets['Get-AdminAuditLogConfig'].UnifiedAuditLogIngestionEnabled
            }
        }
    }

    It '<Name>: Copilot <Copilot>, <Public> of <Groups> groups public, <Ownerless> ownerless, <Inactive> of <Sites> sites inactive' -ForEach @(
        @{ Name = 'LockedDown'; Copilot = $true; Groups = 40; Public = 0; Ownerless = 0; Sites = 30; Inactive = 1; Labels = 5; Rcd = 3; Audit = $true }
        @{ Name = 'TypicalSchool'; Copilot = $false; Groups = 25; Public = 3; Ownerless = 2; Sites = 40; Inactive = 9; Labels = 3; Rcd = 0; Audit = $true }
        @{ Name = 'WideOpen'; Copilot = $true; Groups = 20; Public = 15; Ownerless = 6; Sites = 20; Inactive = 14; Labels = 0; Rcd = 0; Audit = $false }
    ) {
        $s = $summary[$Name]
        foreach ($k in 'Copilot', 'Groups', 'Public', 'Ownerless', 'Sites', 'Inactive', 'Labels', 'Rcd', 'Audit') { $s[$k] | Should -Be (Get-Variable $k -ValueOnly) -Because "$Name $k" }
    }

    It 'gives each tenant the DLP and retention state the plan describes' {
        $locked = New-CopilotFakeTenant -Tenant LockedDown
        $school = New-CopilotFakeTenant -Tenant TypicalSchool
        $open = New-CopilotFakeTenant -Tenant WideOpen
        @($locked.Cmdlets['Get-DlpCompliancePolicy'] | Where-Object { $_.Mode -eq 'Enable' -and $_.EnforcementPlanes -contains 'CopilotExperiences' }).Count | Should -Be 1
        @($school.Cmdlets['Get-DlpCompliancePolicy'] | Where-Object Mode -eq 'Enable').Count | Should -Be 0
        @($open.Cmdlets['Get-DlpCompliancePolicy']).Count | Should -Be 0
        @($locked.Cmdlets['Get-AppRetentionCompliancePolicy'] | Where-Object { $_.Applications -contains 'User:M365Copilot' }).Count | Should -Be 1
        @($school.Cmdlets['Get-RetentionCompliancePolicy'] | Where-Object { @($_.TeamsChatLocation).Count }).Count | Should -Be 1
        @($open.Cmdlets['Get-RetentionCompliancePolicy']).Count + @($open.Cmdlets['Get-AppRetentionCompliancePolicy']).Count | Should -Be 0
    }
}
