BeforeAll {
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1')        # imports the module
    . (Join-Path $PSScriptRoot 'CopilotFixtures.ps1')

    $script:SampleNames = @{
        LockedDown    = @{ File = 'copilot-readiness-locked-down.md'; Name = 'Fabrikam (made-up)' }
        TypicalSchool = @{ File = 'copilot-readiness-typical-school.md'; Name = 'Tailspin School (made-up)' }
        WideOpen      = @{ File = 'copilot-readiness-wide-open.md'; Name = 'Adatum (made-up)' }
    }
    function Get-TestResult([string]$Tenant) {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant $Tenant)
        @(Invoke-CopilotReadiness -ScanSharing)
    }
    function New-SampleText([string]$Tenant) {
        $t = New-CopilotFakeTenant -Tenant $Tenant
        $report = Get-TestResult $Tenant | ConvertTo-CopilotReadinessReport -TenantName $script:SampleNames[$Tenant].Name -Date ([datetime]'2026-12-16')
        $lines = $report -split "`n"
        $note = "*Sample output of ``Invoke-CopilotReadiness -ScanSharing | ConvertTo-CopilotReadinessReport``, run against a made-up tenant from the tests: $($t.Description) No real tenant data.*"
        (@($lines[0], '', $note) + $lines[1..($lines.Count - 1)]) -join "`n"
    }
    function New-Result([string]$Id, [string]$Area, [string]$Status, [switch]$LicenceMissing) {
        [pscustomobject]@{ Id = $Id; Area = $Area; Title = "Check $Id"; Status = $Status; Detail = 'Made up.'; LicenceMissing = [bool]$LicenceMissing
            Fix = "Fix $Id."; QuickWin = $false; Reference = 'https://learn.microsoft.com/example'
        }
    }
}

# The readiness report: the verdict and its rule, quick wins, findings in Microsoft's order, and the
# three sample reports in samples/. Run with $env:TA_UPDATE_SAMPLES = 1 to rewrite the samples.

Describe 'Every Copilot check has a one-line fix' {
    It '<_>' -ForEach @(InModuleScope TenantAssessment { $script:CopilotChecks.Id }) {
        $c = InModuleScope TenantAssessment -Parameters @{ Id = $_ } { param($Id) $script:CopilotChecks | Where-Object Id -eq $Id }
        $c.Fix | Should -Match '^[A-Z][^\r\n]{10,140}\.$'
    }
}

Describe 'The verdict' {
    It '<Tenant> is <Verdict>' -ForEach @(
        @{ Tenant = 'LockedDown'; Verdict = 'Ready'; Reason = 'Every check passes or is for information.' }
        @{ Tenant = 'TypicalSchool'; Verdict = 'Not ready'; Reason = '2 oversharing check(s) fail: CPR-04 Public Microsoft 365 groups and Teams, CPR-16 Sharing links and Everyone grants (scan).' }
        @{ Tenant = 'WideOpen'; Verdict = 'Not ready'; Reason = '*oversharing check(s) fail: CPR-02 Default sharing link,*' }
    ) {
        $v = Get-TestResult $Tenant | Get-CopilotReadinessVerdict
        $v.Verdict | Should -Be $Verdict
        $v.Reasons[0] | Should -BeLike $Reason
        $v.Rule.Count | Should -Be 3
    }

    It 'is Not ready when only the audit log is off' {
        $v = @((New-Result 'CPR-02' 'Oversharing' 'Pass'), (New-Result 'CPR-14' 'Lifecycle and audit' 'Fail')) | Get-CopilotReadinessVerdict
        $v.Verdict | Should -Be 'Not ready'
        $v.Reasons | Should -BeLike '*unified audit log is off*'
    }

    It 'is Ready with conditions when a check outside oversharing fails' {
        (@((New-Result 'CPR-02' 'Oversharing' 'Pass'), (New-Result 'CPR-11' 'Data loss prevention' 'Fail')) | Get-CopilotReadinessVerdict).Verdict | Should -Be 'Ready with conditions'
    }

    It 'is Ready with conditions when an oversharing check only warns' {
        (@((New-Result 'CPR-02' 'Oversharing' 'Warn')) | Get-CopilotReadinessVerdict).Verdict | Should -Be 'Ready with conditions'
    }

    It 'ignores checks skipped for a licence the tenant does not have' {
        (@((New-Result 'CPR-02' 'Oversharing' 'Pass'), (New-Result 'CPR-12' 'Data loss prevention' 'NotAssessed' -LicenceMissing)) | Get-CopilotReadinessVerdict).Verdict | Should -Be 'Ready'
    }

    It 'is Ready with conditions when a check could not be assessed for another reason, or errored' {
        $na = @((New-Result 'CPR-02' 'Oversharing' 'NotAssessed')) | Get-CopilotReadinessVerdict
        $na.Verdict | Should -Be 'Ready with conditions'
        $na.Reasons | Should -BeLike '1 check(s) could not be assessed: CPR-02 Check CPR-02.'
        (@((New-Result 'CPR-07' 'Lifecycle and audit' 'Error')) | Get-CopilotReadinessVerdict).Verdict | Should -Be 'Ready with conditions'
    }

    It 'marks licence gaps on the results themselves' {
        $r = Get-TestResult TypicalSchool
        ($r | Where-Object Id -eq 'CPR-12').LicenceMissing | Should -BeTrue
        ($r | Where-Object Id -eq 'CPR-11').LicenceMissing | Should -BeFalse
    }
}

Describe 'The report for <_>' -ForEach 'LockedDown', 'TypicalSchool', 'WideOpen' {
    BeforeAll {
        $results = Get-TestResult $_
        $md = $results | ConvertTo-CopilotReadinessReport -TenantName 'Test' -Date ([datetime]'2026-12-16')
    }

    It 'puts the verdict and its rule first, then quick wins, then findings' {
        $md | Should -Match '(?s)^# Copilot readiness: Test\n\nRun 16 December 2026\. Read-only.*\n## Verdict: .*How the verdict is worked out:.*\n## Quick wins before a Copilot pilot\n.*\n## Findings\n'
        foreach ($line in (InModuleScope TenantAssessment { $script:CopilotVerdictRule })) { $md | Should -Match ([regex]::Escape("- $line")) }
    }

    It "lists the findings in Microsoft's order" {
        $md | Should -Match '(?s)### 1\. Oversharing.*### 2\. Sensitivity labels.*### 3\. Data loss prevention.*### 4\. Lifecycle and audit'
    }

    It 'gives every failing or warning check a one-line fix and a Microsoft Learn link' {
        foreach ($r in $results | Where-Object Status -in 'Fail', 'Warn') {
            $md | Should -Match ("- \*\*$($r.Id) [^\n]*\*\* \($($r.Status.ToLower())\): $([regex]::Escape($r.Fix)) \[Microsoft Learn\]\(https://learn\.microsoft\.com/")
        }
    }

    It 'lists as quick wins only quick-win checks that fail or warn, oversharing first' {
        $wins = @([regex]::Matches($md, '(?m)^\d+\. \*\*(CPR-\d\d) ') | ForEach-Object { $_.Groups[1].Value })
        $expected = @($results | Where-Object { $_.QuickWin -and $_.Status -in 'Fail', 'Warn' })
        $wins.Count | Should -Be $expected.Count
        $areaOrder = InModuleScope TenantAssessment { $script:CopilotAreaOrder }
        $areas = @($wins | ForEach-Object { $id = $_; $areaOrder.IndexOf(($results | Where-Object Id -eq $id).Area) })
        ($areas -join ',') | Should -Be ((@($areas | Sort-Object)) -join ',')
    }

    It 'never contains a file name' {
        $md | Should -Not -Match 'Secret-'
    }
}

Describe 'Report details' {
    It 'says when there is nothing to do quickly' {
        $md = Get-TestResult LockedDown | ConvertTo-CopilotReadinessReport
        $md | Should -Match 'None: no quick-win setting needs changing\.'
    }

    It 'lists the 20 riskiest sites from the scan, with the scoring rule' {
        $md = Get-TestResult WideOpen | ConvertTo-CopilotReadinessReport
        $md | Should -Match 'Riskiest sites from the sharing scan \(top 20\)\. Score = 5 x Anyone links'
        @([regex]::Matches($md, '(?m)^\| https://adatum\.sharepoint\.example/sites/Team\d\d \|')).Count | Should -Be 20
    }

    It 'says when the sharing scan was not run, and lists what was not assessed' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        $md = Invoke-CopilotReadiness | ConvertTo-CopilotReadinessReport
        $md | Should -Match 'The sharing scan \(`-ScanSharing`\) was not run'
        $md | Should -Match '(?s)## Not assessed\n\n- \*\*CPR-12 [^\n]*needs Microsoft 365 Copilot\.'
    }

    It 'shows names only when the results have them' {
        Use-CopilotFakeTenant (New-CopilotFakeTenant -Tenant TypicalSchool)
        (Invoke-CopilotReadiness -Only CPR-04 | ConvertTo-CopilotReadinessReport) | Should -Not -Match '<details>'
        (Invoke-CopilotReadiness -Only CPR-04 -IncludeNames | ConvertTo-CopilotReadinessReport) | Should -Match '<details><summary>3 named</summary>'
    }
}

Describe 'Sample report <_>' -ForEach 'LockedDown', 'TypicalSchool', 'WideOpen' {
    It 'in samples/ matches what the code writes now' {
        $path = Join-Path $PSScriptRoot '..' 'samples' $script:SampleNames[$_].File
        $text = (New-SampleText $_) + "`n"
        if ($env:TA_UPDATE_SAMPLES) { [System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false)) }
        ((Get-Content $path -Raw) -replace "`r`n", "`n") | Should -Be $text
    }

    It 'is linked from the README' {
        Get-Content (Join-Path $PSScriptRoot '..' 'README.md') -Raw | Should -Match ([regex]::Escape("(samples/$($script:SampleNames[$_].File))"))
    }
}
