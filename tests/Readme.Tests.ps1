BeforeAll {
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1')        # imports the module
    $script:Root = Join-Path $PSScriptRoot '..'
    $script:Readme = Get-Content (Join-Path $script:Root 'README.md') -Raw
    $script:Guide = Get-Content (Join-Path $script:Root 'docs' 'run-against-a-test-tenant.md') -Raw
    function Get-ReadmeRow([string]$Id) {
        @([regex]::Matches($script:Readme, "(?m)^\| $Id \|.*\|$") | ForEach-Object Value)
    }
}

# The README and the test-tenant guide must agree with the code.

Describe 'README' {
    It 'says it was tested against made-up fixture data' {
        $script:Readme | Should -Match 'Tested against made-up fixture data\.'
    }

    It 'never claims a run against a real tenant' {
        $script:Readme | Should -Match 'have not been run against a real tenant'
        $rest = $script:Readme -replace 'have not been run against a real tenant', ''
        $rest | Should -Not -Match '(?i)\b(tested|run|ran) (on|against|in) (a |our |my )?(real|live|production) tenant'
    }

    It 'lists every security check: <_>' -ForEach @(Get-TACheck | ForEach-Object Id) {
        @(Get-ReadmeRow $_).Count | Should -Be 1
    }

    It 'lists <Id> once, with the licence the code expects' -ForEach @(Get-CopilotReadinessCheck | ForEach-Object { @{ Id = $_.Id; Licence = $_.Licence } }) {
        $rows = @(Get-ReadmeRow $Id)
        $rows.Count | Should -Be 1
        ($rows[0].Trim('|') -split '\|')[-1].Trim() | Should -Be $Licence
    }

    It 'lists the sharing scan, CPR-16, with its application permissions' {
        @(Get-ReadmeRow 'CPR-16')[0] | Should -Match 'Sites\.Read\.All, Files\.Read\.All \(application only\)'
    }

    It 'names every Graph permission the Copilot checks ask for: <_>' -ForEach @(InModuleScope TenantAssessment { $script:CopilotScopes }) {
        $script:Readme | Should -Match ([regex]::Escape($_))
    }

    It 'names every Graph permission the security checks ask for: <_>' -ForEach @(InModuleScope TenantAssessment { $script:Scopes }) {
        $script:Readme | Should -Match ([regex]::Escape($_))
    }

    It 'links only to files that exist: <_>' -ForEach @(
        [regex]::Matches((Get-Content (Join-Path $PSScriptRoot '..' 'README.md') -Raw), '\]\((?!https?://|#)([^)]+)\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    ) {
        Join-Path $script:Root $_ | Should -Exist
    }
}

Describe 'Test-tenant guide' {
    It 'lists every Graph application permission the app needs: <_>' -ForEach @(
        @(InModuleScope TenantAssessment { $script:CopilotScopes }) + 'Sites.Read.All', 'Files.Read.All'
    ) {
        $script:Guide | Should -Match ([regex]::Escape($_))
    }

    It 'uses only parameters that Connect-CopilotReadiness and Invoke-CopilotReadiness have' {
        $known = @((Get-Command Connect-CopilotReadiness).Parameters.Keys) + @((Get-Command Invoke-CopilotReadiness).Parameters.Keys) +
            @((Get-Command ConvertTo-CopilotReadinessReport).Parameters.Keys)
        $calls = [regex]::Matches($script:Guide, '(?s)(Connect-CopilotReadiness|Invoke-CopilotReadiness|ConvertTo-CopilotReadinessReport)\b([^\r\n|]*(?:`\r?\n[^\r\n|]*)*)')
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) {
            foreach ($p in [regex]::Matches($c.Groups[2].Value, '(?<=\s)-([A-Za-z]+)')) { $known | Should -Contain $p.Groups[1].Value }
        }
    }

    It 'links only to Microsoft Learn' {
        foreach ($m in [regex]::Matches($script:Guide, '\]\((https?://[^)]+)\)')) { $m.Groups[1].Value | Should -Match '^https://learn\.microsoft\.com/' }
    }
}
