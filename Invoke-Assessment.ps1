#Requires -Version 7.2
<#
.SYNOPSIS
    Signs in, runs the read-only tenant assessment and writes a Markdown report.
.EXAMPLE
    ./Invoke-Assessment.ps1 -TenantName Contoso
.EXAMPLE
    ./Invoke-Assessment.ps1 -TenantName Contoso -IncludeNames -OutFile ./reports/contoso-private.md
    Lists the accounts behind each finding. Names are personal data: keep that report private.
#>
[CmdletBinding()]
param(
    [string]$TenantName = 'the tenant',
    [string]$TenantId,
    [string]$OutFile = "./reports/assessment-$(Get-Date -Format yyyy-MM-dd).md",
    [switch]$IncludeNames,
    [switch]$UseDeviceCode
)

Import-Module (Join-Path $PSScriptRoot 'TenantAssessment/TenantAssessment.psd1') -Force
Connect-TenantAssessment -TenantId $TenantId -UseDeviceCode:$UseDeviceCode

$results = @(Invoke-TenantAssessment -IncludeNames:$IncludeNames)
$results | Format-Table Id, Status, Title, Detail -Wrap

New-Item -ItemType Directory -Force -Path (Split-Path $OutFile -Parent) | Out-Null
ConvertTo-TenantAssessmentReport -Result $results -TenantName $TenantName | Set-Content -Path $OutFile -Encoding utf8
Write-Output "Report written to $OutFile"
