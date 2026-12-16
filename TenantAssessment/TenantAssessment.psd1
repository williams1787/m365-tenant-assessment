@{
    RootModule        = 'TenantAssessment.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '3f6c2a8e-1b4d-4e7a-9c5f-2d8b6a1e4c73'
    Author            = 'Dan Williams'
    Description       = 'Read-only security assessment of a Microsoft 365 tenant: MFA, admin roles, legacy authentication, guests, app consent, sharing, devices and Secure Score, with a Markdown report; plus Copilot readiness checks (oversharing, labels, DLP, lifecycle) an optional sharing scan and a readiness report.'
    PowerShellVersion = '7.2'
    RequiredModules   = @()
    FunctionsToExport = @('Get-TACheck', 'Connect-TenantAssessment', 'Invoke-TenantAssessment', 'ConvertTo-TenantAssessmentReport', 'Get-CopilotReadinessCheck', 'Connect-CopilotReadiness', 'Invoke-CopilotReadiness', 'Invoke-CopilotSharingScan', 'Get-CopilotReadinessVerdict', 'ConvertTo-CopilotReadinessReport')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{ PSData = @{ Tags = @('Microsoft365', 'EntraID', 'Security', 'Assessment', 'Graph'); ProjectUri = 'https://github.com/williams1787/m365-tenant-assessment' } }
}
