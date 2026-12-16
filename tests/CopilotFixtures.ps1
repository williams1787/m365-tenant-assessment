# Three made-up tenants for the Copilot readiness checks. Nothing here comes from a real tenant.
#
#   New-CopilotFakeTenant -Tenant LockedDown     everything Microsoft recommends is in place
#   New-CopilotFakeTenant -Tenant TypicalSchool  education licences, no Copilot, half done
#   New-CopilotFakeTenant -Tenant WideOpen       Copilot bought, nothing else done
#
# Use-CopilotFakeTenant serves one to the module by mocking Invoke-TAGraph.
#
# Each returns @{ Name; Description; Graph = @{ '<version>/<path>' = response }; Cmdlets = @{ '<cmdlet>' = output } }.
# Graph keys include the version ('v1.0/' or 'beta/') because some checks need beta.
# Shapes follow Microsoft Learn. Where Learn documents a cmdlet's parameters but not what its Get-
# cmdlet returns, the fixture marks the property "assumed shape" and the check that reads it must
# say so in its tests.

# Graph URLs the Copilot readiness checks will call (one place, so checks and fixtures agree).
$script:CopilotGraphPaths = [ordered]@{
    Skus            = 'v1.0/subscribedSkus'
    SharePoint      = 'v1.0/admin/sharepoint/settings'
    Groups          = "v1.0/groups?`$filter=groupTypes/any(c:c eq 'Unified')&`$select=id,displayName,visibility,resourceProvisioningOptions&`$expand=owners(`$select=id)"
    GroupSettings   = 'v1.0/groupSettings'
    Authorization   = 'v1.0/policies/authorizationPolicy'
    SiteUsage       = "beta/reports/getSharePointSiteUsageDetail(period='D180')?`$format=application/json"
    ReportSettings  = 'v1.0/admin/reportSettings'
    Labels          = 'v1.0/security/dataSecurityAndGovernance/sensitivityLabels'
    # The optional sharing scan (-ScanSharing). {0} and {1} are filled with ids.
    ScanSites       = 'v1.0/sites/getAllSites?$select=id,webUrl,isPersonalSite'
    ScanDrives      = 'v1.0/sites/{0}/drives?$select=id'
    ScanDelta       = 'v1.0/drives/{0}/root/delta?$select=id,root,shared,deleted'
    ScanPermissions = 'v1.0/drives/{0}/items/{1}/permissions?$select=id,link,grantedToV2,inheritedFrom'
}

# Cmdlets the checks will run through the Get-only wrapper.
$script:CopilotCmdlets = @(
    'Get-SPOTenant', 'Get-SPOSite', 'Get-SPOTenantRestrictedSearchMode'
    'Get-Label', 'Get-LabelPolicy', 'Get-DlpCompliancePolicy'
    'Get-RetentionCompliancePolicy', 'Get-AppRetentionCompliancePolicy'
    'Get-AdminAuditLogConfig'
)

# Built-in IDs published on Microsoft Learn (the same in every tenant).
$script:CopilotIds = @{
    CopilotServicePlan   = 'M365_COPILOT_BUSINESS_CHAT'
    GroupUnifiedTemplate = '62375ab9-6b52-47ed-826b-58e47e0e304b'
    GuestSameAsMember    = 'a0b1b346-4d3e-4e8b-98f8-753987be4970'
    GuestLimited         = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
    GuestRestricted      = '2af84b1e-32c8-42b7-82bc-daa82404023b'
    CopilotDlpLocation   = '470f2276-e011-4e9d-a6ec-20768be3a4b0'
}

function New-CopilotFakeSku {
    # A subscribed SKU. Part numbers are real Microsoft names; ids are made up.
    param([string]$PartNumber, [string[]]$Plans, [int]$Units, [int]$Number = 1)
    @{
        skuId = '00000000-0000-4000-8000-{0:d12}' -f $Number
        skuPartNumber = $PartNumber; capabilityStatus = 'Enabled'; consumedUnits = $Units
        prepaidUnits = @{ enabled = $Units; suspended = 0; warning = 0 }
        servicePlans = @($Plans | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success'; appliesTo = 'User' } })
    }
}

function New-CopilotFakeGroupSet {
    # $Count Microsoft 365 groups: the first $Public are public, the last $Ownerless have no owner,
    # every third one has a team. Returns an array of group hashtables.
    param([string]$Prefix, [int]$Count, [int]$Public, [int]$Ownerless, [string[]]$Names)
    for ($i = 1; $i -le $Count; $i++) {
        $name = if ($Names -and $i -le $Names.Count) { $Names[$i - 1] } else { '{0} group {1:d2}' -f $Prefix, $i }
        @{
            id = '{0}-grp-{1:d2}' -f $Prefix.ToLower(), $i
            displayName = $name
            visibility = if ($i -le $Public) { 'Public' } else { 'Private' }
            resourceProvisioningOptions = if ($i % 3 -eq 0) { @('Team') } else { @() }
            owners = if ($i -gt $Count - $Ownerless) { @() } else { @(@{ '@odata.type' = '#microsoft.graph.user'; id = '{0}-owner-{1:d2}' -f $Prefix.ToLower(), $i }) }
        }
    }
}

function New-CopilotFakeSiteSet {
    # $Count sites for the beta site usage report: the last $Inactive have had no activity for over
    # 180 days (or none at all). Link counts come from $Links, a scriptblock taking the site number.
    param([string]$Domain, [int]$Count, [int]$Inactive, [string[]]$Names, [scriptblock]$Links)
    $now = [datetime]::UtcNow
    for ($i = 1; $i -le $Count; $i++) {
        $name = if ($Names -and $i -le $Names.Count) { $Names[$i - 1] } else { 'Site{0:d2}' -f $i }
        $stale = $i -gt $Count - $Inactive
        $last = if (-not $stale) { $now.AddDays( - ($i % 60)).ToString('yyyy-MM-dd') } elseif ($i % 2) { $now.AddDays(-400).ToString('yyyy-MM-dd') } else { $null }
        $l = & $Links $i
        @{
            reportRefreshDate = $now.AddDays(-2).ToString('yyyy-MM-dd')
            siteId = '{0}-site-{1:d2}' -f $Domain.Split('.')[0], $i
            siteUrl = "https://$($Domain.Split('.')[0]).sharepoint.example/sites/$name"
            isDeleted = $false
            lastActivityDate = $last
            rootWebTemplate = 'Group'
            fileCount = 40 * $i; activeFileCount = if ($stale) { 0 } else { 5 * $i }
            anonymousLinkCount = $l.Anyone; companyLinkCount = $l.Org
            secureLinkForGuestCount = $l.Guest; secureLinkForMemberCount = $l.Member
            reportPeriod = '180'
        }
    }
}

function New-CopilotFakeLabel {
    # A sensitivity label as Graph v1.0 returns it.
    param([string]$Name, [int]$Priority, [string]$AppliesTo = 'email,file', [bool]$Enabled = $true)
    @{
        id = '00000000-0000-4000-8000-{0:d12}' -f (1000 + $Priority)
        name = $Name; displayName = $Name; description = "$Name content"
        isEnabled = $Enabled; isDefault = $false; isAppliable = $true; hasProtection = ($Priority -ge 3)
        applicableTo = $AppliesTo; priority = $Priority; sensitivity = $Priority; isScopedToUser = $false
    }
}

function Add-CopilotFakeScan {
    # Adds the Graph responses the sharing scan reads: getAllSites, each site's drive, its delta
    # (two pages when there are more than four items) and each shared item's permissions. Every
    # item carries a made-up file name the scan must never output. A personal (OneDrive) site is
    # included, to prove the scan leaves it out.
    param([hashtable]$Graph, [string]$Domain, [hashtable[]]$Sites)
    $p = $script:CopilotGraphPaths
    $root = 'https://graph.microsoft.com/'
    $list = [System.Collections.Generic.List[object]]::new()
    $list.Add(@{ id = "$Domain,personal"; webUrl = "https://$($Domain -replace '\..*$')-my.sharepoint.example/personal/someone"; isPersonalSite = $true })
    $n = 0
    foreach ($site in $Sites) {
        $n++
        $siteId = "$Domain,site-$n"; $driveId = "b!$($Domain -replace '\W')-$n"
        $list.Add(@{ id = $siteId; webUrl = "https://$($Domain -replace '\..*$').sharepoint.example/sites/$($site.Name)"; isPersonalSite = $false })
        $Graph[($p.ScanDrives -f $siteId)] = @{ value = @(@{ id = $driveId }) }
        $items = [System.Collections.Generic.List[object]]::new()
        $items.Add(@{ id = 'root'; name = 'root'; root = @{}; shared = @{} })      # empty facet: not shared
        $items.Add(@{ id = 'folder-plain'; name = "Secret-$($site.Name)-plain-folder" })  # inherits: no shared facet
        $i = 0
        foreach ($kind in 'Anyone', 'Org', 'Users', 'Eeeu', 'Everyone') {
            for ($k = 0; $k -lt [int]$site[$kind]; $k++) {
                $i++
                $itemId = "item-$i"
                $items.Add(@{ id = $itemId; name = "Secret-$($site.Name)-$i.docx"; shared = @{ scope = 'users' } })
                $perm = switch ($kind) {
                    'Anyone' { @{ id = 'p1'; link = @{ scope = 'anonymous'; type = 'view'; webUrl = "https://files.example/Secret-$($site.Name)-$i.docx" } } }
                    'Org' { @{ id = 'p1'; link = @{ scope = 'organization'; type = 'edit' } } }
                    'Users' { @{ id = 'p1'; link = @{ scope = 'users'; type = 'view' } } }
                    'Eeeu' { @{ id = 'p1'; grantedToV2 = @{ siteUser = @{ id = '9'; displayName = 'Everyone except external users'; loginName = 'c:0-.f|rolemanager|spo-grid-all-users/00000000-0000-4000-8000-0000000000aa' } } } }
                    'Everyone' { @{ id = 'p1'; grantedToV2 = @{ siteUser = @{ id = '10'; displayName = 'Everyone'; loginName = 'c:0(.s|true' } } } }
                }
                $owners = @{ id = 'p0'; grantedToV2 = @{ siteGroup = @{ id = '3'; displayName = "$($site.Name) Owners" } } }
                $inherited = @{ id = 'p9'; link = @{ scope = 'anonymous' }; inheritedFrom = @{ id = 'root' } }   # counted on its own item, not again here
                $Graph[($p.ScanPermissions -f $driveId, $itemId)] = @{ value = @($owners, $perm, $inherited) }
            }
        }
        $delta = $p.ScanDelta -f $driveId
        if ($items.Count -gt 4) {
            $next = "$root$delta&token=page2"
            $Graph[$delta] = @{ value = @($items[0..3]); '@odata.nextLink' = $next }
            $Graph["$delta&token=page2"] = @{ value = @($items[4..($items.Count - 1)]); '@odata.deltaLink' = "$root$delta&token=done" }
        }
        else { $Graph[$delta] = @{ value = @($items); '@odata.deltaLink' = "$root$delta&token=done" } }
    }
    $Graph[$p.ScanSites] = @{ value = $list.ToArray() }
}

$script:CopilotScanSites = @{
    # Per site: how many items have each kind of sharing. Counts are made up.
    LockedDown    = @(
        @{ Name = 'Finance'; Users = 2 }, @{ Name = 'HR'; Users = 1 }, @{ Name = 'Board' }, @{ Name = 'Projects'; Users = 3; Org = 1 }
    )
    TypicalSchool = @(
        @{ Name = 'Staffroom'; Org = 6; Eeeu = 1 }, @{ Name = 'Exams'; Anyone = 2; Org = 3 }, @{ Name = 'Pupils'; Users = 4 }
        @{ Name = 'SEN'; Users = 2; Org = 1 }, @{ Name = 'Sport'; Anyone = 5 }, @{ Name = 'Governors'; Everyone = 1; Org = 1 }
        @{ Name = 'Trips'; Org = 2 }, @{ Name = 'Archive' }
    )
    WideOpen      = @(1..25 | ForEach-Object { @{ Name = 'Team{0:d2}' -f $_; Anyone = $_ % 4; Org = $_ % 3; Users = 1; Eeeu = [int]($_ % 5 -eq 0); Everyone = [int]($_ -eq 7) } })
}

function New-CopilotFakeTenant {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('LockedDown', 'TypicalSchool', 'WideOpen')][string]$Tenant)

    $p = $script:CopilotGraphPaths
    $ids = $script:CopilotIds

    switch ($Tenant) {
        'LockedDown' {
            $domain = 'fabrikam.example'
            $graph = @{
                $p.Skus = @{ value = @(
                        New-CopilotFakeSku -PartNumber 'SPE_E5' -Plans 'EXCHANGE_S_ENTERPRISE', 'SHAREPOINTENTERPRISE', 'MIP_S_CLP1', 'MIP_S_CLP2', 'AAD_PREMIUM', 'RMS_S_PREMIUM' -Units 300
                        New-CopilotFakeSku -PartNumber 'Microsoft_365_Copilot' -Plans $ids.CopilotServicePlan, 'GRAPH_CONNECTORS_COPILOT' -Units 50 -Number 2
                    ) }
                $p.SharePoint = @{ sharingCapability = 'existingExternalUserSharingOnly'; sharingDomainRestrictionMode = 'allowList'; sharingAllowedDomainList = @('partner.example'); isResharingByExternalUsersEnabled = $false }
                $p.Groups = @{ value = @(New-CopilotFakeGroupSet -Prefix 'Fab' -Count 40 -Public 0 -Ownerless 0) }
                $p.GroupSettings = @{ value = @(@{ id = 'fab-setting-1'; displayName = 'Group.Unified'; templateId = $ids.GroupUnifiedTemplate; values = @(
                                @{ name = 'EnableMIPLabels'; value = 'True' }, @{ name = 'AllowGuestsToAccessGroups'; value = 'True' }
                                @{ name = 'AllowToAddGuests'; value = 'False' }, @{ name = 'AllowGuestsToBeGroupOwner'; value = 'False' }
                            ) }) }
                $p.Authorization = @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = $ids.GuestRestricted }
                $p.SiteUsage = @{ value = @(New-CopilotFakeSiteSet -Domain $domain -Count 30 -Inactive 1 -Names 'Finance', 'HR', 'Board' -Links { param($n) @{ Anyone = 0; Org = 0; Guest = [int]($n -eq 2); Member = 3 } }) }
                $p.ReportSettings = @{ displayConcealedNames = $true }
                $p.Labels = @{ value = @(
                        New-CopilotFakeLabel 'Public' 0
                        New-CopilotFakeLabel 'General' 1
                        New-CopilotFakeLabel 'Confidential' 2
                        New-CopilotFakeLabel 'Highly Confidential' 3
                        New-CopilotFakeLabel 'Private team' 4 -AppliesTo 'site,unifiedGroup'
                    ) }
            }
            $cmdlets = @{
                'Get-SPOTenant' = [pscustomobject]@{ SharingCapability = 'ExistingExternalUserSharingOnly'; OneDriveSharingCapability = 'Disabled'; DefaultSharingLinkType = 'Direct'; DefaultLinkPermission = 'View'; RequireAnonymousLinksExpireInDays = 0 }
                'Get-SPOSite' = @(1..30 | ForEach-Object { [pscustomobject]@{ Url = "https://fabrikam.sharepoint.example/sites/Site$_"; RestrictContentOrgWideSearch = ($_ -le 3) } })
                'Get-SPOTenantRestrictedSearchMode' = [pscustomobject]@{ Mode = 'Disabled' }   # assumed shape: Learn gives the values, not the object
                'Get-Label' = @(
                    foreach ($n in 'Public', 'General', 'Confidential', 'Highly Confidential') { [pscustomobject]@{ Name = $n; DisplayName = $n; ContentType = 'File, Email'; Disabled = $false } }
                    [pscustomobject]@{ Name = 'Private team'; DisplayName = 'Private team'; ContentType = 'Site, UnifiedGroup'; Disabled = $false }
                )
                'Get-LabelPolicy' = @([pscustomobject]@{ Name = 'All staff labels'; Mode = 'Enforce'; Enabled = $true; DistributionStatus = 'Success'; ExchangeLocation = @('All'); Labels = @('Public', 'General', 'Confidential', 'Highly Confidential', 'Private team') })
                'Get-DlpCompliancePolicy' = @(   # Mode values from Learn; Workload/EnforcementPlanes/Locations are assumed shape
                    [pscustomobject]@{ Name = 'UK financial data'; Mode = 'Enable'; Enabled = $true; Workload = 'Exchange, SharePoint, OneDriveForBusiness, Teams'; EnforcementPlanes = @(); Locations = '' }
                    [pscustomobject]@{ Name = 'Copilot: labelled content'; Mode = 'Enable'; Enabled = $true; Workload = 'Applications'; EnforcementPlanes = @('CopilotExperiences'); Locations = "[{`"Workload`":`"Applications`",`"Location`":`"$($ids.CopilotDlpLocation)`",`"Inclusions`":[{`"Type`":`"Tenant`",`"Identity`":`"All`"}]}]" }
                )
                'Get-RetentionCompliancePolicy' = @([pscustomobject]@{ Name = 'Keep 7 years'; Enabled = $true; Mode = 'Enforce'; DistributionStatus = 'Success'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsChatLocation = @() })
                'Get-AppRetentionCompliancePolicy' = @([pscustomobject]@{ Name = 'Copilot interactions 1 year'; Enabled = $true; Mode = 'Enforce'; DistributionStatus = 'Success'; Applications = @('User:M365Copilot') })
                'Get-AdminAuditLogConfig' = [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $true }
            }
            $description = 'Fabrikam: Copilot for 50 staff, E5, sharing tight, labels and Copilot DLP enforced, 3 sites restricted from Copilot.'
        }

        'TypicalSchool' {
            $domain = 'tailspin-school.example'
            # 25 groups over two pages: 3 public (12%), 2 ownerless.
            $groups = @(New-CopilotFakeGroupSet -Prefix 'Tsp' -Count 25 -Public 3 -Ownerless 2 -Names 'Whole school staff', 'Sixth form', 'Governors')
            $page2 = "$($p.Groups)&`$skiptoken=page2"
            $graph = @{
                $p.Skus = @{ value = @(
                        New-CopilotFakeSku -PartNumber 'M365EDU_A3_FACULTY' -Plans 'EXCHANGE_S_ENTERPRISE', 'SHAREPOINTENTERPRISE_EDU', 'MIP_S_CLP1', 'AAD_PREMIUM', 'RMS_S_PREMIUM' -Units 180
                        New-CopilotFakeSku -PartNumber 'M365EDU_A3_STUUSEBNFT' -Plans 'EXCHANGE_S_ENTERPRISE', 'SHAREPOINTENTERPRISE_EDU' -Units 1200 -Number 2
                    ) }
                $p.SharePoint = @{ sharingCapability = 'externalUserAndGuestSharing'; sharingDomainRestrictionMode = 'none'; isResharingByExternalUsersEnabled = $true }
                $p.Groups = @{ value = $groups[0..14]; '@odata.nextLink' = "https://graph.microsoft.com/$page2" }
                $page2 = @{ value = $groups[15..24] }   # key is the next-page URL
                $p.GroupSettings = @{ value = @(@{ id = 'tsp-setting-1'; displayName = 'Group.Unified'; templateId = $ids.GroupUnifiedTemplate; values = @(
                                @{ name = 'EnableMIPLabels'; value = 'False' }, @{ name = 'AllowGuestsToAccessGroups'; value = 'True' }
                                @{ name = 'AllowToAddGuests'; value = 'True' }
                            ) }) }
                $p.Authorization = @{ allowInvitesFrom = 'adminsGuestInvitersAndAllMembers'; guestUserRoleId = $ids.GuestLimited }
                $p.SiteUsage = @{ value = @(New-CopilotFakeSiteSet -Domain $domain -Count 40 -Inactive 9 -Names 'Staff', 'Safeguarding', 'Exams', 'Science' -Links { param($n) @{ Anyone = ($n % 4); Org = 2 * $n; Guest = ($n % 3); Member = 4 } }) }
                $p.ReportSettings = @{ displayConcealedNames = $false }
                $p.Labels = @{ value = @(
                        New-CopilotFakeLabel 'General' 1
                        New-CopilotFakeLabel 'Confidential' 2
                        New-CopilotFakeLabel 'Pupil data' 3
                    ) }
            }
            $cmdlets = @{
                'Get-SPOTenant' = [pscustomobject]@{ SharingCapability = 'ExternalUserAndGuestSharing'; OneDriveSharingCapability = 'ExternalUserAndGuestSharing'; DefaultSharingLinkType = 'Internal'; DefaultLinkPermission = 'View'; RequireAnonymousLinksExpireInDays = 30 }
                'Get-SPOSite' = @(1..40 | ForEach-Object { [pscustomobject]@{ Url = "https://tailspin-school.sharepoint.example/sites/Site$_"; RestrictContentOrgWideSearch = $false } })
                'Get-SPOTenantRestrictedSearchMode' = [pscustomobject]@{ Mode = 'Disabled' }   # assumed shape
                'Get-Label' = @(foreach ($n in 'General', 'Confidential', 'Pupil data') { [pscustomobject]@{ Name = $n; DisplayName = $n; ContentType = 'File, Email'; Disabled = $false } })
                'Get-LabelPolicy' = @([pscustomobject]@{ Name = 'Staff labels'; Mode = 'Enforce'; Enabled = $true; DistributionStatus = 'Success'; ExchangeLocation = @('all-staff@tailspin-school.example'); Labels = @('General', 'Confidential', 'Pupil data') })
                'Get-DlpCompliancePolicy' = @([pscustomobject]@{ Name = 'Pupil personal data'; Mode = 'TestWithNotifications'; Enabled = $true; Workload = 'Exchange, SharePoint, OneDriveForBusiness'; EnforcementPlanes = @(); Locations = '' })
                'Get-RetentionCompliancePolicy' = @(   # legacy "Teams chats and Copilot interactions" policy
                    [pscustomobject]@{ Name = 'Teams chats 2 years'; Enabled = $true; Mode = 'Enforce'; DistributionStatus = 'Success'; ExchangeLocation = @(); SharePointLocation = @(); OneDriveLocation = @(); TeamsChatLocation = @('All') }
                )
                'Get-AppRetentionCompliancePolicy' = @()
                'Get-AdminAuditLogConfig' = [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $true }
            }
            $description = 'Tailspin School: A3 for staff and pupils, no Copilot. Anyone links with a 30-day expiry, labels for staff only, DLP in test mode.'
        }

        'WideOpen' {
            $domain = 'adatum.example'
            $graph = @{
                $p.Skus = @{ value = @(
                        New-CopilotFakeSku -PartNumber 'SPB' -Plans 'EXCHANGE_S_STANDARD', 'SHAREPOINTSTANDARD', 'AAD_PREMIUM', 'RMS_S_PREMIUM', 'BPOS_S_DlpAddOn' -Units 60
                        New-CopilotFakeSku -PartNumber 'Microsoft_365_Copilot' -Plans $ids.CopilotServicePlan -Units 60 -Number 2
                    ) }
                $p.SharePoint = @{ sharingCapability = 'externalUserAndGuestSharing'; sharingDomainRestrictionMode = 'none'; isResharingByExternalUsersEnabled = $true }
                $p.Groups = @{ value = @(New-CopilotFakeGroupSet -Prefix 'Adt' -Count 20 -Public 15 -Ownerless 6 -Names 'Everyone', 'Directors', 'Payroll') }
                $p.GroupSettings = @{ value = @() }   # never configured: Microsoft's defaults apply
                $p.Authorization = @{ allowInvitesFrom = 'everyone'; guestUserRoleId = $ids.GuestSameAsMember }
                $p.SiteUsage = @{ value = @(New-CopilotFakeSiteSet -Domain $domain -Count 20 -Inactive 14 -Names 'Directors', 'Payroll', 'Sales' -Links { param($n) @{ Anyone = 10 * $n; Org = 25; Guest = 6; Member = 1 } }) }
                $p.ReportSettings = @{ displayConcealedNames = $true }
                $p.Labels = @{ value = @() }
            }
            $cmdlets = @{
                'Get-SPOTenant' = [pscustomobject]@{ SharingCapability = 'ExternalUserAndGuestSharing'; OneDriveSharingCapability = 'ExternalUserAndGuestSharing'; DefaultSharingLinkType = 'AnonymousAccess'; DefaultLinkPermission = 'Edit'; RequireAnonymousLinksExpireInDays = 0 }
                'Get-SPOSite' = @(1..20 | ForEach-Object { [pscustomobject]@{ Url = "https://adatum.sharepoint.example/sites/Site$_"; RestrictContentOrgWideSearch = $false } })
                'Get-SPOTenantRestrictedSearchMode' = [pscustomobject]@{ Mode = 'Enabled' }   # assumed shape; turned on before the retirement
                'Get-Label' = @()
                'Get-LabelPolicy' = @()
                'Get-DlpCompliancePolicy' = @()
                'Get-RetentionCompliancePolicy' = @()
                'Get-AppRetentionCompliancePolicy' = @()
                'Get-AdminAuditLogConfig' = [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $false }
            }
            $description = 'Adatum: Business Premium plus Copilot for everyone, Anyone links that never expire, most groups public, no labels, DLP, retention or audit.'
        }
    }

    Add-CopilotFakeScan -Graph $graph -Domain $domain -Sites $script:CopilotScanSites[$Tenant]
    @{ Name = $Tenant; Domain = $domain; Description = $description; Graph = $graph; Cmdlets = $cmdlets }
}

function Use-CopilotFakeTenant {
    # Mocks Graph and the PowerShell cmdlets with $Tenant (from New-CopilotFakeTenant, perhaps changed).
    # Call inside It/BeforeAll. An unknown URL fails as Graph would, with a 404; a cmdlet missing from
    # $Tenant.Cmdlets fails as PowerShell would when its module isn't loaded. -NotConnected leaves
    # those services (SharePoint, Purview, ExchangeOnline) unconnected.
    param([Parameter(Mandatory)][hashtable]$Tenant, [string[]]$NotConnected = @())
    $script:CopilotFake = $Tenant
    & (Get-Module TenantAssessment) {
        param($Off)
        foreach ($k in @($script:Connected.Keys)) { $script:Connected[$k] = $k -notin $Off }
        $script:ConnectionNote = @{}
    } $NotConnected
    Mock -ModuleName TenantAssessment Invoke-TACmdletCore {
        if ($script:CopilotFake.Cmdlets.ContainsKey($Name)) { return $script:CopilotFake.Cmdlets[$Name] }
        throw [System.Management.Automation.CommandNotFoundException]::new("The term '$Command' is not recognized as a name of a cmdlet.")
    }
    Mock -ModuleName TenantAssessment Invoke-TAGraph {
        $path = $Uri -replace '^https://graph\.microsoft\.com/', ''
        if ($script:CopilotFake.Graph.ContainsKey($path)) { return $script:CopilotFake.Graph[$path] }
        throw "Response status code does not indicate success: 404 (NotFound). $path"
    }
}
