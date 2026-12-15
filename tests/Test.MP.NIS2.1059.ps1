function Test-MtNis2AdminWorkstationHardened {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 6.7.2(e), 11.4.2(a) and 11.4.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 6.7.2(e), 11.4.2(a) and 11.4.2(b) ask the relevant entities to not use systems used for administration of
    the security policy implementation for other purposes (6.7.2(e)), only use system administration systems for
    system administration purposes, and not for any other operations (11.4.2(a)) and separate logically such systems
    from application software not used for system administrative purposes (11.4.2(b)). The test reads the Windows
    devices of the group in Nis2.AdminWorkstationGroupId, nested groups included, leaving out, as MP.NIS2.1047 does,
    a device object without a device ID, and the configuration policies of Microsoft Intune, those of the settings
    catalog, endpoint security and security baselines, with their assignments. A policy reaches a workstation when
    it is assigned to all devices or to a group the workstation belongs to, nested groups included, and no exclusion
    names one of its groups. For each workstation the test then reads three settings among the policies that reach
    it: App Control for Business enforced, by built-in controls with audit mode off or by an uploaded policy without
    the Audit Mode option (an uploaded policy with an Allow rule on every file, FileName="*", asks for
    investigation); Windows Firewall on for the domain, private and public networks; and network protection of
    Microsoft Defender in block mode. It fails when a workstation is not enrolled in Intune, or when one of the
    three is missing, in audit mode, turned off or, for the firewall and network protection, set to opposite values
    by two policies; several App Control for Business policies all apply, so they are not compared. It asks for
    investigation when the only obstacle is an assignment filter, which the test does not evaluate, a setting it
    cannot read, or a profile of an older type, such as an Endpoint protection or a custom profile, assigned to that
    workstation, which it does not read. It passes otherwise. Assignments to all users and to groups of users are
    not counted: the test cannot tell who signs in on a workstation. It reads what Intune assigns, not what each
    workstation reports. The configuration policies, their settings and the profiles of older types are read through
    Microsoft Graph beta. On the administration workstations that the entity designates, Intune assigns a policy
    that lets only allowed applications run, keeps the firewall on for every network and blocks connections to
    dangerous sites. Whether the workstations apply them, which applications the App Control policy allows, the
    firewall rules, web content filtering in Microsoft Defender for Endpoint, and devices other than Windows are not
    read. The points ask that administration systems serve administration only and be separated logically from other
    application software. Application control limits what runs on the workstation, and the firewall and network
    protection limit what it reaches: reading these three settings as that use and that separation is ours, and they
    do not show which applications and sites the entity considers needed for administration.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1059',
        Title = 'Microsoft Intune configures application control, the firewall and network protection on every administration workstation the entity designates (6.7.2(e), 11.4.2(a), 11.4.2(b))',
        Product = 'intune',
        Feature = 'endpoint-security',
        Area = 'devices',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'High',
        ImplementationCost = 'High',
        Mitre = ('T1204.002', 'T1562.004', 'T1189'),
        Control = ('eu-2024-2690:6.7.2(e)', 'eu-2024-2690:11.4.2(a)', 'eu-2024-2690:11.4.2(b)'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Object ID of the Microsoft Entra group whose device members are the entity's administration workstations.
        [MaesterParameter(Setting = 'Nis2.AdminWorkstationGroupId', Kind = 'Entra.Group')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $AdminWorkstationGroupId
    )

    if (-not $PSBoundParameters.ContainsKey('AdminWorkstationGroupId')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AdminWorkstationGroupId is not set. Declare the object ID of the Microsoft Entra group whose device members are your administration workstations in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AdminWorkstationGroupId": "00000000-0000-0000-0000-000000000000" } }` with the object ID of your group. The test cannot guess which devices are administration workstations.'
        return $null
    }

    try {
        # The devices of the group, nested groups included. A group that is not found, or that has no Windows device,
        # is a reason to skip: the profiles that the test reads apply to Windows.
        try {
            $devices = @(Invoke-MtGraphRequest -RelativeUri "groups/$AdminWorkstationGroupId/transitiveMembers/microsoft.graph.device" -Select 'id', 'deviceId', 'displayName', 'operatingSystem' -QueryParameters @{ '$count' = 'true' })
        } catch {
            $status = $null
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            if ($status -eq 404 -or [string]$_ -match 'Request_ResourceNotFound|does not exist') {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No group of this tenant has the object ID $AdminWorkstationGroupId, declared in Nis2.AdminWorkstationGroupId."
                return $null
            }
            throw
        }
        # As in MP.NIS2.1047: a device object without a device ID, or with an empty one, cannot be matched with Intune.
        $devices = @($devices | Where-Object { $_.id -and [string]$_.deviceId -and [string]$_.deviceId -ne [guid]::Empty.ToString() })
        if ($devices.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No readable device in the group in Nis2.AdminWorkstationGroupId: check the ID and Device.Read.All.'
            return $null
        }
        $windows = @($devices | Where-Object { [string]$_.operatingSystem -match '^Windows' })
        $otherCount = $devices.Count - $windows.Count
        if ($windows.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The group in Nis2.AdminWorkstationGroupId has no Windows device: the settings that the test reads apply to Windows.'
            return $null
        }

        # The configuration policies that have at least one assignment, and the settings the test reads in each,
        # nested settings included.
        $appControl = 'device_vendor_msft_policy_config_applicationcontrolv2_buildoptions'
        $auditMode = 'device_vendor_msft_policy_config_applicationcontrolv2_auditmode'
        $policyXml = 'device_vendor_msft_policy_config_applicationcontrolv2_policy'
        $firewall = @{ Domain = 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall'; Private = 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall'; Public = 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall' }
        $network = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'
        $policies = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/configurationPolicies' -ApiVersion beta -Select 'id', 'name' -QueryParameters @{ '$expand' = 'assignments' })) {
            if (@($p.assignments).Count -eq 0) { continue }
            $values = @{}
            $stack = [System.Collections.Generic.Stack[object]]::new()
            foreach ($s in @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/configurationPolicies('$($p.id)')/settings" -ApiVersion beta)) { $stack.Push($s.settingInstance) }
            while ($stack.Count -gt 0) {
                $i = $stack.Pop()
                if ($null -eq $i) { continue }
                if ($i.choiceSettingValue) {
                    $values[[string]$i.settingDefinitionId] = [string]$i.choiceSettingValue.value
                    foreach ($c in @($i.choiceSettingValue.children)) { $stack.Push($c) }
                }
                if ($i.simpleSettingValue) { $values[[string]$i.settingDefinitionId] = [string]$i.simpleSettingValue.value }
                foreach ($g in @($i.groupSettingCollectionValue)) { foreach ($c in @($g.children)) { $stack.Push($c) } }
                if ($i.groupSettingValue) { foreach ($c in @($i.groupSettingValue.children)) { $stack.Push($c) } }
            }
            # App Control for Business: On when enforced, Audit in audit mode, Unknown when the mode cannot be read.
            $app = $null
            if ($values.ContainsKey($appControl)) {
                $build = $values[$appControl]
                if ($build -like '*_built_in_controls_selected') {
                    $app = if ([string]$values[$auditMode] -like '*_disabled') { 'On' } elseif ([string]$values[$auditMode] -like '*_enabled') { 'Audit' } else { 'Unknown' }
                } elseif ($build -like '*_upload_xml_selected') {
                    $xml = [string]$values[$policyXml]
                    if ($xml -and $xml.TrimStart() -notlike '<*') {
                        try { $xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($xml)) } catch { $xml = '' }
                    }
                    # The policy is read as XML: an Allow rule on every file (FileName *) lets any application run and needs a check,
                    # and a policy that cannot be read as XML needs one too.
                    $doc = $null
                    if ($xml) { try { $doc = [xml]($xml.TrimStart([char]0xFEFF)) } catch { $doc = $null } }
                    $app = if (-not $doc) { 'Unknown' } else {
                        $opts = @($doc.SelectNodes("//*[local-name()='Rule']/*[local-name()='Option']") | ForEach-Object { ([string]$_.InnerText).Trim() })
                        $allowAll = @($doc.SelectNodes("//*[local-name()='Allow']") | Where-Object { ([string]$_.GetAttribute('FileName')).Trim() -eq '*' }).Count -gt 0
                        if ($opts -contains 'Enabled:Audit Mode') { 'Audit' } elseif ($allowAll) { 'Unknown' } else { 'On' }
                    }
                } else { $app = 'Unknown' }
            }
            $fw = @{}
            foreach ($k in $firewall.Keys) {
                if ($values.ContainsKey($firewall[$k])) { $fw[$k] = if ($values[$firewall[$k]] -like '*_true') { 'On' } else { 'Off' } }
            }
            $np = $null
            if ($values.ContainsKey($network)) { $np = switch -Wildcard ($values[$network]) { '*_1' { 'On' } '*_2' { 'Audit' } default { 'Off' } } }
            if ($null -eq $app -and $fw.Count -eq 0 -and $null -eq $np) { continue }
            $policies.Add([pscustomobject]@{ Name = [string]$p.name; Assignments = @($p.assignments); App = $app; Firewall = $fw; Network = $np })
        }

        # Profiles of older types that the test does not read: an Endpoint protection or custom profile may carry
        # these settings, so a missing one becomes a reason to investigate rather than a fail.
        # Only those assigned to a workstation count, per workstation, below.
        $olderAll = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -ApiVersion beta -QueryParameters @{ '$expand' = 'assignments' } | Where-Object { $_.'@odata.type' -in '#microsoft.graph.windows10EndpointProtectionConfiguration', '#microsoft.graph.windows10CustomConfiguration' })
        $olderSeen = @{}

        $rows = foreach ($d in $windows) {
            $enrolled = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/managedDevices' -Filter "azureADDeviceId eq '$($d.deviceId)'" -Select 'id' -DisableCache).Count -gt 0
            $groups = @(Invoke-MtGraphRequest -RelativeUri "devices/$($d.id)/transitiveMemberOf/microsoft.graph.group" -Select 'id' | ForEach-Object { [string]$_.id })
            $reach = @(); $filtered = @()
            foreach ($p in $policies) {
                $targets = @($p.Assignments | ForEach-Object { $_.target })
                $excluded = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' -and [string]$_.groupId -in $groups }).Count -gt 0
                $hits = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.allDevicesAssignmentTarget' -or ($_.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget' -and [string]$_.groupId -in $groups) })
                if ($excluded -or $hits.Count -eq 0) { continue }
                if (@($hits | Where-Object { [string]$_.deviceAndAppManagementAssignmentFilterType -notin '', 'none' }).Count -eq $hits.Count) { $filtered += $p } else { $reach += $p }
            }
            # Profiles of an older type assigned to this workstation, exclusions applied.
            $olderHere = @($olderAll | Where-Object {
                    $t = @($_.assignments | ForEach-Object { $_.target })
                    (@($t | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' -and [string]$_.groupId -in $groups }).Count -eq 0) -and
                    (@($t | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.allDevicesAssignmentTarget' -or ($_.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget' -and [string]$_.groupId -in $groups) }).Count -gt 0)
                })
            foreach ($o in $olderHere) { $olderSeen[[string]$o.id] = $true }
            $older = $olderHere.Count -gt 0
            # One state per setting: Yes, No (with the reason) or Check (the test cannot decide).
            $appStates = @($reach | Where-Object App | ForEach-Object App)
            $app = if ($appStates -contains 'On') { 'Yes' } elseif ($appStates -contains 'Unknown' -or @($filtered | Where-Object App).Count -gt 0) { 'Check' } elseif ($appStates -contains 'Audit') { 'No: audit mode' } elseif ($older) { 'Check' } else { 'No: missing' }
            $fwParts = foreach ($k in 'Domain', 'Private', 'Public') {
                $v = @($reach | ForEach-Object { $_.Firewall[$k] } | Where-Object { $_ } | Sort-Object -Unique)
                if ($v.Count -gt 1) { "$k conflict" } elseif ($v -contains 'Off') { "$k off" } elseif ($v.Count -eq 0) { if (@($filtered | Where-Object { $_.Firewall[$k] }).Count -gt 0 -or $older) { "$k check" } else { "$k missing" } }
            }
            $fwState = if (-not $fwParts) { 'Yes' } elseif (@($fwParts | Where-Object { $_ -notlike '* check' }).Count -eq 0) { 'Check' } else { 'No: ' + ($fwParts -join ', ').ToLower() }
            $npStates = @($reach | Where-Object Network | ForEach-Object Network | Sort-Object -Unique)
            $np = if ($npStates.Count -gt 1) { 'No: conflict' } elseif ($npStates -contains 'On') { 'Yes' } elseif ($npStates -contains 'Audit') { 'No: audit mode' } elseif ($npStates -contains 'Off') { 'No: off' } elseif (@($filtered | Where-Object Network).Count -gt 0 -or $older) { 'Check' } else { 'No: missing' }
            if (-not $enrolled) { $app = 'No: not enrolled'; $fwState = 'No: not enrolled'; $np = 'No: not enrolled' }
            [pscustomobject]@{ Name = [string]$d.displayName; Enrolled = $enrolled; App = $app; Firewall = $fwState; Network = $np }
        }
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the group, its devices or the Intune configuration was refused: the test needs GroupMember.Read.All, Device.Read.All, DeviceManagementConfiguration.Read.All and DeviceManagementManagedDevices.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $lead = "A pass supports points 6.7.2(e), 11.4.2(a) and 11.4.2(b) for the Windows administration workstations in the group: Intune assigns each of them App Control for Business in enforced mode, Windows Firewall on for every network and network protection in block mode. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read."
    $rows = @($rows)
    $table = "| Workstation | Enrolled in Intune | App Control enforced | Firewall on, all networks | Network protection, block mode |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { -(@($_.App, $_.Firewall, $_.Network) -like 'No*').Count } | Select-Object -First 50)) {
        $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $(if ($r.Enrolled) { 'Yes' } else { 'No' }) | $($r.App) | $($r.Firewall) | $($r.Network) |`n"
    }
    $count = Format-MtNis2Count -Count $rows.Count -Singular 'Windows administration workstation' -Plural 'Windows administration workstations'
    $notes = @(
        if ($otherCount -gt 0) { "$otherCount device$(if ($otherCount -gt 1) { 's' }) of the group that $(if ($otherCount -gt 1) { 'do' } else { 'does' }) not run Windows $(if ($otherCount -gt 1) { 'are' } else { 'is' }) not read." }
        if ($olderSeen.Count -gt 0) { "$($olderSeen.Count) Endpoint protection or custom profile$(if ($olderSeen.Count -gt 1) { 's are' } else { ' is' }) assigned to these workstations, which the test does not read." }
    )
    $noteText = if ($notes) { ' ' + ($notes -join ' ') } else { '' }
    $failed = @($rows | Where-Object { @($_.App, $_.Firewall, $_.Network) -like 'No*' })
    $open = @($rows | Where-Object { @($_.App, $_.Firewall, $_.Network) -contains 'Check' })
    if ($failed.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nOf the $count, $($failed.Count) $(if ($failed.Count -eq 1) { 'lacks' } else { 'lack' }) at least one of the three settings.$noteText The table shows 50 workstations at most.`n`n$table"
        return $false
    }
    if ($open.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nOf the $count, $($open.Count) $(if ($open.Count -eq 1) { 'needs' } else { 'need' }) a check (Check below): an assignment filter, a setting the test cannot read or a profile of an older type stands in the way.$noteText`n`n$table" -Investigate
        return $null
    }
    $all = if ($rows.Count -eq 1) { "The $count is" } else { "All $count are" }
    Add-MtTestResultDetail -Result "$lead`n`n$all reached by the three settings.$noteText`n`n$table"
    return $true
}
