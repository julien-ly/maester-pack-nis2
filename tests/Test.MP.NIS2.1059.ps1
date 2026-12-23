function Test-MtNis2AdminWorkstationHardened {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 6.7.2(e), 11.4.2(a) and 11.4.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 6.7.2(e) and 11.4.2(a) and (b) concern the exclusive use and separation of administration systems.
    For Windows workstations in Nis2.AdminWorkstationGroupId, the test checks the Intune assignments this
    connection can read. It requires enrolment, enforced App Control, the firewall on for all three profiles and
    network protection in block mode. It asks for investigation when assignment filters, user targeting, co-
    management or an unreadable policy prevent a decision. It does not measure actual use or deployment.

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
            if ((Get-MtNis2HttpStatus -ErrorRecord $_) -eq 404) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No group of this tenant has the object ID $AdminWorkstationGroupId, declared in Nis2.AdminWorkstationGroupId."
                return $null
            }
            throw
        }
        # An unmatched device can be a Windows workstation. Keep it in the table for review.
        $empty = [guid]::Empty.ToString()
        $unmatched = @($devices | Where-Object { -not ($_.id -and [string]$_.deviceId -and [string]$_.deviceId -ne $empty) -and (-not [string]$_.operatingSystem -or [string]$_.operatingSystem -match '^Windows') })
        $devices = @($devices | Where-Object { $_.id -and [string]$_.deviceId -and [string]$_.deviceId -ne $empty })
        if ($devices.Count -eq 0 -and $unmatched.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No readable device in the group in Nis2.AdminWorkstationGroupId: check the ID and Device.Read.All.'
            return $null
        }
        $noOs = @($devices | Where-Object { -not [string]$_.operatingSystem })
        $windows = @($devices | Where-Object { [string]$_.operatingSystem -match '^Windows' })
        $otherCount = $devices.Count - $windows.Count - $noOs.Count
        if ($windows.Count -eq 0 -and $unmatched.Count -eq 0 -and $noOs.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The group in Nis2.AdminWorkstationGroupId has no Windows device: the settings that the test reads apply to Windows.'
            return $null
        }

        # The configuration policies that have at least one assignment, and the settings the test reads in each,
        # nested settings included.
        $appControl = 'device_vendor_msft_policy_config_applicationcontrolv2_buildoptions'
        $auditMode = 'device_vendor_msft_policy_config_applicationcontrolv2_auditmode'
        $policyXml = 'device_vendor_msft_policy_config_applicationcontrolv2_xmlupload'
        $firewall = @{ Domain = 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall'; Private = 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall'; Public = 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall' }
        $network = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'
        $policies = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/configurationPolicies' -ApiVersion beta -Select 'id', 'name' -QueryParameters @{ '$expand' = 'assignments' })) {
            if (@($p.assignments).Count -eq 0) { continue }
            $unknownApp = $false
            $values = @{}
            $stack = [System.Collections.Generic.Stack[object]]::new()
            foreach ($s in @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/configurationPolicies('$($p.id)')/settings" -ApiVersion beta)) { $stack.Push($s.settingInstance) }
            while ($stack.Count -gt 0) {
                $i = $stack.Pop()
                if ($null -eq $i) { continue }
                # The previous template prefix is absent from Learn. It does not establish enforcement.
                if ([string]$i.settingDefinitionId -match 'applicationcontrol_policies_') { $unknownApp = $true }
                if ([string]$i.settingDefinitionId -match 'applicationcontrolv2_' -and $i.settingDefinitionId -notin $appControl, $auditMode, $policyXml,
                    'device_vendor_msft_policy_config_applicationcontrolv2_trustappsfrommanagedinstaller',
                    'device_vendor_msft_policy_config_applicationcontrolv2_trustappswithgoodreputation') { $unknownApp = $true }
                if ($i.choiceSettingValue) {
                    $values[[string]$i.settingDefinitionId] = [string]$i.choiceSettingValue.value
                    foreach ($c in @($i.choiceSettingValue.children)) { $stack.Push($c) }
                }
                if ($i.simpleSettingValue) { $values[[string]$i.settingDefinitionId] = [string]$i.simpleSettingValue.value }
                foreach ($g in @($i.groupSettingCollectionValue)) { foreach ($c in @($g.children)) { $stack.Push($c) } }
                if ($i.groupSettingValue) { foreach ($c in @($i.groupSettingValue.children)) { $stack.Push($c) } }
            }
            $app = $null
            $appKind = $null
            if ($values.ContainsKey($appControl)) {
                $build = $values[$appControl]
                if ($build -like '*_built_in_controls_selected') {
                    $appKind = 'BuiltIn'
                    $app = if ([string]$values[$auditMode] -like '*_disabled') { 'On' } elseif ([string]$values[$auditMode] -like '*_enabled') { 'Audit' } else { 'Unknown' }
                } elseif ($build -like '*_upload_xml_selected') {
                    $appKind = 'Xml'
                    $xml = [string]$values[$policyXml]
                    if ($xml -and $xml.TrimStart() -notlike '<*') {
                        try { $xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($xml)) } catch { $xml = '' }
                    }
                    $doc = $null
                    if ($xml) { try { $doc = [xml]($xml.TrimStart([char]0xFEFF)) } catch { $doc = $null } }
                    if (-not $doc -or $doc.DocumentElement.LocalName -ne 'SiPolicy') {
                        $app = 'Unknown'
                    } elseif ($doc.DocumentElement.GetAttribute('PolicyType') -like 'Supplemental*') {
                        # A supplement extends a base and cannot enforce a policy on its own.
                        $appKind = 'Supplemental'
                    } else {
                        $opts = @($doc.SelectNodes("//*[local-name()='Rule']/*[local-name()='Option']") | ForEach-Object { ([string]$_.InnerText).Trim() })
                        $allowAll = @($doc.SelectNodes("//*[local-name()='Allow']") | Where-Object {
                                $_.GetAttribute('FileName').Trim() -eq '*' -or $_.GetAttribute('FilePath').Trim() -eq '*'
                            }).Count -gt 0
                        $app = if ($allowAll -or $opts -notcontains 'Enabled:UMCI') { 'Limited' }
                        elseif ($opts -contains 'Enabled:Audit Mode') { 'Audit' } else { 'On' }
                    }
                } else { $app = 'Unknown' }
            }
            if ($unknownApp) { $app = 'Unknown' }
            $fw = @{}
            foreach ($k in $firewall.Keys) {
                if ($values.ContainsKey($firewall[$k])) { $fw[$k] = if ($values[$firewall[$k]] -like '*_true') { 'On' } else { 'Off' } }
            }
            $np = $null
            if ($values.ContainsKey($network)) { $np = switch -Wildcard ($values[$network]) { '*_1' { 'On' } '*_2' { 'Audit' } default { 'Off' } } }
            if ($null -eq $app -and $appKind -ne 'Supplemental' -and $fw.Count -eq 0 -and $null -eq $np) { continue }
            $policies.Add([pscustomobject]@{ Name = [string]$p.name; Assignments = @($p.assignments); App = $app; AppKind = $appKind; Firewall = $fw; Network = $np })
        }

        # Read legacy settings. A custom URI affects only the matching control.
        foreach ($profile in @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -ApiVersion beta -QueryParameters @{ '$expand' = 'assignments' })) {
            if (-not $profile.assignments) { continue }
            $fw = @{}
            $np = $null
            $app = $null
            if ($profile.'@odata.type' -eq '#microsoft.graph.windows10EndpointProtectionConfiguration') {
                foreach ($k in $firewall.Keys) {
                    $state = [string]$profile."firewallProfile$k".firewallEnabled
                    if ($state -in 'allowed', 'blocked') { $fw[$k] = if ($state -eq 'allowed') { 'On' } else { 'Off' } }
                }
                $np = switch ([string]$profile.defenderNetworkProtectionType) {
                    'enable' { 'On' }
                    'auditMode' { 'Audit' }
                    'warn' { 'Off' }
                }
                $app = switch -Wildcard ([string]$profile.appLockerApplicationControl) {
                    'enforce*' { 'On' }
                    'audit*' { 'Audit' }
                }
            } elseif ($profile.'@odata.type' -eq '#microsoft.graph.windows10CustomConfiguration') {
                foreach ($setting in $profile.omaSettings) {
                    if ($setting.omaUri -match '/(?:ADMX_)?Firewall') { foreach ($k in $firewall.Keys) { $fw[$k] = 'Unknown' } }
                    if ($setting.omaUri -match '/(?:ADMX_)?Defender/EnableNetworkProtection/?$') { $np = 'Unknown' }
                    if ($setting.omaUri -match '/(?:ApplicationControl|AppLocker)') { $app = 'Unknown' }
                }
            }
            if ($app -or $fw.Count -or $np) {
                $policies.Add([pscustomobject]@{ Assignments = $profile.assignments; App = $app; Firewall = $fw; Network = $np; Legacy = $true })
            }
        }
        foreach ($uri in 'deviceManagement/intents', 'deviceManagement/groupPolicyConfigurations') {
            $readSeparately = $false
            try {
                $profiles = @(Invoke-MtGraphRequest -RelativeUri $uri -ApiVersion beta -QueryParameters @{ '$expand' = 'assignments' })
            } catch {
                if ($uri -ne 'deviceManagement/intents' -or (Get-MtNis2HttpStatus -ErrorRecord $_) -ne 400) { throw }
                # If Graph rejects the combined request, read the assignments per intent.
                $profiles = @(Invoke-MtGraphRequest -RelativeUri $uri -ApiVersion beta)
                $readSeparately = $true
            }
            foreach ($profile in $profiles) {
                $assignments = $profile.assignments
                if ($readSeparately) {
                    if ($profile.isAssigned -is [bool] -and -not $profile.isAssigned) { continue }
                    if (-not $profile.id) { throw 'Missing Intune intent ID.' }
                    $assignments = @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/intents/$($profile.id)/assignments" -ApiVersion beta)
                }
                if ($assignments) { $policies.Add([pscustomobject]@{ Assignments = $assignments; Family = $uri; Id = $profile.id; Affected = $null }) }
            }
        }

        # A missing or hidden group cannot establish that an assignment misses the workstation.
        $userGroup = @{}
        $unknownGroup = @{}
        foreach ($gid in @($policies | ForEach-Object { $_.Assignments } | ForEach-Object { $_.target.groupId } | Where-Object { $_ } | Sort-Object -Unique)) {
            try {
                $group = Invoke-MtGraphRequest -RelativeUri "groups/$gid" -Select 'id', 'visibility'
                if (-not $group.id -or $group.visibility -eq 'HiddenMembership') {
                    $unknownGroup[$gid] = $true
                    continue
                }
                $users = Invoke-MtGraphRequest -RelativeUri "groups/$gid/transitiveMembers/microsoft.graph.user" -Select 'id' -QueryParameters @{ '$top' = '1'; '$count' = 'true' } -DisablePaging
                $userGroup[$gid] = @($users.value | Where-Object { $_.id }).Count -gt 0
            } catch {
                if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
                $unknownGroup[$gid] = $true
            }
        }
        $olderSeen = $false
        $workloadUnclear = $false
        $fwName = @{ Domain = 'Domain'; Private = 'Private'; Public = 'Public' }
        $rows = foreach ($d in $windows) {
            $records = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/managedDevices' -ApiVersion beta -Filter "azureADDeviceId eq '$($d.deviceId)'" -Select 'id', 'managementAgent', 'configurationManagerClientEnabledFeatures' |
                    Where-Object { $_.managementAgent -ne 'msSense' })
            $enrolled = $records.Count -gt 0
            $unclear = @($records | Where-Object {
                    $endpoint = $_.configurationManagerClientEnabledFeatures.endpointProtection
                    $_.managementAgent -like 'configurationManagerClient*' -and ($endpoint -isnot [bool] -or -not $endpoint)
                }).Count -gt 0
            $groups = @(Invoke-MtGraphRequest -RelativeUri "devices/$($d.id)/transitiveMemberOf/microsoft.graph.group" -Select 'id' -QueryParameters @{ '$count' = 'true' } | ForEach-Object { [string]$_.id })
            $reach = @()
            $filtered = @()
            $older = @{}
            foreach ($p in $policies) {
                $targets = @($p.Assignments | ForEach-Object { $_.target })
                $hits = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.allDevicesAssignmentTarget' -or
                        ($_.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget' -and $_.groupId -in $groups -and -not $unknownGroup[[string]$_.groupId]) })
                $users = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.allLicensedUsersAssignmentTarget' -or
                        ($_.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget' -and ($userGroup[[string]$_.groupId] -or $unknownGroup[[string]$_.groupId])) })
                $excluded = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' -and
                        ($_.groupId -in $groups -or $unknownGroup[[string]$_.groupId]) })
                $modes = @($hits | ForEach-Object { [string]$_.deviceAndAppManagementAssignmentFilterType })
                if (-not $hits -and -not $users) { continue }
                if (-not $users -and @($excluded | Where-Object { -not $unknownGroup[[string]$_.groupId] -and [string]$_.deviceAndAppManagementAssignmentFilterType -in '', 'none' }).Count) { continue }
                if ($p.Family) {
                    # Read and cache a profile once, when it can first reach a workstation.
                    if ($null -eq $p.Affected) {
                        $affected = @{}
                        $unknown = -not $p.Id
                        $intent = $p.Family -eq 'deviceManagement/intents'
                        if (-not $unknown) {
                            if ($intent) {
                                $settings = @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/intents/$($p.Id)/settings" -ApiVersion beta)
                            } else {
                                try {
                                    $settings = @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/groupPolicyConfigurations/$($p.Id)/definitionValues" -ApiVersion beta -QueryParameters @{ '$expand' = 'definition' })
                                } catch {
                                    if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 400) { throw }
                                    # Learn does not document this expansion. A rejected request leaves all three settings open.
                                    $unknown = $true
                                    $settings = @()
                                }
                            }
                            foreach ($setting in $settings) {
                                if ($intent) {
                                    $label = [string]$setting.definitionId
                                    if (-not $label.Trim()) { $unknown = $true; break }
                                    $value = if ($null -ne $setting.valueJson) { $setting.valueJson } else { $setting.value }
                                    if (([string]$value).Trim().Trim('"') -in '', 'null', 'notConfigured') { continue }
                                } else {
                                    # Match the English catalogue returned without Accept-Language. An unreadable label still leaves all controls open.
                                    $path = [string]$setting.definition.categoryPath
                                    $name = [string]$setting.definition.displayName
                                    if (-not $name.Trim()) { $unknown = $true; break }
                                    $label = "$path|$name"
                                }
                                $key = $label -replace '[\s_./\\-]', ''
                                if ($key -match 'applicationcontrol|appcontrol|applocker|wdac|contr[oô]ledesapplications') { $affected.App = $true }
                                # A firewall snap-in controls access to the console. It does not configure the firewall.
                                elseif (($intent -and $key -match 'firewall|parefeu') -or
                                    (-not $intent -and $key -match 'firewall.*\||parefeu.*\||windows(?:defender)?firewall|internetconnectionfirewall|parefeu(?:windows|defenderwindows)' -and
                                        -not ($name -eq 'Windows Firewall with Advanced Security' -and $path -match '\\Microsoft Management Console\\'))) { $affected.Firewall = $true }
                                elseif ($key -match 'networkprotection|protection(?:du)?r[eé]seau') { $affected.Network = $true }
                            }
                        }
                        if ($unknown) { $affected = @{ App = $true; Firewall = $true; Network = $true } }
                        $p.Affected = $affected
                    }
                    $olderSeen = $true
                    foreach ($area in $p.Affected.Keys) { $older[$area] = $true }
                    continue
                }
                if (-not $hits -or $excluded -or $modes -contains 'exclude' -or @($modes | Where-Object { $_ -in '', 'none' }).Count -eq 0) {
                    $filtered += $p
                } else { $reach += $p }
            }

            # Readable XML bases restrict one another. A supplement may broaden an enforced base.
            $appStates = @($reach | Where-Object App | ForEach-Object App)
            $builtIn = @($reach | Where-Object { $_.AppKind -eq 'BuiltIn' } | ForEach-Object App)
            $possible = @($filtered | Where-Object App | ForEach-Object App)
            $supplement = @(($reach + $filtered) | Where-Object { $_.AppKind -eq 'Supplemental' }).Count -gt 0
            $app = if ($builtIn -contains 'On' -and $builtIn -contains 'Audit') { 'No: conflict' }
            elseif ($older.App) { 'Check' }
            elseif ($appStates -contains 'Unknown') { 'Check' }
            elseif ($appStates -contains 'On') {
                if ($supplement -or @($possible | Where-Object { $_ -ne 'On' }).Count) { 'Check' } else { 'Yes' }
            } elseif ($appStates -contains 'Limited' -or @($possible | Where-Object { $_ -notin $appStates }).Count) { 'Check' }
            elseif ($appStates -contains 'Audit') { 'No: audit mode' }
            else { 'No: missing' }

            $fwParts = foreach ($k in 'Domain', 'Private', 'Public') {
                $states = @($reach | ForEach-Object { $_.Firewall[$k] } | Where-Object { $_ } | Sort-Object -Unique)
                $possible = @($filtered | ForEach-Object { $_.Firewall[$k] } | Where-Object { $_ })
                if ($states.Count -gt 1 -and @($reach | Where-Object { -not $_.Legacy } | ForEach-Object { $_.Firewall[$k] } | Where-Object { $_ } | Sort-Object -Unique).Count -gt 1) { "$($fwName[$k]) conflict" }
                elseif ($states.Count -gt 1 -or $states -contains 'Unknown') { "$($fwName[$k]) check" }
                elseif ($states -contains 'Off') { "$($fwName[$k]) off" }
                elseif ($states -contains 'On') { if (@($possible | Where-Object { $_ -ne 'On' }).Count) { "$($fwName[$k]) check" } }
                elseif ($possible) { "$($fwName[$k]) check" } else { "$($fwName[$k]) missing" }
            }
            $fwState = if ($fwParts -like '* conflict') { 'No: ' + ($fwParts -join ', ').ToLower() }
            elseif ($older.Firewall) { 'Check' }
            elseif (-not $fwParts) { 'Yes' }
            elseif (@($fwParts | Where-Object { $_ -notlike '* check' }).Count -eq 0) { 'Check' }
            else { 'No: ' + ($fwParts -join ', ').ToLower() }
            $states = @($reach | Where-Object Network | ForEach-Object Network | Sort-Object -Unique)
            $possible = @($filtered | Where-Object Network | ForEach-Object Network)
            $np = if ($states.Count -gt 1 -and @($reach | Where-Object { -not $_.Legacy -and $_.Network } | ForEach-Object Network | Sort-Object -Unique).Count -gt 1) { 'No: conflict' }
            elseif ($older.Network) { 'Check' }
            elseif ($states.Count -gt 1 -or $states -contains 'Unknown') { 'Check' }
            elseif ($states -contains 'On') { if (@($possible | Where-Object { $_ -ne 'On' }).Count) { 'Check' } else { 'Yes' } }
            elseif ($states -contains 'Audit') { 'No: audit mode' }
            elseif ($states -contains 'Off') { 'No: off' }
            elseif ($possible) { 'Check' } else { 'No: missing' }
            if (-not $enrolled) { $app = $fwState = $np = 'No: not enrolled' }
            elseif ($unclear) { $workloadUnclear = $true; $app = $fwState = $np = 'Check' }
            [pscustomobject]@{ Name = [string]$d.displayName; Enrolled = $enrolled; Kind = ''; App = $app; Firewall = $fwState; Network = $np }
        }
        $rows = @($rows) + @(foreach ($u in $unmatched) {
                [pscustomobject]@{ Name = [string]$u.displayName; Enrolled = $null; Kind = 'Missing device ID'; App = 'Check'; Firewall = 'Check'; Network = 'Check' }
            }) + @(foreach ($u in $noOs) {
                [pscustomobject]@{ Name = [string]$u.displayName; Enrolled = $null; Kind = 'Missing operating system'; App = 'Check'; Firewall = 'Check'; Network = 'Check' }
            })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the group, its devices or the Intune configuration was refused: the test needs GroupMember.Read.All, Device.Read.All, DeviceManagementConfiguration.Read.All and DeviceManagementManagedDevices.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $lead = "A pass supports points 6.7.2(e), 11.4.2(a) and 11.4.2(b) for the group and assignments that this connection can read. Intune assigns each evaluated Windows workstation App Control for Business in enforced mode, Windows Firewall on for every network and network protection in block mode. A workstation without Intune enrolment fails, including one managed by Defender alone."
    $rows = @($rows)
    $table = "| Workstation | Enrolled in Intune | App Control enforced | Firewall on, all networks | Network protection, block mode |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { -(@($_.App, $_.Firewall, $_.Network) -like 'No*').Count }, { -(@($_.App, $_.Firewall, $_.Network) -like 'Check*').Count } | Select-Object -First 50)) {
        $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $(if ($null -eq $r.Enrolled) { $r.Kind } elseif ($r.Enrolled) { 'Yes' } else { 'No' }) | $($r.App) | $($r.Firewall) | $($r.Network) |`n"
    }
    $count = Format-MtNis2Count -Count $rows.Count -Singular 'Windows administration workstation' -Plural 'Windows administration workstations'
    $notes = @(
        if ($otherCount -gt 0) { "$otherCount device$(if ($otherCount -gt 1) { 's' }) of the group that $(if ($otherCount -gt 1) { 'do' } else { 'does' }) not run Windows $(if ($otherCount -gt 1) { 'are' } else { 'is' }) not read." }
        if ($unmatched.Count -gt 0) { "Devices without a usable device ID cannot be matched to Intune ($($unmatched.Count))." }
        if ($noOs.Count -gt 0) { "Devices without an operating system might run Windows ($($noOs.Count))." }
        if ($olderSeen) { 'The test checks legacy intents and ADMX profiles that may apply. Review any affected control, even if another policy enables it.' }
        if ($workloadUnclear) { 'For a co-managed device the test could not confirm that Intune manages Endpoint Protection.' }
    )
    $noteText = if ($notes) { ' ' + ($notes -join ' ') } else { '' }
    $failed = @($rows | Where-Object { @($_.App, $_.Firewall, $_.Network) -like 'No*' })
    $open = @($rows | Where-Object { @($_.App, $_.Firewall, $_.Network) -contains 'Check' })
    if ($failed.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nOf the $count, $($failed.Count) $(if ($failed.Count -eq 1) { 'lacks' } else { 'lack' }) at least one of the three settings.$noteText The table shows 50 workstations at most.`n`n$table"
        return $false
    }
    if ($open.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nOf the $count, $($open.Count) $(if ($open.Count -eq 1) { 'needs' } else { 'need' }) a check (Check below): check assignments, App Control policies, legacy profiles and co-management.$noteText`n`n$table" -Investigate
        return $null
    }
    $all = if ($rows.Count -eq 1) { "The $count is" } else { "All $count are" }
    Add-MtTestResultDetail -Result "$lead`n`n$all reached by the three settings.$noteText`n`n$table"
    return $true
}
