function Test-MtNis2UpdatePilotFirst {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.6.1(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.6.1(b) asks for testing before production. The quality update deferral of each Intune pilot ring
    must be shorter than that of every other visible ring. The test compares users and devices across included
    and excluded groups. An excluded pilot fails. Paused pilots, filters, empty included groups and unresolved
    overlap require investigation. For empty exclusion groups the test checks whether membership is hidden.
    This only tests the configured lead time.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1065',
        Title = 'The Windows update rings of Intune give quality updates to the pilot group the entity names before the other rings (6.6.1(b))',
        Product = 'intune',
        Feature = 'device-configuration',
        Area = 'devices',
        ResourceType = 'Policy',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('eu-2024-2690:6.6.1(b)'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Object ID of the Microsoft Entra group whose devices test Windows quality updates before the entity's other devices.
        [MaesterParameter(Setting = 'Nis2.UpdatePilotGroupId', Kind = 'Entra.Group')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $UpdatePilotGroupId
    )

    if (-not $PSBoundParameters.ContainsKey('UpdatePilotGroupId')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.UpdatePilotGroupId is not set. Declare the object ID of the Microsoft Entra group whose devices test Windows quality updates first in maester-config.json, for example `{ "GlobalSettings": { "Nis2.UpdatePilotGroupId": "00000000-0000-0000-0000-000000000000" } }` with the object ID of your pilot group. The test cannot guess which devices test the updates.'
        return $null
    }

    $pilot = $UpdatePilotGroupId.ToLowerInvariant()
    try {
        $group = $null
        try { $group = Invoke-MtGraphRequest -RelativeUri "groups/$pilot" -Select 'id', 'displayName' } catch {
            if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
        }
        if (-not $group) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.UpdatePilotGroupId: no group has the object ID $pilot."
            return $null
        }
        $rings = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -ApiVersion beta -QueryParameters @{ '$expand' = 'assignments' } |
                Where-Object { [string]$_.'@odata.type' -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration' })

        # Compare the transitive user and device IDs, including those of exclusion groups.
        $members = @{}
        $unknown = @{}
        $allTargets = @($rings | ForEach-Object { $_.assignments } | ForEach-Object { $_.target })
        $exclusionGroups = @($allTargets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' } | ForEach-Object { $_.groupId })
        $groups = @($pilot) + @($allTargets | ForEach-Object { $_.groupId } | Where-Object { $_ })
        foreach ($gid in @($groups | Sort-Object -Unique)) {
            $members[$gid] = @{}
            try {
                $found = @(Invoke-MtGraphRequest -RelativeUri "groups/$gid/transitiveMembers" -Select 'id' -QueryParameters @{ '$top' = '999' })
                foreach ($member in $found) {
                    $type = [string]$member.'@odata.type'
                    if ([string]::IsNullOrWhiteSpace($member.id) -or [string]::IsNullOrWhiteSpace($type)) {
                        $unknown[$gid] = $true
                        continue
                    }
                    if ($type -eq '#microsoft.graph.device') { $members[$gid][[string]$member.id] = 'device' }
                    elseif ($type -eq '#microsoft.graph.user') { $members[$gid][[string]$member.id] = 'user' }
                }
                if ($found.Count -eq 0 -and $gid -in $exclusionGroups) {
                    $excludedGroup = Invoke-MtGraphRequest -RelativeUri "groups/$gid" -Select 'id', 'visibility'
                    if (-not $excludedGroup.id -or $excludedGroup.visibility -eq 'HiddenMembership') { $unknown[$gid] = $true }
                }
            } catch {
                if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
                $unknown[$gid] = $true
            }
        }
        $pilotMembers = $members[$pilot].Count
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the group or the update rings was refused: the test needs GroupMember.Read.All and DeviceManagementConfiguration.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $rows = @(foreach ($r in $rings) {
            $targets = @($r.assignments | ForEach-Object { $_.target })
            $includes = @($targets | Where-Object { [string]$_.'@odata.type' -ne '#microsoft.graph.exclusionGroupAssignmentTarget' })
            $isPilot = @($includes | Where-Object { ([string]$_.groupId).ToLowerInvariant() -eq $pilot }).Count -gt 0
            $others = @($includes | Where-Object { ([string]$_.groupId).ToLowerInvariant() -ne $pilot })
            $filtered = @($targets | Where-Object { [string]$_.deviceAndAppManagementAssignmentFilterType -notin '', 'none' }).Count -gt 0
            $excluded = @{}
            $pilotExcluded = $false
            $uncertain = $false
            foreach ($target in @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' })) {
                $gid = [string]$target.groupId
                if ($unknown[$gid] -or [string]$target.deviceAndAppManagementAssignmentFilterType -notin '', 'none') {
                    $uncertain = $true
                    continue
                }
                if ($gid -eq $pilot) { $pilotExcluded = $true }
                foreach ($memberId in $members[$gid].Keys) {
                    $excluded[$memberId] = $true
                    if ($members[$pilot].ContainsKey($memberId)) { $pilotExcluded = $true }
                }
            }
            if (-not $isPilot) {
                foreach ($target in $others) {
                    if ($target.'@odata.type' -in '#microsoft.graph.allDevicesAssignmentTarget', '#microsoft.graph.allLicensedUsersAssignmentTarget') {
                        $kind = if ($target.'@odata.type' -eq '#microsoft.graph.allDevicesAssignmentTarget') { 'device' } else { 'user' }
                        foreach ($memberId in $members[$pilot].Keys) {
                            if ($members[$pilot][$memberId] -ne $kind -or -not $excluded[$memberId]) { $uncertain = $true }
                        }
                    } else {
                        $gid = [string]$target.groupId
                        $hasMember = $false
                        foreach ($memberId in $members[$gid].Keys) {
                            if ($excluded[$memberId]) { continue }
                            $hasMember = $true
                            if ($members[$pilot].ContainsKey($memberId) -or $members[$gid][$memberId] -notin $members[$pilot].Values) { $uncertain = $true }
                        }
                        if (-not $hasMember -or $unknown[$gid]) { $uncertain = $true }
                    }
                }
            }
            [pscustomobject]@{
                Name     = [string]$r.displayName
                Quality  = [int]$r.qualityUpdatesDeferralPeriodInDays
                Feature  = [int]$r.featureUpdatesDeferralPeriodInDays
                Paused   = [bool]$r.qualityUpdatesPaused
                Pilot    = $isPilot
                Other    = -not $isPilot -and $others.Count -gt 0
                Excluded = $isPilot -and $pilotExcluded
                Unclear  = $uncertain
                Filtered = $filtered
            }
        })
    $pilotRings = @($rows | Where-Object Pilot)
    $otherRings = @($rows | Where-Object Other)

    $lead = "A pass supports point 6.6.1(b) for the Intune rings that this connection can read. The pilot rings schedule Windows quality updates before the other rings. Actual delivery is outside this check."
    $table = "| Update ring | Assigned to | Quality deferral (days) | Feature deferral (days) | Quality updates paused |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Where-Object { $_.Pilot -or $_.Other } | Select-Object -First 50)) {
        $to = (@($(if ($r.Pilot) { 'pilot group' }), $(if ($r.Other) { 'other devices' })) | Where-Object { $_ }) -join ', '
        $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $to | $($r.Quality) | $($r.Feature) | $(if ($r.Paused) { 'Yes' } else { 'No' }) |`n"
    }
    if (@($rows | Where-Object { $_.Pilot -or $_.Other }).Count -eq 0) { $table = '' }
    $why = $null
    if ($pilotRings.Count -eq 0) { $why = 'No update ring is assigned to the pilot group.' }
    elseif (@($pilotRings | Where-Object Excluded).Count -gt 0) { $why = 'A pilot ring excludes the pilot group or one of its members.' }
    elseif ($otherRings.Count -eq 0) { $why = 'There is no other assigned ring.' }
    else {
        $pilotMax = ($pilotRings | Measure-Object -Property Quality -Maximum).Maximum
        $otherMin = ($otherRings | Measure-Object -Property Quality -Minimum).Minimum
        if ($pilotMax -ge $otherMin) { $why = "A pilot ring defers quality updates $pilotMax day$(if ($pilotMax -ne 1) { 's' }), and another ring $otherMin day$(if ($otherMin -ne 1) { 's' }): the pilot devices do not receive them first." }
    }
    if ($why) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$why`n`n$table"
        return $false
    }
    $checks = @()
    if ($pilotMembers -eq 0) { $checks += 'the pilot group has no visible user or device' }
    if (@($pilotRings | Where-Object Paused).Count -gt 0) { $checks += 'a pilot ring pauses quality updates' }
    if ($unknown[$pilot] -or @($rows | Where-Object { ($_.Pilot -or $_.Other) -and $_.Unclear }).Count -gt 0) { $checks += 'an included group is empty, membership is unclear or another ring may also target pilot devices' }
    if (@($rows | Where-Object { ($_.Pilot -or $_.Other) -and $_.Filtered }).Count -gt 0) { $checks += 'an assignment uses a filter, which the test does not evaluate' }
    if ($checks) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nThe pilot rings defer less than the others, but $($checks -join ', and ').`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Pilot rings defer quality updates for fewer days.`n`n$table"
    return $true
}
