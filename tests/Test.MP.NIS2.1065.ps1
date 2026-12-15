function Test-MtNis2UpdatePilotFirst {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.6.1(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.6.1(b) asks the relevant entities to specify and apply procedures for ensuring that security patches are
    tested before being applied in production systems. The entity declares in Nis2.UpdatePilotGroupId the group
    whose devices test Windows quality updates first. The test reads the Windows update rings of Microsoft Intune
    (windowsUpdateForBusinessConfiguration) and their assignments. Pilot rings are those assigned to the pilot
    group; the other rings are those assigned to all devices, to all users or to other groups. It passes when the
    longest quality update deferral among the pilot rings is shorter than the shortest among the other rings, so
    that the pilot devices receive each quality update first. It fails when no ring is assigned to the pilot group,
    when no other ring exists, or when a pilot ring defers as long as another ring. It asks for investigation when a
    ring assigned to all devices or all users does not exclude the pilot group, which then receives both rings and
    their conflict, or when an assignment uses a filter, which the test does not evaluate. Feature update deferrals
    and paused rings are reported, not judged. Nested groups are not compared: a pilot group placed inside the group
    of another ring is not detected. A pilot group without a member asks for investigation, when the rings meet the
    other conditions: it receives the updates first, but no device tests them. Devices of the pilot group receive
    Windows quality updates a number of days before the other devices that Intune manages. Whether anyone checks the
    updates on the pilot devices, updates of other software, feature update profiles and Windows Autopatch are not
    read. Point 6.6.1(b) asks that security patches be tested before they reach production systems. The test reads
    that a pilot group receives quality updates first: reading that earlier delivery as testing is ours, and it does
    not show that the entity tests anything on the pilot devices.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1065',
        Title = 'The Windows update rings of Intune give quality updates to the pilot group the entity names before the other devices (6.6.1(b))',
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
        try { $group = Invoke-MtGraphRequest -RelativeUri "groups/$pilot" -Select 'id', 'displayName' -DisableCache } catch {
            if ([string]$_ -notmatch '(?i)\b404\b|NotFound') { throw }
        }
        if (-not $group) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.UpdatePilotGroupId: no group has the object ID $pilot."
            return $null
        }
        # A pilot group without a member tests nothing: it asks for a check below.
        $pilotMembers = @((Invoke-MtGraphRequest -RelativeUri "groups/$pilot/transitiveMembers" -Select 'id' -QueryParameters @{ '$top' = '1' } -DisablePaging -DisableCache).value).Count
        $rings = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -QueryParameters @{ '$expand' = 'assignments' } |
                Where-Object { [string]$_.'@odata.type' -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration' })
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the group or the update rings was refused: the test needs GroupMember.Read.All and DeviceManagementConfiguration.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $rows = @(foreach ($r in $rings) {
            $targets = @($r.assignments | ForEach-Object { $_.target })
            $includes = @($targets | Where-Object { [string]$_.'@odata.type' -ne '#microsoft.graph.exclusionGroupAssignmentTarget' })
            $isPilot = @($includes | Where-Object { ([string]$_.groupId).ToLowerInvariant() -eq $pilot }).Count -gt 0
            $others = @($includes | Where-Object { ([string]$_.groupId).ToLowerInvariant() -ne $pilot })
            $broad = @($others | Where-Object { [string]$_.'@odata.type' -in '#microsoft.graph.allDevicesAssignmentTarget', '#microsoft.graph.allLicensedUsersAssignmentTarget' })
            $excludesPilot = @($targets | Where-Object { [string]$_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' -and ([string]$_.groupId).ToLowerInvariant() -eq $pilot }).Count -gt 0
            $filtered = @($includes | Where-Object { [string]$_.deviceAndAppManagementAssignmentFilterType -and [string]$_.deviceAndAppManagementAssignmentFilterType -ne 'none' }).Count -gt 0
            [pscustomobject]@{
                Name     = [string]$r.displayName
                Quality  = [int]$r.qualityUpdatesDeferralPeriodInDays
                Feature  = [int]$r.featureUpdatesDeferralPeriodInDays
                Paused   = [bool]$r.qualityUpdatesPaused
                Pilot    = $isPilot
                Other    = $others.Count -gt 0
                Overlap  = ($broad.Count -gt 0 -and -not $excludesPilot)
                Filtered = $filtered
            }
        })
    $pilotRings = @($rows | Where-Object Pilot)
    $otherRings = @($rows | Where-Object Other)

    $lead = "A pass supports point 6.6.1(b) for Windows quality updates: the update rings of Intune give them to the devices of Nis2.UpdatePilotGroupId before the other devices. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read."
    $table = "| Update ring | Assigned to | Quality deferral (days) | Feature deferral (days) | Quality updates paused |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Where-Object { $_.Pilot -or $_.Other } | Select-Object -First 50)) {
        $to = (@($(if ($r.Pilot) { 'pilot group' }), $(if ($r.Other) { 'other devices' })) | Where-Object { $_ }) -join ', '
        $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $to | $($r.Quality) | $($r.Feature) | $(if ($r.Paused) { 'Yes' } else { 'No' }) |`n"
    }
    if (@($rows | Where-Object { $_.Pilot -or $_.Other }).Count -eq 0) { $table = '' }
    $why = $null
    if ($pilotRings.Count -eq 0) { $why = 'No update ring is assigned to the pilot group.' }
    elseif ($otherRings.Count -eq 0) { $why = 'No update ring covers the devices outside the pilot group.' }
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
    if ($pilotMembers -eq 0) { $checks += 'the pilot group has no member' }
    if (@($rows | Where-Object { $_.Other -and $_.Overlap }).Count -gt 0) { $checks += 'a ring assigned to all devices or all users does not exclude the pilot group, which then receives two rings' }
    if (@($rows | Where-Object { ($_.Pilot -or $_.Other) -and $_.Filtered }).Count -gt 0) { $checks += 'an assignment uses a filter, which the test does not evaluate' }
    if ($checks) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nThe pilot rings defer less than the others, but $($checks -join ', and ').`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. The pilot group receives quality updates before the other devices.`n`n$table"
    return $true
}
