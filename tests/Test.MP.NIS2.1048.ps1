function Test-MtNis2ManagedDevicesSynced {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 12.4.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 12.4.1 asks for a complete, accurate and up-to-date inventory. This test checks the last sync of each
    device that this connection can read in Intune against Nis2.DeviceSyncDays. It allows five minutes of clock
    skew into the future. The test counts Defender-only records (msSense) separately, reports device cleanup
    rules and skips when no other device is visible. A recent sync supports the freshness of the inventory. It
    cannot establish completeness or accuracy.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1048',
        Title = 'Intune devices visible to this connection synced within the number of days the entity sets (12.4.1)',
        Product = 'intune',
        Feature = 'devices',
        Area = 'devices',
        ResourceType = 'Device',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('eu-2024-2690:12.4.1'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days without a sync after which the entity's inventory no longer counts a device managed by Intune as up to date.
        [MaesterParameter(Setting = 'Nis2.DeviceSyncDays')]
        [ValidateRange(1, 365)]
        [int] $DeviceSyncDays
    )

    if (-not $PSBoundParameters.ContainsKey('DeviceSyncDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.DeviceSyncDays is not set. Declare the number of days without a sync after which your inventory no longer counts a device as up to date, from 1 to 365, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.DeviceSyncDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($DeviceSyncDays -eq 1) { 'day' } else { "$DeviceSyncDays days" }
    try {
        $devices = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/managedDevices' -Select 'deviceName', 'operatingSystem', 'lastSyncDateTime', 'managementAgent')
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Access to Intune devices was refused: the test needs DeviceManagementManagedDevices.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $cleanupUnread = $false
    try {
        $cleanup = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/managedDeviceCleanupRules' -ApiVersion beta)
    } catch {
        $cleanup = @()
        $cleanupUnread = $true
    }

    $sense = @($devices | Where-Object { $_.managementAgent -eq 'msSense' }).Count
    $devices = @($devices | Where-Object { $_.managementAgent -ne 'msSense' })
    $notes = @(
        if ($cleanupUnread) { 'Cleanup rules could not be read.' }
        if ($sense) { "Defender only (msSense), counted separately: $sense." }
        foreach ($rule in $cleanup) {
            $platform = Get-MtSafeMarkdown -Text ([string]$rule.deviceCleanupRulePlatformType)
            $days = 0
            if (-not [int]::TryParse([string]$rule.deviceInactivityBeforeRetirementInDays, [ref]$days)) {
                'Cleanup rule interval could not be read.'
                continue
            }
            "The cleanup rule for $platform can hide devices in Intune reports after $days days."
        }
    ) -join ' '
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "This connection sees no Intune device to check. $notes"
        return $null
    }
    $now = (Get-Date).ToUniversalTime()
    $since = $now.AddDays(-$DeviceSyncDays)
    $latest = $now.AddMinutes(5)
    $stale = @(foreach ($d in $devices) {
            $synced = ConvertTo-MtNis2UtcDate -Value $d.lastSyncDateTime
            if (-not $synced -or $synced -lt $since -or $synced -gt $latest) {
                [pscustomobject]@{
                    Name   = [string]$d.deviceName
                    System = [string]$d.operatingSystem
                    Agent  = [string]$d.managementAgent
                    Synced = if (-not $synced) { 'Never' } elseif ($synced -gt $latest) { "$($synced.ToString('yyyy-MM-dd')), in the future" } else { $synced.ToString('yyyy-MM-dd') }
                }
            }
        })
    $lead = "A pass supports point 12.4.1 for each Intune device that this connection can read. Its last sync falls within the last $period, allowing five minutes of clock skew into the future. $notes".Trim()
    $all = Format-MtNis2Count -Count $devices.Count -Singular 'device' -Plural 'devices'
    if ($stale.Count -eq 0) {
        Add-MtTestResultDetail -Result "$lead`n`nWell done. The $all in scope synced within the last $period."
        return $true
    }
    $table = "| Device | Operating system | Management agent | Last sync (UTC) |`n| --- | --- | --- | --- |`n"
    foreach ($d in @($stale | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $d.Name) | $(Get-MtSafeMarkdown -Text $d.System) | $(Get-MtSafeMarkdown -Text $d.Agent) | $($d.Synced) |`n" }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$($stale.Count) of the $all in scope $(if ($stale.Count -eq 1) { 'has' } else { 'have' }) not synced within the last $period (50 at most below).`n`n$table"
    return $false
}
