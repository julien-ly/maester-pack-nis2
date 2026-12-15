function Test-MtNis2ManagedDevicesSynced {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 12.4.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 12.4.1 asks the relevant entities to develop and maintain a complete, accurate, up-to-date and consistent
    inventory of their assets. The test lists the devices that Intune manages and passes when each synced with
    Intune within the last Nis2.DeviceSyncDays days (lastSyncDateTime). A device that never synced, or whose sync
    date is in the future, is not up to date. The table shows the management agent of each device listed. It is
    skipped when Intune manages no device. The Intune inventory holds no device whose state is older than the
    entity's period: its entries are up to date. Not its completeness, nor its accuracy, nor assets that Intune does
    not manage. The point asks for an accurate and up-to-date inventory. The test reads how recently each device
    synced with Intune: reading the freshness of the sync in place of the accuracy of the inventory is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1048',
        Title = 'Every device that Intune manages synced within the number of days the entity sets (12.4.1)',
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
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the devices managed by Intune was refused: the test needs DeviceManagementManagedDevices.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }
    $now = (Get-Date).ToUniversalTime()
    $since = $now.AddDays(-$DeviceSyncDays)
    # A device that never synced (no date, or 0001-01-01) or whose date is in the future is not up to date.
    $stale = @(foreach ($d in $devices) {
            $synced = ConvertTo-MtNis2UtcDate -Value $d.lastSyncDateTime
            if (-not $synced -or $synced -lt $since -or $synced -gt $now) {
                [pscustomobject]@{
                    Name   = [string]$d.deviceName
                    System = [string]$d.operatingSystem
                    Agent  = [string]$d.managementAgent
                    Synced = if (-not $synced) { 'Never' } elseif ($synced -gt $now) { "$($synced.ToString('yyyy-MM-dd')), in the future" } else { $synced.ToString('yyyy-MM-dd') }
                }
            }
        })
    $lead = "A pass supports point 12.4.1 for the device inventory of Microsoft Intune: every device synced within the last $period. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read."
    $all = Format-MtNis2Count -Count $devices.Count -Singular 'device' -Plural 'devices'
    if ($stale.Count -eq 0) {
        Add-MtTestResultDetail -Result "$lead`n`nWell done. The $all that Intune manages synced within the last $period."
        return $true
    }
    $table = "| Device | Operating system | Management agent | Last sync (UTC) |`n| --- | --- | --- | --- |`n"
    foreach ($d in @($stale | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $d.Name) | $(Get-MtSafeMarkdown -Text $d.System) | $(Get-MtSafeMarkdown -Text $d.Agent) | $($d.Synced) |`n" }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$($stale.Count) of the $all that Intune manages $(if ($stale.Count -eq 1) { 'has' } else { 'have' }) not synced within the last $period (50 at most below).`n`n$table"
    return $false
}
