function Test-MtNis2CriticalVulnerabilitiesAddressed {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.10.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.10.2(c) asks the relevant entities to address, without undue delay, the vulnerabilities they identify as
    critical to their operations. The test first counts the devices that Defender Vulnerability Management has
    assessed, from DeviceTvmSoftwareInventory. Where advanced hunting cannot resolve that table, it counts the
    devices with at least one vulnerability instead, and says so. It then lists the vulnerabilities that Microsoft
    rates Critical and that are open on a device (DeviceTvmSoftwareVulnerabilities), with their publication date
    from DeviceTvmSoftwareVulnerabilitiesKB. It fails when one was published more than
    Nis2.CriticalVulnerabilityDays days ago, asks for investigation when only vulnerabilities without a publication
    date stand in the way, and passes otherwise. The query always returns a summary row: without it, as when
    Microsoft Graph throttles the query, the test is skipped. It counts from the publication of the vulnerability,
    the only date that advanced hunting gives, not from when the vulnerability appeared on the device. On the
    devices that Microsoft Defender assesses, no vulnerability rated Critical by Microsoft and published longer ago
    than the entity's period is open. Not the vulnerabilities that the entity itself rates critical to its
    operations, nor software that Defender does not assess. The point names the vulnerabilities that the entity
    identifies as critical to its operations, and asks that they be addressed without undue delay. The test reads
    the severity that Microsoft gives, and the time since publication: reading these in place of the entity's own
    rating and delay is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1044',
        Title = 'No vulnerability rated Critical and published longer ago than the number of days the entity sets is open on assessed devices (6.10.2(c))',
        Product = 'defender',
        Feature = 'exposure-management',
        Area = 'devices',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1190',
        Control = ('eu-2024-2690:6.10.2(c)'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days after its publication beyond which the entity's policy counts a critical vulnerability still open on a device as not addressed.
        [MaesterParameter(Setting = 'Nis2.CriticalVulnerabilityDays')]
        [ValidateRange(1, 365)]
        [int] $CriticalVulnerabilityDays
    )

    if (-not $PSBoundParameters.ContainsKey('CriticalVulnerabilityDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.CriticalVulnerabilityDays is not set. Declare the number of days after its publication beyond which your vulnerability handling counts a critical vulnerability still open as not addressed, from 1 to 365, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.CriticalVulnerabilityDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($CriticalVulnerabilityDays -eq 1) { 'one day' } else { "$CriticalVulnerabilityDays days" }
    $tableError = '(?i)resolve table|could not be resolved|failed to resolve'
    $fallback = $false
    try {
        # DeviceTvmSoftwareInventory counts every assessed device. Some tenants cannot resolve it (seen in the lab on
        # 13 December 2026: TvmNonCpeProducts); only then are the devices with at least one vulnerability counted
        # instead. Access denied is never a reason to fall back.
        try {
            $assessed = @(Invoke-MtGraphSecurityQuery -Timespan 'P1D' -Query 'DeviceTvmSoftwareInventory | summarize AssessedDeviceCount = dcount(DeviceId)')
        } catch {
            if ([string]$_ -notmatch $tableError -or (Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403 -or [string]$_ -match '\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges|Access (is )?denied|does not contain valid permissions|does not have valid roles|InsufficientPermissions') { throw }
            $fallback = $true
            $assessed = @(Invoke-MtGraphSecurityQuery -Timespan 'P1D' -Query 'DeviceTvmSoftwareVulnerabilities | summarize AssessedDeviceCount = dcount(DeviceId)')
        }
        # One row per vulnerability past the period, one per vulnerability without a publication date, and a summary
        # row that is always there: when it is missing, the query gave no answer.
        $query = @"
let vulnerabilities = DeviceTvmSoftwareVulnerabilities
| where VulnerabilitySeverityLevel == 'Critical'
| join kind=leftouter (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, PublishedDate) on CveId
| summarize Devices = dcount(DeviceId), Published = min(PublishedDate) by CveId;
union
(vulnerabilities | where isnotnull(Published) and Published < ago($($CriticalVulnerabilityDays)d) | extend Kind = 'Late'),
(vulnerabilities | where isnull(Published) | extend Kind = 'Unknown'),
(print Kind = 'Summary', Critical = toscalar(vulnerabilities | count))
"@
        $rows = @(Invoke-MtGraphSecurityQuery -Timespan 'P1D' -Query $query)
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403 -or (-not $status -and [string]$_ -match '\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges|Access (is )?denied|does not contain valid permissions|does not have valid roles|InsufficientPermissions')) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Running advanced hunting queries was refused: the test needs ThreatHunting.Read.All.'; return $null }
        if ([string]$_ -match $tableError) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Advanced hunting cannot resolve a table that the test reads: $(Get-MtSafeMarkdown -Text ([string]$_))"
            return $null
        }
        Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
        return $null
    }

    $summary = @($rows | Where-Object { $_.Kind -eq 'Summary' }) | Select-Object -First 1
    if ($assessed.Count -eq 0 -or -not $summary) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Advanced hunting gave no answer, as happens when Microsoft Graph throttles the query: run the test again.'
        return $null
    }
    $assessedCount = [int](($assessed | Select-Object -First 1).AssessedDeviceCount)
    if ($assessedCount -le 0) {
        $reason = if ($fallback) { 'No device has a vulnerability in advanced hunting, and the table that counts every assessed device cannot be read in this tenant: the test cannot tell whether Defender Vulnerability Management assesses any device.' } else { 'Defender Vulnerability Management has assessed no device: no open vulnerability out of no device is not a pass.' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    $late = @($rows | Where-Object { $_.Kind -eq 'Late' -and $_.CveId } | Sort-Object { [int]$_.Devices } -Descending)
    $unknown = @($rows | Where-Object { $_.Kind -eq 'Unknown' -and $_.CveId } | Sort-Object { [int]$_.Devices } -Descending)
    $devices = if ($fallback) { Format-MtNis2Count -Count $assessedCount -Singular 'device with at least one vulnerability' -Plural 'devices with at least one vulnerability' } else { Format-MtNis2Count -Count $assessedCount -Singular 'device that Defender Vulnerability Management assessed' -Plural 'devices that Defender Vulnerability Management assessed' }
    $lead = "A pass supports point 6.10.2(c) for devices assessed by Microsoft Defender for Endpoint: no vulnerability rated Critical by Microsoft and published more than $period ago is open on them. Devices without an assessment, and systems outside this Microsoft 365 tenant, are not read."
    $table = "| Vulnerability | Devices | Published (UTC) |`n| --- | --- | --- |`n"
    foreach ($v in @(@($late) + @($unknown) | Select-Object -First 25)) {
        $published = ConvertTo-MtNis2UtcDate -Value $v.Published
        $table += "| $(Get-MtSafeMarkdown -Text ([string]$v.CveId)) | $($v.Devices) | $(if ($published) { $published.ToString('yyyy-MM-dd') } else { 'Publication date unknown' }) |`n"
    }
    if ($late.Count -gt 0) {
        $count = Format-MtNis2Count -Count $late.Count -Singular 'vulnerability rated Critical' -Plural 'vulnerabilities rated Critical'
        $extra = if ($unknown.Count) { " $(Format-MtNis2Count -Count $unknown.Count -Singular 'other' -Plural 'others' -Verb 'has', 'have') no publication date." } else { '' }
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nOn the $devices, $count and published more than $period ago $(if ($late.Count -eq 1) { 'is' } else { 'are' }) open.$extra The table shows 25 at most.`n`n$table"
        return $false
    }
    if ($unknown.Count -gt 0) {
        $count = Format-MtNis2Count -Count $unknown.Count -Singular 'vulnerability rated Critical' -Plural 'vulnerabilities rated Critical' -Verb 'has', 'have'
        Add-MtTestResultDetail -Result "$lead This run is not a pass: investigate.`n`nOn the $devices, $count no publication date in advanced hunting: the test cannot tell whether the publication is older than $period.`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. On the $devices, no vulnerability rated Critical and published more than $period ago is open."
    return $true
}
