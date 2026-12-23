function Test-MtNis2BackupRetention {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 4.2.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Azure Resource Graph identifies policies in use from protected items, excluding ProtectionStopped,
    ProtectionPaused and BackupsSuspended. Compare the shortest daily, weekly, monthly or yearly retention with
    Nis2.BackupRetentionDays. Each year or group of 12 months counts as 365 days, each remaining month as 30 days
    and each week as seven days. The test fails for any shorter schedule. Otherwise a missing policy ID, an
    unreadable policy or an unreadable duration (shown as ?) requires investigation. Policies without items do
    not count. VM workloads such as SQL Server use full backup schedules only. Actual recovery point dates,
    instant restore snapshots and archive storage remain outside this check. The result covers only the Azure
    resources this connection can read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1064',
        Title = 'Each Azure Backup schedule in use keeps recovery points for at least the declared number of days (4.2.2(f))',
        Product = 'azure',
        Feature = 'backup',
        Area = 'data-protection',
        ResourceType = 'Policy',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1485', 'T1490'),
        Control = ('eu-2024-2690:4.2.2(f)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Minimum retention, in days, that the entity's backup policies configure for their recovery points.
        [MaesterParameter(Setting = 'Nis2.BackupRetentionDays')]
        [ValidateRange(1, 36500)]
        [int] $BackupRetentionDays
    )

    if (-not $PSBoundParameters.ContainsKey('BackupRetentionDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.BackupRetentionDays is not set. Declare the minimum retention, in days, that your backup policies configure, from 1 to 36500, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.BackupRetentionDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($BackupRetentionDays -eq 1) { '1 day' } else { "$BackupRetentionDays days" }
    try {
        $policies = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backuppolicies' | project id = tolower(id), name, vault = tostring(split(id, '/')[8]), properties | order by id asc")
        # The policy in use is read on the protected items: the protectedItemsCount of a policy lagged in Azure Resource Graph (lab, 13 December 2026).
        $inUseCount = @{}
        $noPolicy = 0
        foreach ($it in @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.protectionState) !in ('ProtectionStopped', 'ProtectionPaused', 'BackupsSuspended') | project id, pid = tolower(tostring(properties.policyId)) | order by id asc")) {
            if (-not [string]$it.pid) { $noPolicy++; continue }
            $inUseCount[[string]$it.pid] = 1 + [int]$inUseCount[[string]$it.pid]
        }
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }

    $unit = @{ Days = 1; Weeks = 7; Months = 30; Years = 365 }
    $rows = @(foreach ($p in $policies) {
            $props = $p.properties
            $retention = if ($props.retentionPolicy) { $props.retentionPolicy } else { $props.vaultRetentionPolicy.vaultRetention }
            $note = if (-not $props.retentionPolicy -and $props.vaultRetentionPolicy) { 'Vault retention only, snapshots not assessed' } else { '' }
            if (-not $retention -and $props.subProtectionPolicy) {
                $retention = @($props.subProtectionPolicy | Where-Object { [string]$_.policyType -eq 'Full' } | Select-Object -First 1).retentionPolicy
                $other = @($props.subProtectionPolicy | Where-Object { $_.policyType -in 'Differential', 'Incremental', 'Log' })
                if ($other.Count) { $note = 'Only full backups assessed' }
            }
            $levels = [ordered]@{ Daily = '-'; Weekly = '-'; Monthly = '-'; Yearly = '-' }
            $unreadable = $false
            $schedules = if ($retention -and [string]$retention.retentionPolicyType -eq 'SimpleRetentionPolicy') { @{ Daily = $retention } }
            elseif ($retention) { $h = @{}; foreach ($k in @('Daily', 'Weekly', 'Monthly', 'Yearly')) { $v = $retention."$($k.ToLowerInvariant())Schedule"; if ($null -ne $v) { $h[$k] = $v } }; $h }
            else { @{} }
            foreach ($k in @($schedules.Keys)) {
                $d = $schedules[$k].retentionDuration
                $n = 0
                $c = if ($d -and $d.PSObject.Properties['count']) { [string]$d.PSObject.Properties['count'].Value } else { '' }
                if ($d -and $unit.ContainsKey([string]$d.durationType) -and [int]::TryParse($c, [ref]$n) -and $n -gt 0) {
                    $levels[$k] = if ($d.durationType -eq 'Months') { 365 * [int][math]::Floor($n / 12) + 30 * ($n % 12) }
                    else { $n * $unit[[string]$d.durationType] }
                }
                else { $levels[$k] = '?'; $unreadable = $true }
            }
            $days = @($levels.Values | Where-Object { $_ -is [int] })
            $depth = if ($days.Count -gt 0) { ($days | Measure-Object -Minimum).Minimum } else { $null }
            $count = [int]$inUseCount[[string]$p.id]
            $inUse = $count -gt 0
            $state = if (-not $inUse) { 'Not assessed (unused)' }
            elseif ($null -ne $depth -and $depth -lt $BackupRetentionDays) { "No: $depth day$(if ($depth -gt 1) { 's' })" }
            elseif ($unreadable) { 'Check: unreadable retention' }
            elseif ($null -eq $depth) { 'Check: missing retention' }
            else { 'Yes' }
            [pscustomobject]@{ Vault = [string]$p.vault; Policy = [string]$p.name; Items = $count; Daily = $levels.Daily; Weekly = $levels.Weekly; Monthly = $levels.Monthly; Yearly = $levels.Yearly; Depth = if ($null -ne $depth) { $depth } else { '-' }; Note = $note; State = $state; InUse = $inUse }
        })

    $readIds = @($policies | ForEach-Object { [string]$_.id })
    foreach ($policyId in @($inUseCount.Keys | Where-Object { $_ -notin $readIds })) {
        $rows += [pscustomobject]@{ Vault = [string]($policyId -split '/')[8]; Policy = [string]($policyId -split '/')[-1]; Items = [int]$inUseCount[$policyId]; Daily = '-'; Weekly = '-'; Monthly = '-'; Yearly = '-'; Depth = '-'; Note = 'Policy referenced but not returned'; State = 'Check: missing policy'; InUse = $true }
    }
    if ($noPolicy -gt 0) {
        $rows += [pscustomobject]@{ Vault = '-'; Policy = 'Items without policy ID'; Items = $noPolicy; Daily = '-'; Weekly = '-'; Monthly = '-'; Yearly = '-'; Depth = '-'; Note = 'No policy identified'; State = 'Check: no policy'; InUse = $true }
    }
    if (@($rows | Where-Object InUse).Count -eq 0 -and $noPolicy -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Azure Backup policy of a Recovery Services vault protects an item: there is no retention to compare.'
        return $null
    }
    $lead = "A pass supports point 4.2.2(f) for the Recovery Services policies in use. Every schedule assessed meets Nis2.BackupRetentionDays. Only full backups count for workloads inside VMs. The test excludes Backup vaults and other backup tools. The result covers only the Azure resources this connection can read."
    $table = "| Vault | Policy | Protected items | Daily | Weekly | Monthly | Yearly | Shortest retention (days) | Note | Result |`n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.State -like 'No:*') { 0 } elseif ($_.State -like 'Check*') { 1 } elseif ($_.InUse) { 2 } else { 3 } }, Vault, Policy | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Vault) | $(Get-MtSafeMarkdown -Text $r.Policy) | $($r.Items) | $($r.Daily) | $($r.Weekly) | $($r.Monthly) | $($r.Yearly) | $($r.Depth) | $($r.Note) | $($r.State) |`n" }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one policy in use configures a retention shorter than $period (50 at most below).`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nThe retention of at least one policy in use could not be read (Check below).`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nEvery schedule assessed has a retention of at least $period.`n`n$table"
    return $true
}
