function Test-MtNis2BackupRetention {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 4.2.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 4.2.2(f) asks the relevant entities to lay down backup plans which include retention periods based on
    business and regulatory requirements. The entity declares in Nis2.BackupRetentionDays the minimum retention, in
    days, that its backup policies configure. The test reads the backup policies of the Recovery Services vaults
    that Azure Resource Graph returns, and judges only those that protect at least one item, read on the protected
    items that are not stopped. For each, it takes the configured retention: the longest retention among the daily,
    weekly, monthly and yearly schedules that the policy sets, in days (a week counts 7, a month 30, a year 365),
    and shows the retention of each schedule; for a workload policy, such as SQL Server in a virtual machine, it
    reads the full backups, and reports the log backups without judging them. It fails when the configured retention
    of a policy in use is shorter than declared, asks for investigation when the retention of a policy in use cannot
    be read, and passes otherwise. Policies that protect nothing are listed and not judged. The oldest recovery
    point that a vault actually holds is not read: a policy changed recently, or an item protected recently, may not
    have points that far back yet. Snapshot retention for instant restore and archive tiering are not read. The
    configured retention of every Azure Backup policy that protects an item keeps recovery points at least as far
    back as the entity declares, a month counted as 30 days and a year as 365; between the points of the longest
    schedule, fewer points are kept. Which items should be backed up (point 4.2.1, read by MP.NIS2.1060) and the
    requirements behind the period are not read. Point 4.2.2(f) asks that backup plans include retention periods
    based on business and regulatory requirements. The test reads the retention set in Azure Backup against the
    period the entity declares: reading that setting as the period of the plan is ours, and the requirements behind
    the period remain the entity's.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1064',
        Title = 'Every Azure Backup policy in use configures a retention at least as long as the number of days the entity sets (4.2.2(f))',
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
        $policies = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backuppolicies' | project id = tolower(id), name, vault = tostring(split(id, '/')[8]), properties")
        # The policy in use is read on the protected items: the protectedItemsCount of a policy lagged in Azure Resource Graph (lab, 13 December 2026).
        $inUseCount = @{}
        foreach ($it in @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.protectionState) != 'ProtectionStopped' | project pid = tolower(tostring(properties.policyId))" | Where-Object { $_.pid })) {
            $inUseCount[$it.pid] = 1 + [int]$inUseCount[$it.pid]
        }
    } catch {
        $why = ([string]$_.Exception.Message -split "`n")[0]; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph could not be read: Maester is not connected to Azure, or the query was refused; the connection needs Reader on the subscriptions. The error: $why"
        return $null
    }

    $unit = @{ Days = 1; Weeks = 7; Months = 30; Years = 365 }
    $rows = @(foreach ($p in $policies) {
            $props = $p.properties
            $retention = $props.retentionPolicy
            $note = ''
            if (-not $retention -and $props.subProtectionPolicy) {
                $retention = @($props.subProtectionPolicy | Where-Object { [string]$_.policyType -eq 'Full' } | Select-Object -First 1).retentionPolicy
                if (@($props.subProtectionPolicy | Where-Object { [string]$_.policyType -eq 'Log' }).Count -gt 0) { $note = 'log backups not judged' }
            }
            # The retention of each schedule in days; the configured retention is the longest of them.
            $levels = [ordered]@{ Daily = '-'; Weekly = '-'; Monthly = '-'; Yearly = '-' }
            if ($retention -and [string]$retention.retentionPolicyType -eq 'SimpleRetentionPolicy') {
                $d = $retention.retentionDuration
                if ($d -and $unit.ContainsKey([string]$d.durationType)) { $levels.Daily = [int]$d.count * $unit[[string]$d.durationType] }
            } elseif ($retention) {
                foreach ($k in @('Daily', 'Weekly', 'Monthly', 'Yearly')) {
                    $d = $retention."$($k.ToLowerInvariant())Schedule".retentionDuration
                    if ($d -and $unit.ContainsKey([string]$d.durationType)) { $levels[$k] = [int]$d.count * $unit[[string]$d.durationType] }
                }
            }
            $days = @($levels.Values | Where-Object { $_ -is [int] })
            $depth = if ($days.Count -gt 0) { ($days | Measure-Object -Maximum).Maximum } else { $null }
            $count = [int]$inUseCount[[string]$p.id]
            $inUse = $count -gt 0
            $state = if (-not $inUse) { 'Not judged: protects nothing' }
            elseif ($null -eq $depth) { 'Check: retention not read' }
            elseif ($depth -lt $BackupRetentionDays) { "No: $depth day$(if ($depth -ne 1) { 's' })" }
            else { 'Yes' }
            [pscustomobject]@{ Vault = [string]$p.vault; Policy = [string]$p.name; Items = $count; Daily = $levels.Daily; Weekly = $levels.Weekly; Monthly = $levels.Monthly; Yearly = $levels.Yearly; Depth = if ($null -ne $depth) { $depth } else { '-' }; Note = $note; State = $state; InUse = $inUse }
        })

    if (@($rows | Where-Object InUse).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Azure Backup policy of a Recovery Services vault protects an item: there is no retention to compare.'
        return $null
    }
    $lead = "A pass supports point 4.2.2(f) for Azure Backup: every backup policy in use configures a retention at least as long as the number of days in Nis2.BackupRetentionDays. Subscriptions that this Azure connection cannot read, Backup vaults of Azure Backup, and backups made with other tools are not read."
    $table = "| Vault | Policy | Protected items | Daily | Weekly | Monthly | Yearly | Configured retention (days) | Note | Result |`n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { -not $_.InUse }, Vault, Policy | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Vault) | $(Get-MtSafeMarkdown -Text $r.Policy) | $($r.Items) | $($r.Daily) | $($r.Weekly) | $($r.Monthly) | $($r.Yearly) | $($r.Depth) | $($r.Note) | $($r.State) |`n" }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one policy in use configures a retention shorter than $period (50 at most below).`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nThe retention of at least one policy in use could not be read (Check below).`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Every policy in use configures a retention of at least $period.`n`n$table"
    return $true
}
